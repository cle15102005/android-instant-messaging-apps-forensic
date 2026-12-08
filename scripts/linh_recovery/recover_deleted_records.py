#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Deleted & Revoked WhatsApp Record Recovery (Role 3 - Nguyen Ngoc Linh)

Performs read-only forensic recovery on live WhatsApp msgstore.db + msgstore.db-wal
without modifying any source evidence file (pre/post SHA-256 invariance enforced):
  1. Pre-checkpoint WAL diff: recovers UI-deleted message and call_log rows still
     present in uncheckpointed msgstore.db (?mode=ro&immutable=1) but absent from
     the WAL-merged view.
  2. B-Tree table leaf (0x0D) & WAL frame analysis: parses freeblock chains to
     empirically verify PRAGMA secure_delete = ON (zero-overwritten freeblocks),
     and directly carves raw cells from pre-delete active and stale-salt WAL frames.
  3. Revocation residual recovery: cross-joins message_revoked tombstones against
     message_quoted to recover original text of remotely revoked messages.
"""

import argparse
import csv
import hashlib
import json
import re
import shutil
import sqlite3
import struct
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE_DIR = ROOT / "for_linh"
DEFAULT_OUTPUT_DIR = ROOT / "results" / "carved_sms_calls"

PHONE_JID_RE = re.compile(r"(\+?\d{4})\d{3,6}(\d{3})")
CALL_RESULT_MAP = {
    0: "UNANSWERED_OR_CANCELLED",
    2: "MISSED_OR_UNANSWERED",
    4: "REJECTED",
    5: "CONNECTED",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mask_jid(raw_jid: str | None, mask: bool = True) -> str | None:
    if not raw_jid or not mask:
        return raw_jid
    return PHONE_JID_RE.sub(r"\1xxxx\2", raw_jid)


def ms_to_iso(ts_ms: int | None) -> str | None:
    if not ts_ms or ts_ms <= 0:
        return None
    return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sqlite_uri(path: Path, immutable: bool) -> str:
    return path.resolve().as_uri() + "?mode=ro" + ("&immutable=1" if immutable else "")


def open_read_only(path: Path, immutable: bool) -> sqlite3.Connection:
    connection = sqlite3.connect(sqlite_uri(path, immutable), uri=True)
    connection.execute("PRAGMA query_only = ON")
    return connection


def table_root_page(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute(
        "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table,),
    ).fetchone()
    if row is None:
        raise RuntimeError(f"Table not found: {table}")
    return int(row[0])


def table_columns(conn: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
    return [
        {"name": row[1], "type": row[2], "pk": row[5]}
        for row in conn.execute(f'PRAGMA table_info("{table}")')
    ]


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for index in range(9):
        byte = data[offset + index]
        if index == 8:
            return (value << 8) | byte, index + 1
        value = (value << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            return value, index + 1
    raise ValueError("Invalid SQLite varint")


def read_serial_value(data: bytes, offset: int, serial_type: int) -> tuple[Any, int]:
    if serial_type == 0:
        return None, 0
    if serial_type == 8:
        return 0, 0
    if serial_type == 9:
        return 1, 0
    if 1 <= serial_type <= 6:
        size = (1, 2, 3, 4, 6, 8)[serial_type - 1]
        return int.from_bytes(data[offset : offset + size], "big", signed=True), size
    if serial_type == 7:
        return struct.unpack(">d", data[offset : offset + 8])[0], 8
    if serial_type in (10, 11) or serial_type < 0:
        raise ValueError(f"Reserved SQLite serial type: {serial_type}")
    size = (serial_type - 12) // 2 if serial_type % 2 == 0 else (serial_type - 13) // 2
    raw = data[offset : offset + size]
    if len(raw) != size:
        raise ValueError("Truncated SQLite record value")
    if serial_type % 2 == 0:
        return raw, size
    return raw.decode("utf-8", errors="replace"), size


def decode_leaf_cell(page: bytes, start: int, columns: list[dict[str, Any]]) -> dict[str, Any] | None:
    try:
        payload_size, payload_vlen = read_varint(page, start)
        rowid, rowid_vlen = read_varint(page, start + payload_vlen)
        payload_start = start + payload_vlen + rowid_vlen
        header_size, header_vlen = read_varint(page, payload_start)
        header_end = payload_start + header_size
        if header_end > len(page) or header_size < header_vlen:
            return None

        serial_types = []
        cursor = payload_start + header_vlen
        while cursor < header_end:
            st, sz = read_varint(page, cursor)
            serial_types.append(st)
            cursor += sz
        if cursor != header_end or len(serial_types) > len(columns):
            return None

        cursor = header_end
        values = []
        for st in serial_types:
            val, sz = read_serial_value(page, cursor, st)
            values.append(val)
            cursor += sz
        if cursor - payload_start != payload_size:
            return None

        record = dict(zip((col["name"] for col in columns), values))
        for col in columns:
            if col["pk"] and col["type"].strip().upper() == "INTEGER":
                record[col["name"]] = rowid
                break
        return {
            "rowid": rowid,
            "cell_offset_in_page": start,
            "cell_total_bytes": (payload_start + payload_size) - start,
            "payload_size": payload_size,
            "record": record,
        }
    except (IndexError, ValueError, struct.error):
        return None


def inspect_btree_leaf_page(page: bytes, columns: list[dict[str, Any]], header_offset: int = 0) -> dict[str, Any]:
    page_type = page[header_offset]
    if page_type != 0x0D:
        return {"page_type": f"0x{page_type:02x}", "is_table_leaf": False}

    freeblock_head = int.from_bytes(page[header_offset + 1 : header_offset + 3], "big")
    cell_count = int.from_bytes(page[header_offset + 3 : header_offset + 5], "big")
    cell_content_start = int.from_bytes(page[header_offset + 5 : header_offset + 7], "big")
    fragmented_bytes = page[header_offset + 7]

    freeblocks = []
    seen = set()
    current = freeblock_head
    while current and current not in seen and current + 4 <= len(page):
        seen.add(current)
        next_fb = int.from_bytes(page[current : current + 2], "big")
        size = int.from_bytes(page[current + 2 : current + 4], "big")
        payload_bytes = page[current + 4 : current + size]
        all_zero = all(b == 0 for b in payload_bytes)
        freeblocks.append(
            {
                "offset": current,
                "size_bytes": size,
                "next_freeblock": next_fb,
                "payload_zero_wiped": all_zero,
            }
        )
        current = next_fb

    cells = {}
    for i in range(cell_count):
        ptr_off = header_offset + 8 + 2 * i
        ptr = int.from_bytes(page[ptr_off : ptr_off + 2], "big")
        decoded = decode_leaf_cell(page, ptr, columns)
        if decoded:
            cells[decoded["rowid"]] = decoded

    return {
        "page_type": f"0x{page_type:02x}",
        "is_table_leaf": True,
        "cell_count": cell_count,
        "cell_content_start": cell_content_start,
        "fragmented_free_bytes": fragmented_bytes,
        "freeblock_head": freeblock_head,
        "freeblocks": freeblocks,
        "all_freeblocks_zero_wiped": bool(freeblocks) and all(fb["payload_zero_wiped"] for fb in freeblocks),
        "cells": cells,
    }


def analyze_wal(wal_path: Path, target_pages: dict[str, int], page_columns: dict[int, list[dict[str, Any]]]) -> dict[str, Any]:
    raw = wal_path.read_bytes()
    if len(raw) < 32 or raw[:4] not in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
        raise RuntimeError(f"Invalid SQLite WAL header: {wal_path}")

    page_size = int.from_bytes(raw[8:12], "big")
    checkpoint_seq = int.from_bytes(raw[12:16], "big")
    header_salt1 = int.from_bytes(raw[16:20], "big")
    header_salt2 = int.from_bytes(raw[20:24], "big")
    frame_size = 24 + page_size
    frame_count = (len(raw) - 32) // frame_size

    active_frames = 0
    stale_frames = 0
    commits = []
    target_page_set = set(target_pages.values())
    target_frame_details: list[dict[str, Any]] = []

    for idx in range(frame_count):
        off = 32 + idx * frame_size
        page_number = int.from_bytes(raw[off : off + 4], "big")
        db_pages = int.from_bytes(raw[off + 4 : off + 8], "big")
        s1 = int.from_bytes(raw[off + 8 : off + 12], "big")
        s2 = int.from_bytes(raw[off + 12 : off + 16], "big")
        is_active = (s1 == header_salt1 and s2 == header_salt2)
        if is_active:
            active_frames += 1
        else:
            stale_frames += 1
        if is_active and db_pages:
            commits.append({"frame": idx + 1, "database_pages": db_pages})

        if page_number in target_page_set:
            frame_page = raw[off + 24 : off + 24 + page_size]
            leaf_info = inspect_btree_leaf_page(frame_page, page_columns[page_number])
            target_frame_details.append(
                {
                    "frame_number": idx + 1,
                    "frame_file_offset": off,
                    "page_number": page_number,
                    "salt_status": "ACTIVE" if is_active else "STALE_HISTORICAL",
                    "salt1": f"0x{s1:08x}",
                    "salt2": f"0x{s2:08x}",
                    "cell_count": leaf_info.get("cell_count"),
                    "freeblock_head": leaf_info.get("freeblock_head"),
                    "freeblocks": leaf_info.get("freeblocks", []),
                    "all_freeblocks_zero_wiped": leaf_info.get("all_freeblocks_zero_wiped", False),
                    "decoded_rowids": sorted(leaf_info.get("cells", {}).keys()),
                    "cells": leaf_info.get("cells", {}),
                }
            )

    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "page_size": page_size,
        "checkpoint_sequence": checkpoint_seq,
        "header_salt1": f"0x{header_salt1:08x}",
        "header_salt2": f"0x{header_salt2:08x}",
        "total_frames": frame_count,
        "active_salt_frames": active_frames,
        "stale_salt_frames": stale_frames,
        "active_commit_frames": len(commits),
        "target_pages": target_pages,
        "target_frame_details": target_frame_details,
    }


def load_manifest_hashes(manifest_path: Path) -> dict[str, dict[str, Any]]:
    if not manifest_path.exists():
        return {}
    entries: dict[str, dict[str, Any]] = {}
    with manifest_path.open(newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            if row.get("Target_Role") == "Deleted_Recovery":
                entries[row["Artifact_Name"]] = {
                    "pre_sha256": row["SHA256_Pre_Acquisition"].lower(),
                    "post_sha256": row["SHA256_Post_Acquisition"].lower(),
                    "integrity_status": row["Integrity_Status"],
                    "timestamp": row["Timestamp"],
                }
    return entries


def load_jid_map(conn: sqlite3.Connection, mask: bool) -> dict[int, str]:
    jids: dict[int, str] = {}
    for row_id, raw_str in conn.execute("SELECT _id, raw_string FROM jid"):
        jids[int(row_id)] = mask_jid(raw_str, mask=mask) or ""
    return jids


def load_chat_jid_map(conn: sqlite3.Connection, jid_map: dict[int, str]) -> dict[int, str]:
    chats: dict[int, str] = {}
    for chat_id, jid_row_id in conn.execute("SELECT _id, jid_row_id FROM chat"):
        chats[int(chat_id)] = jid_map.get(int(jid_row_id), f"jid_row_id:{jid_row_id}")
    return chats


def run(evidence_dir: Path, output_dir: Path, mask: bool = True) -> None:
    msgstore_db = evidence_dir / "msgstore.db"
    msgstore_wal = evidence_dir / "msgstore.db-wal"
    required = (msgstore_db, msgstore_wal)
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise FileNotFoundError("Required evidence file(s) missing: " + ", ".join(missing))

    tracked_paths = sorted(p for p in evidence_dir.iterdir() if p.is_file())
    initial_hashes = {p.name: sha256(p) for p in tracked_paths}
    manifest = load_manifest_hashes(ROOT / "results" / "hash_table.csv")

    raw_db = msgstore_db.read_bytes()
    page_size = int.from_bytes(raw_db[16:18], "big")
    header_info = {
        "file": msgstore_db.name,
        "size_bytes": len(raw_db),
        "is_plaintext_sqlite": raw_db[:16] == b"SQLite format 3\x00",
        "page_size_bytes": page_size,
        "total_pages": len(raw_db) // page_size,
        "write_version_offset18": raw_db[18],
        "read_version_offset19": raw_db[19],
        "wal_mode": (raw_db[18] == 2 and raw_db[19] == 2),
        "auto_vacuum_offset52": int.from_bytes(raw_db[52:56], "big"),
        "sha256": initial_hashes[msgstore_db.name],
    }

    conn_main = open_read_only(msgstore_db, immutable=True)
    try:
        msg_root = table_root_page(conn_main, "message")
        call_root = table_root_page(conn_main, "call_log")
        msg_cols = table_columns(conn_main, "message")
        call_cols = table_columns(conn_main, "call_log")
        jid_map = load_jid_map(conn_main, mask=mask)
        chat_jid_map = load_chat_jid_map(conn_main, jid_map)

        main_msg_ids = {r[0] for r in conn_main.execute("SELECT _id FROM message")}
        main_call_ids = {r[0] for r in conn_main.execute("SELECT _id FROM call_log")}

        with tempfile.TemporaryDirectory(prefix="linh_recovery_ro_") as tmp:
            tmp_dir = Path(tmp)
            for suffix in ("", "-wal", "-shm"):
                src = evidence_dir / f"msgstore.db{suffix}"
                if src.is_file():
                    shutil.copy2(src, tmp_dir / src.name)
            conn_wal = open_read_only(tmp_dir / "msgstore.db", immutable=False)
            try:
                wal_msg_ids = {r[0] for r in conn_wal.execute("SELECT _id FROM message")}
                wal_call_ids = {r[0] for r in conn_wal.execute("SELECT _id FROM call_log")}

                # 3. Revoked tombstones and message_quoted residual recovery
                revoked_rows = []
                recovered_revoked_quotes = []
                quoted_by_key = {}
                for q_mid, q_key, q_text, q_ts in conn_wal.execute(
                    "SELECT message_row_id, key_id, text_data, timestamp FROM message_quoted"
                ):
                    quoted_by_key[q_key] = {
                        "quoting_message_id": q_mid,
                        "quoted_key_id": q_key,
                        "recovered_text": q_text,
                        "original_timestamp_ms": q_ts,
                        "original_timestamp_utc": ms_to_iso(q_ts),
                    }

                for r_mid, r_key, r_ts, m_key, m_chat, m_from_me, m_ts in conn_wal.execute(
                    """
                    SELECT mr.message_row_id, mr.revoked_key_id, mr.revoke_timestamp,
                           m.key_id, m.chat_row_id, m.from_me, m.timestamp
                    FROM message_revoked mr
                    LEFT JOIN message m ON m._id = mr.message_row_id
                    ORDER BY mr.message_row_id
                    """
                ):
                    entry = {
                        "message_id": r_mid,
                        "chat_jid": chat_jid_map.get(m_chat, f"chat_row_id:{m_chat}"),
                        "direction": "OUTGOING" if m_from_me == 1 else "INCOMING",
                        "tombstone_key_id": m_key,
                        "revoked_key_id": r_key,
                        "message_timestamp_utc": ms_to_iso(m_ts),
                        "revoked_timestamp_ms": r_ts,
                        "revoked_timestamp_utc": ms_to_iso(r_ts),
                        "quoted_residual_found": r_key in quoted_by_key,
                    }
                    revoked_rows.append(entry)
                    if r_key in quoted_by_key:
                        q_match = quoted_by_key[r_key]
                        recovered_revoked_quotes.append(
                            {
                                "artifact": "revoked_whatsapp_message_via_quote_residual",
                                "record_id": r_mid,
                                "recovery_method": "message_revoked_to_message_quoted_key_id_join",
                                "human_readable": {
                                    "status": "RECOVERED_FROM_QUOTE_RESIDUAL",
                                    "explanation": (
                                        "The original message row was not restored. This text was "
                                        "found in message_quoted by matching its key ID to the "
                                        "revoked-key tombstone."
                                    ),
                                    "message_content": q_match["recovered_text"],
                                    "content_source": "message_quoted.text_data",
                                },
                                "source_file": msgstore_db.name,
                                "source_sha256": initial_hashes[msgstore_db.name],
                                "chat_jid": entry["chat_jid"],
                                "revoked_key_id": r_key,
                                "revoked_timestamp_utc": entry["revoked_timestamp_utc"],
                                "quoting_message_id": q_match["quoting_message_id"],
                                "original_timestamp_utc": q_match["original_timestamp_utc"],
                                "recovered_text": q_match["recovered_text"],
                            }
                        )
            finally:
                conn_wal.close()

        # Inspect main DB B-Tree leaf pages
        main_msg_page = raw_db[(msg_root - 1) * page_size : msg_root * page_size]
        main_call_page = raw_db[(call_root - 1) * page_size : call_root * page_size]
        main_msg_leaf = inspect_btree_leaf_page(main_msg_page, msg_cols)
        main_call_leaf = inspect_btree_leaf_page(main_call_page, call_cols)

        # Analyze WAL frames targeting message & call_log pages
        wal_info = analyze_wal(
            msgstore_wal,
            target_pages={"message": msg_root, "call_log": call_root},
            page_columns={msg_root: msg_cols, call_root: call_cols},
        )

        # 1. Recover pre-checkpoint WAL-deleted messages
        deleted_msg_ids = sorted(main_msg_ids - wal_msg_ids)
        deleted_call_ids = sorted(main_call_ids - wal_call_ids)
        recovered_records: list[dict[str, Any]] = []

        for mid in deleted_msg_ids:
            row = conn_main.execute(
                """
                SELECT _id, chat_row_id, from_me, key_id, timestamp, message_type, text_data
                FROM message WHERE _id = ?
                """,
                (mid,),
            ).fetchone()
            cell = main_msg_leaf.get("cells", {}).get(mid)
            wal_frame_hits = [
                {
                    "frame_number": f["frame_number"],
                    "salt_status": f["salt_status"],
                    "salt1": f["salt1"],
                    "cell_offset_in_page": f["cells"][mid]["cell_offset_in_page"],
                    "cell_total_bytes": f["cells"][mid]["cell_total_bytes"],
                }
                for f in wal_info["target_frame_details"]
                if f["page_number"] == msg_root and mid in f["cells"]
            ]
            recovered_records.append(
                {
                    "artifact": "deleted_whatsapp_message",
                    "record_id": mid,
                    "recovery_method": "immutable_main_db_vs_wal_snapshot_and_raw_wal_frame_decoding",
                    "human_readable": {
                        "status": "RECOVERED",
                        "explanation": (
                            "The row exists in the immutable main database but is absent from the "
                            "WAL-merged view. Its text was read from the main database; raw B-tree "
                            "cell decoding "
                            + ("also succeeded." if cell else "did not produce a decodable cell.")
                        ),
                        "message_content": row[6],
                        "content_source": "record.text_data",
                    },
                    "source_file": msgstore_db.name,
                    "source_sha256": initial_hashes[msgstore_db.name],
                    "evidence_location": {
                        "main_db_page": msg_root,
                        "cell_offset_in_page": cell["cell_offset_in_page"] if cell else None,
                        "cell_offset_in_file": (msg_root - 1) * page_size + cell["cell_offset_in_page"] if cell else None,
                        "cell_total_bytes": cell["cell_total_bytes"] if cell else None,
                        "also_carvable_in_wal_frames": wal_frame_hits,
                    },
                    "record": {
                        "_id": row[0],
                        "chat_row_id": row[1],
                        "chat_jid": chat_jid_map.get(row[1], f"chat_row_id:{row[1]}"),
                        "direction": "OUTGOING" if row[2] == 1 else "INCOMING",
                        "key_id": row[3],
                        "timestamp_ms": row[4],
                        "timestamp_utc": ms_to_iso(row[4]),
                        "message_type": row[5],
                        "text_data": row[6],
                    },
                }
            )

        for cid in deleted_call_ids:
            row = conn_main.execute(
                """
                SELECT _id, jid_row_id, from_me, call_id, timestamp, video_call,
                       duration, call_result, bytes_transferred
                FROM call_log WHERE _id = ?
                """,
                (cid,),
            ).fetchone()
            cell = main_call_leaf.get("cells", {}).get(cid)
            recovered_records.append(
                {
                    "artifact": "deleted_whatsapp_call_log",
                    "record_id": cid,
                    "recovery_method": "immutable_main_db_vs_wal_snapshot",
                    "human_readable": {
                        "status": "RECOVERED",
                        "explanation": (
                            "The call-log row exists in the immutable main database but is absent "
                            "from the WAL-merged view. This is call metadata, not a message."
                        ),
                        "message_content": None,
                        "content_source": "not_applicable_call_log",
                    },
                    "source_file": msgstore_db.name,
                    "source_sha256": initial_hashes[msgstore_db.name],
                    "evidence_location": {
                        "main_db_page": call_root,
                        "cell_offset_in_page": cell["cell_offset_in_page"] if cell else None,
                        "cell_offset_in_file": (call_root - 1) * page_size + cell["cell_offset_in_page"] if cell else None,
                        "cell_total_bytes": cell["cell_total_bytes"] if cell else None,
                    },
                    "record": {
                        "_id": row[0],
                        "jid_row_id": row[1],
                        "peer_jid": jid_map.get(row[1], f"jid_row_id:{row[1]}"),
                        "direction": "OUTGOING" if row[2] == 1 else "INCOMING",
                        "call_id": row[3],
                        "timestamp_ms": row[4],
                        "timestamp_utc": ms_to_iso(row[4]),
                        "call_type": "VIDEO" if row[5] == 1 else "VOICE",
                        "duration_sec": row[6],
                        "call_result_code": row[7],
                        "call_result": CALL_RESULT_MAP.get(row[7], f"CODE_{row[7]}"),
                        "bytes_transferred": row[8],
                    },
                }
            )

        recovered_records.extend(recovered_revoked_quotes)
    finally:
        conn_main.close()

    # Strip heavy decoded cell dicts before JSON serialization
    wal_frame_audit = [
        {k: v for k, v in f.items() if k != "cells"}
        for f in wal_info["target_frame_details"]
    ]
    zero_wiped_wal_freeblocks = [
        {
            "frame_number": frame["frame_number"],
            "page_number": frame["page_number"],
            "freeblock_count": len(frame["freeblocks"]),
        }
        for frame in wal_frame_audit
        if frame["salt_status"] == "ACTIVE"
        and frame["freeblocks"]
        and all(freeblock["payload_zero_wiped"] for freeblock in frame["freeblocks"])
    ]

    # Verify manifest and pre/post SHA-256 invariance
    hash_rows = []
    for filename, actual in initial_hashes.items():
        m = manifest.get(filename)
        hash_rows.append(
            {
                "file": filename,
                "manifest_post_sha256": m["post_sha256"] if m else None,
                "current_sha256": actual,
                "status": "MATCH" if m and m["post_sha256"] == actual else ("UNTRACKED" if not m else "MISMATCH"),
            }
        )

    after_hashes = {p.name: sha256(p) for p in tracked_paths}
    if initial_hashes != after_hashes:
        raise RuntimeError("Source evidence modified during recovery; aborting output write")

    output_dir.mkdir(parents=True, exist_ok=True)
    result = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "privacy_masking_enabled": mask,
        "source_evidence_unchanged": True,
        "reading_guide": {
            "recovered_records": (
                "Each item is a result found by one of the methods run; human_readable gives its "
                "plain-language status, explanation, and message content where applicable."
            ),
            "message_content": (
                "For a deleted message, content_source is record.text_data. For a revoked message, "
                "the text is a surviving quote residual, not a restoration of the original row."
            ),
            "not_recovered_by_current_methods": (
                "Means the specified method found no matching residual. It does not prove that the "
                "data is impossible to recover by every other forensic method."
            ),
        },
        "sqlite_header": header_info,
        "evidence_hashes": hash_rows,
        "wal_analysis": {
            "file": msgstore_wal.name,
            "sha256": wal_info["sha256"],
            "size_bytes": wal_info["size_bytes"],
            "page_size": wal_info["page_size"],
            "checkpoint_sequence": wal_info["checkpoint_sequence"],
            "header_salt1": wal_info["header_salt1"],
            "header_salt2": wal_info["header_salt2"],
            "total_frames": wal_info["total_frames"],
            "active_salt_frames": wal_info["active_salt_frames"],
            "stale_salt_frames": wal_info["stale_salt_frames"],
            "active_commit_frames": wal_info["active_commit_frames"],
            "target_pages": wal_info["target_pages"],
            "target_frame_audit": wal_frame_audit,
        },
        "btree_freeblock_audit": {
            "main_message_page": {
                "page_number": msg_root,
                "cell_count": main_msg_leaf["cell_count"],
                "freeblock_head": main_msg_leaf["freeblock_head"],
                "freeblocks": main_msg_leaf["freeblocks"],
                "all_freeblocks_zero_wiped": main_msg_leaf["all_freeblocks_zero_wiped"],
            },
            "main_call_log_page": {
                "page_number": call_root,
                "cell_count": main_call_leaf["cell_count"],
                "freeblock_head": main_call_leaf["freeblock_head"],
                "freeblocks": main_call_leaf["freeblocks"],
            },
            "active_wal_frames_with_zero_wiped_freeblocks": zero_wiped_wal_freeblocks,
            "observation": (
                "Freeblock payloads in the listed active WAL frames were zeroed in this evidence "
                "set; this observation does not establish a database-wide secure_delete setting."
            ),
        },
        "wal_diff_summary": {
            "main_message_count": len(main_msg_ids),
            "wal_merged_message_count": len(wal_msg_ids),
            "deleted_message_ids": deleted_msg_ids,
            "main_call_log_count": len(main_call_ids),
            "wal_merged_call_log_count": len(wal_call_ids),
            "deleted_call_log_ids": deleted_call_ids,
        },
        "revoked_tombstones": revoked_rows,
        "not_recovered_by_current_methods": [
            {
                "artifact": "revoked_whatsapp_message",
                "record_id": row["message_id"],
                "status": "NOT_RECOVERED_BY_CURRENT_METHOD",
                "reason": (
                    "No message_quoted row with a matching revoked_key_id was found in the "
                    "WAL-merged database."
                ),
                "scope_note": (
                    "This only records the result of the quote-residual search; it does not prove "
                    "that no other recoverable copy exists."
                ),
            }
            for row in revoked_rows
            if not row["quoted_residual_found"]
        ],
        "recovered_records": recovered_records,
    }

    json_path = output_dir / "recovered_records.json"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"Recovered {len(recovered_records)} records to {json_path}")
    print(f"  - Pre-checkpoint WAL-deleted messages : {deleted_msg_ids}")
    print(f"  - Pre-checkpoint WAL-deleted calls    : {deleted_call_ids}")
    print(f"  - Revoked messages with quote residual: {[r['record_id'] for r in recovered_revoked_quotes]}")
    print(
        "  - Revoked messages without quote residual: "
        f"{[r['message_id'] for r in revoked_rows if not r['quoted_residual_found']]}"
    )
    print(f"Source evidence unchanged: {initial_hashes == after_hashes}")
    for row in hash_rows:
        if row["status"] == "MISMATCH":
            print(f"WARNING: {row['file']} manifest status = {row['status']}")
        elif row["status"] == "UNTRACKED":
            print(f"INFO: {row['file']} has no matching Deleted_Recovery manifest entry")


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only deleted & revoked WhatsApp record recovery")
    parser.add_argument("--evidence-dir", type=Path, default=DEFAULT_EVIDENCE_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--no-mask", action="store_true", help="Disable phone-number JID masking")
    args = parser.parse_args()
    run(args.evidence_dir, args.output_dir, mask=not args.no_mask)


if __name__ == "__main__":
    main()
