#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Task T4.2: Deletion Staging (.trash/), FTS Index (message_ftsv2_content) & Unified Forensic Timeline
Project: Forensic Analysis of WhatsApp Messenger v2.26.44.71 on Android 11 (AVD 'DiFo', API 30)
Assigned Member: Dinh Ha Hai (20235589) - Role 4: Non-DB Artifacts, Cache & Timeline Correlation

Input Evidence:
  - dumps/for_hai/com.whatsapp_datadump.tar.gz
  - dumps/whatsapp/msgstore.db (or extracted from datadump archive)

Expected Output Deliverable:
  - results/timeline/unified_forensic_timeline.csv
"""

import csv
import datetime
import hashlib
import os
import sqlite3
import tarfile
import tempfile
from pathlib import Path

TAR_PATH = Path("dumps/for_hai/com.whatsapp_datadump.tar.gz")
OUT_CSV = Path("results/timeline/unified_forensic_timeline.csv")
TRASH_TARGET_UUID = "1c485df9-2086-456b-b9d3-cd197b01a777"

CANDIDATE_DB_PATHS = [
    Path("dumps/whatsapp/msgstore.db"),
    Path("dumps/for_linh/msgstore.db"),
    Path("dumps/for_huy/msgstore.db"),
]


def format_utc_from_ms(epoch_ms: int) -> str:
    """Convert Unix Epoch milliseconds to an ISO-8601 UTC timestamp string."""
    return datetime.datetime.fromtimestamp(
        epoch_ms / 1000.0, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"


def detect_magic_signature(data: bytes) -> str:
    """Identify the underlying file format via binary magic bytes."""
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image (FF D8 FF)"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image (89 50 4E 47)"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "WebP Image / Sticker (RIFF..WEBP)"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return f"MP4/QuickTime Media (ftyp {data[8:12].decode('ascii', 'ignore')})"
    if data.startswith(b"OggS"):
        return "Ogg Opus Voice Note (OggS)"
    if data.startswith(b"SQLite format 3\x00"):
        return "SQLite 3 Database"
    if data.startswith(b"%PDF"):
        return "PDF Document"
    hex_head = data[:8].hex().upper()
    return f"Binary/Unknown (Header: {hex_head})"


def extract_filesystem_events(tar_path: Path) -> tuple:
    """Scan the tar.gz archive to extract filesystem mtime events and stage msgstore.db if needed."""
    events = []
    trash_info = {}
    extracted_db_temp = None

    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar.getmembers():
            norm_name = member.name.lstrip("./")
            base_name = os.path.basename(norm_name)
            mtime_ms = int(member.mtime * 1000)

            # 1. Inspect .trash/ directory and deletion staging files
            if ".trash" in norm_name:
                if member.isdir():
                    events.append({
                        "timestamp_utc": format_utc_from_ms(mtime_ms),
                        "epoch_ms": mtime_ms,
                        "source_layer": "Filesystem (ext4/tar mtime)",
                        "artifact_source": norm_name,
                        "event_type": "TRASH_DIR_MODIFIED",
                        "actor_or_jid": "Local User (Sandbox)",
                        "record_id_or_inode": "dir:.trash",
                        "details_and_correlation": (
                            "Directory mtime of files/.trash/ updated when media was staged for deletion."
                        ),
                        "sha256_hash": "",
                    })
                elif member.isfile():
                    f_obj = tar.extractfile(member)
                    raw = f_obj.read() if f_obj else b""
                    sha256_hex = hashlib.sha256(raw).hexdigest()
                    magic_desc = detect_magic_signature(raw)
                    trash_info[base_name] = {
                        "path": norm_name,
                        "size": len(raw),
                        "sha256": sha256_hex,
                        "magic": magic_desc,
                        "mtime_ms": mtime_ms,
                    }
                    events.append({
                        "timestamp_utc": format_utc_from_ms(mtime_ms),
                        "epoch_ms": mtime_ms,
                        "source_layer": "Filesystem (.trash Staging File)",
                        "artifact_source": norm_name,
                        "event_type": "MEDIA_STAGED_FOR_DELETION",
                        "actor_or_jid": "Local User",
                        "record_id_or_inode": base_name,
                        "details_and_correlation": (
                            f"Deletion staging file in .trash/ | True Format: {magic_desc} | "
                            f"Size: {len(raw)} bytes"
                        ),
                        "sha256_hash": sha256_hex,
                    })

            # 2. Key non-DB artifacts (XML preferences, Sent Image, Cached Avatars)
            elif member.isfile() and (
                base_name in (
                    "com.whatsapp_preferences_light.xml",
                    "register_phone_prefs.xml",
                    "IMG-20261109-WA0001.jpg",
                )
                or "avatars" in norm_name.lower()
                or base_name.endswith(".j")
            ):
                f_obj = tar.extractfile(member)
                raw = f_obj.read() if f_obj else b""
                sha256_hex = hashlib.sha256(raw).hexdigest()
                ev_type = (
                    "SHARED_PREFS_UPDATED"
                    if base_name.endswith(".xml")
                    else ("SENT_IMAGE_WRITTEN" if "IMG-" in base_name else "AVATAR_CACHED")
                )
                events.append({
                    "timestamp_utc": format_utc_from_ms(mtime_ms),
                    "epoch_ms": mtime_ms,
                    "source_layer": "Filesystem (ext4/tar mtime)",
                    "artifact_source": norm_name,
                    "event_type": ev_type,
                    "actor_or_jid": "WhatsApp Sandbox",
                    "record_id_or_inode": base_name,
                    "details_and_correlation": f"Filesystem mtime of {base_name} ({len(raw)} bytes)",
                    "sha256_hash": sha256_hex,
                })

            # Extract a temporary copy of msgstore.db if not found in external dump folders
            if base_name == "msgstore.db" and not any(p.exists() for p in CANDIDATE_DB_PATHS):
                f_obj = tar.extractfile(member)
                if f_obj:
                    tmp_fd, tmp_path = tempfile.mkstemp(suffix="_msgstore.db")
                    with os.fdopen(tmp_fd, "wb") as out_f:
                        out_f.write(f_obj.read())
                    extracted_db_temp = Path(tmp_path)

    return events, trash_info, extracted_db_temp


def extract_sqlite_and_fts_events(db_path: Path, trash_info: dict) -> list:
    """Query message, message_ftsv2_content, message_media, and call_log from msgstore.db."""
    events = []
    if not db_path or not db_path.exists():
        return events

    # Windows-compatible SQLite connection
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # 1. Active chat messages in `message`
    active_messages = {}
    try:
        cur.execute("""
            SELECT m._id, m.timestamp, m.received_timestamp, m.from_me,
                   m.message_type, m.text_data, j.raw_string AS chat_jid
            FROM message m
            LEFT JOIN chat c ON m.chat_row_id = c._id
            LEFT JOIN jid j ON c.jid_row_id = j._id
            ORDER BY m.timestamp ASC
        """)
        for row in cur.fetchall():
            msg_id = row["_id"]
            ts_ms = row["timestamp"] or row["received_timestamp"] or 0
            active_messages[msg_id] = dict(row)
            direction = "Outgoing (from_me=1)" if row["from_me"] == 1 else "Incoming (from_me=0)"
            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
                "epoch_ms": ts_ms,
                "source_layer": "SQLite (msgstore.db -> message)",
                "artifact_source": "msgstore.db:message",
                "event_type": f"CHAT_MESSAGE_ACTIVE (type={row['message_type']})",
                "actor_or_jid": row["chat_jid"] or "Unknown JID",
                "record_id_or_inode": f"msg_id={msg_id}",
                "details_and_correlation": f"[{direction}] Content: {row['text_data'] or '<Media/Non-text>'}",
                "sha256_hash": "",
            })
    except sqlite3.Error as exc:
        print(f"[!] Warning querying message table: {exc}")

    # 2. Full-Text Search index `message_ftsv2_content`
    try:
        cur.execute("SELECT docid, c0content FROM message_ftsv2_content ORDER BY docid ASC")
        for row in cur.fetchall():
            doc_id = row["docid"]
            fts_text = row["c0content"] or ""
            if doc_id in active_messages:
                ts_ms = active_messages[doc_id]["timestamp"] or 0
                status_note = f"Correlates with active message msg_id={doc_id}"
                ev_type = "FTS_INDEX_MATCHED_ACTIVE"
            else:
                ts_ms = 0
                status_note = (
                    f"ORPHANED FTS ARTIFACT (Deleted Message Trace): docid={doc_id} absent from main message table"
                )
                ev_type = "FTS_ORPHAN_DELETED_MESSAGE_ARTIFACT"

            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "DELETED_TS_CORRELATED",
                "epoch_ms": ts_ms,
                "source_layer": "SQLite FTS Index (message_ftsv2_content)",
                "artifact_source": "msgstore.db:message_ftsv2_content",
                "event_type": ev_type,
                "actor_or_jid": active_messages.get(doc_id, {}).get("chat_jid", "Deleted Message Context"),
                "record_id_or_inode": f"docid={doc_id}",
                "details_and_correlation": f"{status_note} | FTS c0content: '{fts_text}'",
                "sha256_hash": "",
            })
    except sqlite3.Error as exc:
        print(f"[!] Warning querying message_ftsv2_content table: {exc}")

    # 3. Correlate `message_media` with `.trash/` staging file and sent images
    try:
        cur.execute("""
            SELECT mm.message_row_id, mm.file_path, mm.file_size, mm.file_hash,
                   mm.width, mm.height, mm.mime_type, m.timestamp
            FROM message_media mm
            LEFT JOIN message m ON mm.message_row_id = m._id
        """)
        for row in cur.fetchall():
            ts_ms = row["timestamp"] or 0
            f_size = row["file_size"] or 0
            matched_trash = [
                u for u, info in trash_info.items() if info["size"] == f_size
            ]
            corr_note = (
                f"Size matches staged deletion file .trash/{matched_trash[0]}"
                if matched_trash
                else "Active Media Attachment"
            )
            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
                "epoch_ms": ts_ms,
                "source_layer": "SQLite (msgstore.db -> message_media)",
                "artifact_source": "msgstore.db:message_media",
                "event_type": "MESSAGE_MEDIA_RECORD",
                "actor_or_jid": "Media Attachment",
                "record_id_or_inode": f"message_row_id={row['message_row_id']}",
                "details_and_correlation": (
                    f"Path: {row['file_path']} | MIME: {row['mime_type']} | "
                    f"Size: {f_size} bytes ({row['width']}x{row['height']}) | {corr_note}"
                ),
                "sha256_hash": row["file_hash"] or "",
            })
    except sqlite3.Error as exc:
        print(f"[!] Warning querying message_media table: {exc}")

    # 4. Active voice/video calls in `call_log`
    try:
        cur.execute("""
            SELECT cl._id, cl.timestamp, cl.from_me, cl.video_call,
                   cl.duration, cl.call_result, j.raw_string AS caller_jid
            FROM call_log cl
            LEFT JOIN jid j ON cl.jid_row_id = j._id
            ORDER BY cl.timestamp ASC
        """)
        for row in cur.fetchall():
            ts_ms = row["timestamp"] or 0
            call_kind = "Video Call" if row["video_call"] else "Voice Call"
            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
                "epoch_ms": ts_ms,
                "source_layer": "SQLite (msgstore.db -> call_log)",
                "artifact_source": "msgstore.db:call_log",
                "event_type": f"WHATSAPP_CALL_LOG ({call_kind})",
                "actor_or_jid": row["caller_jid"] or "Unknown JID",
                "record_id_or_inode": f"call_id={row['_id']}",
                "details_and_correlation": (
                    f"Duration: {row['duration']}s | Result: {row['call_result']} | "
                    f"from_me={row['from_me']}"
                ),
                "sha256_hash": "",
            })
    except sqlite3.Error as exc:
        print(f"[!] Warning querying call_log table: {exc}")

    conn.close()
    return events


def main():
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    if not TAR_PATH.exists():
        raise FileNotFoundError(
            f"Input archive not found at {TAR_PATH}. Please run this script from the repository root."
        )

    fs_events, trash_info, temp_db = extract_filesystem_events(TAR_PATH)

    db_to_use = next((p for p in CANDIDATE_DB_PATHS if p.exists()), temp_db)
    sql_events = extract_sqlite_and_fts_events(db_to_use, trash_info)

    if temp_db and temp_db.exists():
        temp_db.unlink()

    all_events = fs_events + sql_events
    all_events.sort(key=lambda x: (0 if x["epoch_ms"] > 0 else 1, x["epoch_ms"]))

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "timestamp_utc",
            "epoch_ms",
            "source_layer",
            "artifact_source",
            "event_type",
            "actor_or_jid",
            "record_id_or_inode",
            "details_and_correlation",
            "sha256_hash",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_events)

    print(f"[+] Exported {len(all_events)} unified timeline events to: {OUT_CSV}")
    if TRASH_TARGET_UUID in trash_info:
        t = trash_info[TRASH_TARGET_UUID]
        print(
            f"[+] Staged deletion artifact .trash/{TRASH_TARGET_UUID}: "
            f"Format={t['magic']}, Size={t['size']} bytes, SHA256={t['sha256']}"
        )


if __name__ == "__main__":
    main()