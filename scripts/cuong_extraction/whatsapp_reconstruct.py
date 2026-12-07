#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WhatsApp Active Database Reconstruction
Reconstructs contacts (wa.db), messages with media/replies/reactions/revoked
tombstones (msgstore.db), and call logs (msgstore.db -> call_log) from a live
dump without modifying source evidence files.

Usage:
    python scripts/cuong_extraction/whatsapp_reconstruct.py \
        --dump-dir ./dumps/whatsapp \
        --out-dir ./results/reconstruction_logs/whatsapp
"""
import argparse
import csv
import hashlib
import re
import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

CALL_RESULT_MAP = {
    0: "CANCELLED",
    2: "MISSED",
    4: "REJECTED",
    5: "CONNECTED",
}

MESSAGE_TYPE_MAP = {
    0: "TEXT",
    1: "IMAGE",
    2: "AUDIO",
    3: "VIDEO",
    7: "SYSTEM",
    9: "DOCUMENT",
    15: "REVOKED_TOMBSTONE",
    20: "STICKER",
    62: "WHATSAPP_OFFICIAL_NOTICE",
    64: "REVOKED_ADMIN_TOMBSTONE",
    90: "CALL_EVENT",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def mask_phone(value: str | None) -> str:
    """Masks middle digits of phone-based JIDs/numbers for safe sharing."""
    if not value:
        return ""
    return re.sub(r"(\+?\d{4})\d{3,6}(\d{3})", r"\1xxxx\2", str(value))


@contextmanager
def connect_wal_merged_temp(db_path: Path):
    """Copies .db/-wal/-shm into a temp dir so SQLite merges WAL without touching originals."""
    with tempfile.TemporaryDirectory(prefix="wa_reconstruct_") as tmpdir:
        tmp_path = Path(tmpdir)
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = db_path.parent / f"{db_path.name}{suffix}"
            if candidate.exists():
                shutil.copy2(candidate, tmp_path / candidate.name)
        conn = sqlite3.connect(tmp_path / db_path.name)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()


def ms_to_iso(ts_ms) -> str:
    if not ts_ms or ts_ms <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return str(ts_ms)


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone() is not None


def write_csv(rows: list[dict], out_csv: Path) -> None:
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def reconstruct_contacts(wa_db: Path, out_csv: Path, mask: bool) -> int:
    if not wa_db.exists():
        print(f"[-] {wa_db} not found, skipping contacts.")
        return 0

    rows_out = []
    with connect_wal_merged_temp(wa_db) as conn:
        if table_exists(conn, "wa_contacts"):
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(wa_contacts)").fetchall()]
            select_cols = [
                c for c in ("jid", "number", "display_name", "wa_name", "status", "status_timestamp", "is_whatsapp_user")
                if c in cols
            ]
            for r in conn.execute(f"SELECT {', '.join(select_cols)} FROM wa_contacts ORDER BY _id ASC"):
                d = dict(r)
                if mask:
                    if "jid" in d:
                        d["jid"] = mask_phone(d["jid"])
                    if "number" in d:
                        d["number"] = mask_phone(d["number"])
                if "status_timestamp" in d:
                    d["status_timestamp_utc"] = ms_to_iso(d["status_timestamp"])
                rows_out.append(d)

    write_csv(rows_out, out_csv)
    print(f"[+] Contacts reconstructed: {len(rows_out)} -> {out_csv}")
    return len(rows_out)


def reconstruct_messages(msgstore_db: Path, out_csv: Path, mask: bool) -> int:
    rows_out = []
    with connect_wal_merged_temp(msgstore_db) as conn:
        if not (table_exists(conn, "message") and table_exists(conn, "chat") and table_exists(conn, "jid")):
            print("[-] Normalized message/chat/jid tables not found.")
            return 0

        has_media = table_exists(conn, "message_media")
        has_quoted = table_exists(conn, "message_quoted")
        has_revoked = table_exists(conn, "message_revoked")

        joins = [
            "LEFT JOIN chat c ON m.chat_row_id = c._id",
            "LEFT JOIN jid chat_jid ON c.jid_row_id = chat_jid._id",
            "LEFT JOIN jid sender_jid ON m.sender_jid_row_id = sender_jid._id",
        ]
        extra_cols = []
        if has_media:
            joins.append("LEFT JOIN message_media mm ON mm.message_row_id = m._id")
            extra_cols.append("mm.file_path AS media_file_path, mm.mime_type AS media_mime_type, mm.file_size AS media_size")
        if has_quoted:
            joins.append("LEFT JOIN message_quoted mq ON mq.message_row_id = m._id")
            extra_cols.append("mq.text_data AS quoted_text")
        if has_revoked:
            joins.append("LEFT JOIN message_revoked mr ON mr.message_row_id = m._id")
            extra_cols.append("mr.revoked_key_id AS revoked_key_id")

        extra_sql = (", " + ", ".join(extra_cols)) if extra_cols else ""
        query = f"""
            SELECT
                m._id AS msg_id,
                chat_jid.raw_string AS chat_jid,
                sender_jid.raw_string AS sender_jid,
                m.from_me,
                m.timestamp,
                m.message_type,
                m.text_data,
                m.status
                {extra_sql}
            FROM message m
            {' '.join(joins)}
            ORDER BY m._id ASC
        """
        for r in conn.execute(query):
            d = dict(r)
            if mask:
                d["chat_jid"] = mask_phone(d.get("chat_jid"))
                d["sender_jid"] = mask_phone(d.get("sender_jid"))
            d["timestamp_utc"] = ms_to_iso(d.get("timestamp"))
            d["direction"] = "OUTGOING" if d.get("from_me") == 1 else "INCOMING"
            mtype = d.get("message_type")
            d["forensic_note"] = MESSAGE_TYPE_MAP.get(mtype, f"TYPE_{mtype}")
            rows_out.append(d)

    write_csv(rows_out, out_csv)
    print(f"[+] Messages reconstructed: {len(rows_out)} -> {out_csv}")
    return len(rows_out)


def reconstruct_calls(msgstore_db: Path, out_csv: Path, mask: bool) -> int:
    rows_out = []
    with connect_wal_merged_temp(msgstore_db) as conn:
        if table_exists(conn, "call_log") and table_exists(conn, "jid"):
            query = """
                SELECT
                    cl._id AS call_id,
                    j.raw_string AS peer_jid,
                    cl.from_me,
                    cl.timestamp,
                    cl.video_call,
                    cl.duration,
                    cl.call_result,
                    cl.bytes_transferred
                FROM call_log cl
                LEFT JOIN jid j ON cl.jid_row_id = j._id
                ORDER BY cl.timestamp ASC, cl._id ASC
            """
            for r in conn.execute(query):
                d = dict(r)
                if mask:
                    d["peer_jid"] = mask_phone(d.get("peer_jid"))
                d["timestamp_utc"] = ms_to_iso(d.get("timestamp"))
                d["direction"] = "OUTGOING" if d.get("from_me") == 1 else "INCOMING"
                d["call_type"] = "VIDEO" if d.get("video_call") == 1 else "VOICE"
                d["result_label"] = CALL_RESULT_MAP.get(d.get("call_result"), f"CODE_{d.get('call_result')}")
                rows_out.append(d)

    write_csv(rows_out, out_csv)
    print(f"[+] Calls reconstructed: {len(rows_out)} -> {out_csv}")
    return len(rows_out)


def main():
    parser = argparse.ArgumentParser(description="Reconstruct WhatsApp contacts, messages, and call logs")
    parser.add_argument("--dump-dir", default="./dumps/whatsapp", help="Directory containing msgstore.db and wa.db")
    parser.add_argument("--out-dir", default="./results/reconstruction_logs/whatsapp", help="Output CSV directory")
    parser.add_argument("--no-mask", action="store_true", help="Disable phone number masking in CSV outputs")
    args = parser.parse_args()

    dump_dir = Path(args.dump_dir)
    out_dir = Path(args.out_dir)
    msgstore = dump_dir / "msgstore.db"
    wa_db = dump_dir / "wa.db"
    mask = not args.no_mask

    if not msgstore.exists():
        raise FileNotFoundError(f"{msgstore} not found. Run extract_whatsapp.ps1 first.")

    before_msg = sha256_file(msgstore)
    before_wa = sha256_file(wa_db) if wa_db.exists() else None

    reconstruct_contacts(wa_db, out_dir / "wa_contacts.csv", mask=mask)
    reconstruct_messages(msgstore, out_dir / "wa_messages.csv", mask=mask)
    reconstruct_calls(msgstore, out_dir / "wa_calls.csv", mask=mask)

    after_msg = sha256_file(msgstore)
    after_wa = sha256_file(wa_db) if wa_db.exists() else None
    assert before_msg == after_msg, "Integrity violation: msgstore.db hash changed!"
    assert before_wa == after_wa, "Integrity violation: wa.db hash changed!"
    print(f"[+] SHA-256 integrity verified (unchanged): msgstore.db={after_msg}")


if __name__ == "__main__":
    main()
