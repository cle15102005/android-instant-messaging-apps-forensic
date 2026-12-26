#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Task T4.2 (Updated for Final Dec 7, 2026 Dataset):
Deletion Staging (.trash/), WAL-Merged FTS Audit (message_ftsv2_content) & Unified Forensic Timeline
Project: Forensic Analysis of WhatsApp Messenger v2.26.44.71 on Android 11 (AVD 'DiFo', API 30)
Assigned Member: Dinh Ha Hai (20235589) - Role 4

Input Evidence (all read-only, copied to isolated temp dir with WAL + SHM sidecars):
  - dumps/for_hai/com.whatsapp_datadump.tar.gz
  - dumps/for_hai/com.whatsapp_media.tar.gz
  - dumps/whatsapp/msgstore.db (+ -wal / -shm) or extracted triple from archive

Output:
  - results/timeline/unified_forensic_timeline.csv
"""

import csv
import datetime
import hashlib
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
from pathlib import Path

OUT_CSV = Path("results/timeline/unified_forensic_timeline.csv")

DATADUMP_CANDIDATES = [
    Path("dumps/for_hai/com.whatsapp_datadump.tar.gz"),
    Path("dumps/whatsapp/com.whatsapp_datadump.tar.gz"),
    Path("dumps/com.whatsapp_datadump.tar.gz"),
]

MEDIA_CANDIDATES = [
    Path("dumps/for_hai/com.whatsapp_media.tar.gz"),
    Path("dumps/whatsapp/com.whatsapp_media.tar.gz"),
    Path("dumps/com.whatsapp_media.tar.gz"),
]

DB_CANDIDATES = [
    Path("dumps/whatsapp/msgstore.db"),
    Path("dumps/for_linh/msgstore.db"),
    Path("dumps/for_huy/msgstore.db"),
]

KEY_MEDIA_TARGETS = (
    "IMG-20261109-WA0001.jpg",
    "IMG-20261206-WA0000.jpg",
    "STK-20261205-WA0001.webp",
)


def find_existing(candidates: list) -> Path:
    for p in candidates:
        if p.exists():
            return p
    return candidates[0]


def format_utc_from_ms(epoch_ms: int) -> str:
    return datetime.datetime.fromtimestamp(
        epoch_ms / 1000.0, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def mask_id(text: str) -> str:
    if not text:
        return text
    return re.sub(r"(\d{4})\d{3,6}(\d{3})", r"\1xxxx\2", text)


def detect_magic(data: bytes) -> str:
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG (FF D8 FF)"
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "WebP (RIFF..WEBP)"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG (89 50 4E 47)"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return f"MP4 ({data[8:12].decode('ascii', 'ignore')})"
    if data.startswith(b"OggS"):
        return "Ogg/Opus"
    if len(data) == 0:
        return "Empty (0 B)"
    return f"Binary ({data[:8].hex().upper()})"


def scan_archives(datadump_tar: Path, media_tar: Path, temp_dir: Path) -> tuple:
    events = []
    trash_entries = []
    extracted_db = None

    # 1. Scan internal sandbox archive
    with tarfile.open(datadump_tar, "r:gz") as tar:
        for member in tar.getmembers():
            norm_name = member.name.lstrip("./")
            base_name = os.path.basename(norm_name)
            mtime_ms = int(member.mtime * 1000)

            # Extract msgstore.db + sidecars into temp_dir if no external DB exists
            if base_name in ("msgstore.db", "msgstore.db-wal", "msgstore.db-shm") and member.isfile():
                f_obj = tar.extractfile(member)
                if f_obj:
                    dest = temp_dir / base_name
                    with open(dest, "wb") as out:
                        out.write(f_obj.read())
                    if base_name == "msgstore.db":
                        extracted_db = dest

            if ".trash" in norm_name:
                kind = "DIR" if member.isdir() else "FILE"
                magic_str = ""
                sha = ""
                size_b = member.size
                if member.isfile():
                    f_obj = tar.extractfile(member)
                    raw = f_obj.read() if f_obj else b""
                    magic_str = detect_magic(raw)
                    sha = hashlib.sha256(raw).hexdigest().upper()
                    size_b = len(raw)
                trash_entries.append((norm_name, kind, size_b, format_utc_from_ms(mtime_ms), magic_str))
                events.append({
                    "timestamp_utc": format_utc_from_ms(mtime_ms),
                    "epoch_ms": mtime_ms,
                    "clock_source": "Filesystem mtime",
                    "source_layer": f"Sandbox (.trash {kind})",
                    "artifact_source": norm_name,
                    "event_type": "TRASH_DIR_MODIFIED" if member.isdir() else "TRASH_FILE_STAGED",
                    "actor_or_jid": "Local User (Sandbox)",
                    "record_id_or_inode": base_name or "dir:.trash",
                    "details_and_correlation": (
                        f"Trash {kind.lower()} | Size={size_b} B"
                        + (f" | Format={magic_str}" if magic_str else "")
                    ),
                    "sha256_hash": sha,
                })

            elif member.isfile() and (
                base_name in ("com.whatsapp_preferences_light.xml", "register_phone_prefs.xml")
                or "avatars" in norm_name.lower()
                or "profile pictures" in norm_name.lower()
            ):
                f_obj = tar.extractfile(member)
                raw = f_obj.read() if f_obj else b""
                sha = hashlib.sha256(raw).hexdigest().upper()
                ev_type = "SHARED_PREFS_UPDATED" if base_name.endswith(".xml") else "AVATAR_CACHED"
                events.append({
                    "timestamp_utc": format_utc_from_ms(mtime_ms),
                    "epoch_ms": mtime_ms,
                    "clock_source": "Filesystem mtime",
                    "source_layer": "Sandbox (ext4/tar mtime)",
                    "artifact_source": mask_id(norm_name),
                    "event_type": ev_type,
                    "actor_or_jid": "WhatsApp Sandbox",
                    "record_id_or_inode": mask_id(base_name),
                    "details_and_correlation": f"Filesystem mtime of {mask_id(base_name)} ({len(raw):,} B)",
                    "sha256_hash": sha,
                })

    # 2. Scan external media archive
    if media_tar.exists():
        with tarfile.open(media_tar, "r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                norm_name = member.name.lstrip("./")
                base_name = os.path.basename(norm_name)
                if base_name == ".nomedia":
                    continue
                if base_name in KEY_MEDIA_TARGETS or base_name.lower().endswith((".jpg", ".jpeg", ".webp", ".png")):
                    f_obj = tar.extractfile(member)
                    raw = f_obj.read() if f_obj else b""
                    sha = hashlib.sha256(raw).hexdigest().upper()
                    mtime_ms = int(member.mtime * 1000)
                    events.append({
                        "timestamp_utc": format_utc_from_ms(mtime_ms),
                        "epoch_ms": mtime_ms,
                        "clock_source": "Filesystem mtime",
                        "source_layer": "External Media (tar mtime)",
                        "artifact_source": norm_name,
                        "event_type": "EXTERNAL_MEDIA_WRITTEN",
                        "actor_or_jid": "WhatsApp Media",
                        "record_id_or_inode": base_name,
                        "details_and_correlation": f"Format={detect_magic(raw)} | Size={len(raw):,} B",
                        "sha256_hash": sha,
                    })

    return events, trash_entries, extracted_db


def prepare_wal_merged_copy(source_db: Path, temp_dir: Path) -> Path:
    """Copy DB + -wal + -shm sidecars into temp_dir so original evidence is never modified."""
    if source_db.parent == temp_dir:
        return source_db
    dest_db = temp_dir / source_db.name
    shutil.copy2(source_db, dest_db)
    for suffix in ("-wal", "-shm"):
        sc = Path(str(source_db) + suffix)
        if sc.exists():
            shutil.copy2(sc, Path(str(dest_db) + suffix))
    return dest_db


def audit_sqlite_and_fts(db_path: Path) -> tuple:
    events = []
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # 1. Active messages
    active_messages = {}
    cur.execute("""
        SELECT m._id, m.timestamp, m.from_me, m.message_type, m.text_data,
               j.raw_string AS chat_jid
        FROM message m
        LEFT JOIN chat c ON m.chat_row_id = c._id
        LEFT JOIN jid j ON c.jid_row_id = j._id
        ORDER BY m._id ASC
    """)
    for row in cur.fetchall():
        mid = row["_id"]
        ts_ms = row["timestamp"] or 0
        active_messages[mid] = dict(row)
        clock_src = "SQLite Device" if row["from_me"] == 1 else "SQLite Server"
        events.append({
            "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
            "epoch_ms": ts_ms,
            "clock_source": clock_src,
            "source_layer": "SQLite (msgstore.db:message)",
            "artifact_source": "msgstore.db:message",
            "event_type": f"CHAT_MESSAGE_ACTIVE (type={row['message_type']})",
            "actor_or_jid": mask_id(row["chat_jid"] or "Unknown"),
            "record_id_or_inode": f"msg_id={mid}",
            "details_and_correlation": f"from_me={row['from_me']} | {row['text_data'] or '<Media/Revoked/Non-text>'}",
            "sha256_hash": "",
        })

    # 2. message_media
    cur.execute("""
        SELECT mm.message_row_id, mm.file_path, mm.file_size, mm.file_hash,
               mm.width, mm.height, m.timestamp
        FROM message_media mm
        LEFT JOIN message m ON mm.message_row_id = m._id
    """)
    for row in cur.fetchall():
        ts_ms = row["timestamp"] or 0
        events.append({
            "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
            "epoch_ms": ts_ms,
            "clock_source": "SQLite Device",
            "source_layer": "SQLite (msgstore.db:message_media)",
            "artifact_source": "msgstore.db:message_media",
            "event_type": "MESSAGE_MEDIA_RECORD",
            "actor_or_jid": "Media Attachment",
            "record_id_or_inode": f"message_row_id={row['message_row_id']}",
            "details_and_correlation": f"Path={row['file_path']} | Size={row['file_size']} B ({row['width']}x{row['height']})",
            "sha256_hash": row["file_hash"] or "",
        })

    # 3. message_revoked
    revoked_ids = set()
    try:
        cur.execute("SELECT message_row_id, revoked_key_id, revoke_timestamp FROM message_revoked")
        for row in cur.fetchall():
            rid = row["message_row_id"]
            revoked_ids.add(rid)
            ts_ms = row["revoke_timestamp"] or 0
            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
                "epoch_ms": ts_ms,
                "clock_source": "SQLite Server/Revoke",
                "source_layer": "SQLite (msgstore.db:message_revoked)",
                "artifact_source": "msgstore.db:message_revoked",
                "event_type": "MESSAGE_REVOKED_TOMBSTONE",
                "actor_or_jid": "Revocation",
                "record_id_or_inode": f"msg_id={rid}",
                "details_and_correlation": f"revoked_key_id={row['revoked_key_id']}",
                "sha256_hash": "",
            })
    except sqlite3.Error:
        pass

    # 4. call_log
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
            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "N/A",
                "epoch_ms": ts_ms,
                "clock_source": "SQLite Device" if row["from_me"] == 1 else "SQLite Server",
                "source_layer": "SQLite (msgstore.db:call_log)",
                "artifact_source": "msgstore.db:call_log",
                "event_type": "WHATSAPP_CALL_LOG",
                "actor_or_jid": mask_id(row["caller_jid"] or "Unknown"),
                "record_id_or_inode": f"call_id={row['_id']}",
                "details_and_correlation": f"duration={row['duration']}s | result={row['call_result']} | from_me={row['from_me']}",
                "sha256_hash": "",
            })
    except sqlite3.Error:
        pass

    # 5. Full-Text Search audit (`message_ftsv2_content`)
    fts_rows = {}
    try:
        cur.execute("SELECT docid, c0content FROM message_ftsv2_content ORDER BY docid ASC")
        for row in cur.fetchall():
            docid = row["docid"]
            text = row["c0content"] or ""
            fts_rows[docid] = text
            if docid in revoked_ids:
                ev_type = "FTS_MATCHED_REVOKED_MSG"
                ts_ms = active_messages.get(docid, {}).get("timestamp", 0) or 0
            elif docid in active_messages:
                ev_type = "FTS_MATCHED_ACTIVE_MSG"
                ts_ms = active_messages[docid]["timestamp"] or 0
            else:
                ev_type = "FTS_ORPHAN_DELETED_ARTIFACT"
                ts_ms = 0
            events.append({
                "timestamp_utc": format_utc_from_ms(ts_ms) if ts_ms > 0 else "ORPHAN_NO_MSG_ROW",
                "epoch_ms": ts_ms,
                "clock_source": "SQLite FTS Index",
                "source_layer": "SQLite (msgstore.db:message_ftsv2_content)",
                "artifact_source": "msgstore.db:message_ftsv2_content",
                "event_type": ev_type,
                "actor_or_jid": mask_id(active_messages.get(docid, {}).get("chat_jid", "Orphan/Deleted")),
                "record_id_or_inode": f"docid={docid}",
                "details_and_correlation": f"c0content: '{text}'",
                "sha256_hash": "",
            })
    except sqlite3.Error as exc:
        print(f"[!] Warning querying message_ftsv2_content: {exc}")

    # Dedicated verification summary for targets mentioned in Chapters 2-4
    fts_report = {
        "active_msg_count": len(active_messages),
        "fts_row_count": len(fts_rows),
        "active_ids": sorted(active_messages.keys()),
        "revoked_ids": sorted(revoked_ids),
        "target_checks": {},
    }
    for check_id in (6, 26, 27, 28, 29, 31):
        in_msg = check_id in active_messages
        in_fts = check_id in fts_rows
        fts_report["target_checks"][check_id] = (in_msg, in_fts, fts_rows.get(check_id, ""))

    conn.close()
    return events, fts_report


def main():
    OUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    datadump_tar = find_existing(DATADUMP_CANDIDATES)
    media_tar = find_existing(MEDIA_CANDIDATES)

    if not datadump_tar.exists():
        raise FileNotFoundError(f"Sandbox archive not found: {datadump_tar}")

    print("=== ROLE 4 T4.2: ARCHIVE & WAL-MERGED FTS AUDIT ===")
    print(f"[+] Sandbox archive: {datadump_tar} ({datadump_tar.stat().st_size:,} B) SHA256={sha256_file(datadump_tar)[:16]}...")
    if media_tar.exists():
        print(f"[+] Media archive  : {media_tar} ({media_tar.stat().st_size:,} B) SHA256={sha256_file(media_tar)[:16]}...")

    with tempfile.TemporaryDirectory(prefix="r4_wal_") as tmp:
        temp_dir = Path(tmp)
        fs_events, trash_entries, extracted_db = scan_archives(datadump_tar, media_tar, temp_dir)

        chosen_db = next((p for p in DB_CANDIDATES if p.exists()), extracted_db)
        if not chosen_db or not chosen_db.exists():
            raise FileNotFoundError("Could not locate msgstore.db in dumps/ or archive.")
        print(f"[+] Using msgstore.db source: {chosen_db} (SHA256={sha256_file(chosen_db)[:16]}...)")
        wal_db = prepare_wal_merged_copy(chosen_db, temp_dir)

        sql_events, fts_report = audit_sqlite_and_fts(wal_db)

    print("\n=== files/.trash/ ENTRIES ===")
    for path, kind, size_b, mtime_utc, magic in trash_entries:
        print(f"  [{kind}] {path} | size={size_b} B | mtime={mtime_utc}" + (f" | {magic}" if magic else ""))

    print("\n=== FTS INDEX AUDIT (message_ftsv2_content) ===")
    print(f"  Active message rows: {fts_report['active_msg_count']} | FTS rows: {fts_report['fts_row_count']}")
    print(f"  Revoked IDs        : {fts_report['revoked_ids']}")
    for cid, (in_msg, in_fts, txt) in fts_report["target_checks"].items():
        print(f"  msg_id={cid:2d}: in_message={str(in_msg):5s} | in_FTS={str(in_fts):5s} | FTS_text='{txt}'")

    all_events = fs_events + sql_events
    all_events.sort(key=lambda x: (0 if x["epoch_ms"] > 0 else 1, x["epoch_ms"]))

    with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "timestamp_utc", "epoch_ms", "clock_source", "source_layer",
                "artifact_source", "event_type", "actor_or_jid",
                "record_id_or_inode", "details_and_correlation", "sha256_hash",
            ],
        )
        writer.writeheader()
        writer.writerows(all_events)

    print(f"\n[+] Exported {len(all_events)} unified timeline events to: {OUT_CSV}")


if __name__ == "__main__":
    main()