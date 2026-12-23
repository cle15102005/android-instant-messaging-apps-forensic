#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WhatsApp E2EE Cryptographic & Auxiliary SQLite Analysis (Role 2 - Hoang Quoc Huy 20235594)
=========================================================================================
Read-only analysis of `dumps/for_huy/` (raw evidence extracted by Role 1 from
`com.whatsapp_datadump.tar.gz`):

1. Chain of custody  : SHA-256 of every evidence file before and after the run, compared
                       with `results/hash_table.csv` (Target_Role = WhatsApp_Crypto_Aux_Huy).
2. SQLite containers : 100-byte database header, WAL header + frame salt/checksum
                       validation and WAL-index (-shm) header, parsed from raw bytes.
                       No SQLite connection is ever opened on an original evidence file.
3. axolotl.db        : Signal Protocol store - table inventory and summaries of identities,
                       prekeys, signed_prekeys, prekey_uploads, sessions, sender_keys and
                       message_base_key. Protobuf records are decoded structurally only;
                       private key material is never written to any output file.
4. files/key (158 B) : Java-serialized byte[] -> cipher version, key version, server salt,
                       googleIdSalt, hashedGoogleId, IV and AES-256 key, with self-checks.
                       Secret fields are reported as length + SHA-256 fingerprint only.
5. Auxiliary DBs     : status, stickers, chatsettings, companion_devices, media, sync -
                       table/row inventory (main file only vs. WAL-merged) + CSV exports.
6. Cross-reference   : identifiers already established by Roles 1 & 3 (message key_id,
                       JIDs) searched in SQL rows and in raw .db / .db-wal bytes.

All SQL reads run on copies inside a temporary directory. Output files are written only
if the SHA-256 of every evidence file is unchanged at the end of the analysis.

Usage:
    python scripts/huy_crypto_dbs/analyze_crypto_aux_dbs.py
    python scripts/huy_crypto_dbs/analyze_crypto_aux_dbs.py --evidence-dir ./dumps/for_huy \
        --output-dir ./results/reconstruction_logs/huy_crypto_dbs
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import sqlite3
import struct
import sys
import tempfile
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EVIDENCE_DIR = ROOT / "for_huy" if (ROOT / "for_huy").exists() else ROOT / "dumps" / "for_huy"
DEFAULT_OUTPUT_DIR = ROOT / "results" / "reconstruction_logs" / "huy_crypto_dbs"
DEFAULT_MANIFEST = ROOT / "results" / "hash_table.csv"
MANIFEST_ROLES = ("Crypto_Auxiliary", "WhatsApp_Crypto_Aux_Huy")  # current label, first-acquisition label
REVALIDATION_ROLE = "Crypto_Auxiliary_Revalidation"

AXOLOTL_DB = "axolotl.db"
AUX_DBS = ("status.db", "stickers.db", "chatsettings.db", "companion_devices.db", "media.db", "sync.db")
KEY_FILE = "key"
EXPECTED_FILES = tuple(
    [f"{db}{suffix}" for db in (AXOLOTL_DB,) + AUX_DBS for suffix in ("", "-wal", "-shm")] + [KEY_FILE]
)

SQLITE_MAGIC = b"SQLite format 3\x00"
WAL_MAGICS = (0x377F0682, 0x377F0683)
WALINDEX_VERSION = 3007000
JAVA_BYTE_ARRAY_SUID = bytes.fromhex("ACF317F8060854E0")  # serialVersionUID of Java class "[B"
ANDROID_COLLATIONS = ("LOCALIZED", "UNICODE", "PHONEBOOK")
SECRET_COLUMN_HINTS = (
    "private", "secret", "seed", "root_key", "chain_key", "mac_key",
    "cipher_key", "key_data", "keydata", "aes_key", "enc_key", "media_key",
)
TIME_COLUMN_RE = re.compile(r"(timestamp|time|date|created|modified|updated|expir|(^|_)ts$|_at$)", re.I)
TEXT_LIMIT = 300

# Layout of the 131-byte payload of files/key (crypt12/crypt14 "Key14" format, see
# wa-crypt-tools src/wa_crypt_tools/lib/key/key14.py). Classification drives redaction.
BACKUP_KEY_LAYOUT = (
    ("cipher_version", 2, "public"),
    ("key_version", 1, "public"),
    ("server_salt", 32, "sensitive"),
    ("google_id_salt", 16, "sensitive"),
    ("hashed_google_id", 32, "sensitive"),
    ("iv", 16, "public_if_zero"),
    ("aes256_cipher_key", 32, "secret"),
)


# --------------------------------------------------------------------------- helpers
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fingerprint(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()[:16]


def u16(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 2], "big")


def u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "big")


def quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def epoch_to_iso(value: Any) -> tuple[str, str]:
    """Best-effort conversion of an integer epoch (s / ms / us) to ISO-8601 UTC."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return "", ""
    if 10**15 <= value < 10**17:
        divisor, unit = 10**6, "us"
    elif 10**12 <= value < 10**14:
        divisor, unit = 10**3, "ms"
    elif 10**9 <= value < 10**11:
        divisor, unit = 1, "s"
    else:
        return "", ""
    try:
        moment = datetime.fromtimestamp(value / divisor, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "", ""
    if not 2009 <= moment.year <= 2035:
        return "", ""
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ"), unit


def is_secret_column(column: str) -> bool:
    lowered = column.lower()
    return any(hint in lowered for hint in SECRET_COLUMN_HINTS)


def render_value(column: str, value: Any) -> Any:
    """Makes a SQLite value safe for CSV/JSON output (BLOBs summarized, secrets redacted)."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        blob = bytes(value)
        if is_secret_column(column):
            return f"<REDACTED BLOB {len(blob)} B>"
        return f"<BLOB {len(blob)} B {fingerprint(blob)}>"
    if isinstance(value, str):
        if is_secret_column(column):
            return f"<REDACTED TEXT {len(value)} chars>"
        return value if len(value) <= TEXT_LIMIT else value[:TEXT_LIMIT] + "...[truncated]"
    return value


def describe_public_key(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    blob = bytes(value) if not isinstance(value, bytes) else value
    return {
        "length": len(blob),
        "type_byte": f"0x{blob[0]:02x}" if blob else "",
        "djb_curve25519_33B": len(blob) == 33 and blob[0] == 0x05,
        "fingerprint": fingerprint(blob),
    }


def short_key(info: dict[str, Any] | None) -> str:
    if not info:
        return ""
    return f"{info['length']}B type {info['type_byte']} {info['fingerprint']}"


JID_RE = re.compile(r"(?<!\d)(\d{8,18})(?:[-.:_]\d+)*@(?:lid|s\.whatsapp\.net|c\.us|g\.us|bot|newsletter|hosted)")
ACCOUNT_COLUMN_RE = re.compile(r"^(recipient|sender)(_account)?_id$", re.IGNORECASE)


def mask_digits(value: Any) -> str:
    """Same masking rule as Role 1 whatsapp_reconstruct.py (1787xxxx43344); short values are kept."""
    return re.sub(r"(\d{4})\d{3,6}(\d{3})", r"\1xxxx\2", str(value), count=1)


def account_numbers(db_path: Path) -> set[str]:
    """Phone/LID numbers stored as plain integers in axolotl.db account columns."""
    found = set()
    with open_snapshot(db_path, include_wal=True) as connection:
        for table in list_tables(connection):
            if not table["row_count"] or table["virtual"] or table["error"]:
                continue
            names, rows = fetch_rows(connection, table["name"])
            for position, name in enumerate(names):
                if ACCOUNT_COLUMN_RE.match(name):
                    found |= {str(row[position]) for row in rows
                              if re.fullmatch(r"\d{8,18}", str(row[position]))}
    return found


def mask_outputs(directory: Path, numbers: set[str]) -> int:
    """Masks every account number in all generated files (the repository is public)."""
    texts = {path: path.read_bytes().decode("utf-8") for path in directory.rglob("*") if path.is_file()}
    numbers = set(numbers)
    for text in texts.values():
        numbers |= set(JID_RE.findall(text))
    if not numbers:
        return 0
    pattern = re.compile(r"(?<!\d)(?:" + "|".join(sorted(numbers, key=len, reverse=True)) + r")(?!\d)")
    bare_json_number = re.compile(r"(?<=[:\[\s])(" + "|".join(sorted(numbers)) + r")(?=\s*[,\]}\n])")
    for path, text in texts.items():
        if path.suffix == ".json":  # an unquoted number must become a string once masked
            text = bare_json_number.sub(r'"\1"', text)
        path.write_bytes(pattern.sub(lambda match: mask_digits(match.group()), text).encode("utf-8"))
    return len(numbers)


def write_csv(path: Path, rows: list[dict[str, Any]], fieldnames: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fieldnames is None:
        fieldnames = []
        for row in rows:
            for key in row:
                if key not in fieldnames:
                    fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def relative_label(path: Path) -> str:
    """Repository-relative path for reports (avoids leaking the analyst's local directory layout)."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def json_default(value: Any) -> Any:
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    if isinstance(value, Path):
        return value.as_posix()
    raise TypeError(f"Not JSON serializable: {type(value).__name__}")


def printable_run(raw: bytes, start: int, end: int, limit: int = 120) -> str:
    """Returns the printable-ASCII run around raw[start:end] (like `strings`), truncated."""
    def printable(byte: int) -> bool:
        return 0x20 <= byte < 0x7F
    left = start
    while left > 0 and printable(raw[left - 1]) and start - left < limit:
        left -= 1
    right = end
    while right < len(raw) and printable(raw[right]) and right - end < limit:
        right += 1
    return raw[left:right].decode("ascii", "replace")


# --------------------------------------------------------------------------- protobuf
def read_uvarint(data: bytes, index: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while True:
        if index >= len(data):
            raise ValueError("truncated varint")
        byte = data[index]
        index += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, index
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def pb_parse(data: bytes, max_fields: int = 256) -> list[tuple[int, int, Any]]:
    """Minimal protobuf wire-format parser: returns (field_number, wire_type, value)."""
    fields = []
    index = 0
    while index < len(data):
        key, index = read_uvarint(data, index)
        number, wire_type = key >> 3, key & 7
        if number == 0:
            raise ValueError("field number 0")
        if wire_type == 0:
            value, index = read_uvarint(data, index)
        elif wire_type == 1:
            if index + 8 > len(data):
                raise ValueError("truncated fixed64")
            value = int.from_bytes(data[index:index + 8], "little")
            index += 8
        elif wire_type == 2:
            length, index = read_uvarint(data, index)
            if index + length > len(data):
                raise ValueError("truncated length-delimited field")
            value = data[index:index + length]
            index += length
        elif wire_type == 5:
            if index + 4 > len(data):
                raise ValueError("truncated fixed32")
            value = int.from_bytes(data[index:index + 4], "little")
            index += 4
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        fields.append((number, wire_type, value))
        if len(fields) > max_fields:
            raise ValueError("too many fields")
    return fields


def pb_fields(data: Any) -> list[tuple[int, int, Any]] | None:
    if not isinstance(data, (bytes, bytearray)):
        return None
    try:
        return pb_parse(bytes(data))
    except ValueError:
        return None


def pb_first(fields: list | None, number: int, wire_type: int | None = None) -> Any:
    for field_number, field_wire, value in fields or []:
        if field_number == number and (wire_type is None or field_wire == wire_type):
            return value
    return None


def pb_all(fields: list | None, number: int) -> list[Any]:
    return [value for field_number, _, value in fields or [] if field_number == number]


def decode_prekey_record(blob: Any) -> dict[str, Any]:
    fields = pb_fields(blob)
    if not fields:
        return {"decoded": False}
    private = pb_first(fields, 3, 2)
    return {
        "decoded": True,
        "id": pb_first(fields, 1, 0),
        "public_key": describe_public_key(pb_first(fields, 2, 2)),
        "private_key_length": len(private) if private is not None else 0,
        "other_fields": sorted({number for number, _, _ in fields} - {1, 2, 3}),
    }


def decode_signed_prekey_record(blob: Any) -> dict[str, Any]:
    fields = pb_fields(blob)
    if not fields:
        return {"decoded": False}
    private = pb_first(fields, 3, 2)
    signature = pb_first(fields, 4, 2)
    timestamp = pb_first(fields, 5, 1)
    return {
        "decoded": True,
        "id": pb_first(fields, 1, 0),
        "public_key": describe_public_key(pb_first(fields, 2, 2)),
        "private_key_length": len(private) if private is not None else 0,
        "signature_length": len(signature) if signature is not None else 0,
        "embedded_timestamp": timestamp,
        "embedded_timestamp_utc": epoch_to_iso(timestamp)[0],
        "other_fields": sorted({number for number, _, _ in fields} - {1, 2, 3, 4, 5}),
    }


def decode_chain(blob: Any) -> dict[str, Any]:
    fields = pb_fields(blob)
    if fields is None:
        return {"decoded": False}
    chain_key = pb_fields(pb_first(fields, 3, 2))
    return {
        "decoded": True,
        "ratchet_public_key": describe_public_key(pb_first(fields, 1, 2)),
        "ratchet_private_key_present": pb_first(fields, 2, 2) is not None,
        "chain_key_index": pb_first(chain_key, 1, 0) if chain_key is not None else None,
        "chain_key_length": len(pb_first(chain_key, 2, 2) or b"") if chain_key is not None else 0,
        "cached_message_keys": len(pb_all(fields, 4)),
    }


def decode_session_structure(blob: Any) -> dict[str, Any]:
    fields = pb_fields(blob)
    if fields is None:
        return {"decoded": False}
    sender = pb_first(fields, 6, 2)
    pending = pb_fields(pb_first(fields, 9, 2))
    signed_prekey_id = pb_first(pending, 3, 0) if pending is not None else None
    if signed_prekey_id is not None and signed_prekey_id >= 2**63:
        signed_prekey_id -= 2**64
    return {
        "decoded": True,
        "session_version": pb_first(fields, 1, 0),
        "local_identity_public": describe_public_key(pb_first(fields, 2, 2)),
        "remote_identity_public": describe_public_key(pb_first(fields, 3, 2)),
        "root_key_length": len(pb_first(fields, 4, 2) or b""),
        "previous_counter": pb_first(fields, 5, 0),
        "sender_chain": decode_chain(sender) if sender is not None else None,
        "receiver_chains": [decode_chain(chain) for chain in pb_all(fields, 7)],
        "pending_prekey": None if pending is None else {
            "prekey_id": pb_first(pending, 1, 0),
            "signed_prekey_id": signed_prekey_id,
            "base_key": describe_public_key(pb_first(pending, 2, 2)),
        },
        "remote_registration_id": pb_first(fields, 10, 0),
        "local_registration_id": pb_first(fields, 11, 0),
        "needs_refresh": pb_first(fields, 12, 0),
        "alice_base_key": describe_public_key(pb_first(fields, 13, 2)),
        "other_fields": sorted({number for number, _, _ in fields} - set(range(1, 14))),
    }


def decode_session_record(blob: Any) -> dict[str, Any]:
    fields = pb_fields(blob)
    if not fields:
        return {"decoded": False}
    current = pb_first(fields, 1, 2)
    return {
        "decoded": True,
        "current_session": decode_session_structure(current) if current is not None else None,
        "previous_sessions": len(pb_all(fields, 2)),
    }


def decode_sender_key_record(blob: Any) -> dict[str, Any]:
    fields = pb_fields(blob)
    if not fields:
        return {"decoded": False}
    states = []
    for state_blob in pb_all(fields, 1):
        state = pb_fields(state_blob)
        if state is None:
            states.append({"decoded": False})
            continue
        chain = pb_fields(pb_first(state, 2, 2)) or []
        signing = pb_fields(pb_first(state, 3, 2)) or []
        states.append({
            "decoded": True,
            "sender_key_id": pb_first(state, 1, 0),
            "chain_iteration": pb_first(chain, 1, 0),
            "chain_seed_length": len(pb_first(chain, 2, 2) or b""),
            "signing_public_key": describe_public_key(pb_first(signing, 1, 2)),
            "signing_private_key_present": pb_first(signing, 2, 2) is not None,
            "cached_message_keys": len(pb_all(state, 4)),
        })
    return {"decoded": True, "states": states}


# --------------------------------------------------------------------------- raw SQLite containers
def parse_db_header(raw: bytes) -> dict[str, Any]:
    if len(raw) < 100 or raw[:16] != SQLITE_MAGIC:
        return {"valid": False}
    page_size = u16(raw, 16)
    encoding = u32(raw, 56)
    version = u32(raw, 96)
    return {
        "valid": True,
        "page_size": 65536 if page_size == 1 else page_size,
        "write_version": raw[18],
        "read_version": raw[19],
        "wal_mode": raw[18] == 2 and raw[19] == 2,
        "reserved_bytes_per_page": raw[20],
        "file_change_counter": u32(raw, 24),
        "db_size_pages": u32(raw, 28),
        "first_freelist_trunk_page": u32(raw, 32),
        "freelist_pages": u32(raw, 36),
        "schema_cookie": u32(raw, 40),
        "schema_format": u32(raw, 44),
        "auto_vacuum_largest_root_page": u32(raw, 52),
        "text_encoding": {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(encoding, str(encoding)),
        "user_version": int.from_bytes(raw[60:64], "big", signed=True),
        "incremental_vacuum": u32(raw, 64),
        "application_id": u32(raw, 68),
        "version_valid_for": u32(raw, 92),
        "sqlite_version_number": version,
        "sqlite_version": f"{version // 1000000}.{(version // 1000) % 1000}.{version % 1000}",
    }


def wal_checksum(data: bytes, s0: int, s1: int, big_endian: bool) -> tuple[int, int]:
    count = len(data) // 4
    words = struct.unpack(("<", ">")[big_endian] + f"{count}I", data[:count * 4])
    for index in range(0, count - 1, 2):
        s0 = (s0 + words[index] + s1) & 0xFFFFFFFF
        s1 = (s1 + words[index + 1] + s0) & 0xFFFFFFFF
    return s0, s1


def parse_wal(path: Path) -> dict[str, Any]:
    """Parses a WAL file and validates frames exactly like SQLite recovery (salts + checksums)."""
    if not path.is_file():
        return {"present": False, "frames": []}
    raw = path.read_bytes()
    info: dict[str, Any] = {"present": True, "bytes": len(raw), "sha256": sha256_bytes(raw), "frames": []}
    if len(raw) < 32:
        info.update(valid_header=False, note="WAL shorter than its 32-byte header (empty or reset WAL)")
        return info
    magic = u32(raw, 0)
    if magic not in WAL_MAGICS:
        info.update(valid_header=False, note=f"bad WAL magic 0x{magic:08x}")
        return info
    big_endian = bool(magic & 1)
    page_size = u32(raw, 8)
    salt = raw[16:24]
    header_checksum = (u32(raw, 24), u32(raw, 28))
    header_ok = wal_checksum(raw[:24], 0, 0, big_endian) == header_checksum
    frame_size = 24 + page_size
    total = (len(raw) - 32) // frame_size
    frames = []
    s0, s1 = header_checksum
    chain_ok = header_ok
    last_commit_frame = 0
    for index in range(total):
        offset = 32 + index * frame_size
        page_number = u32(raw, offset)
        commit_size = u32(raw, offset + 4)
        salt_match = raw[offset + 8:offset + 16] == salt
        valid = False
        if chain_ok and salt_match:
            c0, c1 = wal_checksum(raw[offset:offset + 8], s0, s1, big_endian)
            c0, c1 = wal_checksum(raw[offset + 24:offset + frame_size], c0, c1, big_endian)
            if (c0, c1) == (u32(raw, offset + 16), u32(raw, offset + 20)):
                valid = True
                s0, s1 = c0, c1
        if not valid:
            chain_ok = False  # SQLite stops reading the WAL at the first invalid frame
        if valid and commit_size:
            last_commit_frame = index + 1
        frames.append({
            "frame": index + 1,
            "page": page_number,
            "commit_db_pages": commit_size,
            "salt1": u32(raw, offset + 8),
            "salt_match": salt_match,
            "valid": valid,
        })
    for frame in frames:
        if frame["valid"] and frame["frame"] <= last_commit_frame:
            frame["status"] = "committed"
        elif frame["valid"]:
            frame["status"] = "valid_uncommitted"
        else:
            frame["status"] = "stale_or_invalid"
    committed = [frame for frame in frames if frame["status"] == "committed"]
    info.update(
        valid_header=True,
        magic=f"0x{magic:08x}",
        checksum_byte_order="big-endian" if big_endian else "little-endian",
        format_version=u32(raw, 4),
        page_size=page_size,
        checkpoint_sequence=u32(raw, 12),
        salt_hex=salt.hex(),
        header_checksum_ok=header_ok,
        frame_size=frame_size,
        frames_total=total,
        trailing_bytes=(len(raw) - 32) % frame_size,
        frames_committed=len(committed),
        frames_valid_uncommitted=sum(frame["status"] == "valid_uncommitted" for frame in frames),
        frames_stale_or_invalid=sum(frame["status"] == "stale_or_invalid" for frame in frames),
        commit_count=sum(1 for frame in committed if frame["commit_db_pages"]),
        db_pages_after_last_commit=committed[-1]["commit_db_pages"] if committed else 0,
        distinct_pages_committed=len({frame["page"] for frame in committed}),
        frames=frames,
    )
    page_one = [frame for frame in committed if frame["page"] == 1]
    if page_one:
        start = 32 + (page_one[-1]["frame"] - 1) * frame_size + 24
        info["page1_header_in_wal"] = parse_db_header(raw[start:start + page_size])
        info["page1_header_in_wal"]["from_frame"] = page_one[-1]["frame"]
    return info


def parse_shm(path: Path, wal_salt_hex: str | None) -> dict[str, Any]:
    """Parses the WAL-index header (struct WalIndexHdr x2 + WalCkptInfo) stored in -shm."""
    if not path.is_file():
        return {"present": False}
    raw = path.read_bytes()
    info: dict[str, Any] = {"present": True, "bytes": len(raw), "sha256": sha256_bytes(raw)}
    if len(raw) < 136:
        info["note"] = "too short for a WAL-index header"
        return info
    order = None
    for candidate in ("<", ">"):  # the -shm file uses the device's native byte order
        if struct.unpack(candidate + "I", raw[0:4])[0] == WALINDEX_VERSION:
            order = candidate
            break
    if order is None:
        info["note"] = "unrecognized WAL-index version (zeroed or foreign -shm)"
        return info
    i_change, = struct.unpack(order + "I", raw[8:12])
    size_page, = struct.unpack(order + "H", raw[14:16])
    mx_frame, n_page = struct.unpack(order + "2I", raw[16:24])
    salt_hex = raw[32:40].hex()  # memcpy of WAL header bytes 16..23
    info.update(
        byte_order="little-endian" if order == "<" else "big-endian",
        iVersion=WALINDEX_VERSION,
        iChange=i_change,
        isInit=raw[12],
        page_size=65536 if size_page == 1 else size_page,
        mxFrame=mx_frame,
        nPage=n_page,
        salt_hex=salt_hex,
        salt_matches_wal=(wal_salt_hex == salt_hex) if wal_salt_hex else None,
        header_copies_identical=raw[0:48] == raw[48:96],
        nBackfill=struct.unpack(order + "I", raw[96:100])[0],
        read_marks=list(struct.unpack(order + "5I", raw[100:120])),
        nBackfillAttempted=struct.unpack(order + "I", raw[128:132])[0],
    )
    return info


# --------------------------------------------------------------------------- SQL snapshots (copies only)
def _collate(left: str, right: str) -> int:
    return (left > right) - (left < right)


@contextmanager
def open_snapshot(db_path: Path, include_wal: bool) -> Iterator[sqlite3.Connection]:
    """
    Opens a read-only connection on a COPY of the evidence inside a temporary directory.
    include_wal=False -> main database file only (`immutable=1`, WAL ignored)
    include_wal=True  -> main database + `-wal` + `-shm` (WAL-merged, as the app sees it)
    """
    with tempfile.TemporaryDirectory(prefix="huy_role2_") as temporary:
        temp_dir = Path(temporary)
        copy = temp_dir / db_path.name
        shutil.copy2(db_path, copy)
        wal_copied = False
        if include_wal:
            for suffix in ("-wal", "-shm"):
                sidecar = db_path.with_name(db_path.name + suffix)
                if sidecar.is_file():
                    shutil.copy2(sidecar, temp_dir / sidecar.name)
                    wal_copied = wal_copied or suffix == "-wal"
        query = "?mode=ro" if include_wal and wal_copied else "?mode=ro&immutable=1"
        connection = sqlite3.connect(copy.resolve().as_uri() + query, uri=True)
        try:
            connection.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        except sqlite3.OperationalError:
            # Some platforms refuse WAL recovery on a read-only handle; the file is a temporary
            # copy, so a read-write handle (with query_only) cannot touch the original evidence.
            connection.close()
            connection = sqlite3.connect(str(copy))
        try:
            connection.text_factory = lambda data: data.decode("utf-8", "replace")
            for name in ANDROID_COLLATIONS:
                connection.create_collation(name, _collate)
            connection.execute("PRAGMA query_only = ON")
            yield connection
        finally:
            connection.close()


def list_tables(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    tables = []
    rows = connection.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    for name, sql in rows:
        entry: dict[str, Any] = {
            "name": name,
            "virtual": bool(sql) and sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"),
            "columns": [],
            "row_count": None,
            "error": "",
        }
        try:
            entry["columns"] = [
                {"name": row[1], "type": row[2], "pk": row[5]}
                for row in connection.execute(f"PRAGMA table_info({quote_identifier(name)})")
            ]
            entry["row_count"] = connection.execute(
                f"SELECT COUNT(*) FROM {quote_identifier(name)}"
            ).fetchone()[0]
        except sqlite3.DatabaseError as error:
            entry["error"] = str(error)
        tables.append(entry)
    return tables


def schema_object_counts(connection: sqlite3.Connection) -> dict[str, int]:
    return {
        kind: count
        for kind, count in connection.execute(
            "SELECT type, COUNT(*) FROM sqlite_master GROUP BY type"
        ).fetchall()
    }


def fetch_rows(connection: sqlite3.Connection, table: str) -> tuple[list[str], list[tuple]]:
    cursor = connection.execute(f"SELECT * FROM {quote_identifier(table)}")
    return [description[0] for description in cursor.description], cursor.fetchall()


def find_column(names: list[str], *candidates: str) -> str | None:
    lowered = {name.lower(): name for name in names}
    for candidate in candidates:
        if candidate.lower() in lowered:
            return lowered[candidate.lower()]
    return None


def time_ranges(names: list[str], rows: list[tuple]) -> list[dict[str, Any]]:
    ranges = []
    for position, name in enumerate(names):
        if not TIME_COLUMN_RE.search(name):
            continue
        converted = []
        for row in rows:
            iso, unit = epoch_to_iso(row[position])
            if iso:
                converted.append((row[position], iso, unit))
        if converted:
            converted.sort()
            ranges.append({
                "column": name,
                "values": len(converted),
                "unit": Counter(unit for _, _, unit in converted).most_common(1)[0][0],
                "min_utc": converted[0][1],
                "max_utc": converted[-1][1],
            })
    return ranges


def export_table(
    connection: sqlite3.Connection,
    table: str,
    out_path: Path,
    extra: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    names, rows = fetch_rows(connection, table)
    time_columns = [name for name in names if TIME_COLUMN_RE.search(name)]
    fieldnames = list(names) + [f"{name}_utc" for name in time_columns]
    output = []
    for row in rows:
        record = dict(zip(names, row))
        rendered = {name: render_value(name, record[name]) for name in names}
        for name in time_columns:
            rendered[f"{name}_utc"] = epoch_to_iso(record[name])[0]
        if extra:
            additions = extra(record)
            for key in additions:
                if key not in fieldnames:
                    fieldnames.append(key)
            rendered.update(additions)
        output.append(rendered)
    write_csv(out_path, output, fieldnames)
    return {"rows": len(rows), "time_ranges": time_ranges(names, rows)}


# --------------------------------------------------------------------------- chain of custody
def load_manifest(path: Path) -> dict[str, list[dict[str, str]]]:
    entries: dict[str, list[dict[str, str]]] = {}
    if not path.is_file():
        return entries
    with path.open(newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            if row.get("Target_Role", "").startswith(MANIFEST_ROLES):
                entries.setdefault(row["Artifact_Name"], []).append(row)
    return entries


def integrity_rows(
    hashes: dict[str, str], sizes: dict[str, int], manifest: dict[str, list[dict[str, str]]]
) -> list[dict[str, Any]]:
    rows = []
    for name in sorted(set(hashes) | set(EXPECTED_FILES)):
        actual = hashes.get(name, "")
        recorded = manifest.get(name, [])
        acquisition = next((row for row in recorded if row["Target_Role"] in MANIFEST_ROLES), None)
        if not actual:
            status = "MISSING_FROM_EVIDENCE_DIR"
        elif acquisition is None:
            status = "NOT_IN_MANIFEST"
        elif acquisition["SHA256_Post_Acquisition"].lower() == actual:
            status = "MATCH"
        else:
            status = "MISMATCH"
        revalidated = [
            row for row in recorded
            if row["Target_Role"] == REVALIDATION_ROLE and row["SHA256_Post_Acquisition"].lower() == actual
        ]
        rows.append({
            "file": name,
            "expected_in_for_huy": name in EXPECTED_FILES,
            "size_bytes": sizes.get(name, ""),
            "manifest_size_bytes": acquisition["File_Size_Bytes"] if acquisition else "",
            "manifest_sha256": acquisition["SHA256_Post_Acquisition"].lower() if acquisition else "",
            "current_sha256": actual,
            "status": status,
            "revalidation_row_present": bool(revalidated),
        })
    return rows


def append_revalidation_rows(manifest_path: Path, rows: list[dict[str, Any]], evidence_dir: Path) -> int:
    targets = [
        row for row in rows
        if row["status"] in ("NOT_IN_MANIFEST", "MISMATCH") and not row["revalidation_row_present"]
    ]
    if not targets:
        return 0
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        relative_dir = evidence_dir.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        relative_dir = evidence_dir.as_posix()
    with manifest_path.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        for row in targets:
            digest = row["current_sha256"].upper()
            writer.writerow([
                stamp, REVALIDATION_ROLE, row["file"], f"{relative_dir}/{row['file']}",
                row["size_bytes"], digest, digest, "MATCH",
            ])
    return len(targets)


# --------------------------------------------------------------------------- files/key
def parse_backup_key(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    result: dict[str, Any] = {
        "file": path.name,
        "size_bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "checks": [],
        "fields": [],
    }

    def check(name: str, passed: bool, detail: str) -> None:
        result["checks"].append({"check": name, "result": "PASS" if passed else "FAIL", "detail": detail})

    if len(raw) < 27:
        check("file is long enough for a Java serialization header", False, f"{len(raw)} bytes")
        return result

    name_length = u16(raw, 6)
    cursor = 8 + name_length
    class_name = raw[8:cursor].decode("ascii", "replace")
    suid = raw[cursor:cursor + 8]
    flags = raw[cursor + 8]
    field_count = u16(raw, cursor + 9)
    end_block = raw[cursor + 11]
    super_class = raw[cursor + 12]
    array_length = int.from_bytes(raw[cursor + 13:cursor + 17], "big", signed=True)
    header_length = cursor + 17
    payload = raw[header_length:]

    header_parts = [
        ("stream magic (STREAM_MAGIC)", 0, 2, "0xACED"),
        ("stream version", 2, 2, "5"),
        ("TC_ARRAY", 4, 1, "0x75"),
        ("TC_CLASSDESC", 5, 1, "0x72"),
        ("class name length", 6, 2, str(name_length)),
        ("class name", 8, name_length, repr(class_name)),
        ("serialVersionUID", cursor, 8, "0x" + suid.hex().upper()),
        ("classDescFlags (SC_SERIALIZABLE)", cursor + 8, 1, f"0x{flags:02X}"),
        ("field count", cursor + 9, 2, str(field_count)),
        ("TC_ENDBLOCKDATA", cursor + 11, 1, f"0x{end_block:02X}"),
        ("superclass TC_NULL", cursor + 12, 1, f"0x{super_class:02X}"),
        ("array length (int32)", cursor + 13, 4, str(array_length)),
    ]
    result["java_header"] = {
        "length": header_length,
        "hex": raw[:header_length].hex(),
        "parts": [
            {"part": part, "offset": offset, "length": length, "value": value,
             "hex": raw[offset:offset + length].hex()}
            for part, offset, length, value in header_parts
        ],
    }
    check("Java STREAM_MAGIC = 0xACED, STREAM_VERSION = 5", raw[:4] == b"\xac\xed\x00\x05", raw[:4].hex())
    check("TC_ARRAY (0x75) + TC_CLASSDESC (0x72) for class '[B' (byte[])",
          raw[4] == 0x75 and raw[5] == 0x72 and class_name == "[B", f"{raw[4]:02x} {raw[5]:02x} {class_name!r}")
    check("serialVersionUID of byte[] = 0xACF317F8060854E0", suid == JAVA_BYTE_ARRAY_SUID, suid.hex().upper())
    check("Java serialization header length = 27 bytes", header_length == 27, str(header_length))
    check("declared array length equals remaining bytes",
          array_length == len(payload), f"declared={array_length}, remaining={len(payload)}")
    if len(payload) == 131:
        key_type = "Key14 (131-byte payload): crypt12/crypt14 local-backup key"
    elif len(payload) == 32:
        key_type = "Key15 (32-byte payload): crypt15 end-to-end backup root key"
    else:
        key_type = f"unknown payload length {len(payload)}"
    result["key_type"] = key_type
    check("payload length = 131 bytes (crypt12/crypt14 key format)", len(payload) == 131, key_type)
    check("total file size = 158 bytes", len(raw) == 158, str(len(raw)))

    offset = header_length
    values: dict[str, bytes] = {}
    for name, size, classification in BACKUP_KEY_LAYOUT:
        data = raw[offset:offset + size]
        values[name] = data
        field: dict[str, Any] = {
            "field": name,
            "offset_start": offset,
            "offset_end_exclusive": offset + size,
            "hex_range": f"0x{offset:02X}..0x{offset + size - 1:02X}",
            "length": size,
            "classification": classification,
        }
        if classification == "public":
            field["value"] = data.hex()
        elif classification == "public_if_zero" and not any(data):
            field["value"] = data.hex()
        else:
            field["value"] = f"<REDACTED> {fingerprint(data)}"
        result["fields"].append(field)
        offset += size

    if len(payload) == 131:
        check("cipher_version = 0x0001", values["cipher_version"] == b"\x00\x01", values["cipher_version"].hex())
        check("key_version in {0x01, 0x02, 0x03}", values["key_version"] in (b"\x01", b"\x02", b"\x03"),
              values["key_version"].hex())
        check("hashed_google_id = SHA-256(google_id_salt)",
              hashlib.sha256(values["google_id_salt"]).digest() == values["hashed_google_id"],
              "self-consistency of the key file (value not printed)")
        check("IV field is zeroed (real IV is stored in each .crypt14 header)", not any(values["iv"]),
              values["iv"].hex() if not any(values["iv"]) else "non-zero")
        check("AES-256 key is 32 bytes and not all-zero",
              len(values["aes256_cipher_key"]) == 32 and any(values["aes256_cipher_key"]),
              fingerprint(values["aes256_cipher_key"]))
    return result


def key_structure_text(key_info: dict[str, Any], integrity: dict[str, Any] | None) -> str:
    lines = [
        "WhatsApp local backup key (/data/data/com.whatsapp/files/key) - structural analysis",
        "Role 2 - Hoang Quoc Huy (20235594). Secret fields are redacted (SHA-256 fingerprint only).",
        "",
        f"Evidence file : {key_info['file']}",
        f"Size          : {key_info['size_bytes']} bytes",
        f"SHA-256       : {key_info['sha256']}",
    ]
    if integrity:
        lines.append(f"Manifest      : {integrity['status']} (results/hash_table.csv, {MANIFEST_ROLES[0]})")
    lines.append(f"Key type      : {key_info.get('key_type', 'n/a')}")
    lines += ["", "Byte map", "--------"]
    lines.append(f"{'Offset (dec)':<14}{'Offset (hex)':<15}{'Len':>4}  {'Field':<34}Value / note")
    header = key_info.get("java_header")
    if header:
        end = header["length"] - 1
        lines.append(f"{f'0..{end}':<14}{f'0x00..0x{end:02X}':<15}{header['length']:>4}  "
                     f"{'Java serialization header':<34}{header['hex']}")
        for part in header["parts"]:
            start = part["offset"]
            stop = start + part["length"] - 1
            lines.append(f"{'  ' + str(start) + '..' + str(stop):<14}{'':<15}{part['length']:>4}  "
                         f"{'  ' + part['part']:<34}{part['value']} ({part['hex']})")
    for field in key_info["fields"]:
        start, stop = field["offset_start"], field["offset_end_exclusive"] - 1
        lines.append(f"{f'{start}..{stop}':<14}{field['hex_range']:<15}{field['length']:>4}  "
                     f"{field['field']:<34}{field['value']}")
    lines += ["", "Validation checks", "-----------------"]
    for item in key_info["checks"]:
        lines.append(f"[{item['result']}] {item['check']} -> {item['detail']}")
    lines += [
        "",
        "Reference layout: wa-crypt-tools (ElDavoo), src/wa_crypt_tools/lib/key/key14.py -",
        "cipher version (2) | key version (1) | server salt (32) | googleIdSalt (16) |",
        "hashedGoogleId = SHA-256(googleIdSalt) (32) | IV, zeroed (16) | AES-256 cipher key (32).",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- axolotl.db
def summarize_identities(connection: sqlite3.Connection) -> dict[str, Any]:
    names, rows = fetch_rows(connection, "identities")
    columns = {
        "recipient": find_column(names, "recipient_id"),
        "type": find_column(names, "recipient_type"),
        "device": find_column(names, "device_id"),
        "registration": find_column(names, "registration_id"),
        "public": find_column(names, "public_key"),
        "private": find_column(names, "private_key"),
        "next_prekey": find_column(names, "next_prekey_id"),
        "timestamp": find_column(names, "timestamp"),
    }
    entries = []
    for row in rows:
        record = dict(zip(names, row))
        private = record.get(columns["private"]) if columns["private"] else None
        timestamp = record.get(columns["timestamp"]) if columns["timestamp"] else None
        entries.append({
            "recipient_id": record.get(columns["recipient"]) if columns["recipient"] else None,
            "recipient_type": record.get(columns["type"]) if columns["type"] else None,
            "device_id": record.get(columns["device"]) if columns["device"] else None,
            "registration_id": record.get(columns["registration"]) if columns["registration"] else None,
            "public_key": describe_public_key(record.get(columns["public"])) if columns["public"] else None,
            "private_key_present": bool(private),
            "private_key_length": len(private) if private else 0,
            "next_prekey_id": record.get(columns["next_prekey"]) if columns["next_prekey"] else None,
            "timestamp": timestamp,
            "timestamp_utc": epoch_to_iso(timestamp)[0],
            "role": "LOCAL identity key pair" if private else "REMOTE identity (public key only)",
        })
    local = [entry for entry in entries if entry["private_key_present"]]
    parts = [f"{len(rows)} row(s): {len(local)} local identity key pair, {len(rows) - len(local)} remote identity key(s)"]
    for entry in local:
        parts.append(
            f"local: recipient_id={entry['recipient_id']}, registration_id={entry['registration_id']}, "
            f"public key {short_key(entry['public_key'])}, private key {entry['private_key_length']} B (redacted), "
            f"next_prekey_id={entry['next_prekey_id']}"
        )
    for entry in entries:
        if not entry["private_key_present"]:
            parts.append(
                f"remote: recipient_id={mask_digits(entry['recipient_id'])}, device_id={entry['device_id']}, "
                f"public key {short_key(entry['public_key'])}, timestamp {entry['timestamp_utc'] or entry['timestamp']}"
            )
    return {"columns": columns, "rows": len(rows), "entries": entries, "summary": "; ".join(parts)}


def summarize_prekeys(connection: sqlite3.Connection) -> dict[str, Any]:
    names, rows = fetch_rows(connection, "prekeys")
    column_id = find_column(names, "prekey_id")
    column_sent = find_column(names, "sent_to_server")
    column_record = find_column(names, "record")
    column_direct = find_column(names, "direct_distribution")
    column_upload = find_column(names, "upload_timestamp")
    ids = [row[names.index(column_id)] for row in rows] if column_id else []
    numeric_ids = sorted(value for value in ids if isinstance(value, int))
    stats: dict[str, Any] = {"rows": len(rows)}
    if numeric_ids:
        expected = set(range(numeric_ids[0], numeric_ids[-1] + 1))
        missing = sorted(expected - set(numeric_ids))
        stats.update(
            prekey_id_min=numeric_ids[0],
            prekey_id_max=numeric_ids[-1],
            prekey_id_duplicates=len(numeric_ids) - len(set(numeric_ids)),
            prekey_id_gaps=len(missing),
            prekey_id_gap_sample=missing[:20],
        )
    if column_sent:
        stats["sent_to_server"] = dict(Counter(str(row[names.index(column_sent)]) for row in rows))
    if column_direct:
        stats["direct_distribution"] = dict(Counter(str(row[names.index(column_direct)]) for row in rows))
    if column_upload:
        uploads = [row[names.index(column_upload)] for row in rows]
        converted = sorted(epoch_to_iso(value)[0] for value in uploads if epoch_to_iso(value)[0])
        stats["upload_timestamp_utc_min"] = converted[0] if converted else ""
        stats["upload_timestamp_utc_max"] = converted[-1] if converted else ""
        stats["upload_timestamp_distinct"] = len(set(uploads))
    if column_record:
        decoded = id_match = public_ok = private_ok = 0
        lengths = []
        for row in rows:
            blob = row[names.index(column_record)]
            if isinstance(blob, bytes):
                lengths.append(len(blob))
            info = decode_prekey_record(blob)
            if not info["decoded"]:
                continue
            decoded += 1
            if column_id and info["id"] == row[names.index(column_id)]:
                id_match += 1
            if info["public_key"] and info["public_key"]["djb_curve25519_33B"]:
                public_ok += 1
            if info["private_key_length"] == 32:
                private_ok += 1
        stats.update(
            record_decoded=decoded,
            record_id_matches_prekey_id=id_match,
            record_public_key_33B_0x05=public_ok,
            record_private_key_32B=private_ok,
            record_length_min=min(lengths) if lengths else 0,
            record_length_max=max(lengths) if lengths else 0,
        )
    summary = f"{len(rows)} one-time prekeys"
    if numeric_ids:
        summary += (f", prekey_id {stats['prekey_id_min']}..{stats['prekey_id_max']} "
                    f"({'contiguous' if not stats['prekey_id_gaps'] else str(stats['prekey_id_gaps']) + ' gaps'})")
    if "sent_to_server" in stats:
        summary += f"; sent_to_server={stats['sent_to_server']}"
    if column_record:
        summary += (f"; {stats['record_decoded']}/{len(rows)} records decode as PreKeyRecord "
                    f"(id match {stats['record_id_matches_prekey_id']}, 33 B public key 0x05 "
                    f"{stats['record_public_key_33B_0x05']}, 32 B private key {stats['record_private_key_32B']})")
    stats["summary"] = summary
    return stats


def summarize_signed_prekeys(connection: sqlite3.Connection) -> dict[str, Any]:
    names, rows = fetch_rows(connection, "signed_prekeys")
    column_id = find_column(names, "prekey_id")
    column_ts = find_column(names, "timestamp")
    column_record = find_column(names, "record")
    entries = []
    for row in rows:
        record = dict(zip(names, row))
        timestamp = record.get(column_ts) if column_ts else None
        entries.append({
            "prekey_id": record.get(column_id) if column_id else None,
            "timestamp": timestamp,
            "timestamp_utc": epoch_to_iso(timestamp)[0],
            "record": decode_signed_prekey_record(record.get(column_record)) if column_record else None,
        })
    parts = [f"{len(rows)} signed prekey(s)"]
    for entry in entries:
        decoded = entry["record"] or {}
        parts.append(
            f"id={entry['prekey_id']} created {entry['timestamp_utc'] or entry['timestamp']}"
            + (f"; record: {short_key(decoded.get('public_key'))} public key, "
               f"{decoded.get('private_key_length')} B private key (redacted), "
               f"{decoded.get('signature_length')} B signature, embedded timestamp "
               f"{decoded.get('embedded_timestamp_utc') or decoded.get('embedded_timestamp')}"
               if decoded.get("decoded") else "")
        )
    return {"rows": len(rows), "entries": entries, "summary": "; ".join(parts)}


def summarize_sessions(connection: sqlite3.Connection, identity_fingerprints: dict[str, Any]) -> dict[str, Any]:
    names, rows = fetch_rows(connection, "sessions")
    column_recipient = find_column(names, "recipient_id", "recipient_account_id")
    column_type = find_column(names, "recipient_type", "recipient_account_type")
    column_device = find_column(names, "device_id")
    column_record = find_column(names, "record")
    column_ts = find_column(names, "timestamp")
    entries = []
    for row in rows:
        record = dict(zip(names, row))
        decoded = decode_session_record(record.get(column_record)) if column_record else {"decoded": False}
        current = decoded.get("current_session") or {}
        remote = current.get("remote_identity_public") or {}
        timestamp = record.get(column_ts) if column_ts else None
        sender = current.get("sender_chain") or {}
        entries.append({
            "recipient_id": record.get(column_recipient) if column_recipient else None,
            "recipient_type": record.get(column_type) if column_type else None,
            "device_id": record.get(column_device) if column_device else None,
            "timestamp": timestamp,
            "timestamp_utc": epoch_to_iso(timestamp)[0],
            "record_length": len(record.get(column_record) or b"") if column_record else 0,
            "record_decoded": decoded.get("decoded", False),
            "session_version": current.get("session_version"),
            "remote_registration_id": current.get("remote_registration_id"),
            "local_registration_id": current.get("local_registration_id"),
            "remote_identity": short_key(remote) if remote else "",
            "remote_identity_in_identities_table": identity_fingerprints.get(remote.get("fingerprint", ""), ""),
            "sender_chain_index": sender.get("chain_key_index"),
            "receiver_chains": len(current.get("receiver_chains") or []),
            "receiver_chain_indexes": [chain.get("chain_key_index") for chain in current.get("receiver_chains") or []],
            "previous_counter": current.get("previous_counter"),
            "pending_prekey": current.get("pending_prekey"),
            "previous_sessions": decoded.get("previous_sessions"),
        })
    versions = Counter(str(entry["session_version"]) for entry in entries)
    summary = (f"{len(rows)} session record(s); decoded {sum(e['record_decoded'] for e in entries)}; "
               f"session_version {dict(versions)}; with pending prekey "
               f"{sum(1 for e in entries if e['pending_prekey'])}")
    return {"rows": len(rows), "entries": entries, "summary": summary}


def summarize_sender_keys(connection: sqlite3.Connection, table: str) -> dict[str, Any]:
    names, rows = fetch_rows(connection, table)
    column_record = find_column(names, "record")
    entries = []
    for row in rows:
        record = dict(zip(names, row))
        identity = {name: render_value(name, record[name]) for name in names if name != column_record}
        decoded = decode_sender_key_record(record.get(column_record)) if column_record else {"decoded": False}
        identity["record"] = decoded
        entries.append(identity)
    own = sum(
        1 for entry in entries
        for state in (entry["record"].get("states") or [])
        if state.get("signing_private_key_present")
    )
    return {"rows": len(rows), "entries": entries,
            "summary": f"{len(rows)} sender key record(s); states holding a private signing key (own sender key): {own}"}


def summarize_generic(connection: sqlite3.Connection, table: str) -> dict[str, Any]:
    names, rows = fetch_rows(connection, table)
    ranges = time_ranges(names, rows)
    summary = f"{len(rows)} row(s)"
    if ranges:
        summary += "; " + "; ".join(f"{item['column']} {item['min_utc']}..{item['max_utc']}" for item in ranges)
    return {"rows": len(rows), "time_ranges": ranges, "summary": summary}


def axolotl_record_extra(table: str) -> Callable[[dict[str, Any]], dict[str, Any]] | None:
    """Adds decoded (non-secret) protobuf facts as extra CSV columns for known axolotl tables."""
    if table == "prekeys":
        def extra(record: dict[str, Any]) -> dict[str, Any]:
            info = decode_prekey_record(record.get("record"))
            return {
                "record_decoded": info["decoded"],
                "record_id": info.get("id", ""),
                "record_public_key": short_key(info.get("public_key")),
                "record_private_key_len": info.get("private_key_length", ""),
            }
        return extra
    if table == "signed_prekeys":
        def extra(record: dict[str, Any]) -> dict[str, Any]:
            info = decode_signed_prekey_record(record.get("record"))
            return {
                "record_decoded": info["decoded"],
                "record_id": info.get("id", ""),
                "record_public_key": short_key(info.get("public_key")),
                "record_private_key_len": info.get("private_key_length", ""),
                "record_signature_len": info.get("signature_length", ""),
                "record_embedded_timestamp_utc": info.get("embedded_timestamp_utc", ""),
            }
        return extra
    if table == "sessions":
        def extra(record: dict[str, Any]) -> dict[str, Any]:
            info = decode_session_record(record.get("record"))
            current = info.get("current_session") or {}
            sender = current.get("sender_chain") or {}
            return {
                "record_decoded": info["decoded"],
                "session_version": current.get("session_version", ""),
                "remote_registration_id": current.get("remote_registration_id", ""),
                "local_registration_id": current.get("local_registration_id", ""),
                "remote_identity_public": short_key(current.get("remote_identity_public")),
                "sender_chain_index": sender.get("chain_key_index", ""),
                "receiver_chains": len(current.get("receiver_chains") or []),
                "pending_prekey_id": (current.get("pending_prekey") or {}).get("prekey_id", ""),
                "previous_sessions": info.get("previous_sessions", ""),
            }
        return extra
    if table in ("sender_keys", "fast_ratchet_sender_keys"):
        def extra(record: dict[str, Any]) -> dict[str, Any]:
            info = decode_sender_key_record(record.get("record"))
            states = info.get("states") or []
            first = states[0] if states else {}
            return {
                "record_decoded": info["decoded"],
                "sender_key_states": len(states),
                "sender_key_id": first.get("sender_key_id", ""),
                "chain_iteration": first.get("chain_iteration", ""),
                "own_sender_key": first.get("signing_private_key_present", ""),
            }
        return extra
    if table == "identities":
        def extra(record: dict[str, Any]) -> dict[str, Any]:
            return {
                "public_key_info": short_key(describe_public_key(record.get("public_key"))),
                "private_key_present": bool(record.get("private_key")),
            }
        return extra
    return None


AXOLOTL_KEY_COLUMNS = {
    "identities": "recipient_id, registration_id, public_key, private_key, next_prekey_id, timestamp",
    "prekeys": "prekey_id, sent_to_server, record",
    "signed_prekeys": "prekey_id, timestamp, record",
    "prekey_uploads": "upload_timestamp",
    "sessions": "recipient_id, device_id, record, timestamp",
    "sender_keys": "group_id, sender_id, record",
    "message_base_key": "msg_key_remote_jid, msg_key_from_me, msg_key_id, timestamp",
}


def analyze_axolotl(db_path: Path, out_dir: Path, main_counts: dict[str, int | None]) -> dict[str, Any]:
    result: dict[str, Any] = {"tables": [], "details": {}}
    export_dir = out_dir / "axolotl_tables"
    with open_snapshot(db_path, include_wal=True) as connection:
        tables = list_tables(connection)
        identity_fingerprints: dict[str, Any] = {}
        if any(table["name"] == "identities" for table in tables):
            identities = summarize_identities(connection)
            result["details"]["identities"] = identities
            for entry in identities["entries"]:
                if entry["public_key"]:
                    identity_fingerprints[entry["public_key"]["fingerprint"]] = (
                        f"recipient_id={entry['recipient_id']} device_id={entry['device_id']}"
                    )
        for table in tables:
            name = table["name"]
            if table["error"] or table["virtual"]:
                summary = {"rows": table["row_count"], "summary": table["error"] or "virtual table"}
            elif name == "identities":
                summary = result["details"]["identities"]
            elif name == "prekeys":
                summary = summarize_prekeys(connection)
            elif name == "signed_prekeys":
                summary = summarize_signed_prekeys(connection)
            elif name == "sessions":
                summary = summarize_sessions(connection, identity_fingerprints)
            elif name in ("sender_keys", "fast_ratchet_sender_keys"):
                summary = summarize_sender_keys(connection, name)
            else:
                summary = summarize_generic(connection, name)
            result["details"][name] = summary
            exported = ""
            if not table["error"] and not table["virtual"]:
                target = export_dir / f"{name}.csv"
                export_table(connection, name, target, axolotl_record_extra(name))
                exported = target.relative_to(out_dir).as_posix()
            in_main = name in main_counts
            main_rows = main_counts.get(name) if in_main else 0
            merged_rows = table["row_count"]
            result["tables"].append({
                "table": name,
                "key_columns": AXOLOTL_KEY_COLUMNS.get(name, ", ".join(c["name"] for c in table["columns"])),
                "columns": len(table["columns"]),
                "table_in_main_file": in_main,
                "rows_main_file_only": "" if main_rows is None else main_rows,
                "rows_wal_merged": "" if merged_rows is None else merged_rows,
                "rows_only_via_wal": (merged_rows - (main_rows or 0)) if isinstance(merged_rows, int) else "",
                "summary": summary.get("summary", ""),
                "exported_csv": exported,
            })
    return result


# --------------------------------------------------------------------------- auxiliary DBs
def analyze_aux_db(db_path: Path, out_dir: Path, main_counts: dict[str, int | None]) -> list[dict[str, Any]]:
    rows = []
    stem = db_path.name.replace(".db", "")
    with open_snapshot(db_path, include_wal=True) as connection:
        for table in list_tables(connection):
            name = table["name"]
            merged_rows = table["row_count"]
            in_main = name in main_counts
            main_rows = main_counts.get(name) if in_main else 0
            entry: dict[str, Any] = {
                "database": db_path.name,
                "table": name,
                "virtual": table["virtual"],
                "column_count": len(table["columns"]),
                "columns": "; ".join(column["name"] for column in table["columns"]),
                "table_in_main_file": in_main,
                "rows_main_file_only": "" if main_rows is None else main_rows,
                "rows_wal_merged": "" if merged_rows is None else merged_rows,
                "rows_only_via_wal": (merged_rows - (main_rows or 0)) if isinstance(merged_rows, int) else "",
                "non_empty": bool(merged_rows),
                "time_columns": "",
                "time_min_utc": "",
                "time_max_utc": "",
                "exported_csv": "",
                "note": table["error"],
            }
            if merged_rows and not table["error"] and not table["virtual"]:
                target = out_dir / "aux_tables" / f"{stem}__{name}.csv"
                exported = export_table(connection, name, target)
                entry["exported_csv"] = target.relative_to(out_dir).as_posix()
                if exported["time_ranges"]:
                    entry["time_columns"] = "; ".join(
                        f"{item['column']} ({item['unit']})" for item in exported["time_ranges"]
                    )
                    entry["time_min_utc"] = min(item["min_utc"] for item in exported["time_ranges"])
                    entry["time_max_utc"] = max(item["max_utc"] for item in exported["time_ranges"])
            rows.append(entry)
    return rows


# --------------------------------------------------------------------------- containers
def analyze_container(db_path: Path) -> dict[str, Any]:
    raw_header = db_path.read_bytes()[:100]
    header = parse_db_header(raw_header)
    size = db_path.stat().st_size
    wal = parse_wal(db_path.with_name(db_path.name + "-wal"))
    shm = parse_shm(db_path.with_name(db_path.name + "-shm"), wal.get("salt_hex"))
    with open_snapshot(db_path, include_wal=False) as connection:
        main_tables = list_tables(connection)
        main_objects = schema_object_counts(connection)
    with open_snapshot(db_path, include_wal=True) as connection:
        merged_tables = list_tables(connection)
        merged_objects = schema_object_counts(connection)
        merged_pragmas = {
            "user_version": connection.execute("PRAGMA user_version").fetchone()[0],
            "page_count": connection.execute("PRAGMA page_count").fetchone()[0],
            "freelist_count": connection.execute("PRAGMA freelist_count").fetchone()[0],
            "journal_mode": connection.execute("PRAGMA journal_mode").fetchone()[0],
        }
    main_counts = {table["name"]: table["row_count"] for table in main_tables}
    main_total = sum(value for value in main_counts.values() if isinstance(value, int))
    merged_total = sum(table["row_count"] for table in merged_tables if isinstance(table["row_count"], int))
    page_size = header.get("page_size") or 4096
    file_pages = size // page_size if page_size else 0
    if file_pages <= 1 and not main_tables and merged_tables:
        finding = ("main file holds only page 1 with an empty schema; every table and row exists "
                   "only in WAL frames that were never checkpointed")
    elif merged_total > main_total:
        finding = f"{merged_total - main_total} row(s) are visible only after merging the WAL"
    elif merged_total < main_total:
        finding = f"WAL merge removes {main_total - merged_total} row(s) still present in the main file (deletion pending checkpoint)"
    else:
        finding = "row counts identical in main file and WAL-merged view"
    return {
        "database": db_path.name,
        "db_bytes": size,
        "file_pages": file_pages,
        "header": header,
        "wal": wal,
        "shm": shm,
        "main_tables": main_tables,
        "merged_tables": merged_tables,
        "main_schema_objects": main_objects,
        "merged_schema_objects": merged_objects,
        "merged_pragmas": merged_pragmas,
        "main_counts": main_counts,
        "rows_main_file_only": main_total,
        "rows_wal_merged": merged_total,
        "finding": finding,
    }


def container_row(container: dict[str, Any], integrity: dict[str, dict[str, Any]]) -> dict[str, Any]:
    header, wal, shm = container["header"], container["wal"], container["shm"]
    page1 = wal.get("page1_header_in_wal") or {}
    return {
        "database": container["database"],
        "db_bytes": container["db_bytes"],
        "db_manifest_status": integrity.get(container["database"], {}).get("status", ""),
        "page_size": header.get("page_size", ""),
        "file_pages": container["file_pages"],
        "header_wal_mode_0x02": header.get("wal_mode", ""),
        "header_file_change_counter": header.get("file_change_counter", ""),
        "header_db_size_pages": header.get("db_size_pages", ""),
        "header_freelist_pages": header.get("freelist_pages", ""),
        "header_user_version": header.get("user_version", ""),
        "header_sqlite_version": header.get("sqlite_version", ""),
        "wal_bytes": wal.get("bytes", 0),
        "wal_manifest_status": integrity.get(container["database"] + "-wal", {}).get("status", ""),
        "wal_frames_total": wal.get("frames_total", 0),
        "wal_frames_committed": wal.get("frames_committed", 0),
        "wal_frames_valid_uncommitted": wal.get("frames_valid_uncommitted", 0),
        "wal_frames_stale_or_invalid": wal.get("frames_stale_or_invalid", 0),
        "wal_commits": wal.get("commit_count", 0),
        "wal_checkpoint_sequence": wal.get("checkpoint_sequence", ""),
        "wal_distinct_pages_committed": wal.get("distinct_pages_committed", 0),
        "db_pages_after_last_commit": wal.get("db_pages_after_last_commit", ""),
        "wal_page1_user_version": page1.get("user_version", ""),
        "shm_mxFrame": shm.get("mxFrame", ""),
        "shm_nBackfill": shm.get("nBackfill", ""),
        "shm_salt_matches_wal": shm.get("salt_matches_wal", ""),
        "merged_user_version": container["merged_pragmas"]["user_version"],
        "merged_page_count": container["merged_pragmas"]["page_count"],
        "merged_freelist_count": container["merged_pragmas"]["freelist_count"],
        "tables_main_file_only": len(container["main_tables"]),
        "tables_wal_merged": len(container["merged_tables"]),
        "rows_main_file_only": container["rows_main_file_only"],
        "rows_wal_merged": container["rows_wal_merged"],
        "rows_only_via_wal": container["rows_wal_merged"] - container["rows_main_file_only"],
        "finding": container["finding"],
    }


# --------------------------------------------------------------------------- WAL row-version history
TRUNCATED = object()  # value stored on an overflow page (not reconstructed)
MISSING = object()    # column absent from an older record (added later by ALTER TABLE)


def sqlite_varint(data: bytes, index: int) -> tuple[int, int]:
    value = 0
    for step in range(9):
        if index + step >= len(data):
            raise ValueError("truncated varint")
        byte = data[index + step]
        if step == 8:
            return (value << 8) | byte, index + 9
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, index + step + 1
    raise ValueError("bad varint")


def decode_record(payload: bytes) -> list[Any]:
    """Decodes a SQLite record (header of serial types + body)."""
    header_size, index = sqlite_varint(payload, 0)
    if header_size < 1 or header_size > len(payload):
        raise ValueError("bad record header")
    serial_types = []
    while index < header_size:
        serial, index = sqlite_varint(payload, index)
        serial_types.append(serial)
    body = header_size
    values: list[Any] = []
    for serial in serial_types:
        if serial == 0:
            values.append(None)
            continue
        if serial in (8, 9):
            values.append(serial - 8)
            continue
        if 1 <= serial <= 6:
            size = (1, 2, 3, 4, 6, 8)[serial - 1]
        elif serial == 7:
            size = 8
        elif serial >= 12:
            size = (serial - 12) // 2 if serial % 2 == 0 else (serial - 13) // 2
        else:
            raise ValueError(f"reserved serial type {serial}")
        chunk = payload[body:body + size]
        body += size
        if len(chunk) < size:
            values.append(TRUNCATED)
        elif serial <= 6:
            values.append(int.from_bytes(chunk, "big", signed=True))
        elif serial == 7:
            values.append(struct.unpack(">d", chunk)[0])
        elif serial % 2 == 0:
            values.append(bytes(chunk))
        else:
            values.append(chunk.decode("utf-8", "replace"))
    return values


def table_leaf_cells(page: bytes, page_number: int, usable: int) -> list[tuple[int, list[Any]]]:
    """Returns (rowid, values) for every cell of a table b-tree leaf page (type 0x0D)."""
    offset = 100 if page_number == 1 else 0
    if len(page) < offset + 8 or page[offset] != 0x0D:
        return []
    max_local = usable - 35
    min_local = ((usable - 12) * 32 // 255) - 23
    cells = []
    for position in range(u16(page, offset + 3)):
        pointer_at = offset + 8 + 2 * position
        if pointer_at + 2 > len(page):
            break
        try:
            payload_size, index = sqlite_varint(page, u16(page, pointer_at))
            rowid, index = sqlite_varint(page, index)
            if rowid >= 2**63:
                rowid -= 2**64
            local = payload_size
            if payload_size > max_local:
                local = min_local + (payload_size - min_local) % (usable - 4)
                if local > max_local:
                    local = min_local
            cells.append((rowid, decode_record(page[index:index + local])))
        except (ValueError, IndexError, struct.error):
            continue
    return cells


def table_btree_pages(pages: dict[int, bytes], root: int) -> set[int]:
    seen: set[int] = set()
    stack = [root]
    while stack:
        number = stack.pop()
        if number in seen or number not in pages:
            continue
        seen.add(number)
        page = pages[number]
        offset = 100 if number == 1 else 0
        try:
            if page[offset] == 0x05:  # interior table page
                for position in range(u16(page, offset + 3)):
                    stack.append(u32(page, u16(page, offset + 12 + 2 * position)))
                stack.append(u32(page, offset + 8))
        except IndexError:
            continue
    return seen


def render_history_value(column: str, value: Any) -> str:
    if value is TRUNCATED:
        return "<overflow page, not reconstructed>"
    if value is MISSING:
        return "<column absent in this version>"
    rendered = render_value(column, value)
    if TIME_COLUMN_RE.search(column):
        iso = epoch_to_iso(value)[0]
        if iso:
            return f"{rendered} ({iso})"
    return str(rendered)


def wal_row_history(db_path: Path, wal: dict[str, Any], header: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Decodes every table-leaf page stored in the WAL (committed, uncommitted and stale frames of
    older WAL generations) and reports row versions that differ from - or are missing from - the
    live WAL-merged view. Older versions are the evidence that the live view has overwritten.
    """
    wal_path = db_path.with_name(db_path.name + "-wal")
    if not wal.get("frames") or not wal_path.is_file():
        return []
    page_size = wal["page_size"]
    usable = page_size - (header.get("reserved_bytes_per_page") or 0)
    wal_raw = wal_path.read_bytes()
    main_raw = db_path.read_bytes()
    pages = {number + 1: main_raw[number * page_size:(number + 1) * page_size]
             for number in range(len(main_raw) // page_size)}
    for frame in wal["frames"]:
        if frame["status"] == "committed":
            start = 32 + (frame["frame"] - 1) * wal["frame_size"] + 24
            pages[frame["page"]] = wal_raw[start:start + page_size]

    tables: dict[str, dict[str, Any]] = {}
    with open_snapshot(db_path, include_wal=True) as connection:
        for name, root, sql in connection.execute(
            "SELECT name, rootpage, sql FROM sqlite_master WHERE type = 'table'"
        ).fetchall():
            if not root or (sql and "WITHOUT ROWID" in sql.upper()):
                continue
            info = connection.execute(f"PRAGMA table_info({quote_identifier(name)})").fetchall()
            primary = [row for row in info if row[5]]
            try:
                live = {
                    row[0]: list(row[1:])
                    for row in connection.execute(f"SELECT rowid, * FROM {quote_identifier(name)}")
                }
            except sqlite3.DatabaseError:
                continue
            tables[name] = {
                "root": root,
                "columns": [row[1] for row in info],
                "alias": primary[0][1] if len(primary) == 1 and (primary[0][2] or "").upper() == "INTEGER" else None,
                "live": live,
            }
    owner: dict[int, str] = {}
    for name, table in tables.items():
        for number in table_btree_pages(pages, table["root"]):
            owner.setdefault(number, name)

    current_salt1 = int(wal["salt_hex"][:8], 16)
    versions: dict[tuple, dict[str, Any]] = {}
    for frame in wal["frames"]:
        name = owner.get(frame["page"])
        if name is None:
            continue
        table = tables[name]
        columns = table["columns"]
        start = 32 + (frame["frame"] - 1) * wal["frame_size"] + 24
        for rowid, values in table_leaf_cells(wal_raw[start:start + page_size], frame["page"], usable):
            if not len(columns) // 2 <= len(values) <= len(columns):
                continue  # record shape does not fit this table (page reused by another b-tree)
            values = values + [MISSING] * (len(columns) - len(values))
            if table["alias"]:
                values[columns.index(table["alias"])] = rowid
            live = table["live"].get(rowid)
            if live is not None:
                changed = [
                    column for column, old, new in zip(columns, values, live)
                    if old is not TRUNCATED and old is not MISSING and old != new
                ]
                if not changed:
                    continue
                kind = "older_version_differs_from_live"
            else:
                changed = [column for column, value in zip(columns, values) if value not in (None, MISSING)]
                kind = "row_not_in_live_view"
            key = (name, rowid, tuple(render_history_value(c, v) for c, v in zip(columns, values)))
            entry = versions.get(key)
            generation = current_salt1 - frame["salt1"]
            if entry is None:
                versions[key] = entry = {
                    "database": db_path.name,
                    "table": name,
                    "rowid": rowid,
                    "version_vs_live": kind,
                    "first_wal_frame": frame["frame"],
                    "last_wal_frame": frame["frame"],
                    "wal_frames": [],
                    "frame_status": set(),
                    "wal_generation": set(),
                    "page": frame["page"],
                    "changed_columns": "; ".join(changed),
                    "historical_values": "; ".join(
                        f"{c}={render_history_value(c, v)}" for c, v in zip(columns, values) if c in changed
                    ),
                    "live_values": "" if live is None else "; ".join(
                        f"{c}={render_history_value(c, v)}" for c, v in zip(columns, live) if c in changed
                    ),
                }
            entry["last_wal_frame"] = frame["frame"]
            entry["wal_frames"].append(frame["frame"])
            entry["frame_status"].add(frame["status"])
            entry["wal_generation"].add(generation)
    rows = []
    for entry in versions.values():
        entry["wal_frames"] = ",".join(str(number) for number in entry["wal_frames"])
        entry["frame_status"] = "; ".join(sorted(entry["frame_status"]))
        entry["wal_generation"] = "; ".join(
            "current" if g == 0 else f"older (-{g})" for g in sorted(entry["wal_generation"])
        )
        rows.append(entry)
    return sorted(rows, key=lambda item: (item["table"], item["rowid"], item["first_wal_frame"]))


# --------------------------------------------------------------------------- cross-reference
def expand_masked(text: str, corpus: list[bytes]) -> set[str]:
    """Resolves a masked Role 1 JID (1787xxxx43344@lid) to the full values present in the evidence bytes."""
    pattern = re.escape(text).replace("xxxx", r"\d{3,6}").encode()
    return {match.decode() for raw in corpus for match in re.findall(rb"(?<!\d)" + pattern, raw)}


def load_identifiers(root: Path, extra: list[str], corpus: list[bytes]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}

    def add(value: Any, kind: str, source: str) -> None:
        text = str(value).strip() if value is not None else ""
        if len(text) < 6 or text.lower() in ("none", "nan"):
            return
        for full in (expand_masked(text, corpus) if "xxxx" in text else {text}):
            entry = found.setdefault(full, {"identifier": full, "kind": kind, "sources": set()})
            entry["sources"].add(source)

    recovered = root / "results" / "carved_sms_calls" / "recovered_records.json"
    if recovered.is_file():
        data = json.loads(recovered.read_text(encoding="utf-8"))
        for artifact in data.get("recovered_records", []):
            record = artifact.get("record", {})
            label = f"Role3 {artifact.get('artifact')} _id={artifact.get('record_id')}"
            add(record.get("key_id"), "message_key_id", label)
            add(record.get("call_id"), "call_id", label)
            add(record.get("peer_jid"), "jid", label)
    for name, columns in (
        ("wa_messages.csv", ("chat_jid", "sender_jid")),
        ("wa_contacts.csv", ("jid",)),
        ("wa_calls.csv", ("peer_jid",)),
    ):
        path = root / "results" / "reconstruction_logs" / "whatsapp" / name
        if path.is_file():
            with path.open(newline="", encoding="utf-8") as stream:
                for row in csv.DictReader(stream):
                    for column in columns:
                        add(row.get(column), "jid", f"Role1 {name}")
    for value in extra:
        add(value, "user_supplied", "--identifier")
    for text in list(found):
        if "@" in text:
            user = text.split("@", 1)[0]
            if user.isdigit():
                add(user, "jid_user", f"user part of {text}")
    identifiers = []
    for entry in found.values():
        needles = {entry["identifier"].encode("utf-8")}
        if re.fullmatch(r"[0-9A-Fa-f]{16,}", entry["identifier"]):
            needles |= {entry["identifier"].upper().encode(), entry["identifier"].lower().encode()}
        entry["needles"] = sorted(needles)
        entry["sources"] = sorted(entry["sources"])
        identifiers.append(entry)
    return sorted(identifiers, key=lambda item: (item["kind"], item["identifier"]))


def search_sql(db_path: Path, identifiers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hits = []
    with open_snapshot(db_path, include_wal=True) as connection:
        for table in list_tables(connection):
            if not table["row_count"] or table["virtual"] or table["error"]:
                continue
            names, rows = fetch_rows(connection, table["name"])
            for index, row in enumerate(rows, 1):
                for column, value in zip(names, row):
                    if value is None:
                        continue
                    for identifier in identifiers:
                        text = identifier["identifier"]
                        match = ""
                        if isinstance(value, str) and text.lower() in value.lower():
                            match = "text_contains"
                        elif (isinstance(value, int) and not isinstance(value, bool)
                              and identifier["kind"] == "jid_user" and str(value) == text):
                            match = "integer_equals"
                        elif isinstance(value, bytes) and any(needle in value for needle in identifier["needles"]):
                            match = "blob_contains"
                        if match:
                            hits.append({
                                "identifier": text,
                                "kind": identifier["kind"],
                                "identifier_sources": " | ".join(identifier["sources"]),
                                "evidence": db_path.name,
                                "layer": "SQL (WAL-merged live view)",
                                "table": table["name"],
                                "column": column,
                                "row_index": index,
                                "match": match,
                                "context": str(render_value(column, value))[:160],
                            })
    return hits


def search_raw(path: Path, identifiers: list[dict[str, Any]], wal: dict[str, Any] | None,
               page_size: int) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    raw = path.read_bytes()
    hits = []
    seen = set()
    for identifier in identifiers:
        for needle in identifier["needles"]:
            start = 0
            while True:
                position = raw.find(needle, start)
                if position < 0:
                    break
                start = position + 1
                if (identifier["identifier"], position) in seen:
                    continue
                seen.add((identifier["identifier"], position))
                location: dict[str, Any] = {}
                if wal is not None:
                    frame_size = wal.get("frame_size") or 0
                    if position < 32 or not frame_size:
                        location = {"region": "wal_header"}
                    else:
                        frame_index = (position - 32) // frame_size
                        inside = (position - 32) % frame_size
                        frames = wal.get("frames") or []
                        frame = frames[frame_index] if frame_index < len(frames) else {}
                        location = {
                            "region": "wal_frame_header" if inside < 24 else "wal_frame_page",
                            "wal_frame": frame_index + 1,
                            "wal_frame_status": frame.get("status", "trailing_bytes"),
                            "page": frame.get("page", ""),
                            "offset_in_page": inside - 24 if inside >= 24 else "",
                        }
                else:
                    location = {
                        "region": "main_db_page",
                        "page": position // page_size + 1,
                        "offset_in_page": position % page_size,
                    }
                hits.append({
                    "identifier": identifier["identifier"],
                    "kind": identifier["kind"],
                    "identifier_sources": " | ".join(identifier["sources"]),
                    "evidence": path.name,
                    "layer": "raw bytes",
                    "file_offset": position,
                    "_end": position + len(needle),
                    **location,
                    "context": printable_run(raw, position, position + len(needle)),
                })
    # Drop hits fully contained in a longer hit (e.g. "1787...344" inside "1787...344@lid").
    kept = []
    for hit in hits:
        contained = any(
            other is not hit and other["file_offset"] <= hit["file_offset"] and hit["_end"] <= other["_end"]
            and (other["_end"] - other["file_offset"]) > (hit["_end"] - hit["file_offset"])
            for other in hits
        )
        if not contained:
            kept.append(hit)
    for hit in kept:
        hit.pop("_end", None)
    return sorted(kept, key=lambda item: item["file_offset"])


# --------------------------------------------------------------------------- report helpers
def markdown_table(rows: list[dict[str, Any]], columns: list[str]) -> str:
    if not rows:
        return "_(none)_\n"
    lines = ["| " + " | ".join(columns) + " |", "|" + "|".join("---" for _ in columns) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(column, "")).replace("|", "\\|") for column in columns) + " |")
    return "\n".join(lines) + "\n"


def build_summary_markdown(result: dict[str, Any]) -> str:
    parts = [
        "# Role 2 (Hoang Quoc Huy - 20235594) - Auto-generated analysis summary",
        "",
        f"- Generated (UTC): `{result['generated_utc']}`",
        f"- Evidence directory: `{result['evidence_directory']}`",
        f"- Python {result['environment']['python']} / SQLite {result['environment']['sqlite']}",
        f"- Evidence unchanged after analysis: **{result['evidence_unchanged']}**",
        "",
        "## 1. Chain of custody (`evidence_integrity.csv`)",
        "",
        markdown_table(result["integrity"], ["file", "size_bytes", "status", "current_sha256"]),
        "## 2. SQLite containers (`sqlite_container_summary.csv`)",
        "",
        markdown_table(result["container_rows"], [
            "database", "db_bytes", "file_pages", "wal_frames_total", "wal_frames_committed",
            "wal_frames_stale_or_invalid", "shm_nBackfill", "tables_main_file_only", "tables_wal_merged",
            "rows_main_file_only", "rows_wal_merged", "finding",
        ]),
        "## 3. axolotl.db Signal Protocol tables (`axolotl_keys_summary.csv`)",
        "",
        markdown_table(result["axolotl"]["tables"], [
            "table", "rows_main_file_only", "rows_wal_merged", "summary",
        ]),
        "## 4. files/key (`crypt_key_structure.txt`)",
        "",
        markdown_table(result["backup_key"]["fields"], ["field", "hex_range", "length", "value"]),
        markdown_table(result["backup_key"]["checks"], ["result", "check", "detail"]),
        "## 5. Auxiliary databases - non-empty tables (`wa_auxiliary_dbs_inventory.csv`)",
        "",
        markdown_table([row for row in result["auxiliary"] if row["non_empty"]], [
            "database", "table", "rows_main_file_only", "rows_wal_merged", "time_min_utc", "time_max_utc",
        ]),
        "## 6. Cross-reference hits (`xref_identifier_hits.csv`)",
        "",
        markdown_table(result["xref_hits"], [
            "identifier", "evidence", "layer", "table", "column", "region", "wal_frame",
            "wal_frame_status", "page",
        ]),
        "## 7. WAL row-version history (`wal_row_history.csv`)",
        "",
        "Row versions decoded from WAL frames (all generations) that the live WAL-merged view no longer shows.",
        "",
        markdown_table(result["wal_row_history"][:60], [
            "database", "table", "rowid", "version_vs_live", "historical_values", "first_wal_frame",
            "frame_status", "wal_generation",
        ]),
    ]
    return "\n".join(parts)


# --------------------------------------------------------------------------- main flow
def run(evidence_dir: Path, output_dir: Path, manifest_path: Path, identifiers_extra: list[str],
        append_revalidation: bool) -> int:
    if not evidence_dir.is_dir():
        raise FileNotFoundError(f"Evidence directory not found: {evidence_dir}")
    evidence_files = sorted(path for path in evidence_dir.iterdir() if path.is_file())
    required = [evidence_dir / AXOLOTL_DB, evidence_dir / KEY_FILE]
    missing_required = [str(path) for path in required if not path.is_file()]
    if missing_required:
        raise FileNotFoundError("Required evidence file(s) missing: " + ", ".join(missing_required))

    before = {path.name: sha256_file(path) for path in evidence_files}
    sizes = {path.name: path.stat().st_size for path in evidence_files}
    manifest = load_manifest(manifest_path)
    integrity = integrity_rows(before, sizes, manifest)
    integrity_by_file = {row["file"]: row for row in integrity}

    databases = [evidence_dir / name for name in (AXOLOTL_DB,) + AUX_DBS if (evidence_dir / name).is_file()]
    containers = {db.name: analyze_container(db) for db in databases}

    staging = Path(tempfile.mkdtemp(prefix="huy_role2_out_"))
    try:
        axolotl = analyze_axolotl(evidence_dir / AXOLOTL_DB, staging, containers[AXOLOTL_DB]["main_counts"])
        auxiliary = []
        for db in databases:
            if db.name != AXOLOTL_DB:
                auxiliary += analyze_aux_db(db, staging, containers[db.name]["main_counts"])
        backup_key = parse_backup_key(evidence_dir / KEY_FILE)

        corpus = [path.read_bytes() for path in evidence_files if not path.name.endswith("-shm")]
        identifiers = load_identifiers(ROOT, identifiers_extra, corpus)
        xref_hits = []
        for db in databases:
            sql_hits = search_sql(db, identifiers)
            page_size = containers[db.name]["header"].get("page_size") or 4096
            raw_hits = search_raw(db, identifiers, None, page_size)
            raw_hits += search_raw(db.with_name(db.name + "-wal"), identifiers, containers[db.name]["wal"], page_size)
            live = {hit["identifier"] for hit in sql_hits}
            for hit in raw_hits:
                hit["identifier_in_live_sql_view"] = hit["identifier"] in live
            xref_hits += sql_hits + raw_hits

        row_history = []
        for db in databases:
            row_history += wal_row_history(db, containers[db.name]["wal"], containers[db.name]["header"])

        after = {path.name: sha256_file(path) for path in evidence_files}
        if before != after:
            changed = sorted(name for name in before if before[name] != after.get(name))
            raise RuntimeError("Source evidence changed during analysis; no results written: " + ", ".join(changed))

        container_rows = [container_row(containers[db.name], integrity_by_file) for db in databases]
        result = {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "analyst": "Hoang Quoc Huy (20235594) - Role 2",
            "script": "scripts/huy_crypto_dbs/analyze_crypto_aux_dbs.py",
            "environment": {"python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version},
            "evidence_directory": relative_label(evidence_dir),
            "evidence_unchanged": before == after,
            "integrity": integrity,
            "container_rows": container_rows,
            "containers": {
                name: {key: value for key, value in container.items() if key not in ("main_counts",)}
                for name, container in containers.items()
            },
            "axolotl": axolotl,
            "backup_key": backup_key,
            "auxiliary": auxiliary,
            "identifiers_searched": [
                {key: value for key, value in item.items() if key != "needles"} for item in identifiers
            ],
            "xref_hits": xref_hits,
            "wal_row_history": row_history,
        }

        write_csv(staging / "evidence_integrity.csv", integrity)
        write_csv(staging / "sqlite_container_summary.csv", container_rows)
        write_csv(staging / "axolotl_keys_summary.csv", axolotl["tables"])
        write_csv(staging / "wa_auxiliary_dbs_inventory.csv", auxiliary)
        write_csv(staging / "wal_row_history.csv", row_history, [
            "database", "table", "rowid", "version_vs_live", "changed_columns", "historical_values", "live_values",
            "first_wal_frame", "last_wal_frame", "wal_frames", "frame_status", "wal_generation", "page",
        ])
        write_csv(staging / "xref_identifier_hits.csv", xref_hits, [
            "identifier", "kind", "identifier_sources", "evidence", "layer", "table", "column", "row_index",
            "match", "file_offset", "region", "wal_frame", "wal_frame_status", "page", "offset_in_page",
            "identifier_in_live_sql_view", "context",
        ])
        (staging / "crypt_key_structure.txt").write_text(
            key_structure_text(backup_key, integrity_by_file.get(KEY_FILE)), encoding="utf-8"
        )
        (staging / "role2_findings.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2, default=json_default) + "\n", encoding="utf-8"
        )
        (staging / "ROLE2_SUMMARY.md").write_text(build_summary_markdown(result), encoding="utf-8")

        masked = mask_outputs(staging, account_numbers(evidence_dir / AXOLOTL_DB))

        output_dir.mkdir(parents=True, exist_ok=True)
        for stale in ("axolotl_tables", "aux_tables"):
            if (output_dir / stale).is_dir():
                shutil.rmtree(output_dir / stale)
        for item in staging.iterdir():
            target = output_dir / item.name
            if item.is_dir():
                shutil.copytree(item, target)
            else:
                shutil.copy2(item, target)
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    appended = append_revalidation_rows(manifest_path, integrity, evidence_dir) if append_revalidation else 0

    print(f"[+] Evidence files analysed: {len(evidence_files)} (unchanged after run: {before == after})")
    for status, count in sorted(Counter(row["status"] for row in integrity).items()):
        print(f"    - manifest status {status}: {count}")
    for row in container_rows:
        print(f"[+] {row['database']}: tables main/WAL-merged = {row['tables_main_file_only']}/"
              f"{row['tables_wal_merged']}, rows main/WAL-merged = {row['rows_main_file_only']}/"
              f"{row['rows_wal_merged']}, WAL frames committed/total = {row['wal_frames_committed']}/"
              f"{row['wal_frames_total']}")
    for table in axolotl["tables"]:
        print(f"[+] axolotl.{table['table']}: {table['summary']}")
    failed = [item for item in backup_key["checks"] if item["result"] != "PASS"]
    print(f"[+] files/key: {backup_key['size_bytes']} B, {backup_key.get('key_type', '')}; "
          f"checks passed {len(backup_key['checks']) - len(failed)}/{len(backup_key['checks'])}")
    print(f"[+] Cross-reference hits: {len(xref_hits)}")
    print(f"[+] Account numbers masked in all outputs: {masked}")
    history_counts = Counter((row["database"], row["table"], row["version_vs_live"]) for row in row_history)
    print(f"[+] WAL row-version history: {len(row_history)} historical row version(s) not visible in the live view")
    for (database, table, kind), count in sorted(history_counts.items()):
        print(f"    - {database}.{table}: {count} x {kind}")
    if appended:
        print(f"[+] Appended {appended} {REVALIDATION_ROLE} row(s) to {manifest_path}")
    print(f"[+] Results written to {output_dir.resolve()}")
    for row in integrity:
        if row["status"] in ("MISMATCH", "MISSING_FROM_EVIDENCE_DIR"):
            print(f"WARNING: {row['file']}: {row['status']} (manifest={row['manifest_sha256']}, "
                  f"current={row['current_sha256']})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--evidence-dir", type=Path, default=DEFAULT_EVIDENCE_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--identifier", action="append", default=[],
                        help="extra identifier (JID, phone number, key_id) to cross-reference; repeatable")
    parser.add_argument("--append-revalidation", action="store_true",
                        help=f"append {REVALIDATION_ROLE} rows to the manifest for files that are not "
                             "recorded (e.g. -shm) or whose hash differs; existing rows are never modified")
    args = parser.parse_args()
    return run(args.evidence_dir, args.output_dir, args.manifest, args.identifier, args.append_revalidation)


if __name__ == "__main__":
    sys.exit(main())
