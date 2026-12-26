#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Task T4.1 (Updated for Final Dec 7, 2026 Dataset):
Non-DB Artifacts - XML Shared Preferences, Cached Avatars, Magic-Byte Audit & Media EXIF Stripping
Project: Forensic Analysis of WhatsApp Messenger v2.26.44.71 on Android 11 (AVD 'DiFo', API 30)
Assigned Member: Dinh Ha Hai (20235589) - Role 4

Input Archives (read-only via tarfile, preserving original mtime):
  - dumps/for_hai/com.whatsapp_datadump.tar.gz (or fallback candidate paths)
  - dumps/for_hai/com.whatsapp_media.tar.gz    (or fallback candidate paths)

Outputs:
  - results/timeline/wa_shared_prefs_summary.csv
  - results/timeline/media_exif_audit.csv
"""

import csv
import datetime
import hashlib
import io
import os
import re
import struct
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from PIL import Image, ExifTags
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

OUT_DIR = Path("results/timeline")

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

XML_TARGETS = (
    "com.whatsapp_preferences_light.xml",
    "register_phone_prefs.xml",
)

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


def format_utc(epoch_sec: float) -> str:
    return datetime.datetime.fromtimestamp(
        epoch_sec, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def mask_identifier(text: str) -> str:
    """Mask phone numbers / long numeric IDs in terminal output."""
    if not text:
        return text
    s = re.sub(r"(\d{4})\d{3,6}(\d{3})", r"\1xxxx\2", text)
    return s


def detect_container_and_magic(data: bytes) -> tuple:
    """Return (magic_hex_16B, detected_format) from leading bytes."""
    magic_hex = " ".join(f"{b:02X}" for b in data[:16])
    if data.startswith(b"\xff\xd8\xff"):
        return magic_hex, "JPEG"
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return magic_hex, "WebP"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return magic_hex, "PNG"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        brand = data[8:12].decode("ascii", errors="ignore")
        return magic_hex, f"MP4/ISO-BMFF ({brand})"
    if data.startswith(b"OggS"):
        return magic_hex, "Ogg/Opus"
    if len(data) == 0:
        return "(empty)", "Empty (0 bytes)"
    return magic_hex, "Other/Unknown"


def try_convert_timestamp(raw_val: str) -> str:
    if not raw_val or not raw_val.lstrip("-").isdigit():
        return ""
    val = int(raw_val)
    if 1420070400 <= val <= 2051222400:
        return format_utc(float(val))
    if 1420070400000 <= val <= 2051222400000:
        return format_utc(val / 1000.0)
    return ""


def classify_forensic_relevance(key_name: str) -> str:
    k = key_name.lower()
    if any(w in k for w in ("ph", "phone", "cc", "jid", "lid", "jabber", "user")):
        return "Account Identity / Phone Registration"
    if any(w in k for w in ("name", "push", "status", "about", "profile")):
        return "User Profile Metadata"
    if any(w in k for w in ("verif", "reg", "state", "token", "code")):
        return "Registration & Verification State"
    if any(w in k for w in ("time", "date", "ts", "last", "sync", "backup")):
        return "Temporal / Sync Timestamp"
    if any(w in k for w in ("version", "client", "avd", "os")):
        return "Application / Environment Version"
    return "General Configuration"


def parse_xml_member(file_bytes: bytes, member_name: str, mtime: float) -> list:
    rows = []
    file_mtime_utc = format_utc(mtime)
    root = ET.fromstring(file_bytes.decode("utf-8", errors="replace"))
    for elem in root:
        tag_type = elem.tag
        key_name = elem.attrib.get("name", "")
        if tag_type == "string":
            val = elem.text or ""
        elif tag_type == "set":
            val = ";".join((sub.text or "") for sub in elem)
        else:
            val = elem.attrib.get("value", elem.text or "")
        rows.append({
            "source_file": os.path.basename(member_name),
            "archive_path": member_name,
            "file_mtime_utc": file_mtime_utc,
            "file_mtime_epoch_ms": int(mtime * 1000),
            "xml_type": tag_type,
            "pref_key": key_name,
            "pref_value": val,
            "interpreted_timestamp_utc": try_convert_timestamp(str(val)),
            "forensic_category": classify_forensic_relevance(key_name),
        })
    return rows


def inspect_jpeg_segments(data: bytes) -> dict:
    info = {
        "has_jfif_app0": False,
        "has_exif_app1": False,
        "has_xmp_or_icc": False,
        "width": "",
        "height": "",
        "markers_found": [],
    }
    if not data.startswith(b"\xff\xd8\xff"):
        return info

    idx = 2
    n = len(data)
    while idx < n - 1:
        if data[idx] != 0xFF:
            idx += 1
            continue
        while idx < n and data[idx] == 0xFF:
            idx += 1
        if idx >= n:
            break
        marker = data[idx]
        idx += 1
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xDA:
            info["markers_found"].append("SOS")
            break
        if idx + 2 > n:
            break
        seg_len = struct.unpack(">H", data[idx:idx + 2])[0]
        seg_payload = data[idx + 2:idx + seg_len]
        if marker == 0xE0:
            info["markers_found"].append("APP0(JFIF)")
            if seg_payload.startswith(b"JFIF"):
                info["has_jfif_app0"] = True
        elif marker == 0xE1:
            info["markers_found"].append("APP1")
            if seg_payload.startswith(b"Exif"):
                info["has_exif_app1"] = True
            elif b"http://ns.adobe.com/xap" in seg_payload:
                info["has_xmp_or_icc"] = True
        elif marker == 0xE2:
            info["markers_found"].append("APP2(ICC)")
            info["has_xmp_or_icc"] = True
        elif marker in (0xC0, 0xC1, 0xC2) and len(seg_payload) >= 5:
            info["markers_found"].append(f"SOF(0xFF{marker:02X})")
            h, w = struct.unpack(">HH", seg_payload[1:5])
            info["height"] = h
            info["width"] = w
        elif marker == 0xDB:
            info["markers_found"].append("DQT")
        elif marker == 0xC4:
            info["markers_found"].append("DHT")
        idx += seg_len
    return info


def inspect_webp_chunks(data: bytes) -> dict:
    """Inspect RIFF/WEBP chunk headers for EXIF, XMP, ICCP."""
    info = {
        "chunks": [],
        "has_exif_chunk": False,
        "has_xmp_chunk": False,
    }
    if not (len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP"):
        return info
    idx = 12
    n = len(data)
    while idx + 8 <= n:
        fourcc = data[idx:idx + 4].decode("ascii", errors="replace")
        size = struct.unpack("<I", data[idx + 4:idx + 8])[0]
        info["chunks"].append(fourcc)
        if fourcc == "EXIF":
            info["has_exif_chunk"] = True
        elif fourcc == "XMP ":
            info["has_xmp_chunk"] = True
        idx += 8 + size + (size % 2)
    return info


def extract_pil_meta(data: bytes) -> dict:
    result = {
        "pil_format": "",
        "pil_width": "",
        "pil_height": "",
        "make": "",
        "model": "",
        "datetime_original": "",
        "gps_info": "",
        "exif_tag_count": 0,
        "raw_exif_summary": "None (EXIF Stripped)",
    }
    if not PIL_AVAILABLE or len(data) == 0:
        return result
    try:
        with Image.open(io.BytesIO(data)) as img:
            result["pil_format"] = img.format or ""
            result["pil_width"], result["pil_height"] = img.size
            exif_data = img.getexif()
            if not exif_data:
                return result
            decoded = {
                ExifTags.TAGS.get(tid, str(tid)): str(val)
                for tid, val in exif_data.items()
            }
            result["exif_tag_count"] = len(decoded)
            result["make"] = decoded.get("Make", "")
            result["model"] = decoded.get("Model", "")
            result["datetime_original"] = decoded.get("DateTimeOriginal", "")
            result["gps_info"] = decoded.get("GPSInfo", "")
            if decoded:
                result["raw_exif_summary"] = "; ".join(
                    f"{k}={v}" for k, v in sorted(decoded.items())
                )
    except Exception as exc:
        result["raw_exif_summary"] = f"ParseNote: {exc}"
    return result


def build_media_row(archive_label: str, member: tarfile.TarInfo, raw_bytes: bytes, category: str) -> dict:
    norm_name = member.name.lstrip("./")
    base_name = os.path.basename(norm_name)
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest().upper()
    magic_hex, container_fmt = detect_container_and_magic(raw_bytes)
    jpeg_meta = inspect_jpeg_segments(raw_bytes)
    webp_meta = inspect_webp_chunks(raw_bytes)
    pil_meta = extract_pil_meta(raw_bytes)

    width = jpeg_meta["width"] or pil_meta["pil_width"]
    height = jpeg_meta["height"] or pil_meta["pil_height"]
    resolution = f"{width}x{height}" if width and height else "Unknown"

    has_sensitive_exif = bool(
        pil_meta["make"]
        or pil_meta["model"]
        or pil_meta["datetime_original"]
        or pil_meta["gps_info"]
    )
    if len(raw_bytes) == 0:
        verdict = "N/A (Empty marker file)"
    elif has_sensitive_exif:
        verdict = "CONTAINS_SENSITIVE_EXIF"
    elif webp_meta["has_exif_chunk"]:
        verdict = "WEBP_EXIF_CHUNK_PRESENT (No GPS/Camera tags)"
    else:
        verdict = "STRIPPED (No GPS/Camera Make/Model/DateTimeOriginal)"

    markers_or_chunks = (
        "|".join(jpeg_meta["markers_found"])
        if jpeg_meta["markers_found"]
        else "|".join(webp_meta["chunks"])
    )

    return {
        "source_archive": archive_label,
        "artifact_category": category,
        "file_name": base_name,
        "archive_path": norm_name,
        "size_bytes": len(raw_bytes),
        "sha256": sha256_hex,
        "mtime_utc": format_utc(member.mtime),
        "mtime_epoch_ms": int(member.mtime * 1000),
        "magic_hex_16b": magic_hex,
        "detected_format": container_fmt,
        "pil_format": pil_meta["pil_format"],
        "resolution": resolution,
        "has_jfif_app0": jpeg_meta["has_jfif_app0"],
        "has_exif_app1": jpeg_meta["has_exif_app1"] or webp_meta["has_exif_chunk"],
        "has_xmp_or_icc": jpeg_meta["has_xmp_or_icc"] or webp_meta["has_xmp_chunk"],
        "markers_or_chunks": markers_or_chunks,
        "exif_tag_count": pil_meta["exif_tag_count"],
        "camera_make": pil_meta["make"],
        "camera_model": pil_meta["model"],
        "datetime_original": pil_meta["datetime_original"],
        "gps_coordinates": pil_meta["gps_info"],
        "exif_stripping_verdict": verdict,
        "raw_exif_details": pil_meta["raw_exif_summary"],
    }


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    datadump_tar = find_existing(DATADUMP_CANDIDATES)
    media_tar = find_existing(MEDIA_CANDIDATES)

    print("=== ROLE 4 T4.1: INPUT ARCHIVE INTEGRITY CHECK ===")
    if not datadump_tar.exists():
        raise FileNotFoundError(f"Sandbox archive not found: {datadump_tar}")
    print(f"[+] Sandbox archive: {datadump_tar} ({datadump_tar.stat().st_size:,} B)")
    print(f"    SHA-256: {sha256_file(datadump_tar)}")

    if media_tar.exists():
        print(f"[+] Media archive  : {media_tar} ({media_tar.stat().st_size:,} B)")
        print(f"    SHA-256: {sha256_file(media_tar)}")
    else:
        print(f"[!] Media archive not found at {media_tar} (will inspect sandbox archive only)")

    xml_rows = []
    media_rows = []

    # 1. Inspect internal sandbox archive
    with tarfile.open(datadump_tar, "r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            norm_name = member.name.lstrip("./")
            base_name = os.path.basename(norm_name)

            if "shared_prefs/" in norm_name and norm_name.endswith(".xml"):
                f_obj = tar.extractfile(member)
                if f_obj:
                    xml_rows.extend(parse_xml_member(f_obj.read(), norm_name, member.mtime))

            is_avatar = (
                "avatars" in norm_name.lower()
                or "profile pictures" in norm_name.lower()
                or base_name.endswith(".j")
            )
            is_media_file = (
                "whatsapp images" in norm_name.lower()
                or base_name in KEY_MEDIA_TARGETS
            )
            if is_avatar or is_media_file:
                f_obj = tar.extractfile(member)
                if not f_obj:
                    continue
                raw = f_obj.read()
                cat = "Cached Avatar" if is_avatar else ("Sandbox Marker" if len(raw) == 0 else "Sandbox Media")
                media_rows.append(build_media_row(datadump_tar.name, member, raw, cat))

    # 2. Inspect external media archive (com.whatsapp_media.tar.gz)
    if media_tar.exists():
        with tarfile.open(media_tar, "r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                norm_name = member.name.lstrip("./")
                base_name = os.path.basename(norm_name)
                if base_name == ".nomedia":
                    continue
                ext = os.path.splitext(base_name)[1].lower()
                if base_name in KEY_MEDIA_TARGETS or ext in (".jpg", ".jpeg", ".png", ".webp", ".mp4", ".opus"):
                    f_obj = tar.extractfile(member)
                    if not f_obj:
                        continue
                    raw = f_obj.read()
                    cat = "Target Exchanged Media" if base_name in KEY_MEDIA_TARGETS else "External Media File"
                    media_rows.append(build_media_row(media_tar.name, member, raw, cat))

    # Save XML CSV
    xml_rows.sort(
        key=lambda r: (
            0 if r["source_file"] in XML_TARGETS else 1,
            r["source_file"],
            r["pref_key"],
        )
    )
    xml_csv = OUT_DIR / "wa_shared_prefs_summary.csv"
    with open(xml_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "source_file", "archive_path", "file_mtime_utc", "file_mtime_epoch_ms",
                "xml_type", "pref_key", "pref_value", "interpreted_timestamp_utc",
                "forensic_category",
            ],
        )
        writer.writeheader()
        writer.writerows(xml_rows)

    # Save Media/EXIF CSV
    media_csv = OUT_DIR / "media_exif_audit.csv"
    with open(media_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "source_archive", "artifact_category", "file_name", "archive_path",
                "size_bytes", "sha256", "mtime_utc", "mtime_epoch_ms",
                "magic_hex_16b", "detected_format", "pil_format", "resolution",
                "has_jfif_app0", "has_exif_app1", "has_xmp_or_icc",
                "markers_or_chunks", "exif_tag_count", "camera_make",
                "camera_model", "datetime_original", "gps_coordinates",
                "exif_stripping_verdict", "raw_exif_details",
            ],
        )
        writer.writeheader()
        writer.writerows(media_rows)

    print(f"\n[+] Exported {len(xml_rows)} XML preference entries to: {xml_csv}")
    print(f"[+] Exported {len(media_rows)} Media/EXIF audit entries to: {media_csv}")

    print("\n=== MEDIA & AVATAR MAGIC-BYTE / EXIF SUMMARY ===")
    for r in media_rows:
        print(
            f"  [{r['source_archive']}] {mask_identifier(r['file_name'])} | "
            f"{r['size_bytes']:,} B | fmt={r['detected_format']} (PIL={r['pil_format']}) | "
            f"res={r['resolution']} | mtime={r['mtime_utc']} | "
            f"tags={r['exif_tag_count']} | {r['exif_stripping_verdict']}"
        )
        print(f"      magic16: {r['magic_hex_16b']} | sha256={r['sha256'][:16]}...")


if __name__ == "__main__":
    main()