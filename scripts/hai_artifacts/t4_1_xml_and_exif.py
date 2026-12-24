#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Task T4.1: Non-DB Artifacts - XML Shared Preferences, Cached Avatars & Media EXIF Audit
Project: Forensic Analysis of WhatsApp Messenger v2.26.44.71 on Android 11 (AVD 'DiFo', API 30)
Assigned Member: Dinh Ha Hai (20235589) - Role 4: Non-DB Artifacts, Cache & Timeline Correlation

Input Evidence:
  - dumps/for_hai/com.whatsapp_datadump.tar.gz

Expected Output Deliverables:
  - results/timeline/wa_shared_prefs_summary.csv
  - results/timeline/media_exif_audit.csv
"""

import csv
import datetime
import hashlib
import io
import os
import struct
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from PIL import Image, ExifTags
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

TAR_PATH = Path("dumps/for_hai/com.whatsapp_datadump.tar.gz")
OUT_DIR = Path("results/timeline")
XML_TARGETS = (
    "com.whatsapp_preferences_light.xml",
    "register_phone_prefs.xml",
)
TARGET_SENT_IMAGE = "IMG-20261109-WA0001.jpg"


def format_utc(epoch_sec: float) -> str:
    """Convert a Unix epoch timestamp (in seconds) to an ISO-8601 UTC string."""
    return datetime.datetime.fromtimestamp(
        epoch_sec, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"


def try_convert_timestamp(key_name: str, raw_val: str) -> str:
    """Detect and convert integer epoch values (seconds or milliseconds) to UTC."""
    if not raw_val or not raw_val.lstrip("-").isdigit():
        return ""
    val = int(raw_val)
    # Valid range between 2015-01-01 and 2035-01-01
    if 1420070400 <= val <= 2051222400:
        return format_utc(float(val))
    if 1420070400000 <= val <= 2051222400000:
        return format_utc(val / 1000.0)
    return ""


def classify_forensic_relevance(key_name: str) -> str:
    """Classify the forensic significance of an Android SharedPreference XML key."""
    k = key_name.lower()
    if any(w in k for w in ("ph", "phone", "cc", "jid", "jabber", "user")):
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
    """Parse an Android Shared Preferences XML file and extract key-value metadata."""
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

        decoded_ts = try_convert_timestamp(key_name, str(val))
        rows.append({
            "source_file": os.path.basename(member_name),
            "archive_path": member_name,
            "file_mtime_utc": file_mtime_utc,
            "file_mtime_epoch_ms": int(mtime * 1000),
            "xml_type": tag_type,
            "pref_key": key_name,
            "pref_value": val,
            "interpreted_timestamp_utc": decoded_ts,
            "forensic_category": classify_forensic_relevance(key_name),
        })
    return rows


def inspect_jpeg_segments(data: bytes) -> dict:
    """Inspect binary JPEG markers (APP0/JFIF, APP1/EXIF, SOF, DQT, DHT) directly."""
    info = {
        "is_jpeg": data.startswith(b"\xff\xd8\xff"),
        "has_jfif_app0": False,
        "has_exif_app1": False,
        "has_xmp_or_icc": False,
        "width": "",
        "height": "",
        "markers_found": [],
    }
    if not info["is_jpeg"]:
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

        # Standalone markers without length fields (SOI, EOI, RST0-RST7)
        if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xDA:  # Start of Scan (SOS) -> end of header segments
            info["markers_found"].append("SOS(0xFFDA)")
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


def extract_pil_exif(data: bytes) -> dict:
    """Extract standard EXIF tags via Pillow if available."""
    result = {
        "make": "",
        "model": "",
        "datetime_original": "",
        "gps_info": "",
        "software": "",
        "orientation": "",
        "exif_tag_count": 0,
        "raw_exif_summary": "None (EXIF Stripped)",
    }
    if not PIL_AVAILABLE:
        return result

    try:
        with Image.open(io.BytesIO(data)) as img:
            exif_data = img.getexif()
            if not exif_data:
                return result
            decoded = {}
            for tag_id, value in exif_data.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                decoded[tag_name] = str(value)

            result["exif_tag_count"] = len(decoded)
            result["make"] = decoded.get("Make", "")
            result["model"] = decoded.get("Model", "")
            result["datetime_original"] = decoded.get("DateTimeOriginal", "")
            result["gps_info"] = decoded.get("GPSInfo", "")
            result["software"] = decoded.get("Software", "")
            result["orientation"] = decoded.get("Orientation", "")
            if decoded:
                result["raw_exif_summary"] = "; ".join(
                    f"{k}={v}" for k, v in sorted(decoded.items())
                )
    except Exception as exc:
        result["raw_exif_summary"] = f"ParseNote: {exc}"
    return result


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if not TAR_PATH.exists():
        raise FileNotFoundError(
            f"Input archive not found at {TAR_PATH}. Please run this script from the repository root."
        )

    xml_rows = []
    media_rows = []

    with tarfile.open(TAR_PATH, "r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue

            norm_name = member.name.lstrip("./")
            base_name = os.path.basename(norm_name)

            # 1. Process XML files under shared_prefs/
            if "shared_prefs/" in norm_name and norm_name.endswith(".xml"):
                f_obj = tar.extractfile(member)
                if f_obj:
                    content = f_obj.read()
                    parsed = parse_xml_member(content, norm_name, member.mtime)
                    xml_rows.extend(parsed)

            # 2. Process Cached Avatars and target sent image IMG-20261109-WA0001.jpg
            is_avatar = (
                "avatars" in norm_name.lower()
                or "profile pictures" in norm_name.lower()
                or base_name.endswith(".j")
            )
            is_target_img = (base_name == TARGET_SENT_IMAGE)
            is_whatsapp_img = (
                "whatsapp images" in norm_name.lower()
                or ("media" in norm_name.lower() and base_name.lower().endswith((".jpg", ".jpeg", ".png")))
            )

            if is_avatar or is_target_img or is_whatsapp_img:
                f_obj = tar.extractfile(member)
                if not f_obj:
                    continue
                raw_bytes = f_obj.read()
                sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
                jpeg_meta = inspect_jpeg_segments(raw_bytes)
                exif_meta = extract_pil_exif(raw_bytes)

                if is_target_img:
                    category = "Sent WhatsApp Image (Target EXIF Audit)"
                elif is_avatar:
                    category = "Cached Avatar"
                else:
                    category = "WhatsApp Media Image"

                stripped_verdict = (
                    "STRIPPED (No GPS/Camera Make/Model/DateTimeOriginal)"
                    if not (
                        exif_meta["make"]
                        or exif_meta["model"]
                        or exif_meta["datetime_original"]
                        or exif_meta["gps_info"]
                    )
                    else "CONTAINS_EXIF_METADATA"
                )

                media_rows.append({
                    "artifact_category": category,
                    "file_name": base_name,
                    "archive_path": norm_name,
                    "size_bytes": len(raw_bytes),
                    "sha256": sha256_hex,
                    "mtime_utc": format_utc(member.mtime),
                    "mtime_epoch_ms": int(member.mtime * 1000),
                    "is_jpeg": jpeg_meta["is_jpeg"],
                    "resolution": (
                        f"{jpeg_meta['width']}x{jpeg_meta['height']}"
                        if jpeg_meta["width"]
                        else "Unknown"
                    ),
                    "has_jfif_app0": jpeg_meta["has_jfif_app0"],
                    "has_exif_app1": jpeg_meta["has_exif_app1"],
                    "jpeg_markers": "|".join(jpeg_meta["markers_found"]),
                    "exif_tag_count": exif_meta["exif_tag_count"],
                    "camera_make": exif_meta["make"],
                    "camera_model": exif_meta["model"],
                    "datetime_original": exif_meta["datetime_original"],
                    "gps_coordinates": exif_meta["gps_info"],
                    "exif_stripping_verdict": stripped_verdict,
                    "raw_exif_details": exif_meta["raw_exif_summary"],
                })

    # Prioritize the two primary XML target files at the top of the summary
    xml_rows.sort(
        key=lambda r: (
            0 if r["source_file"] in XML_TARGETS else 1,
            r["source_file"],
            r["pref_key"],
        )
    )

    xml_csv_path = OUT_DIR / "wa_shared_prefs_summary.csv"
    with open(xml_csv_path, "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "source_file",
            "archive_path",
            "file_mtime_utc",
            "file_mtime_epoch_ms",
            "xml_type",
            "pref_key",
            "pref_value",
            "interpreted_timestamp_utc",
            "forensic_category",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(xml_rows)

    media_csv_path = OUT_DIR / "media_exif_audit.csv"
    with open(media_csv_path, "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "artifact_category",
            "file_name",
            "archive_path",
            "size_bytes",
            "sha256",
            "mtime_utc",
            "mtime_epoch_ms",
            "is_jpeg",
            "resolution",
            "has_jfif_app0",
            "has_exif_app1",
            "jpeg_markers",
            "exif_tag_count",
            "camera_make",
            "camera_model",
            "datetime_original",
            "gps_coordinates",
            "exif_stripping_verdict",
            "raw_exif_details",
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(media_rows)

    print(f"[+] Exported {len(xml_rows)} XML preference entries to: {xml_csv_path}")
    print(f"[+] Exported {len(media_rows)} Media/EXIF audit entries to: {media_csv_path}")


if __name__ == "__main__":
    main()