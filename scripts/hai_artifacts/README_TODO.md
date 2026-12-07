# Non-Database Artifacts & Unified Timeline (Dinh Ha Hai)

## Inputs (`dumps/for_hai/`)
- `com.whatsapp_datadump.tar.gz`: Full `/data/data/com.whatsapp/` sandbox archive (`shared_prefs/`, `cache/`, `files/.trash/`, SQLite databases).
- `com.whatsapp_media.tar.gz`: External media archive (`/sdcard/Android/media/com.whatsapp/`, containing sent/received images, stickers, and video).

## Tasks
1. Parse `shared_prefs/` XML files for account registration metadata and cryptographic flags.
2. Inspect media files for EXIF metadata stripping and check `cache/` thumbnails.
3. Analyze `files/.trash/` deletion staging artifacts and `message_ftsv2_content`, then build `results/timeline/unified_forensic_timeline.csv`.

> Note: Sanitize `:` to `_` in Firebase filenames when extracting `.tar.gz` archives on Windows NTFS.
