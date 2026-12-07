# Forensic Lab Notes & Findings

## 1. Environment & Target Application
- **Device:** Rooted Android 11 Google APIs x86_64 AVD (`DiFo`, API Level 30).
- **Application:** WhatsApp Messenger (`com.whatsapp` v2.26.44.71, `versionCode=264407138`, APK SHA-256 `fdc09052...`).
- **Backup Security Audit (`results/allowbackup_result.csv`):** Declares `com.whatsapp.infra.backup.system.SystemBackupAgent`, `fullBackupOnly=true`, and `fullBackupContent=@0x7f180003` (which excludes `msgstore.db` from unprivileged logical backups), requiring privileged root acquisition.

## 2. Acquisition & Active Reconstruction (Le Viet Cuong)
- **Acquisition (`scripts/cuong_extraction/extract_whatsapp.ps1`):**
  - Captures an atomic archive of `/data/data/com.whatsapp/` (`com.whatsapp_datadump.tar.gz`) and external media (`/sdcard/Android/media/com.whatsapp/`, `com.whatsapp_media.tar.gz`) without force-stopping WhatsApp so companion `-wal`/`-shm` files remain synchronized.
  - Verifies on-device vs. local SHA-256 hashes and logs all extracted database subsets in `results/hash_table.csv`.
- **Active Reconstruction (`scripts/cuong_extraction/whatsapp_reconstruct.py`):**
  - Isolates `.db`, `.db-wal`, and `.db-shm` into a temporary directory before querying so original evidence hashes remain invariant.
  - `wa_contacts.csv`: Reconstructs active contacts from `wa.db` (including two-way partner contact `wa_name=alien` mapped to privacy Linked ID `@lid`).
  - `wa_messages.csv`: Reconstructs two-way text messages, Vietnamese UTF-8/emoji payloads, sent images (`IMG-20261109-WA0001.jpg`, `IMG-20261206-WA0000.jpg`), sticker (`STK-20261205-WA0001.webp`), 4 revoked message tombstones (`message_type=15` with `revoked_key_id` in `message_revoked`), and quoted reply persistence (`msg_id=32` retaining `quoted_text=":)))"` in `message_quoted`).
  - `wa_calls.csv`: Reconstructs real voice calls directly from `msgstore.db -> call_log` (missed, cancelled, and a 6-second connected call transferring `24,634` bytes).
- **Signal Protocol E2EE State (`dumps/for_huy/axolotl.db`):**
  - Contains `2` identity records (`identities`), `1` active Double Ratchet session (`sessions`), and `1,623` remaining one-time prekeys (down from `1,624` after session establishment).
