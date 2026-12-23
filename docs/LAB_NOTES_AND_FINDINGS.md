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

## 3. Deleted & Revoked Record Recovery (Nguyen Ngoc Linh)
- **SQLite Header & WAL Frame Audit (`scripts/linh_recovery/sqlite_header_check.py`, `recover_deleted_records.py`):**
  - `msgstore.db` (`2,871,296 B`, `701` pages of `4,096 B`, SHA-256 `acf9d9e5...`): plaintext SQLite 3, `write_version = 2`, `read_version = 2` (WAL mode), `auto_vacuum_offset52 = 591` (incremental vacuum).
  - `msgstore.db-wal` (`519,152 B`, SHA-256 `ecb887f2...`): `126` total frames (`checkpoint_seq = 15`), comprising `75` active-salt frames (`0x9e56c7a3`) and `51` stale-salt historical frames (`0x9e56c7a2`) retained from checkpoint cycle 14.
- **Pre-Checkpoint WAL Differential & Raw WAL Frame Recovery (`results/carved_sms_calls/recovered_records.json`):**
  - Recovered UI-deleted message `message._id = 31` (`"Tesst 6"`, `OUTGOING`, `2026-12-06T10:29:44Z`, `key_id = AC9757ADD34471BD34209D7677FD16B1`) intact on `msgstore.db` Page 98 (offset `1192`, `81 B`, file offset `398,504`) and also directly decodable via B-Tree leaf (`0x0D`) parsing in active WAL Frames `#8`, `#16` and stale historical WAL Frame `#95`.
  - Recovered UI-deleted voice call `call_log._id = 1` (`call:00A82FCBF241C653FC3EE71A8E8ADABE`, `OUTGOING VOICE`, `2026-12-05T07:36:05Z`, `duration = 0 s`, `call_result = 2` Unanswered) intact on `msgstore.db` Page 35 (offset `3989`, `107 B`, file offset `143,253`).
- **Empirical `PRAGMA secure_delete = ON` Verification:**
  - Post-deletion WAL frames (`Frame #50` on Page 98: `freeblock_head = 1192, size = 81 B`; `Frame #71` on Page 35: `freeblock_head = 3989, size = 107 B`) and all 4 older freeblocks on `msgstore.db` Page 98 (`1359/11 B`, `1445/17 B`, `1611/13 B`, `3054/42 B`) are 100% zero-overwritten after the 4-byte freeblock header, proving WhatsApp v2.26.44.71 enforces `PRAGMA secure_delete = ON`. Nevertheless, uncheckpointed main DB pages and earlier WAL frames preserve intact unzeroed cells.
- **Revoked Message (`Delete for Everyone`) Residual Recovery:**
  - Cross-joining `message_revoked.revoked_key_id` against `message_quoted.key_id` recovers the original payload `":)))"` (`2026-12-06T10:26:58Z`) of remotely revoked message `msg_id = 29` (`revoked_key_id = ACDE381E946EEAD086A6981CCC698011`, revoked `2026-12-06T10:51:45Z`) from quoting reply `msg_id = 32` (`"Ok"`).
- **Evidence Integrity:** All 6 files in `dumps/for_linh/` verified `MATCH` against `results/hash_table.csv` before and after recovery (`source_evidence_unchanged = true`).

## 4. E2EE Keystore, Backup Key & Auxiliary Databases (Hoang Quoc Huy)
- **Integrity & Method (`scripts/huy_crypto_dbs/analyze_crypto_aux_dbs.py`):** All 22 files in `dumps/for_huy/` verified `MATCH` against `results/hash_table.csv` and were unchanged after the run. Each database is read from a temporary copy, once without and once with its WAL. Outputs are in `results/reconstruction_logs/huy_crypto_dbs/`.
- **Local Identity (`identities`, `signed_prekeys`):** The local key pair (`recipient_id = -1`, `registration_id = 2124721336`) and the signed prekey (`id = 6501530`) were both created at `2026-12-05T07:32:18Z`. One prekey upload is recorded at `07:34:42Z`.
- **E2EE Session with the Partner (`sessions`):**
  - The partner identity key was stored at `07:35:11Z`, and the single session (version 3) carries the timestamp `07:35:14Z`. The remote identity key inside the session record matches the `identities` row.
  - WAL frames retain 7 earlier versions of this session record.
- **One-Time Prekeys (`prekeys`):** 1,623 rows remain while `sqlite_sequence` records 1,624 insertions. The only missing row is `_id = 1`, consistent with one prekey consumed when the session was established. The 33 gaps in `prekey_id` are regular batch boundaries, not consumed keys.
- **Transient Stanza Queues (WAL only):** `e2ee_stanza_queue` is empty in the live view, but WAL frames retain three processed stanzas from the partner with server times `2026-12-06T10:51:45Z`, `10:51:48Z`, and `10:51:52Z`. The first equals the revocation time of `msg_id = 29` reported in Section 3.
- **Clock Offset (relevant to the unified timeline):** The same three stanzas have `create_time_ms` values of `10:33:29Z` to `10:33:30Z`, about 18 minutes behind their server times. This suggests the emulator clock was running late at that point, so sent and received timestamps should not be ordered without checking this offset.
- **Backup Key (`files/key`):** 158 bytes: a 27-byte Java serialization header and a 131-byte payload in the crypt12/crypt14 key layout, with the 32-byte AES-256 key at offset `126..158`. All 12 structural checks passed. No encrypted backup is available in the evidence, so decryption was not tested.
- **Auxiliary Databases:**
  - `chatsettings.db`, `companion_devices.db`, `media.db`, and `sync.db` have an empty 4,096-byte main file. All of their tables and rows exist only in the WAL.
  - `chatsettings.db`: the WAL retains 24 earlier chat-entry times for the partner chat (`2026-12-05T07:35:23Z` to `2026-12-06T10:53:31Z`) and 10 for the account's own chat. The live view shows only the latest value of each.
  - `media.db`: `media_job` is empty in the live view, but the WAL retains four deleted jobs. Three match the sent media in `msg_id = 5`, `14`, and `21` to within about one second.
  - `companion_devices.db` has no linked-device row, and `sync.db` has no pending mutation.
  - `status.db` has no remaining status, although `sqlite_sequence` shows that three existed. `stickers.db` holds 117 downloadable packs and 72 stickers.
