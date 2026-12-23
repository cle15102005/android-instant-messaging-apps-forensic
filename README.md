# Android WhatsApp Digital Forensics

Forensic acquisition, database reconstruction, cryptographic keystore inspection, deleted record recovery, and artifact timeline analysis for **WhatsApp Messenger (`com.whatsapp` v2.26.44.71)** on a rooted Android 11 virtual device (`DiFo` AVD) following NIST SP 800-86.

## Team Allocation

| Member | Student ID | Scope |
| :--- | :---: | :--- |
| Le Viet Cuong | `20235586` | Rooted AVD setup, manifest backup audit, sandbox acquisition (SHA-256), active chat/contact/call reconstruction |
| Hoang Quoc Huy | `20235594` | Signal E2EE keystore (`axolotl.db`), local backup key (`files/key`), auxiliary SQLite databases |
| Nguyen Ngoc Linh | `20235599` | SQLite header verification, WAL differential recovery, B-Tree page carving for deleted messages and call logs |
| Dinh Ha Hai | `20235589` | Non-database artifacts (`shared_prefs/`, media EXIF, `cache/`, `files/.trash/`) and unified forensic timeline |

## Repository Structure

```text
project/
├── docs/                                # Literature matrix, task plan, environment notes
├── schemas/                             # Standardized CSV output schemas and ground-truth log
├── scripts/
│   ├── cuong_extraction/                # AVD setup, allowBackup audit, extraction, active reconstruction
│   ├── huy_crypto_dbs/                  # E2EE and auxiliary SQLite database analysis
│   ├── linh_recovery/                   # SQLite header check and deleted record recovery
│   └── hai_artifacts/                   # Shared preferences, media EXIF, cache, and timeline scripts
├── dumps/                               # Local raw evidence (gitignored)
└── results/
    ├── allowbackup_result.csv           # Manifest backup audit
    ├── hash_table.csv                   # SHA-256 chain-of-custody log
    ├── reconstruction_logs/             # Reconstructed contacts, messages, calls, and E2EE summaries
    ├── carved_sms_calls/                # Recovered deleted messages and call logs
    └── timeline/                        # Unified cross-artifact timeline
```

## Quick Start

1. **Acquire raw sandbox & external media from the rooted AVD:**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\cuong_extraction\extract_whatsapp.ps1
   ```
2. **Reconstruct active contacts, messages, and call logs:**
   ```powershell
   python scripts/cuong_extraction/whatsapp_reconstruct.py --dump-dir ./dumps/whatsapp --out-dir ./results/reconstruction_logs/whatsapp
   ```
3. **Analyze the Signal keystore, backup key, and auxiliary databases:**
   ```powershell
   python scripts/huy_crypto_dbs/analyze_crypto_aux_dbs.py
   ```
4. **Inspect SQLite headers and run deleted record recovery:**
   ```powershell
   python scripts/linh_recovery/sqlite_header_check.py ./dumps/for_linh/msgstore.db
   python scripts/linh_recovery/recover_deleted_records.py --evidence-dir ./dumps/for_linh --output-dir ./results/carved_sms_calls
   ```

## Forensic Notes

- **Preserve WAL state:** Do not force-stop WhatsApp before running `extract_whatsapp.ps1`; closing connections can trigger an automatic SQLite WAL checkpoint and overwrite deleted frames.
- **Read-only isolation:** Always copy `.db`, `.db-wal`, and `.db-shm` into a temporary directory before querying so source SHA-256 hashes remain unchanged.
- **Windows extraction:** Sanitize `:` to `_` in Firebase filenames when unpacking `com.whatsapp_datadump.tar.gz` on NTFS.
- **Privacy:** Never commit `dumps/` to Git. `whatsapp_reconstruct.py` masks phone-based JIDs by default (`--no-mask` disables masking locally). `analyze_crypto_aux_dbs.py` redacts private keys and AES key material and masks account numbers in every output file.
