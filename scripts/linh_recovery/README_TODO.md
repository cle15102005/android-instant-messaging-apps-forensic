# Deleted & Revoked Record Recovery (Nguyen Ngoc Linh)

## Inputs (`dumps/for_linh/`)
- `msgstore.db` (+ `-wal`, `-shm`): Live WhatsApp database containing messages, revoked tombstones (`message_type = 15`), quoted replies, and `call_log`.
- `wa.db` (+ `-wal`, `-shm`): WhatsApp contacts database.

## Usage
```powershell
python scripts/linh_recovery/sqlite_header_check.py ./dumps/for_linh/msgstore.db
python scripts/linh_recovery/recover_deleted_records.py --evidence-dir ./dumps/for_linh --output-dir ./results/carved_sms_calls
```

## Output (`results/carved_sms_calls/recovered_records.json`)
- Verifies SQLite 100-byte header (`WAL` mode, `4,096 B` pages) and `msgstore.db-wal` layout (`126` frames: `75` active-salt + `51` stale-salt).
- Recovers UI-deleted `message._id = 31` (`"Tesst 6"`) and `call_log._id = 1` via read-only immutable main DB vs. WAL-merged comparison and raw B-Tree leaf (`0x0D`) WAL frame decoding.
- Audits B-Tree freeblocks to confirm `PRAGMA secure_delete = ON` zero-wiping in newly written WAL frames (`Frame #50`, `Frame #71`).
- Recovers revoked message `msg_id = 29` payload (`":)))"`) via `message_revoked` × `message_quoted` join while preserving pre/post SHA-256 invariance.
