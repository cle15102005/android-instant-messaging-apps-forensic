# Deleted Record Recovery (Nguyen Ngoc Linh)

## Inputs (`dumps/for_linh/`)
- `msgstore.db` (+ `-wal`, `-shm`): Live WhatsApp database containing messages, revoked tombstones (`message_type = 15`), and `call_log`.
- `wa.db` (+ `-wal`, `-shm`): WhatsApp contacts database.

## Tasks
1. Verify SQLite headers (`sqlite_header_check.py`) and WAL frame layout.
2. Recover deleted messages and call logs using read-only snapshot comparison (`?mode=ro&immutable=1` vs. WAL-merged temp copy) and B-Tree leaf page (`0x0D`) byte carving.
3. Export results to `results/carved_sms_calls/` without modifying source file hashes.
