# Deleted & Revoked WhatsApp Record Recovery (Nguyen Ngoc Linh)

## Evidence

The current local evidence directory is `for_linh/` at the repository root.
The recovery reads `msgstore.db` and its `-wal`/`-shm` sidecars. Other files in
that directory are hashed for the before/after integrity check, but are not
queried by this recovery script.

## Run

From the repository root in PowerShell:

```powershell
python .\scripts\linh_recovery\sqlite_header_check.py .\for_linh\msgstore.db
python .\scripts\linh_recovery\recover_deleted_records.py
```

The second command defaults to `.\for_linh` and writes
`.\results\carved_sms_calls\recovered_records.json`. Override either path with
`--evidence-dir` or `--output-dir` when needed. Phone-number JIDs are masked by
default; `--no-mask` disables that protection.

## Current recovery findings

The latest run against the current evidence recovered:

- `message._id=31` from the immutable main database/WAL comparison and prior WAL
  frames; absent from the WAL-merged snapshot.
- `call_log._id=1` from the immutable main database; absent from the
  WAL-merged snapshot.
- Revoked message `_id=29` through a `message_revoked` / `message_quoted`
  residual join.

WAL and B-tree observations, exact evidence hashes, record fields, and source
integrity status are recorded in `results/carved_sms_calls/recovered_records.json`.
The reported frame counts and freeblock observations are calculated from each
run; they are not hard-coded assumptions about a particular WhatsApp version.
