# E2EE Cryptographic & Auxiliary SQLite Analysis (Hoang Quoc Huy)

## Inputs (`dumps/for_huy/`)
- `axolotl.db` (+ `-wal`, `-shm`): Signal Protocol identity keys (`identities`), one-time prekeys (`prekeys`), `signed_prekeys`, and active Double Ratchet `sessions`.
- `key`: 158-byte binary backup key (`/data/data/com.whatsapp/files/key`).
- Auxiliary databases: `chatsettings.db`, `companion_devices.db`, `status.db`, `stickers.db`, `media.db`, `sync.db` (+ companion WAL files).

## Tasks
1. Query `axolotl.db` via a temporary WAL-merged copy (preserving source SHA-256) to summarize identity keys, consumed prekeys, and active E2EE sessions.
2. Parse the 158-byte `files/key` binary layout (header, server salt, and 32-byte AES-256 key at offset `126..158`).
3. Inventory active tables and rows across the auxiliary SQLite databases and save CSV summaries to `results/reconstruction_logs/huy_crypto_dbs/`.
