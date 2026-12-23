# Role 2 (Hoang Quoc Huy - 20235594) - Auto-generated analysis summary

- Generated (UTC): `2026-12-22T17:29:30.524834+00:00`
- Evidence directory: `dumps/for_huy`
- Python 3.12.5 / SQLite 3.45.3
- Evidence unchanged after analysis: **True**

## 1. Chain of custody (`evidence_integrity.csv`)

| file | size_bytes | status | current_sha256 |
|---|---|---|---|
| axolotl.db | 380928 | MATCH | d09e3c0c3267740cabd9b5e387b132137083cd0190f2aafac2e13e2677a9756a |
| axolotl.db-shm | 32768 | MATCH | 89542050deb6877e1d34f26bad7f4faa919b99a2434ccb548a39ace5fc42daed |
| axolotl.db-wal | 461472 | MATCH | 36d1b9b804f10d3ed2bf67795224ed126604c5e06e55d88d6e38c3b0ca7712d2 |
| chatsettings.db | 4096 | MATCH | 9010186c5c083155a45673017d1e31c2a178e63cc15a57bbffde4d1956a23dad |
| chatsettings.db-shm | 32768 | MATCH | 51a49b90ec7de256a8e86c0a6f76d4bfbc25206868d7239659b632e3eb07a61f |
| chatsettings.db-wal | 276072 | MATCH | c5c78e1a69471b4f1a761f2f2492bd6e6c6d35b2b2ed12f6e69f895bcd6c3f85 |
| companion_devices.db | 4096 | MATCH | 9010186c5c083155a45673017d1e31c2a178e63cc15a57bbffde4d1956a23dad |
| companion_devices.db-shm | 32768 | MATCH | 446941e1caae97f79f2e4c199d231df540bed22d2c4f10dc122c4d49ec4af575 |
| companion_devices.db-wal | 37112 | MATCH | 2d02beb0308bcfd5d86cfdd3cd9a4910eda31e0c9a7130b90daa60b0ccdb48cf |
| key | 158 | MATCH | a365439a70766507fbf896998ed9e6eb26c96ad50aae7d81f5503d9531d98457 |
| media.db | 4096 | MATCH | 9010186c5c083155a45673017d1e31c2a178e63cc15a57bbffde4d1956a23dad |
| media.db-shm | 32768 | MATCH | 923f8c9d2f8fd9714e92c6f6b41c8baadeacca8d95b790958dff13cdb24bc3ac |
| media.db-wal | 127752 | MATCH | 2fb8a4ff7db215a9eec25c3c4a12a71500eb076c0b90fb87e5aa179d150213f3 |
| status.db | 425984 | MATCH | 9cefa7a0fc8881a174889493874d95880e3693282f821cf7e39086ef8eef0b39 |
| status.db-shm | 32768 | MATCH | 9680f63be461c2a140f46ef7457d7bdacf1d519548b42c1f2ae6390118a1c6af |
| status.db-wal | 12392 | MATCH | 9e6e4a2710063171d2b6e1464d0568762f0a01abb610f2423eced2179f79d6da |
| stickers.db | 335872 | MATCH | 32558b0bd5d680109830cc5980405f55330643947528e7355c8dfefad425825f |
| stickers.db-shm | 32768 | MATCH | fd4c9fda9cd3f9ae7c962b0ddf37232294d55580e1aa165aa06129b8549389eb |
| stickers.db-wal | 0 | MATCH | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 |
| sync.db | 4096 | MATCH | 9010186c5c083155a45673017d1e31c2a178e63cc15a57bbffde4d1956a23dad |
| sync.db-shm | 32768 | MATCH | 783a3e54a8032c5d046feac225f58e3edf33d085540ef6f744cafb52b028a3b7 |
| sync.db-wal | 152472 | MATCH | 94367ef28e68dbbb27c286a83fd5319355206cb426cb4f3f7c1e4333cd35aa71 |

## 2. SQLite containers (`sqlite_container_summary.csv`)

| database | db_bytes | file_pages | wal_frames_total | wal_frames_committed | wal_frames_stale_or_invalid | shm_nBackfill | tables_main_file_only | tables_wal_merged | rows_main_file_only | rows_wal_merged | finding |
|---|---|---|---|---|---|---|---|---|---|---|---|
| axolotl.db | 380928 | 93 | 112 | 96 | 16 | 0 | 17 | 17 | 1639 | 1638 | WAL merge removes 1 row(s) still present in the main file (deletion pending checkpoint) |
| status.db | 425984 | 104 | 3 | 3 | 0 | 0 | 32 | 32 | 11 | 11 | row counts identical in main file and WAL-merged view |
| stickers.db | 335872 | 82 | 0 | 0 | 0 | 0 | 14 | 14 | 196 | 196 | row counts identical in main file and WAL-merged view |
| chatsettings.db | 4096 | 1 | 67 | 67 | 0 | 0 | 0 | 4 | 0 | 9 | main file holds only page 1 with an empty schema; every table and row exists only in WAL frames that were never checkpointed |
| companion_devices.db | 4096 | 1 | 9 | 9 | 0 | 0 | 0 | 3 | 0 | 1 | main file holds only page 1 with an empty schema; every table and row exists only in WAL frames that were never checkpointed |
| media.db | 4096 | 1 | 31 | 31 | 0 | 0 | 0 | 7 | 0 | 4 | main file holds only page 1 with an empty schema; every table and row exists only in WAL frames that were never checkpointed |
| sync.db | 4096 | 1 | 37 | 37 | 0 | 0 | 0 | 14 | 0 | 3 | main file holds only page 1 with an empty schema; every table and row exists only in WAL frames that were never checkpointed |

## 3. axolotl.db Signal Protocol tables (`axolotl_keys_summary.csv`)

| table | rows_main_file_only | rows_wal_merged | summary |
|---|---|---|---|
| android_metadata | 1 | 1 | 1 row(s) |
| chat_stanza_queue | 0 | 0 | 0 row(s) |
| e2ee_stanza_queue | 0 | 0 | 0 row(s) |
| fast_ratchet_sender_keys | 0 | 0 | 0 sender key record(s); states holding a private signing key (own sender key): 0 |
| identities | 2 | 2 | 2 row(s): 1 local identity key pair, 1 remote identity key(s); local: recipient_id=-1, registration_id=2124721336, public key 33B type 0x05 sha256:7cfc45a9a9ab3ee1, private key 32 B (redacted), next_prekey_id=4025687; remote: recipient_id=1916xxxx76279, device_id=0, public key 33B type 0x05 sha256:cd706b0fd379bcca, timestamp 2026-12-05T07:35:11Z |
| kyber_prekeys | 0 | 0 | 0 row(s) |
| message_base_key | 0 | 0 | 0 row(s) |
| pq_session_upgrade_device_state | 0 | 0 | 0 row(s) |
| preacks | 1 | 0 | 0 row(s) |
| prekey_uploads | 1 | 1 | 1 row(s); upload_timestamp 2026-12-05T07:34:42Z..2026-12-05T07:34:42Z |
| prekeys | 1623 | 1623 | 1623 one-time prekeys, prekey_id 4024030..4025685 (33 gaps); sent_to_server={'1': 811, '0': 812}; 1623/1623 records decode as PreKeyRecord (id match 1623, 33 B public key 0x05 1623, 32 B private key 1623) |
| sender_keys | 0 | 0 | 0 sender key record(s); states holding a private signing key (own sender key): 0 |
| sessions | 1 | 1 | 1 session record(s); decoded 1; session_version {'3': 1}; with pending prekey 0 |
| signed_prekeys | 1 | 1 | 1 signed prekey(s); id=6501530 created 2026-12-05T07:32:18Z; record: 33B type 0x05 sha256:bd31d70721e78f3b public key, 32 B private key (redacted), 64 B signature, embedded timestamp 2026-12-05T07:32:18Z |
| sqlite_sequence | 9 | 9 | 9 row(s) |
| stanza_sts | 0 | 0 | 0 row(s) |
| unordered_stanza_queue | 0 | 0 | 0 row(s) |

## 4. files/key (`crypt_key_structure.txt`)

| field | hex_range | length | value |
|---|---|---|---|
| cipher_version | 0x1B..0x1C | 2 | 0001 |
| key_version | 0x1D..0x1D | 1 | 02 |
| server_salt | 0x1E..0x3D | 32 | <REDACTED> sha256:42badb270a8fda13 |
| google_id_salt | 0x3E..0x4D | 16 | <REDACTED> sha256:c3f6c0d0cdf2b0e3 |
| hashed_google_id | 0x4E..0x6D | 32 | <REDACTED> sha256:73284690b593035a |
| iv | 0x6E..0x7D | 16 | 00000000000000000000000000000000 |
| aes256_cipher_key | 0x7E..0x9D | 32 | <REDACTED> sha256:f5688278b175ce4c |

| result | check | detail |
|---|---|---|
| PASS | Java STREAM_MAGIC = 0xACED, STREAM_VERSION = 5 | aced0005 |
| PASS | TC_ARRAY (0x75) + TC_CLASSDESC (0x72) for class '[B' (byte[]) | 75 72 '[B' |
| PASS | serialVersionUID of byte[] = 0xACF317F8060854E0 | ACF317F8060854E0 |
| PASS | Java serialization header length = 27 bytes | 27 |
| PASS | declared array length equals remaining bytes | declared=131, remaining=131 |
| PASS | payload length = 131 bytes (crypt12/crypt14 key format) | Key14 (131-byte payload): crypt12/crypt14 local-backup key |
| PASS | total file size = 158 bytes | 158 |
| PASS | cipher_version = 0x0001 | 0001 |
| PASS | key_version in {0x01, 0x02, 0x03} | 02 |
| PASS | hashed_google_id = SHA-256(google_id_salt) | self-consistency of the key file (value not printed) |
| PASS | IV field is zeroed (real IV is stored in each .crypt14 header) | 00000000000000000000000000000000 |
| PASS | AES-256 key is 32 bytes and not all-zero | sha256:f5688278b175ce4c |

## 5. Auxiliary databases - non-empty tables (`wa_auxiliary_dbs_inventory.csv`)

| database | table | rows_main_file_only | rows_wal_merged | time_min_utc | time_max_utc |
|---|---|---|---|---|---|
| status.db | android_metadata | 1 | 1 |  |  |
| status.db | key_value_store | 1 | 1 |  |  |
| status.db | sqlite_sequence | 6 | 6 |  |  |
| status.db | status_info | 2 | 2 |  |  |
| status.db | status_info_ranking_signals | 1 | 1 | 2026-11-08T17:00:00Z | 2026-11-09T08:22:54Z |
| stickers.db | android_metadata | 1 | 1 |  |  |
| stickers.db | downloadable_sticker_packs | 117 | 117 |  |  |
| stickers.db | new_sticker_packs | 6 | 6 |  |  |
| stickers.db | stickers | 72 | 72 |  |  |
| chatsettings.db | android_metadata | 0 | 1 |  |  |
| chatsettings.db | props | 0 | 1 |  |  |
| chatsettings.db | settings | 0 | 5 | 2026-12-05T07:40:26Z | 2026-12-06T10:57:26Z |
| chatsettings.db | sqlite_sequence | 0 | 2 |  |  |
| companion_devices.db | android_metadata | 0 | 1 |  |  |
| media.db | android_metadata | 0 | 1 |  |  |
| media.db | props | 0 | 1 |  |  |
| media.db | sqlite_sequence | 0 | 2 |  |  |
| sync.db | android_metadata | 0 | 1 |  |  |
| sync.db | props | 0 | 1 |  |  |
| sync.db | sqlite_sequence | 0 | 1 |  |  |

## 6. Cross-reference hits (`xref_identifier_hits.csv`)

| identifier | evidence | layer | table | column | region | wal_frame | wal_frame_status | page |
|---|---|---|---|---|---|---|---|---|
| 1916xxxx76279 | axolotl.db | SQL (WAL-merged live view) | identities | recipient_id |  |  |  |  |
| 1916xxxx76279 | axolotl.db | SQL (WAL-merged live view) | sessions | recipient_account_id |  |  |  |  |
| 1916xxxx76279 | axolotl.db | raw bytes |  |  | main_db_page |  |  | 14 |
| 1916xxxx76279 | axolotl.db | raw bytes |  |  | main_db_page |  |  | 15 |
| 1916xxxx76279 | axolotl.db | raw bytes |  |  | main_db_page |  |  | 16 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 4 | committed | 14 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 8 | committed | 14 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 12 | committed | 27 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 12 | committed | 27 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 13 | committed | 30 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 18 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 18 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 18 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 18 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 18 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 18 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 22 | committed | 34 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 22 | committed | 34 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 22 | committed | 34 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 23 | committed | 35 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 23 | committed | 35 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 23 | committed | 35 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 25 | committed | 27 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 25 | committed | 27 |
| 0@s.whatsapp.net | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 37 | committed | 37 |
| 0@s.whatsapp.net | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 37 | committed | 37 |
| 0@s.whatsapp.net | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 40 | committed | 40 |
| 0@s.whatsapp.net | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 41 | committed | 41 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 54 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 54 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 54 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 54 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 56 | committed | 35 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 56 | committed | 35 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 61 | committed | 34 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 61 | committed | 34 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 62 | committed | 14 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 64 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 64 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 66 | committed | 35 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 71 | committed | 34 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 72 | committed | 14 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 73 | committed | 31 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 73 | committed | 31 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 82 | committed | 14 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 84 | committed | 14 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 85 | committed | 27 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 85 | committed | 27 |
| 1916xxxx76279@lid | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 89 | committed | 30 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 97 | stale_or_invalid | 14 |
| 1916xxxx76279 | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 100 | stale_or_invalid | 14 |
| 0@s.whatsapp.net | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 110 | stale_or_invalid | 40 |
| 0@s.whatsapp.net | axolotl.db-wal | raw bytes |  |  | wal_frame_page | 111 | stale_or_invalid | 41 |
| 0@s.whatsapp.net | status.db | SQL (WAL-merged live view) | status_info | chat_jid |  |  |  |  |
| 0@s.whatsapp.net | status.db | SQL (WAL-merged live view) | status_info_ranking_signals | chat_jid |  |  |  |  |
| 0@s.whatsapp.net | status.db | raw bytes |  |  | main_db_page |  |  | 15 |
| 0@s.whatsapp.net | status.db | raw bytes |  |  | main_db_page |  |  | 16 |
| 0@s.whatsapp.net | status.db | raw bytes |  |  | main_db_page |  |  | 17 |
| 0@s.whatsapp.net | status.db | raw bytes |  |  | main_db_page |  |  | 57 |
| 1787xxxx43344@lid | chatsettings.db | SQL (WAL-merged live view) | settings | jid |  |  |  |  |
| 1787xxxx43344 | chatsettings.db | SQL (WAL-merged live view) | settings | jid |  |  |  |  |
| 1916xxxx76279@lid | chatsettings.db | SQL (WAL-merged live view) | settings | jid |  |  |  |  |
| 1916xxxx76279 | chatsettings.db | SQL (WAL-merged live view) | settings | jid |  |  |  |  |
| 0@s.whatsapp.net | chatsettings.db | SQL (WAL-merged live view) | settings | jid |  |  |  |  |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 22 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 24 | committed | 8 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 26 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 27 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 28 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 29 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 30 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 31 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 32 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 33 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 34 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 35 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 35 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 37 | committed | 8 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 37 | committed | 8 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 39 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 39 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 40 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 40 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 41 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 41 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 42 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 42 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 43 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 43 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 44 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 44 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 45 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 45 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 46 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 46 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 47 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 47 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 48 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 48 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 49 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 49 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 50 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 50 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 51 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 51 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 52 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 52 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 53 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 53 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 54 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 54 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 55 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 55 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 56 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 56 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 56 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 58 | committed | 8 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 58 | committed | 8 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 58 | committed | 8 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 60 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 60 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 60 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 61 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 61 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 61 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 62 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 62 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 62 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 63 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 64 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 64 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 64 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 65 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 65 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 65 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 66 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 66 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 66 | committed | 7 |
| 0@s.whatsapp.net | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 67 | committed | 7 |
| 1916xxxx76279@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 67 | committed | 7 |
| 1787xxxx43344@lid | chatsettings.db-wal | raw bytes |  |  | wal_frame_page | 67 | committed | 7 |

## 7. WAL row-version history (`wal_row_history.csv`)

Row versions decoded from WAL frames (all generations) that the live WAL-merged view no longer shows.

| database | table | rowid | version_vs_live | historical_values | first_wal_frame | frame_status | wal_generation |
|---|---|---|---|---|---|---|---|
| axolotl.db | chat_stanza_queue | 6 | row_not_in_live_view | _id=6; stanza_id=683351890; stanza_key=<BLOB 20 B sha256:d6c8d0fc59844d11>; stanza_class=3; chat_type=0; chat_jid=0@s.whatsapp.net; sender_jid=0@s.whatsapp.net; stanza_payload=<overflow page, not reconstructed>; stanza_type=<overflow page, not reconstructed>; generated=0; time_sec=<overflow page, not reconstructed>; create_time_ms=<overflow page, not reconstructed>; sort_id=<overflow page, not reconstructed>; process_count=1 | 37 | committed | current |
| axolotl.db | e2ee_stanza_queue | 7 | row_not_in_live_view | _id=7; stanza_id=AC2DF40C95C53704A65A3A96A6FE1206; stanza_key=<BLOB 20 B sha256:9cd0bd88a512e061>; stanza_class=0; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; stanza_payload=<BLOB 234 B sha256:a62da514bfa4b7e6>; offline_count=0; e2ee_retry_count=0; has_pkmsg=0; has_skmsg=0; time_sec=1796554305 (2026-12-06T10:51:45Z); create_time_ms=1796553209340 (2026-12-06T10:33:29Z); sort_id=23; process_count=1 | 18 | committed | current |
| axolotl.db | e2ee_stanza_queue | 8 | row_not_in_live_view | _id=8; stanza_id=AC2C543D1E6CDCAA8C6184932F0F2038; stanza_key=<BLOB 20 B sha256:7d8eed91eaf2300d>; stanza_class=0; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; stanza_payload=<BLOB 234 B sha256:695ba0d08d1a7b8c>; offline_count=0; e2ee_retry_count=0; has_pkmsg=0; has_skmsg=0; time_sec=1796554308 (2026-12-06T10:51:48Z); create_time_ms=1796553209938 (2026-12-06T10:33:29Z); sort_id=24; process_count=0 | 18 | committed | current |
| axolotl.db | e2ee_stanza_queue | 8 | row_not_in_live_view | _id=8; stanza_id=AC2C543D1E6CDCAA8C6184932F0F2038; stanza_key=<BLOB 20 B sha256:7d8eed91eaf2300d>; stanza_class=0; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; stanza_payload=<BLOB 234 B sha256:695ba0d08d1a7b8c>; offline_count=0; e2ee_retry_count=0; has_pkmsg=0; has_skmsg=0; time_sec=1796554308 (2026-12-06T10:51:48Z); create_time_ms=1796553209938 (2026-12-06T10:33:29Z); sort_id=24; process_count=1 | 63 | committed | current |
| axolotl.db | e2ee_stanza_queue | 9 | row_not_in_live_view | _id=9; stanza_id=AC489709545A2E5B22A3E0AEF396A351; stanza_key=<BLOB 20 B sha256:6409df24319d5308>; stanza_class=0; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; stanza_payload=<BLOB 234 B sha256:936a66dee17fbb82>; offline_count=0; e2ee_retry_count=0; has_pkmsg=0; has_skmsg=0; time_sec=1796554312 (2026-12-06T10:51:52Z); create_time_ms=1796553210377 (2026-12-06T10:33:30Z); sort_id=25; process_count=0 | 18 | committed | current |
| axolotl.db | e2ee_stanza_queue | 9 | row_not_in_live_view | _id=9; stanza_id=AC489709545A2E5B22A3E0AEF396A351; stanza_key=<BLOB 20 B sha256:6409df24319d5308>; stanza_class=0; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; stanza_payload=<BLOB 234 B sha256:936a66dee17fbb82>; offline_count=0; e2ee_retry_count=0; has_pkmsg=0; has_skmsg=0; time_sec=1796554312 (2026-12-06T10:51:52Z); create_time_ms=1796553210377 (2026-12-06T10:33:30Z); sort_id=25; process_count=1 | 73 | committed | current |
| axolotl.db | identities | 1 | older_version_differs_from_live | next_prekey_id=4025215 | 109 | stale_or_invalid | older (-3) |
| axolotl.db | preacks | 54 | row_not_in_live_view | _id=54; ptn=<BLOB 39 B sha256:188e5f1093068c3a> | 2 | committed; stale_or_invalid | current; older (-1) |
| axolotl.db | preacks | 55 | row_not_in_live_view | _id=55; ptn=<BLOB 38 B sha256:31c33f6b6014af4d> | 2 | committed | current |
| axolotl.db | preacks | 56 | row_not_in_live_view | _id=56; ptn=<BLOB 37 B sha256:2cea37dd5721ed6e> | 5 | committed | current |
| axolotl.db | preacks | 57 | row_not_in_live_view | _id=57; ptn=<BLOB 37 B sha256:570b0d61a5f991ab> | 9 | committed | current |
| axolotl.db | preacks | 58 | row_not_in_live_view | _id=58; ptn=<BLOB 39 B sha256:13851384c9ce374f> | 15 | committed | current |
| axolotl.db | preacks | 59 | row_not_in_live_view | _id=59; ptn=<BLOB 20 B sha256:52dafa23717eefcf> | 36 | committed | current |
| axolotl.db | preacks | 60 | row_not_in_live_view | _id=60; ptn=<BLOB 36 B sha256:3f84e2cfd0d6a5f8> | 58 | committed | current |
| axolotl.db | preacks | 61 | row_not_in_live_view | _id=61; ptn=<BLOB 36 B sha256:52740f1a9027b8f7> | 68 | committed | current |
| axolotl.db | preacks | 62 | row_not_in_live_view | _id=62; ptn=<BLOB 36 B sha256:1a0069f120201321> | 78 | committed | current |
| axolotl.db | preacks | 63 | row_not_in_live_view | _id=63; ptn=<BLOB 37 B sha256:c63251d458ac4744> | 94 | committed | current |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:c25e82de3333bc17> | 4 | committed | current |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:b63369fb4e61c1d9> | 8 | committed | current |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:046fef5a125aa905> | 62 | committed | current |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:9f088cfd186288ad> | 72 | committed | current |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:ad7e6b89c1b76e79> | 82 | committed | current |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:a50e1f375294c8ff> | 97 | stale_or_invalid | older (-1) |
| axolotl.db | sessions | 1 | older_version_differs_from_live | record=<BLOB 644 B sha256:e4439cd2cebc6ed5> | 100 | stale_or_invalid | older (-1) |
| axolotl.db | sqlite_sequence | 5 | older_version_differs_from_live | seq=6 | 1 | committed; stale_or_invalid | current; older (-1) |
| axolotl.db | sqlite_sequence | 6 | older_version_differs_from_live | seq=5 | 1 | committed; stale_or_invalid | current; older (-1) |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=55 | 1 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=56 | 6 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=57 | 10 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=58 | 14 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=59 | 35 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=60 | 57 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=61 | 67 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=62 | 77 | committed | current |
| axolotl.db | sqlite_sequence | 7 | older_version_differs_from_live | seq=54 | 98 | stale_or_invalid | older (-1) |
| axolotl.db | sqlite_sequence | 8 | older_version_differs_from_live | seq=3 | 1 | committed; stale_or_invalid | current; older (-1) |
| axolotl.db | sqlite_sequence | 8 | older_version_differs_from_live | seq=4 | 14 | committed | current |
| axolotl.db | unordered_stanza_queue | 4 | row_not_in_live_view | _id=4; stanza_id=AC6C9595C3878DBA7A71B450921449D3; stanza_key=<BLOB 20 B sha256:b1c5702be7cd4d8f>; stanza_class=2; stanza_type=3; stanza_payload=<BLOB 76 B sha256:aa13831179bdeb7c>; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; time_sec=1796554293 (2026-12-06T10:51:33Z); create_time_ms=1796553208868 (2026-12-06T10:33:28Z); process_count=0 | 12 | committed | current |
| axolotl.db | unordered_stanza_queue | 4 | row_not_in_live_view | _id=4; stanza_id=AC6C9595C3878DBA7A71B450921449D3; stanza_key=<BLOB 20 B sha256:b1c5702be7cd4d8f>; stanza_class=2; stanza_type=3; stanza_payload=<BLOB 76 B sha256:aa13831179bdeb7c>; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; time_sec=1796554293 (2026-12-06T10:51:33Z); create_time_ms=1796553208868 (2026-12-06T10:33:28Z); process_count=1 | 25 | committed | current |
| axolotl.db | unordered_stanza_queue | 5 | row_not_in_live_view | _id=5; stanza_id=ACF34F7243CDE44CE1C34154233448AE; stanza_key=<BLOB 20 B sha256:b2a3f6b2e2e0b76d>; stanza_class=2; stanza_type=0; stanza_payload=<BLOB 43 B sha256:4971567011687008>; chat_type=0; chat_jid=1916xxxx76279@lid; sender_jid=1916xxxx76279@lid; time_sec=1796662901 (2026-12-07T17:01:41Z); create_time_ms=1796553293767 (2026-12-06T10:34:53Z); process_count=1 | 85 | committed | current |
| chatsettings.db | settings | 1 | older_version_differs_from_live | message_tone=; message_vibrate=; message_light= | 14 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794213731210 (2026-11-09T08:42:11Z) | 22 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794213951405 (2026-11-09T08:45:51Z) | 26 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794213963023 (2026-11-09T08:46:03Z) | 27 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214001003 (2026-11-09T08:46:41Z) | 28 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214050154 (2026-11-09T08:47:30Z) | 29 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214103482 (2026-11-09T08:48:23Z) | 30 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214112591 (2026-11-09T08:48:32Z) | 31 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214129060 (2026-11-09T08:48:49Z) | 32 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214204280 (2026-11-09T08:50:04Z) | 33 | committed | current |
| chatsettings.db | settings | 3 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1794214210570 (2026-11-09T08:50:10Z) | 34 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456123003 (2026-12-05T07:35:23Z) | 35 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456135401 (2026-12-05T07:35:35Z) | 39 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456165300 (2026-12-05T07:36:05Z) | 40 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456206846 (2026-12-05T07:36:46Z) | 41 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456419996 (2026-12-05T07:40:19Z) | 42 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456441068 (2026-12-05T07:40:41Z) | 44 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456731893 (2026-12-05T07:45:31Z) | 45 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456882043 (2026-12-05T07:48:02Z) | 46 | committed | current |
| chatsettings.db | settings | 4 | older_version_differs_from_live | last_chat_entry_timestamp_millis=1796456993698 (2026-12-05T07:49:53Z) | 47 | committed | current |
