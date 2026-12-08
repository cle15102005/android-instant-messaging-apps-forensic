# Quy trình khôi phục dữ liệu WhatsApp — bộ chứng cứ hiện tại

## 1. Phạm vi và đầu vào

Quy trình này áp dụng cho bộ chứng cứ đang có tại `for_linh/` ở thư mục gốc
project. Lần chạy được ghi nhận lúc `2026-12-08T11:18:58Z`. Script đọc
`msgstore.db` và các sidecar WAL/SHM để so sánh trạng thái trước và sau khi áp
dụng WAL. Các database khác có trong thư mục được băm để theo dõi tính toàn
vẹn, nhưng không được truy vấn trong lần recovery này.

`results/hash_table.csv` ghi lại các đường dẫn thu thập ban đầu dưới
`dumps/for_linh/`. Sáu file WhatsApp có entry `Deleted_Recovery` trong manifest
có SHA-256 khớp với file hiện tại; vị trí cục bộ hiện tại là `for_linh/`.
Các database SMS/cuộc gọi Android và `wa_calllog_dummy.db` không có entry tương
ứng trong manifest và không phải nguồn của các kết quả bên dưới.

## 2. Quy trình forensic tổng thể của project

Project tổ chức công việc theo chuỗi thu thập → bảo toàn → kiểm tra → phân
tích → đối chiếu → báo cáo, theo định hướng NIST SP 800-86. Đây là mô tả
workflow của project, không phải chứng nhận tuân thủ tiêu chuẩn.

### 2.1 Chuẩn bị và xác định phạm vi

- Xác định thiết bị thử nghiệm, phiên bản WhatsApp, loại dữ liệu cần thu thập
  và vai trò phân tích trước khi thao tác.
- AVD mục tiêu được cấu hình Android 11 rooted. Kiểm tra backup policy trước:
  `results/allowbackup_result.csv` ghi nhận cấu hình backup của ứng dụng và lý
  do cần acquisition có quyền root đối với sandbox.
- Không force-stop WhatsApp trước khi thu thập. Việc đóng ứng dụng có thể làm
  SQLite checkpoint WAL, thay đổi trạng thái cần bảo toàn.

### 2.2 Thu thập và bảo toàn chứng cứ

- `scripts/cuong_extraction/extract_whatsapp.ps1` tạo archive của sandbox
  `/data/data/com.whatsapp/` và media ngoài
  `/sdcard/Android/media/com.whatsapp/` nếu có.
- Script so SHA-256 archive trên thiết bị với bản kéo về, sau đó tách các nhóm
  file phục vụ phân tích: database chính, database phụ, key và bộ dữ liệu
  recovery. Các hash/đường dẫn/kích thước được ghi vào
  `results/hash_table.csv`.
- Giữ nguyên archive và dump gốc; không chạy câu lệnh ghi lên database chứng
  cứ. Raw dumps và archive là dữ liệu nhạy cảm, được `.gitignore` loại khỏi Git.
  Hash khớp chứng minh file không đổi so với giá trị được ghi nhận, không tự
  chứng minh nội dung là đầy đủ hay đúng về mặt nghiệp vụ.

### 2.3 Kiểm tra và trích xuất có kiểm soát

- Lập inventory file, database, sidecar WAL/SHM và metadata; xác minh hash với
  manifest trước phân tích.
- Kiểm tra SQLite header/page size/WAL mode bằng
  `scripts/linh_recovery/sqlite_header_check.py`.
- Với database WAL, phân tích lên bản sao tạm gồm `.db`, `-wal` và `-shm`.
  Script tái dựng active contacts/messages/calls và recovery của Linh đều dùng
  bản sao hoặc kết nối immutable/read-only; không checkpoint bản gốc.
- Chuẩn hóa thời gian về UTC khi xuất kết quả. JID/số điện thoại được che theo
  mặc định ở một số CSV/JSON; nội dung tin nhắn có thể vẫn là dữ liệu định danh
  hoặc nhạy cảm, cần giới hạn người nhận báo cáo.

### 2.4 Phân tích theo artifact và đối chiếu

- **Active WhatsApp data:** `whatsapp_reconstruct.py` dựng contacts từ `wa.db`,
  messages/media/quotes/revocations và calls từ `msgstore.db`; xuất CSV dưới
  `results/reconstruction_logs/whatsapp/`.
- **Deleted/revoked data:** recovery process hiện tại so sánh DB chính với
  snapshot đã ghép WAL, phân tích page/frame B-tree và kiểm tra quote residual.
  Kết quả hiện tại được ghi trong `recovered_records.json`.
- **Crypto và database phụ:** `scripts/huy_crypto_dbs/README_TODO.md` mô tả phạm
  vi `axolotl.db`, backup key và các database phụ.
- **Artifact ngoài database và timeline:** `scripts/hai_artifacts/README_TODO.md`
  mô tả `shared_prefs`, cache/trash, media và timeline liên kết nhiều nguồn.
  Hai mục cuối là phạm vi được mô tả trong TODO; hiện repository chưa có script
  phân tích tương ứng trong các thư mục này, vì vậy không coi chúng là bước đã
  chạy trong lần recovery hiện tại.
- Đối chiếu timestamp, IDs, key IDs, liên hệ và vị trí chứng cứ giữa nguồn,
  bảng kết quả, manifest và `schemas/ground_truth.csv` khi có ground truth phù
  hợp. Giữ nguyên giá trị thô khi chưa có căn cứ giải nghĩa enum.

### 2.5 Báo cáo và kiểm tra tính toàn vẹn

- Lưu kết quả có thể tái lập vào `results/`: hash manifest, CSV tái dựng và
  JSON recovery; ghi nguồn, phương pháp, timestamp, hash, vị trí byte/page,
  kết quả âm tính/dương tính và giới hạn phân tích.
- So hash nguồn trước/sau thao tác. Phân biệt `MATCH`, `MISMATCH` và
  `UNTRACKED`; file `UNTRACKED` không có entry trong manifest, không đồng nghĩa
  file bị sửa.
- Báo cáo phải phân biệt record còn trong DB chính nhưng vắng mặt sau khi áp
  WAL với record được carve từ vùng trống hoặc WAL lịch sử. Không trình bày
  bytes/carved text như bản ghi chắc chắn nếu cấu trúc cell, schema và nguồn
  chưa được xác minh.

Workflow trên bao quát các vai trò được nêu trong README. Trong trạng thái
repository hiện tại, các bước acquisition, active reconstruction và recovery
có script; phần crypto và non-database/timeline mới có mô tả phạm vi trong
README_TODO, chưa có implementation tương ứng được xác nhận ở đây.

## 3. Cách chạy

Chạy tại thư mục gốc project bằng PowerShell:

```powershell
python .\scripts\linh_recovery\sqlite_header_check.py .\for_linh\msgstore.db
python .\scripts\linh_recovery\recover_deleted_records.py
```

Script mặc định đọc `.\for_linh` và ghi
`.\results\carved_sms_calls\recovered_records.json`. Có thể truyền
`--evidence-dir` và `--output-dir` để dùng đường dẫn khác. Mặc định script che
số điện thoại trong JID; nội dung tin nhắn trong JSON không bị che.

## 4. Phương pháp recovery hiện tại

1. Tính SHA-256 trước khi đọc cho mọi file trực tiếp trong thư mục chứng cứ.
2. Mở `msgstore.db` ở chế độ chỉ đọc, `immutable=1`, để lấy trạng thái file DB
   chính mà không áp dụng WAL.
3. Sao chép `msgstore.db`, `msgstore.db-wal` và `msgstore.db-shm` vào thư mục
   tạm, rồi mở bản sao ở chế độ chỉ đọc để SQLite ghép WAL. So sánh ID ở hai
   trạng thái; file chứng cứ gốc không được dùng làm bản WAL-aware.
4. Phân tích các frame WAL có trang gốc của `message` và `call_log`, giải mã
   cell B-tree nhận diện được và ghi vị trí cell. Phân tích freeblock chỉ mô
   tả bytes quan sát được trong bộ chứng cứ này; không suy ra một thiết lập
   `secure_delete` chung cho ứng dụng.
5. Đối chiếu `message_revoked` với `message_quoted` theo key ID để tìm nội dung
   còn sót trong quote.
6. Tính SHA-256 lần nữa. Script dừng trước khi ghi kết quả nếu hash đầu/cuối
   không giống nhau. Các file đầu ra được ghi riêng vào thư mục `results`.

## 5. Kết quả lần chạy hiện tại

- `msgstore.db`: page size 4096 byte; WAL dài 519152 byte, có 126 frame (75
  active-salt, 51 stale-salt), 12 commit frame.
- Trang gốc `message` là trang 98; trang gốc `call_log` là trang 35.
- Trạng thái DB chính có 31 message và 4 call-log row. Trạng thái sau khi ghép
  WAL có 30 message và 3 call-log row.
- Bản ghi được xác định:
  - `message._id=31`: có trong DB chính, không có trong snapshot ghép WAL;
    cell DB chính ở trang 98, offset 1192 trong trang (398504 trong file).
    Cell cũng giải mã được ở WAL frame 8, 16 và 95; frame 95 là stale-historical.
  - `call_log._id=1`: có trong DB chính, không có trong snapshot ghép WAL;
    cell DB chính ở trang 35, offset 3989 trong trang (143253 trong file).
  - Revoked message `_id=29`: tìm thấy quote residual qua phép nối
    `message_revoked` / `message_quoted`.
- Trong các page/frame được kiểm tra, freeblock payload của active WAL frames
  8 và 16 trên trang 98, frame 50 trên trang 98, và frame 71 trên trang 35
  đều được quan sát là zero. Đây là quan sát của các frame cụ thể trong bộ
  chứng cứ, không phải kết luận về cấu hình SQLite nói chung.
- `source_evidence_unchanged` là `true`. Sáu file có trong manifest
  `Deleted_Recovery` (`msgstore.db` cùng WAL/SHM và `wa.db` cùng WAL/SHM) đều
  có trạng thái `MATCH`. Những file còn lại được ghi là `UNTRACKED`, không
  được dùng để tạo ba bản ghi khôi phục.

Chi tiết trường dữ liệu, hash, kết quả carving, trạng thái WAL và vị trí chứng
cứ được lưu trong `recovered_records.json`. Không khôi phục hay ghi ngược vào
database gốc.

### Cách đọc `recovered_records.json`

JSON không hỗ trợ comment trực tiếp. Vì vậy mỗi record có thêm object
`human_readable` gồm `status`, `explanation`, `message_content` và
`content_source`; `reading_guide` ở đầu file giải thích cách hiểu các trường.

| Record | Kết quả dễ hiểu | Nội dung |
|---|---|---|
| `message._id=31` | Khôi phục được từ hàng còn đọc được trong DB chính; không xuất hiện trong trạng thái hiện hành sau khi ghép WAL. Cell B-tree cũng giải mã được. | `Tesst 6` — nằm trong `human_readable.message_content`, nguồn `record.text_data`. |
| `call_log._id=1` | Khôi phục được metadata cuộc gọi từ DB chính; hàng vắng khỏi snapshot ghép WAL. | Không áp dụng: đây là call log, không phải message. |
| Message đã thu hồi `_id=29` | Khôi phục được phần chữ còn sót trong quote có key khớp tombstone. Hàng message gốc không được khôi phục bằng cách này. | `:)))` — lấy từ `message_quoted.text_data`, không khẳng định đây là toàn bộ bản gốc. |

### Quote residual là gì?

Khi một người trả lời bằng chức năng **quote/reply**, WhatsApp có thể lưu phần
nội dung được trích dẫn thành một hàng riêng trong bảng `message_quoted`, gắn
với message trả lời. Nếu message gốc sau đó bị thu hồi, hàng quote trong câu
trả lời vẫn có thể còn lại. Phần chữ còn lưu này được gọi là **quote residual**.

Trong lần chạy này, script:

1. Đọc `message_revoked.revoked_key_id` để lấy key của message bị thu hồi.
2. Tìm hàng `message_quoted` có `key_id` khớp.
3. Nếu tìm thấy, lấy `message_quoted.text_data` làm phần chữ residual và ghi
   `quoting_message_id` để chỉ ra message nào đang chứa quote.

Với `_id=29`, key khớp và phần quote còn lại là `:)))`; câu trả lời chứa quote
có ID `32`. Đây **không phải** phục hồi nguyên hàng message gốc: các metadata
khác hoặc phần chữ không được giữ trong quote không thể suy ra từ residual này.
Quote có thể chỉ giữ một phần nội dung, nên không kết luận phần chữ lấy được là
toàn bộ nguyên văn message ban đầu. Phương pháp này đọc một hàng quote còn tồn
tại, không phải carving bytes đã xóa từ free space.

Mục `not_recovered_by_current_methods` liệt kê các revoked tombstone `_id=26`,
`27`, `28`: lần tìm quote residual không thấy hàng `message_quoted` có
`revoked_key_id` khớp. Đây là “không tìm thấy bằng phương pháp hiện tại”, không
phải kết luận dữ liệu không thể khôi phục bằng bất kỳ phương pháp nào.

## 6. Khác với ghi chú recovery trước đây

Các kết quả `_id=6`, `_id=2`, `_id=4` và marker `WA_CALL_DEL_*` trong ghi chú cũ
thuộc bộ dữ liệu khác và không được xác nhận bởi lần chạy hiện tại. Script
hiện tại làm việc trên `msgstore.db` thực tế trong `for_linh`; nó không sử dụng
`wa_calllog_dummy.db` để tạo kết quả. Dùng JSON mới làm nguồn số liệu cho báo
cáo, không sao chép các kết quả cũ sang báo cáo mới.
