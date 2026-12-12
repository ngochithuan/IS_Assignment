# Rà soát mối đe dọa: CSDL và Audit log (Task 1, phần Thành viên 2)

Tài liệu này rà soát các mối đe dọa liên quan đến cơ sở dữ liệu và nhật ký kiểm toán
trong threat model của nhóm, đối chiếu từng biện pháp kiểm soát với code thực tế trong repo.

## 1. Tài sản liên quan

| Tài sản | Lưu ở đâu | Vì sao quan trọng |
|---|---|---|
| Thông tin đăng nhập | `uni.users.password_hash` (Argon2id), `uni.sessions.token_hash` (SHA-256) | Lộ ra sẽ giúp kẻ tấn công chiếm tài khoản |
| Hồ sơ sinh viên, điểm | `uni.students`, `uni.enrollments`, `uni.grades` | Dữ liệu cá nhân và kết quả học tập |
| Audit log | `uni.audit_log` | Bằng chứng để điều tra; bị sửa thì mất khả năng truy vết |
| Secrets (mật khẩu DB) | File `.env` (không commit) | Lộ ra thì có thể kết nối thẳng vào DB, vượt qua ứng dụng |

## 2. Ranh giới tin cậy liên quan

- **TB2: Ứng dụng ↔ PostgreSQL.** Ứng dụng kết nối bằng tài khoản `uni_app` (ít quyền).
  Mọi dữ liệu từ người dùng đi qua ranh giới này dưới dạng tham số ràng buộc, không nằm trong câu SQL.
- **TB3: Mặt phẳng quản trị DB.** Chỉ `postgres` (superuser) và `uni_owner` (chủ schema) được tạo bảng,
  sửa cấu trúc và cấp quyền. Hai tài khoản này chỉ dùng trong `database/setup_db.sh`, không bao giờ dùng lúc ứng dụng chạy.

## 3. Các mối đe dọa đã rà soát

### TH5: SQL injection

| Mục | Nội dung |
|---|---|
| Kịch bản | Kẻ tấn công nhập `admin' OR '1'='1' --` vào ô đăng nhập, hoặc `' OR 1=1; DROP TABLE students; --` vào ô tìm kiếm sinh viên |
| Tác động | **Nghiêm trọng (Critical)**: vượt qua đăng nhập, đọc toàn bộ điểm, xóa bảng |
| Kiểm soát | 1. Mọi truy vấn dùng tham số `$1, $2…` của node-postgres (`source/src/lib/db.js`), không ghép chuỗi SQL.<br>2. Ô tìm kiếm escape `\`, `%`, `_` trước khi đưa vào `ILIKE $1` (`source/routes/records.js`), nên người dùng không chèn được ký tự đại diện.<br>3. ID trên URL phải là 1–9 chữ số, nếu không thì trả 404.<br>4. Phòng thủ nhiều lớp: `uni_app` không có quyền DROP/ALTER/CREATE, và không có DELETE trên `students`, `grades` (`database/grants.sql`). Kể cả khi có lỗ hổng injection, kẻ tấn công cũng không xóa được bảng. |
| Đối chiếu code | Khớp. Không có chỗ nào ghép input vào chuỗi SQL. Tên schema được cố định trong `search_path=uni` của pool. |
| Test | T18 (SQLi ở login và tìm kiếm), T31 (giá trị điểm/ID độc hại), T35 (quyền của `uni_app`) |

### TH9: Lộ thông tin đăng nhập hoặc cấu hình

| Mục | Nội dung |
|---|---|
| Kịch bản | (a) Mật khẩu DB bị commit lên GitHub; (b) trang lỗi in ra stack trace hoặc câu SQL; (c) log chứa mật khẩu hay token; (d) bảng `users`/`sessions` bị lộ |
| Tác động | **Cao (High)**: kết nối thẳng vào DB, chiếm phiên, biết cấu trúc DB để tấn công tiếp |
| Kiểm soát | (a) `.env` nằm trong `.gitignore`, repo chỉ có `.env.example` với giá trị giả `change-me`.<br>(b) Middleware lỗi chung trong `source/src/app.js`: lỗi 5xx chỉ hiện "An unexpected error occurred (reference xxxx)", không hiện stack, SQL hay cấu hình. Console chỉ ghi mã tham chiếu và tên loại lỗi.<br>(c) Hàm `clean()` trong `source/src/lib/audit.js` bỏ mọi khóa chứa `password`, `token`, `secret`, `csrf`, `cookie`, `session`.<br>(d) DB chỉ lưu hash: `CHECK (password_hash LIKE '$argon2id$%')` chặn lưu mật khẩu dạng rõ; session chỉ lưu SHA-256 của token. |
| Đối chiếu code | Khớp ở (b), (c), (d). Về (a): còn 2 file `.env.example` (gốc và `source/`) với tên biến khác nhau, cần gộp lại. |
| Test | T05 (mật khẩu được băm), T32 (không lộ lỗi DB), T33 (log không chứa mật khẩu/token) |

### TH8: Giả mạo hoặc xóa audit log

| Mục | Nội dung |
|---|---|
| Kịch bản | Người dùng nội bộ (hoặc kẻ tấn công đã chiếm được ứng dụng) sửa/xóa các dòng log để che dấu vết, ví dụ xóa dòng `GRADE_UPDATE` sau khi sửa điểm |
| Tác động | **Cao (High)**: mất khả năng truy vết và chứng minh trách nhiệm (non-repudiation) |
| Kiểm soát | 1. **Quyền DB:** `uni_app` chỉ có `SELECT, INSERT` trên `audit_log`.<br>2. **Trigger:** `audit_log_no_update_delete` và `audit_log_no_truncate` chặn UPDATE/DELETE/TRUNCATE với mọi tài khoản, kể cả chủ bảng.<br>3. **Chuỗi hash:** mỗi dòng lưu `entry_hash = SHA-256(prev_hash ‖ nội dung)`; `verifyChain()` phát hiện dòng bị sửa hoặc bị chèn. Ghi log có advisory lock để chuỗi không bị rẽ nhánh khi có nhiều request cùng lúc.<br>4. Auditor chỉ đọc; trang audit có nút kiểm tra chuỗi hash. |
| Đối chiếu code | Khớp. Còn rủi ro: superuser có thể tắt trigger rồi sửa và tính lại toàn bộ chuỗi (xem Task 5). |
| Test | T20 (thao tác bị từ chối được ghi lại), T33 (đủ 8 loại sự kiện bắt buộc), T34 (append-only và kiểm tra chuỗi hash) |

## 4. Kết luận rà soát

Cả 3 mối đe dọa đều có biện pháp kiểm soát được cài đặt thật trong code và có test tự động kiểm chứng.
Các điểm còn lại cần xử lý:

1. Gộp 2 file `.env.example` thành 1 và thống nhất tên biến môi trường (`DB_*` hoặc `PG*`).
2. Tính toàn vẹn của audit log trước superuser và việc mã hóa dữ liệu lưu trên đĩa: đưa vào mục Rủi ro còn lại (Task 5).
