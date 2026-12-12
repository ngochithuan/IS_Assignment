# Ràng buộc mức bản ghi trong CSDL (Task 2, phần Thành viên 2)

Ma trận phân quyền (Thành viên 1) có nhiều quyền kèm điều kiện "chỉ bản ghi của mình" hoặc
"chỉ môn được phân công". Tài liệu này rà soát xem mỗi điều kiện đó dựa vào dữ liệu nào trong CSDL,
và schema đảm bảo dữ liệu đó đúng bằng khóa ngoại và ràng buộc nào (`database/schema.sql`).

Nguyên tắc: **ứng dụng quyết định có cho phép hay không** (`source/src/lib/authz.js`),
còn **CSDL đảm bảo dữ liệu dùng để quyết định không bị sai hoặc mơ hồ**.

## 1. Bảng đối chiếu

| Điều kiện record-level | Dữ liệu dùng để kiểm tra | Ràng buộc trong schema | Kiểm tra ở ứng dụng |
|---|---|---|---|
| Sinh viên chỉ xem/sửa hồ sơ **của mình** | `students.user_id` | `user_id INTEGER UNIQUE REFERENCES users(id)`: mỗi tài khoản ứng với tối đa 1 hồ sơ, và phải là user có thật | `ownStudentId()`, `canViewStudent()` |
| Sinh viên chỉ sửa **email, phone, address** | Các cột của `students` | `GRANT UPDATE (full_name, date_of_birth, email, phone, address, updated_at)`: không có quyền sửa `student_code`, `user_id` | Route `/students/:id/contact` chỉ cập nhật 3 cột |
| Giảng viên chỉ xem lớp và sửa điểm **môn được phân công** | `course_assignments` | `PRIMARY KEY (course_id, lecturer_user_id)`, cả hai cột là khóa ngoại: không có phân công trùng hoặc trỏ tới môn/người không tồn tại. `uni_app` chỉ có `SELECT`, nên ứng dụng không tự cấp phân công được | `isAssignedLecturer()` |
| Điểm chỉ thuộc về một **đăng ký học phần hợp lệ** | `grades.enrollment_id` | `PRIMARY KEY REFERENCES enrollments(id)`: mỗi đăng ký có tối đa 1 điểm. `enrollments` có `UNIQUE (student_id, course_id)` | Kiểm tra `enr.course_id === courseId` (lý do `enrollment_not_in_course`) |
| Điểm phải hợp lệ | `grades.score` | `NUMERIC(4,2) CHECK (score >= 0 AND score <= 10)`: nếu validation ở ứng dụng bị bỏ sót thì DB vẫn chặn | `v.score()` (T31) |
| Giảng viên không tự chấm điểm cho mình (người vừa là SV vừa là GV, ví dụ `ta.khoa`) | `students.user_id` qua `enrollments` | Khóa ngoại đảm bảo truy được chủ của đăng ký | Lý do `self_grading` |
| Ai sửa điểm phải được ghi lại | `grades.updated_by` | `NOT NULL REFERENCES users(id)` | Gán `req.user.id` |
| Registrar xem điểm nhưng **không sửa được** | `grades` | Ở DB, `uni_app` dùng chung một tài khoản, nên việc chặn là ở ứng dụng | Quyền `grade:read_all`, không có `grade:write_*` |
| Tách biệt nhiệm vụ (SoD) | `role_conflicts` | `CHECK (role_a < role_b)` và PK: mỗi cặp xung đột chỉ lưu 1 lần. `uni_app` chỉ được `SELECT` | Kiểm tra trước khi gán vai trò |
| Không xóa dữ liệu học vụ | `students`, `grades` | `uni_app` **không** có `DELETE` trên hai bảng này | |
| Tài khoản bị khóa không đăng nhập được | `users.is_active`, `locked_until` | `uni_app` chỉ được `UPDATE (is_active, failed_logins, locked_until)` | `security.js` |

## 2. Hạn chế đã biết

- Ứng dụng dùng **một** tài khoản DB (`uni_app`) cho mọi vai trò, nên phần lớn điều kiện record-level
  được thực thi ở ứng dụng, chưa có ở CSDL. Một cải tiến có thể làm là Row-Level Security (RLS) của PostgreSQL với
  `SET app.user_id` cho từng request. Nhóm chưa làm vì phức tạp và dễ lỗi khi dùng connection pool.
- Luật "giảng viên không chấm cho chính mình" chưa có ràng buộc ở DB, vì không thể biểu diễn bằng CHECK
  (cần trigger tham chiếu `students` và `users`).
