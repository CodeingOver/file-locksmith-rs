# File Locksmith (Rust)

Công cụ tìm và giải phóng tệp tin hoặc thư mục đang bị khóa trên Windows, lấy cảm hứng từ **Microsoft PowerToys File Locksmith** và viết hoàn toàn bằng **Rust** với mức tiêu thụ **0 MB RAM nền**.

## Tính năng chính

- **Không chạy tiến trình nền (0 MB RAM nền):** Chỉ khởi chạy khi bạn nhấp chuột phải trong Windows Explorer hoặc gọi từ dòng lệnh, thoát hoàn toàn ngay khi đóng cửa sổ.
- **Quét đầy đủ tệp và thư mục (tương đương PowerToys):**
  - Quét bảng handle của nhân Windows (`NtQuerySystemInformation` + `DuplicateHandle` + `NtQueryObject`) kèm tối ưu lọc `ObjectTypeIndex` động cho đối tượng `File` và worker chống treo (anti-deadlock timeout) đối với named pipe đồng bộ.
  - Quét thư mục đệ quy, bao gồm cả tệp con bên trong và tiến trình đang đặt thư mục làm việc hiện tại (`CWD`).
  - Quét các mô-đun `.exe` / `.dll` đang nạp trong bộ nhớ (`EnumProcessModulesEx`).
  - Kết hợp thêm **Windows Restart Manager API** cho tệp lẻ để tăng độ phủ khi chạy không có quyền Quản trị.
- **Nâng quyền UAC (`Restart as administrator`):** Hỗ trợ khởi chạy lại với quyền Quản trị viên kèm `SeDebugPrivilege` để phát hiện các tiến trình của hệ thống hoặc người dùng khác.
- **Giao diện Fluent Dark/Light (`file-locksmith.exe`):**
  - Tự động đồng bộ chế độ Sáng/Tối theo cài đặt Windows, hiển thị biểu tượng ứng dụng gốc, `PID`, tài khoản sở hữu, danh sách tệp đang bị giữ (mở rộng/thu gọn).
  - Hỗ trợ tìm kiếm/lọc nhanh, mở thư mục chứa tệp `.exe` (`Open file location`), sao chép `PID`/đường dẫn và kéo-thả tệp/thư mục trực tiếp vào cửa sổ.
  - Tự động gộp nhiều tệp/thư mục chọn cùng lúc trong Explorer vào **một cửa sổ duy nhất** thông qua Named Pipe ngắn hạn.
- **An toàn hệ thống:** Cảnh báo xác nhận trước khi tắt tiến trình hệ thống quan trọng (`csrss.exe`, `lsass.exe`, `svchost.exe`, v.v.) và cung cấp nút **Restart Explorer** chuyên biệt khi `explorer.exe` giữ khóa.
- **Menu chuột phải gọn nhẹ (`HKCU`):** Đăng ký trực tiếp vào `HKCU\Software\Classes` (không cần quyền Admin, không cần MSIX) cho cả tệp tin, thư mục và nền thư mục.
- **Giao diện dòng lệnh đầy đủ (`locksmith.exe`):** Hỗ trợ tự động hóa script với mã thoát chuẩn và xuất JSON (`--json`).

## Cài đặt nhanh

1. Tải bản dựng dựng sẵn `file-locksmith-rs-windows-x64.zip` từ mục **Actions** hoặc **Releases** trên GitHub.
2. Giải nén `file-locksmith.exe` và `locksmith.exe` vào một thư mục cố định (ví dụ: `C:\Tools\FileLocksmith\`).
3. Đăng ký menu chuột phải Windows Explorer (không cần quyền Administrator):
   ```powershell
   .\locksmith.exe install
   ```
   *(Hoặc chạy trực tiếp `.\file-locksmith.exe --install`.)*
4. Khi muốn gỡ bỏ khỏi menu chuột phải:
   ```powershell
   .\locksmith.exe uninstall
   ```

> **Lưu ý trên Windows 11:** Mục **Unlock with File Locksmith** nằm trong menu **Show more options** (`Shift + F10`), hoặc hiển thị ngay ở menu chính nếu bạn đang dùng giao diện menu chuột phải cổ điển.

## Hướng dẫn sử dụng CLI (`locksmith.exe`)

```powershell
# Kiểm tra tiến trình đang khóa tệp hoặc thư mục (mã thoát: 0 = không khóa, 2 = đang bị khóa, 1 = lỗi)
locksmith check "C:\DuAn\data.db" "C:\DuAn\thu_muc_thu_nghiem"

# Xuất kết quả dạng JSON để tích hợp script
locksmith check "C:\DuAn\data.db" --json

# Kết thúc các tiến trình đang giữ khóa (có xác nhận, tự bảo vệ tiến trình hệ thống)
locksmith kill "C:\DuAn\thu_muc_thu_nghiem"

# Bỏ qua hỏi xác nhận và tự động khởi động lại Explorer nếu explorer.exe giữ khóa
locksmith kill "C:\DuAn\thu_muc_thu_nghiem" --yes --restart-explorer

# Khởi động lại Windows Explorer thủ công
locksmith restart-explorer

# Kiểm tra trạng thái quyền Quản trị và menu chuột phải
locksmith status
```

## Tự biên dịch từ mã nguồn

Yêu cầu cài đặt [Rust toolchain](https://rustup.rs/) (khuyên dùng Rust 1.88+ / edition 2024 trên Windows MSVC):

```powershell
# Chạy toàn bộ unit test và integration test khóa tệp thật trên Windows
cargo test --workspace

# Biên dịch bản release tối ưu kích thước (LTO + strip)
cargo build --workspace --release
```

Hai tệp thực thi đầu ra nằm tại:
- `target\release\file-locksmith.exe` (Giao diện GUI)
- `target\release\locksmith.exe` (Giao diện CLI)

## Kiến trúc hệ thống

Xem chi tiết kiến trúc các crate, cơ chế quét handle chống deadlock và quy trình IPC gộp đa chọn tại [docs/architecture.md](docs/architecture.md).

## Giấy phép

Phát hành theo giấy phép [MIT](LICENSE).
