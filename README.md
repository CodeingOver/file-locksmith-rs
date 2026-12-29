# File Locksmith (Rust)

Công cụ tìm và giải phóng tệp tin hoặc thư mục đang bị khóa trên Windows, lấy cảm hứng từ **Microsoft PowerToys File Locksmith** và viết hoàn toàn bằng **Rust** với mức tiêu thụ **0 MB RAM nền**.

## Tính năng chính

- **Không chạy tiến trình nền (0 MB RAM nền):** Chỉ khởi chạy khi bạn nhấp chuột phải trong Windows Explorer hoặc gọi từ dòng lệnh, thoát hoàn toàn ngay khi đóng cửa sổ. Phần mở rộng menu Windows 11 (`locksmith_shell_ext.dll`) chạy qua `com:SurrogateServer` và tự giải phóng ngay sau khi thực thi.
- **Hiện thẳng trên menu chuột phải mới của Windows 11:** Tích hợp COM `IExplorerCommand` + Sparse MSIX hiển thị trực tiếp mục **Unlock with File Locksmith** ở cấp đầu tiên của menu Windows 11 cho cả tệp tin (`*`), thư mục (`Directory`) và nền thư mục (`Directory\Background`), đồng thời vẫn hỗ trợ chế độ Classic HKCU cho Windows 10.
- **Quét đầy đủ tệp và thư mục (tương đương PowerToys):**
  - Quét bảng handle của nhân Windows (`NtQuerySystemInformation` + `DuplicateHandle` + `GetFinalPathNameByHandleW`) kèm tối ưu lọc `ObjectTypeIndex` động cho đối tượng `File`, chuẩn hóa tên ngắn 8.3/symlink và worker chống treo (anti-deadlock timeout) đối với named pipe đồng bộ.
  - Quét thư mục đệ quy, bao gồm cả tệp con bên trong và tiến trình đang đặt thư mục làm việc hiện tại (`CWD`).
  - Quét các mô-đun `.exe` / `.dll` đang nạp trong bộ nhớ (`EnumProcessModulesEx`).
  - Kết hợp thêm **Windows Restart Manager API** cho tệp lẻ để tăng độ phủ khi chạy không có quyền Quản trị.
- **Luôn chạy quyền Quản trị viên (Administrator):** `file-locksmith.exe` yêu cầu `requireAdministrator` và được mở qua `ShellExecuteExW("runas")`, tự động kích hoạt `SeDebugPrivilege` để phát hiện đầy đủ tiến trình của hệ thống, dịch vụ và người dùng khác.
- **Giao diện Fluent Dark/Light (`file-locksmith.exe`):**
  - Tự động đồng bộ chế độ Sáng/Tối theo cài đặt Windows, hiển thị biểu tượng ứng dụng gốc, `PID`, tài khoản sở hữu, danh sách tệp đang bị giữ (mở rộng/thu gọn).
  - Hỗ trợ tìm kiếm/lọc nhanh, mở thư mục chứa tệp `.exe` (`Open file location`), sao chép `PID`/đường dẫn và kéo-thả tệp/thư mục trực tiếp vào cửa sổ.
  - Gộp nhiều tệp/thư mục chọn cùng lúc vào **một cửa sổ duy nhất**.
- **An toàn hệ thống:** Cảnh báo xác nhận trước khi tắt tiến trình hệ thống quan trọng (`csrss.exe`, `lsass.exe`, `svchost.exe`, v.v.) và cung cấp nút **Restart Explorer** chuyên biệt khi `explorer.exe` giữ khóa.
- **Giao diện dòng lệnh đầy đủ (`locksmith.exe`):** Hỗ trợ tự động hóa script với mã thoát chuẩn và xuất JSON (`--json`).

## Cài đặt nhanh

1. Tải bản dựng dựng sẵn `file-locksmith-rs-windows-x64.zip` từ mục **Actions** hoặc **Releases** trên GitHub.
2. Giải nén **toàn bộ nội dung** (giữ `file-locksmith.exe`, `locksmith.exe`, `locksmith_shell_ext.dll`, `AppxManifest.xml`, `FileLocksmithContextMenu.msix`, `FileLocksmithContextMenu.cer` và thư mục `Assets\` nằm cùng nhau) vào một thư mục cố định (ví dụ: `C:\Tools\FileLocksmith\`).
3. Đăng ký menu chuột phải Windows Explorer và làm mới Explorer ngay lập tức:
   ```powershell
   .\locksmith.exe install --restart-explorer
   ```
   - **Trên Windows 11:** Lệnh tự động cài đặt **menu chuột phải mới (cấp đầu tiên)**:
     - Nếu máy đang bật **Developer Mode** (*Settings → System → For developers*), chương trình đăng ký trực tiếp `AppxManifest.xml` không cần quyền Quản trị và không cần chứng chỉ.
     - Nếu máy **không** bật Developer Mode, chương trình tự xin UAC 1 lần để tin cậy chứng chỉ công khai `FileLocksmithContextMenu.cer` rồi cài gói Sparse MSIX đã ký `FileLocksmithContextMenu.msix`.
   - **Nếu muốn chọn chế độ thủ công:**
     ```powershell
     .\locksmith.exe install --mode win11 --restart-explorer   # Chỉ menu mới Windows 11
     .\locksmith.exe install --mode classic                    # Chỉ menu cổ điển HKCU (Show more options)
     .\locksmith.exe install --mode both --restart-explorer    # Hiện ở cả hai menu
     ```
4. Khi muốn gỡ bỏ hoàn toàn khỏi cả menu mới lẫn menu cũ:
   ```powershell
   .\locksmith.exe uninstall --restart-explorer
   ```

## Cập nhật nhanh (1 lệnh)

Mỗi bản dựng đậu trên nhánh `main` được tự động xuất bản lên **GitHub Releases (`latest`)** kèm `SHA256SUMS.txt`. Để cập nhật nhanh trong thư mục cài đặt:

```powershell
.\update.ps1
```

- Tự so sánh mã commit đang cài với bản phát hành mới nhất (nếu đã khớp và đủ tệp sẽ báo `Already up to date`, không tải lại thừa; hỗ trợ `-Force` để cài đè bắt buộc).
- Đối chiếu mã băm **SHA-256**, tự đổi tên các tệp đang bị giữ khóa sang `.old` rồi thay thế an toàn mà không cần nhúng mã tải mạng vào `.exe`.
- Thêm `-RestartExplorer` nếu muốn tự động khởi động lại Explorer ngay sau khi cập nhật. Dùng `.\locksmith.exe --version` hoặc `.\locksmith.exe status` để xem phiên bản kèm mã commit và ngày build.

## Ký số cố định bằng chứng chỉ cá nhân (Tùy chọn)

Mặc định CI tạo chứng chỉ tự ký tạm để ký `FileLocksmithContextMenu.msix`. Nếu muốn CI tự động ký cố định **toàn bộ 4 tệp** (`file-locksmith.exe`, `locksmith.exe`, `locksmith_shell_ext.dll`, `FileLocksmithContextMenu.msix`) bằng cùng một chứng chỉ (hộp thoại UAC trên máy bạn chuyển sang màu xanh `Verified publisher` sau 1 lần tin cậy `.cer`):

1. Tạo chứng chỉ tự ký 1 lần trên máy Windows (PowerShell) và xuất Base64:
   ```powershell
   $pwd = "MatKhauManhCuaBan"
   $cert = New-SelfSignedCertificate -Type Custom -Subject "CN=CodeingOver" -KeyUsage DigitalSignature -CertStoreLocation "Cert:\CurrentUser\My" -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3","2.5.29.19={text}") -NotAfter (Get-Date).AddYears(10)
   Export-PfxCertificate -Cert $cert -FilePath .\sign.pfx -Password (ConvertTo-SecureString $pwd -AsPlainText -Force) | Out-Null
   Export-Certificate -Cert $cert -FilePath .\FileLocksmithContextMenu.cer | Out-Null
   [Convert]::ToBase64String([IO.File]::ReadAllBytes(".\sign.pfx")) | Set-Clipboard
   ```
2. Nạp 2 GitHub Actions Secrets vào kho mã nguồn (`SIGN_PFX_BASE64` = nội dung trong clipboard, `SIGN_PFX_PASSWORD` = `$pwd`), xóa `.\sign.pfx` trên máy và import `FileLocksmithContextMenu.cer` 1 lần vào `LocalMachine\Root` + `LocalMachine\TrustedPeople`.

## Hướng dẫn sử dụng CLI (`locksmith.exe`)

```powershell
# Kiểm tra tiến trình đang khóa tệp hoặc thư mục (mã thoát: 0 = không khóa, 2 = đang bị khóa, 1 = lỗi)
locksmith check "C:\DuAn\data.db" "C:\DuAn\thu_muc_thu_nghiem"

# Xuất kết quả dạng JSON để tích hợp script
locksmith check "C:\DuAn\data.db" --json

# Kết thúc các tiến trình đang giữ khóa (có xác nhận, tự bảo vệ tiến trình hệ thống & chống PID reuse)
locksmith kill "C:\DuAn\thu_muc_thu_nghiem"

# Bỏ qua hỏi xác nhận và tự động khởi động lại Explorer nếu explorer.exe giữ khóa
locksmith kill "C:\DuAn\thu_muc_thu_nghiem" --yes --restart-explorer

# Khởi động lại Windows Explorer thủ công
locksmith restart-explorer

# Kiểm tra quyền Quản trị, Developer Mode, trạng thái menu Win11/Classic và toàn vẹn tệp cài đặt
locksmith status
```

## Tự biên dịch từ mã nguồn

Yêu cầu cài đặt [Rust toolchain](https://rustup.rs/) (khuyên dùng Rust 1.88+ / edition 2024 trên Windows MSVC):

```powershell
# Chạy toàn bộ unit test, test COM IExplorerCommand và integration test khóa tệp thật trên Windows
cargo test --workspace

# Biên dịch bản release tối ưu kích thước (LTO + strip)
cargo build --workspace --release
```

Ba tệp nhị phân đầu ra nằm tại:
- `target\release\file-locksmith.exe` (Giao diện GUI)
- `target\release\locksmith.exe` (Giao diện CLI)
- `target\release\locksmith_shell_ext.dll` (COM Shell Extension cho menu mới Windows 11)

## Kiến trúc hệ thống

Xem chi tiết kiến trúc các crate, cơ chế quét handle chống deadlock, COM `IExplorerCommand` và Sparse MSIX tại [docs/architecture.md](docs/architecture.md).

## Giấy phép

Phát hành theo giấy phép [MIT](LICENSE).
