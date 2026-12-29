# Kiến trúc hệ thống `file-locksmith-rs`

Tài liệu này mô tả cấu trúc mã nguồn, cơ chế dò tìm tiến trình khóa tệp/thư mục trên nhân Windows, phần mở rộng menu chuột phải mới của Windows 11 và các quyết định thiết kế an toàn của `file-locksmith-rs`.

## 1. Cấu trúc Cargo Workspace

Dự án được tổ chức thành 4 crate độc lập nhằm tách biệt rõ lõi Win32/NT, giao diện người dùng và COM Shell Extension:

| Crate | Đầu ra | Trách nhiệm |
| :--- | :--- | :--- |
| `crates/locksmith-core` | Thư viện nội bộ | Bộ quét khóa đa tầng (Kernel Handle, Loaded Module, Restart Manager), chuẩn hóa đường dẫn NT, phân loại rủi ro tiến trình, trích xuất biểu tượng, đăng ký Registry `HKCU`, đăng ký Sparse MSIX Windows 11 và Named Pipe IPC. |
| `crates/locksmith-cli` | `locksmith.exe` | Ứng dụng dòng lệnh (console subsystem) dùng `clap`, đảm bảo pipe `stdout`/`stderr` và mã thoát chuẩn trên PowerShell/`cmd.exe`. |
| `crates/locksmith-gui` | `file-locksmith.exe` | Ứng dụng giao diện Windows (GUI subsystem `#![windows_subsystem = "windows"]`) dùng `eframe`/`egui` với bộ dựng nhẹ `glow` (OpenGL) theo phong cách Fluent Dark/Light, không làm nháy cửa sổ dòng lệnh khi gọi từ Explorer. |
| `crates/locksmith-shell-ext` | `locksmith_shell_ext.dll` | COM Shell Extension (`IExplorerCommand` + `IObjectWithSite` + `IClassFactory`) kết hợp Sparse MSIX (`win11/AppxManifest.xml`) để hiển thị trực tiếp trên menu chuột phải mới của Windows 11. |

## 2. Cơ chế dò khóa đa tầng

```mermaid
flowchart TD
    Input["Danh sách tệp / thư mục đầu vào"] --> Resolve["Chuẩn hóa DOS & truy vấn NT Kernel Path\n(GetFinalPathNameByHandleW VOLUME_NAME_NT)"]
    Resolve --> Matcher["PathMatcher\n(So khớp chính xác tệp & tiền tố đệ quy thư mục)"]

    subgraph Scanners ["3 nguồn dò khóa song hành"]
        H["1. Bảng Handle nhân Windows\nNtQuerySystemInformation(64) -> DuplicateHandle -> FileNameQueryWorker"]
        M["2. Mô-đun nạp trong bộ nhớ\nEnumProcessModulesEx(LIST_MODULES_ALL) + QueryFullProcessImageNameW"]
        R["3. Windows Restart Manager\nRmStartSession -> RmRegisterResources -> RmGetList"]
    end

    H --> Matcher
    M --> Matcher
    R --> Merge["Hợp nhất theo PID + Nguồn khóa + Metadata & Phân loại rủi ro"]
    Matcher --> Merge
```

### Tối ưu lọc `ObjectTypeIndex` động
Trên Windows, chỉ số `ObjectTypeIndex` của đối tượng nhân loại `File` không cố định giữa các phiên bản hệ điều hành nhưng cố định trong suốt một phiên khởi động. Trước khi duyệt hàng trăm nghìn handle của toàn hệ thống:
1. Chương trình mở một handle thăm dò nhẹ tới `\\.\NUL` rồi chụp `SystemExtendedHandleInformation`.
2. Tìm chính handle thăm dò thuộc `PID` hiện tại trong bản chụp để đọc ra `file_type_index`.
3. Bỏ qua ngay toàn bộ các handle có `object_type_index != file_type_index` trước khi gọi `OpenProcess` hay `DuplicateHandle`, giảm đáng kể thời gian quét. Nếu không tìm thấy handle thăm dò, hệ thống tự động quay về cơ chế kiểm tra `NtQueryObject(ObjectTypeInformation)` và lưu bộ đệm sau lần khớp đầu tiên.

### Cơ chế chống treo (`FileNameQueryWorker`)
Cả `GetFileType`, `GetFinalPathNameByHandleW` lẫn `NtQueryObject(ObjectNameInformation)` đều có thể bị treo vô thời hạn trên một số handle pipe đồng bộ đang có I/O chờ. Thay vì dùng `TerminateThread` (dễ gây hỏng heap hoặc khóa đồng bộ), `worker.rs` sử dụng một luồng phụ tái sử dụng giao tiếp qua Win32 Event, bộ đệm căn lề 8 byte (`Vec<u64>`) và máy trạng thái nguyên tử (`IDLE` → `BUSY` → `DONE` / `ABANDONED`):
- Nếu truy vấn vượt quá ngưỡng thời gian (mặc định `75 ms`), luồng gọi chính gửi `CancelSynchronousIo` tới luồng worker (chờ 15 ms) để giải phóng pipe treo mà không rò rỉ luồng. Chỉ khi driver bỏ qua hủy đồng bộ, luồng chính mới chuyển trạng thái nguyên tử sang `ABANDONED` (giới hạn tối đa 16 luồng bị bỏ rơi mỗi lần quét) và bàn giao quyền đóng `HANDLE` cho luồng phụ.
- Mọi thao tác `DuplicateHandle` chỉ yêu cầu quyền tối thiểu `0` thay vì `DUPLICATE_SAME_ACCESS`.

### So khớp đường dẫn theo tên nhân NT chuẩn hóa
Thay vì dựa vào ánh xạ ký tự ổ đĩa dễ lỗi với ổ `subst`, symlink, junction hay tên ngắn 8.3 (ví dụ `RUNNER~1` khi tiến trình mở tệp qua `%TEMP%`), mọi tệp/thư mục đích và mọi handle đĩa đều được chuẩn hóa qua `GetFinalPathNameByHandleW(..., FILE_NAME_NORMALIZED | VOLUME_NAME_NT)` (kèm fallback `NtQueryObject(ObjectNameInformation)`). Tiền tố thư mục được tính sẵn trong `PathMatcher` để tránh cấp phát lặp trên từng handle.

## 3. Tích hợp menu chuột phải mới Windows 11 (COM + Sparse MSIX) và Classic HKCU

### Menu chuột phải mới Windows 11 (`locksmith_shell_ext.dll` + Sparse MSIX)
Windows 11 chỉ cho phép hiển thị mục ở menu chuột phải cấp đầu tiên khi ứng dụng có **Package Identity** và cài đặt giao diện COM `IExplorerCommand`:
- **Sparse MSIX (`win11/AppxManifest.xml`):** Khai báo `<uap10:AllowExternalContent>true</uap10:AllowExternalContent>`, đăng ký `desktop4:FileExplorerContextMenus` cho cả `*` (tệp tin), `Directory` (thư mục) và `Directory\Background` (nền thư mục), đồng thời ánh xạ CLSID `{7C4D8E21-9A6B-4F3D-B210-5E8F3C1A6D42}` qua `<com:SurrogateServer>` tới `locksmith_shell_ext.dll`.
- **Chạy qua Surrogate (`dllhost.exe`) để không giữ khóa DLL & tốn 0 RAM nền:** Explorer không nạp trực tiếp DLL vào `explorer.exe`. Ngay khi COM release toàn bộ đối tượng và `DllCanUnloadNow()` trả `S_OK`, tiến trình surrogate tự thoát.
- **Hỗ trợ đa chọn, nền thư mục & cảnh báo thiếu tệp:** Khi nhấp chuột phải vào nhiều tệp/thư mục, Windows truyền toàn bộ `IShellItemArray` vào một lần gọi `Invoke` duy nhất. Khi nhấp vào nền thư mục (`Directory\Background`), DLL đọc thư mục hiện hành qua `IObjectWithSite` → `IServiceProvider(SID_STopLevelBrowser)` → `IShellBrowser` → `IFolderView::GetFolder`. Nếu `file-locksmith.exe` bị thiếu (ví dụ do Windows Defender cách ly), DLL hiển thị ngay hộp thoại `MessageBoxW` hướng dẫn khắc phục thay vì im lặng. Danh sách đường dẫn được tạo nguyên tử (`create_new`) trong `%TEMP%` và mở `file-locksmith.exe --paths-file` bằng `ShellExecuteExW("runas")`.
- **Chiến lược cài đặt an toàn (`win11_menu.rs`):** Mọi lệnh PowerShell đều gọi đường dẫn tuyệt đối `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` với `-EncodedCommand` (UTF-16LE Base64) để triệt tiêu nguy cơ tiêm lệnh:
  1. Nếu Windows bật **Developer Mode**: đăng ký trực tiếp `AppxManifest.xml` qua `Add-AppxPackage -Register -ExternalLocation` (không cần Admin, không cần chứng chỉ).
  2. Nếu tắt Developer Mode: tự động tin cậy chứng chỉ công khai `FileLocksmithContextMenu.cer` (xin UAC 1 lần nếu chưa có quyền Admin) rồi đăng ký gói Sparse MSIX đã ký `FileLocksmithContextMenu.msix`.

### Menu cổ điển `HKCU` & gộp đa chọn (IPC)
- Trên Windows 10 hoặc khi người dùng chọn `--mode classic` / `--mode both`, `registry.rs` ghi khóa `Unlock with File Locksmith` vào `HKCU\Software\Classes\*\shell`, `Directory\shell` và `Directory\Background\shell`.
- Khi Explorer khởi chạy nhiều tiến trình `file-locksmith.exe` song song, `ipc.rs` dùng Mutex khởi tạo ngắn hạn và Named Pipe (`\\.\pipe\FileLocksmithRs_s<session>_...`) có cờ `PIPE_REJECT_REMOTE_CLIENTS`, giới hạn đọc tối đa `1 MiB` và hủy đồng bộ `CancelSynchronousIo` khi đóng cửa sổ.

## 4. Quyền Administrator (UAC), chống PID reuse và bảo vệ tiến trình hệ thống

- **Khởi chạy luôn ở quyền Quản trị viên:** `file-locksmith.exe` nhúng `requestedExecutionLevel level="requireAdministrator"` trong `app.manifest`, kết hợp `ShellExecuteExW("runas")` từ `locksmith_shell_ext.dll` để luôn nâng quyền qua UAC ngay khi mở và tự bật `SeDebugPrivilege` trước mỗi lần quét.
- **Bảo vệ `--paths-file` dưới quyền Admin:** `read_and_remove_paths_file` chỉ xóa tệp sau khi xác minh tệp là tệp thường (không phải symlink), nằm trực tiếp trong `%TEMP%` và mang tên `file-locksmith-*.txt`.
- **Chống diệt nhầm do PID reuse (`GetProcessTimes`):** Mỗi kết quả quét lưu mốc `creation_time` của tiến trình; trước khi gọi `TerminateProcess`, `terminate_process_checked` xác minh lại mốc tạo tiến trình còn khớp.
- **Phân loại rủi ro (`safety.rs`) & khởi động lại Explorer an toàn:** Các tiến trình lõi (`csrss.exe`, `lsass.exe`, `svchost.exe`, `vmmemwsl`, `securityhealthservice.exe`, v.v.) yêu cầu xác nhận riêng. Khi khởi động lại `explorer.exe` từ tiến trình Admin, `restart_explorer()` chờ Winlogon tự phục hồi shell ở mức Medium IL trước khi fallback sang `%SystemRoot%\explorer.exe`.
