# Kiến trúc hệ thống `file-locksmith-rs`

Tài liệu này mô tả cấu trúc mã nguồn, cơ chế dò tìm tiến trình khóa tệp/thư mục trên nhân Windows và các quyết định thiết kế an toàn của `file-locksmith-rs`.

## 1. Cấu trúc Cargo Workspace

Dự án được tổ chức thành 3 crate độc lập nhằm tách biệt hoàn toàn logic Win32/NT khỏi tầng giao diện:

| Crate | Đầu ra | Trách nhiệm |
| :--- | :--- | :--- |
| `crates/locksmith-core` | Thư viện nội bộ | Bộ quét khóa đa tầng (Kernel Handle, Loaded Module, Restart Manager), chuẩn hóa đường dẫn NT, phân loại rủi ro tiến trình, trích xuất biểu tượng, đăng ký Registry `HKCU` và Named Pipe IPC. |
| `crates/locksmith-cli` | `locksmith.exe` | Ứng dụng dòng lệnh (console subsystem) dùng `clap`, đảm bảo pipe `stdout`/`stderr` và mã thoát chuẩn trên PowerShell/`cmd.exe`. |
| `crates/locksmith-gui` | `file-locksmith.exe` | Ứng dụng giao diện Windows (GUI subsystem `#![windows_subsystem = "windows"]`) dùng `eframe`/`egui` theo phong cách Fluent Dark/Light, không làm nháy cửa sổ dòng lệnh khi gọi từ Explorer. |

## 2. Cơ chế dò khóa đa tầng

```mermaid
flowchart TD
    Input["Danh sách tệp / thư mục đầu vào"] --> Resolve["Chuẩn hóa DOS & truy vấn NT Kernel Path\n(CreateFileW + NtQueryObject)"]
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
Cả `GetFileType`, `GetFinalPathNameByHandleW` lẫn `NtQueryObject(ObjectNameInformation)` đều có thể bị treo vô thời hạn trên một số handle pipe đồng bộ đang có I/O chờ. Thay vì dùng `TerminateThread` (dễ gây hỏng heap hoặc khóa đồng bộ), `worker.rs` sử dụng một luồng phụ tái sử dụng giao tiếp qua Win32 Event và máy trạng thái nguyên tử (`IDLE` → `BUSY` → `DONE` / `ABANDONED`):
- Nếu truy vấn vượt quá ngưỡng thời gian (mặc định `75 ms`), luồng gọi chính chuyển trạng thái nguyên tử sang `ABANDONED`, bàn giao quyền sở hữu `HANDLE` cho luồng bị treo để luồng đó tự đóng nếu thoát được sau này, rồi khởi tạo luồng phụ mới cho các handle tiếp theo.

### So khớp đường dẫn theo tên nhân NT chuẩn hóa
Thay vì dựa vào ánh xạ ký tự ổ đĩa dễ lỗi với ổ `subst`, symlink, junction hay tên ngắn 8.3 (ví dụ `RUNNER~1` khi tiến trình mở tệp qua `%TEMP%`), mọi tệp/thư mục đích và mọi handle đĩa đều được chuẩn hóa qua `GetFinalPathNameByHandleW(..., FILE_NAME_NORMALIZED | VOLUME_NAME_NT)` (kèm fallback `NtQueryObject(ObjectNameInformation)`). Cách này tự động mở rộng toàn bộ tên ngắn 8.3, symlink và junction về cùng một đường dẫn thiết bị nhân (ví dụ `\Device\HarddiskVolume3\...`), so khớp tiền tố không phân biệt hoa/thường an toàn với Unicode (bao gồm tiếng Việt có dấu) và tái tạo lại đường dẫn DOS thân thiện khi trả kết quả.

## 3. Tích hợp Explorer không chạy nền và gộp đa chọn (IPC)

- **Đăng ký Registry `HKCU`:** `registry.rs` ghi trực tiếp khóa `Unlock with File Locksmith` vào `HKCU\Software\Classes\*\shell`, `Directory\shell` và `Directory\Background\shell`. Windows gọi thẳng `file-locksmith.exe "%1"` khi cần mà không cần dịch vụ nền.
- **Gộp nhiều tệp chọn cùng lúc:** Khi chọn nhiều tệp trong Explorer, Windows khởi chạy nhiều tiến trình `file-locksmith.exe` gần như đồng thời. `ipc.rs` dùng một Mutex khởi tạo ngắn hạn (`Local\FileLocksmithRs_..._InitMutex`) để phân định tiến trình chính:
  - Tiến trình đầu tiên mở Named Pipe (`\\.\pipe\FileLocksmithRs_...`) ngay trong vùng khóa Mutex rồi hiển thị cửa sổ GUI.
  - Các tiến trình đến sau kết nối tới Pipe, gửi danh sách đường dẫn UTF-8 rồi thoát ngay lập tức.
  - Cửa sổ chính gộp danh sách và tự quét lại sau khoảng trễ ngắn (`120 ms`). Khi người dùng đóng cửa sổ, Pipe bị đóng hoàn toàn và không để lại bất kỳ tiến trình nền nào.

## 4. Nâng quyền UAC và bảo vệ tiến trình hệ thống

- **Nâng quyền an toàn với đường dẫn dài:** Khi nhấn **Restart as administrator**, GUI đóng Named Pipe trước, ghi toàn bộ danh sách đường dẫn ra tệp tạm UTF-8 và gọi `ShellExecuteW("runas", ...)` kèm tham số `--paths-file`. Tiến trình mới đọc xong sẽ xóa ngay tệp tạm đó.
- **Phân loại rủi ro (`safety.rs`):** Mọi tiến trình được gán mức `Normal`, `Explorer` (`explorer.exe`) hoặc `Critical` (các tiến trình lõi như `System`, `csrss.exe`, `lsass.exe`, `services.exe`, `svchost.exe`, v.v.). Giao diện GUI hiển thị hộp thoại xác nhận cho nhóm `Critical` và thay nút `End task` bằng **Restart Explorer** cho `explorer.exe`.
