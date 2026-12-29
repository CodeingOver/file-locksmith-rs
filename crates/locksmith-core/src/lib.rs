pub mod matcher;
pub mod safety;

#[cfg(not(windows))]
mod stub;
#[cfg(windows)]
mod win;

#[cfg(not(windows))]
use stub as platform;
#[cfg(windows)]
use win as platform;

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;
use thiserror::Error;

pub use safety::{classify_process, risk_warning};

/// Semantic package version from `Cargo.toml` (e.g. `0.1.0`).
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 7-character Git commit SHA embedded at build time (e.g. `a3827bb`).
pub const BUILD_COMMIT: &str = env!("LOCKSMITH_GIT_SHA");
/// UTC build date in `YYYY-MM-DD` format.
pub const BUILD_DATE: &str = env!("LOCKSMITH_BUILD_DATE");
/// Full human-readable version string (e.g. `0.1.0 (a3827bb, 2026-12-29)`).
pub const BUILD_VERSION_FULL: &str = env!("LOCKSMITH_VERSION_FULL");

#[derive(Debug, Error)]
pub enum LocksmithError {
    #[error("No valid target paths were provided")]
    EmptyPaths,

    #[error("Path does not exist: {0}")]
    PathNotFound(String),

    #[error("Failed to open process {pid}: {message}")]
    OpenProcessFailed { pid: u32, message: String },

    #[error("Failed to terminate process {pid}: {message}")]
    TerminateFailed { pid: u32, message: String },

    #[error("Registry error: {0}")]
    Registry(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    #[error("Windows API error: {0}")]
    WinApi(String),

    #[error("Unsupported platform: File Locksmith requires Windows")]
    UnsupportedPlatform,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, LocksmithError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockSource {
    Handle,
    LoadedModule,
    RestartManager,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRisk {
    Normal,
    Explorer,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub user: String,
    pub user_sid: Option<String>,
    pub locked_files: Vec<String>,
    pub sources: Vec<LockSource>,
    pub risk: ProcessRisk,
    /// Process creation timestamp (Windows 64-bit FILETIME) used to guard against PID reuse.
    #[serde(default)]
    pub creation_time: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Timeout before abandoning a stalled kernel handle name query (default: 75 ms).
    pub handle_query_timeout: Duration,
    /// Whether to include Restart Manager as a supplementary scanner for files.
    pub use_restart_manager: bool,
    /// Whether to inspect loaded DLL/EXE modules of running processes.
    pub scan_loaded_modules: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            handle_query_timeout: Duration::from_millis(75),
            use_restart_manager: true,
            scan_loaded_modules: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target_paths: Vec<String>,
    pub processes: Vec<LockingProcess>,
    pub is_elevated: bool,
    pub elapsed_ms: u64,
    pub stalled_handles_skipped: usize,
    pub inaccessible_processes: usize,
}

#[derive(Debug, Clone)]
pub struct RgbaIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Summary of installation file presence inside the deployment directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallHealth {
    pub install_dir: String,
    /// Missing core GUI files (e.g. `file-locksmith.exe`).
    pub missing_gui_files: Vec<String>,
    /// Missing Windows 11 modern context menu files (`locksmith_shell_ext.dll`, manifest/msix, `Assets\*`).
    pub missing_win11_files: Vec<String>,
}

impl InstallHealth {
    pub fn is_gui_complete(&self) -> bool {
        self.missing_gui_files.is_empty()
    }

    pub fn is_win11_complete(&self) -> bool {
        self.missing_gui_files.is_empty() && self.missing_win11_files.is_empty()
    }

    pub fn all_missing(&self) -> Vec<&str> {
        self.missing_gui_files
            .iter()
            .chain(self.missing_win11_files.iter())
            .map(String::as_str)
            .collect()
    }
}

/// Verifies whether required runtime and Windows 11 shell extension files exist in `install_dir`.
pub fn check_install_files(install_dir: &Path) -> InstallHealth {
    let mut missing_gui_files = Vec::new();
    let mut missing_win11_files = Vec::new();

    if !install_dir.join("file-locksmith.exe").is_file() {
        missing_gui_files.push("file-locksmith.exe".to_string());
    }

    for rel in [
        "locksmith_shell_ext.dll",
        "Assets/StoreLogo.png",
        "Assets/Square44x44Logo.png",
        "Assets/Square150x150Logo.png",
        "Assets/app.ico",
    ] {
        let candidate = rel
            .split('/')
            .fold(install_dir.to_path_buf(), |p, part| p.join(part));
        if !candidate.is_file() {
            missing_win11_files.push(rel.replace('/', "\\"));
        }
    }

    let has_manifest = install_dir.join("AppxManifest.xml").is_file();
    let has_msix = install_dir.join("FileLocksmithContextMenu.msix").is_file();
    if !has_manifest && !has_msix {
        missing_win11_files.push("AppxManifest.xml / FileLocksmithContextMenu.msix".to_string());
    }

    InstallHealth {
        install_dir: matcher::normalize_windows_path(&install_dir.to_string_lossy()),
        missing_gui_files,
        missing_win11_files,
    }
}

/// Result of attempting to acquire the single-instance GUI role.
pub enum IpcStartup {
    /// This process is the primary GUI instance; receive paths pushed by secondary Explorer invocations.
    Primary {
        receiver: mpsc::Receiver<Vec<PathBuf>>,
        server: IpcServerGuard,
    },
    /// Another GUI instance is already running and accepted our paths; caller should exit immediately.
    ForwardedToExisting,
}

/// Drop guard that shuts down the short-lived Named Pipe listener when the GUI exits.
pub struct IpcServerGuard {
    _inner: platform::IpcServerInner,
}

/// Scans the given file and/or directory paths for locking processes.
pub fn scan_paths(paths: &[PathBuf], options: &ScanOptions) -> Result<ScanReport> {
    if paths.is_empty() {
        return Err(LocksmithError::EmptyPaths);
    }
    platform::scan_paths(paths, options)
}

/// Terminates a process by PID and waits briefly for it to exit.
pub fn terminate_process(pid: u32) -> Result<()> {
    platform::terminate_process_checked(pid, None)
}

/// Terminates a process by PID after optionally verifying its Windows creation timestamp
/// to prevent killing an unrelated process if Windows reused the PID.
pub fn terminate_process_checked(pid: u32, expected_creation_time: Option<u64>) -> Result<()> {
    platform::terminate_process_checked(pid, expected_creation_time)
}

/// Terminates Windows Explorer (`explorer.exe`) and relaunches it cleanly.
pub fn restart_explorer() -> Result<()> {
    platform::restart_explorer()
}

/// Opens Windows Explorer selecting the specified file or executable path.
pub fn open_file_location(path: &Path) -> Result<()> {
    platform::open_file_location(path)
}

/// Returns `true` if the current process is running with elevated Administrator privileges.
pub fn is_elevated() -> bool {
    platform::is_elevated()
}

/// Relaunches the specified executable elevated via UAC (`ShellExecuteW("runas")`),
/// forwarding target paths safely through a temporary UTF-8 response file.
pub fn relaunch_elevated(exe_path: &Path, paths: &[PathBuf]) -> Result<()> {
    platform::relaunch_elevated(exe_path, paths)
}

/// Extracts a 32x32 RGBA application icon for the given executable path.
pub fn extract_process_icon(exe_path: &Path) -> Option<RgbaIcon> {
    platform::extract_process_icon(exe_path)
}

/// How the Windows 11 modern context menu Sparse MSIX package was registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Win11InstallMethod {
    /// Registered loose `AppxManifest.xml` using Windows Developer Mode (no Admin / no cert).
    DeveloperModeManifest,
    /// Installed signed Sparse MSIX package with trusted certificate (works without Developer Mode).
    SignedSparseMsix,
}

/// Installs per-user HKCU Windows Explorer classic context menu entries for Files, Folders, and Folder Background.
pub fn install_context_menu(gui_exe_path: &Path) -> Result<()> {
    platform::install_context_menu(gui_exe_path)
}

/// Removes per-user HKCU Windows Explorer classic context menu entries.
pub fn uninstall_context_menu() -> Result<()> {
    platform::uninstall_context_menu()
}

/// Returns `true` if the per-user HKCU Windows Explorer classic context menu is currently installed.
pub fn is_context_menu_installed() -> bool {
    platform::is_context_menu_installed()
}

/// Installs the Windows 11 top-level File Explorer context menu (`IExplorerCommand` + Sparse MSIX).
pub fn install_win11_context_menu(install_dir: &Path) -> Result<Win11InstallMethod> {
    platform::install_win11_context_menu(install_dir)
}

/// Removes the Windows 11 top-level File Explorer Sparse MSIX context menu package.
pub fn uninstall_win11_context_menu() -> Result<()> {
    platform::uninstall_win11_context_menu()
}

/// Returns `true` if the Windows 11 modern context menu Sparse MSIX package is currently installed.
pub fn is_win11_context_menu_installed() -> bool {
    platform::is_win11_context_menu_installed()
}

/// Returns `true` if Windows Developer Mode is enabled.
pub fn is_developer_mode_enabled() -> bool {
    platform::is_developer_mode_enabled()
}

/// Returns `true` when running on Windows 11 (build >= 22000).
pub fn is_windows_11() -> bool {
    platform::is_windows_11()
}

/// Returns `true` if Windows is configured to use Dark Mode for apps (`AppsUseLightTheme == 0`).
pub fn is_windows_dark_mode() -> bool {
    platform::is_windows_dark_mode()
}

/// Coordinates multi-selected Explorer launches into a single GUI window with 0 background RAM when closed.
pub fn init_single_instance_ipc(
    initial_paths: &[PathBuf],
    pipe_override: Option<&str>,
) -> Result<IpcStartup> {
    platform::init_single_instance_ipc(initial_paths, pipe_override)
}

/// Encodes a PowerShell script as UTF-16LE Base64 for safe use with `-EncodedCommand`.
pub fn encode_powershell_command(script: &str) -> String {
    let mut bytes = Vec::with_capacity(script.len() * 2);
    for unit in script.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();

    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }

    match remainder {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }

    out
}

/// Checks whether `path` is a regular (non-symlink) File Locksmith response file directly inside `%TEMP%`.
fn is_safe_temp_paths_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower_name = file_name.to_ascii_lowercase();
    if !lower_name.starts_with("file-locksmith-") || !lower_name.ends_with(".txt") {
        return false;
    }

    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(canon_parent) = std::fs::canonicalize(parent) else {
        return false;
    };
    let Ok(canon_temp) = std::fs::canonicalize(std::env::temp_dir()) else {
        return false;
    };

    canon_parent == canon_temp
}

/// Reads newline-separated target paths from a temporary response file created by `relaunch_elevated`
/// or `locksmith_shell_ext.dll`, and deletes the file ONLY when it is verified to be a regular
/// `file-locksmith-*.txt` file directly inside `%TEMP%`.
pub fn read_and_remove_paths_file(path: &Path) -> Result<Vec<PathBuf>> {
    let is_safe = is_safe_temp_paths_file(path);
    let content = std::fs::read_to_string(path)?;
    if is_safe {
        let _ = std::fs::remove_file(path);
    }
    let paths = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect();
    Ok(paths)
}

/// Atomically writes newline-separated target paths to a unique temporary file (`create_new`)
/// inside `%TEMP%` and returns its path.
pub fn write_temp_paths_file(paths: &[PathBuf]) -> Result<PathBuf> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    let body = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir();

    for _ in 0..32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let file_path = temp_dir.join(format!("file-locksmith-paths-{pid}-{nanos}-{seq}.txt"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file_path)
        {
            Ok(mut f) => {
                f.write_all(body.as_bytes())?;
                return Ok(file_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(LocksmithError::Io(e)),
        }
    }

    Err(LocksmithError::WinApi(
        "Failed to allocate a unique temporary paths file".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_powershell_command_as_utf16le_base64() {
        // "abc" in UTF-16LE is [0x61, 0x00, 0x62, 0x00, 0x63, 0x00] -> "YQBiAGMA"
        assert_eq!(encode_powershell_command("abc"), "YQBiAGMA");
        // "Write-Host '$test'" verifies special chars survive cleanly with valid Base64 alphabet
        let encoded = encode_powershell_command("Write-Host '$test'");
        assert!(!encoded.is_empty());
        assert!(encoded.len().is_multiple_of(4));
        assert!(
            encoded
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        );
    }

    #[test]
    fn read_and_remove_paths_file_only_deletes_owned_temp_files() {
        let temp_file =
            write_temp_paths_file(&[PathBuf::from("C:\\Demo\\a.txt")]).expect("write temp file");
        assert!(temp_file.exists());
        let loaded = read_and_remove_paths_file(&temp_file).expect("read temp file");
        assert_eq!(loaded, vec![PathBuf::from("C:\\Demo\\a.txt")]);
        assert!(
            !temp_file.exists(),
            "owned temp file should be deleted after reading"
        );

        // An unprefixed file in %TEMP% must NOT be deleted even if passed to --paths-file.
        let unowned =
            std::env::temp_dir().join(format!("unrelated-user-file-{}.txt", std::process::id()));
        std::fs::write(&unowned, "C:\\Demo\\b.txt\n").expect("write unowned");
        let loaded_unowned = read_and_remove_paths_file(&unowned).expect("read unowned");
        assert_eq!(loaded_unowned, vec![PathBuf::from("C:\\Demo\\b.txt")]);
        assert!(
            unowned.exists(),
            "unrelated file must NOT be deleted by --paths-file"
        );
        let _ = std::fs::remove_file(&unowned);
    }

    #[test]
    fn check_install_files_reports_missing_and_complete_layouts() {
        let base =
            std::env::temp_dir().join(format!("file-locksmith-health-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("Assets")).expect("create test dir");

        let empty = check_install_files(&base);
        assert!(!empty.is_gui_complete());
        assert!(!empty.is_win11_complete());
        assert!(
            empty
                .missing_gui_files
                .contains(&"file-locksmith.exe".to_string())
        );

        for rel in [
            "file-locksmith.exe",
            "locksmith_shell_ext.dll",
            "AppxManifest.xml",
            "Assets/StoreLogo.png",
            "Assets/Square44x44Logo.png",
            "Assets/Square150x150Logo.png",
            "Assets/app.ico",
        ] {
            let p = rel
                .split('/')
                .fold(base.clone(), |acc, part| acc.join(part));
            std::fs::write(p, b"ok").expect("write stub");
        }

        let complete = check_install_files(&base);
        assert!(complete.is_gui_complete());
        assert!(complete.is_win11_complete());
        assert!(complete.all_missing().is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn build_metadata_has_valid_format() {
        assert!(!BUILD_VERSION.is_empty());
        assert!(!BUILD_COMMIT.is_empty());
        assert_eq!(BUILD_DATE.len(), 10);
        assert_eq!(&BUILD_DATE[4..5], "-");
        assert_eq!(&BUILD_DATE[7..8], "-");
        assert!(BUILD_VERSION_FULL.contains(BUILD_VERSION));
        assert!(BUILD_VERSION_FULL.contains(BUILD_COMMIT));
        assert!(BUILD_VERSION_FULL.contains(BUILD_DATE));
    }
}
