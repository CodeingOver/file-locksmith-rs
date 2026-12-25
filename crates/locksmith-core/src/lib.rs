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
    platform::terminate_process(pid)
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

/// Reads newline-separated target paths from a temporary response file created by `relaunch_elevated`,
/// and immediately deletes the temp file.
pub fn read_and_remove_paths_file(path: &Path) -> Result<Vec<PathBuf>> {
    let content = std::fs::read_to_string(path)?;
    let _ = std::fs::remove_file(path);
    let paths = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect();
    Ok(paths)
}

/// Writes newline-separated target paths to a unique temporary file and returns its path.
pub fn write_temp_paths_file(paths: &[PathBuf]) -> Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let file_path = std::env::temp_dir().join(format!("file-locksmith-paths-{pid}-{nanos}.txt"));
    let body = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&file_path, body)?;
    Ok(file_path)
}
