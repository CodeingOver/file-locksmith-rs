//! Non-Windows stubs so `cargo test` runs cleanly on Linux/macOS hosts.

use crate::{
    IpcStartup, LocksmithError, Result, RgbaIcon, ScanOptions, ScanReport, Win11InstallMethod,
};
use std::path::{Path, PathBuf};

pub struct IpcServerInner;

pub fn scan_paths(_paths: &[PathBuf], _options: &ScanOptions) -> Result<ScanReport> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn terminate_process_checked(_pid: u32, _expected_creation_time: Option<u64>) -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn restart_explorer() -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn open_file_location(_path: &Path) -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn is_elevated() -> bool {
    false
}

pub fn relaunch_elevated(_exe_path: &Path, _paths: &[PathBuf]) -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn extract_process_icon(_exe_path: &Path) -> Option<RgbaIcon> {
    None
}

pub fn install_context_menu(_gui_exe_path: &Path) -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn uninstall_context_menu() -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn is_context_menu_installed() -> bool {
    false
}

pub fn install_win11_context_menu(_install_dir: &Path) -> Result<Win11InstallMethod> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn uninstall_win11_context_menu() -> Result<()> {
    Err(LocksmithError::UnsupportedPlatform)
}

pub fn is_win11_context_menu_installed() -> bool {
    false
}

pub fn is_developer_mode_enabled() -> bool {
    false
}

pub fn is_windows_11() -> bool {
    false
}

pub fn is_windows_dark_mode() -> bool {
    true
}

pub fn init_single_instance_ipc(
    _initial_paths: &[PathBuf],
    _pipe_override: Option<&str>,
) -> Result<IpcStartup> {
    Err(LocksmithError::UnsupportedPlatform)
}
