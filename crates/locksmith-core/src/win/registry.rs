//! Per-user HKCU Windows Explorer classic context menu registration (no Admin, 0 background RAM).

use super::ntdll::to_wide_null;
use crate::{LocksmithError, Result};
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegOpenKeyExW, RegSetValueExW,
};

const MENU_LABEL: &str = "Unlock with File Locksmith";

const CONTEXT_TARGETS: &[(&str, &str)] = &[
    (r"Software\Classes\*\shell\FileLocksmith", "%1"),
    (r"Software\Classes\Directory\shell\FileLocksmith", "%1"),
    (
        r"Software\Classes\Directory\Background\shell\FileLocksmith",
        "%V",
    ),
];

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

/// Registers "Unlock with File Locksmith" for Files, Folders, and Folder Background under `HKCU`.
pub fn install_context_menu(gui_exe_path: &Path) -> Result<()> {
    let exe_str = gui_exe_path.to_string_lossy();
    let icon_val = format!("{exe_str},0");

    for &(subkey, arg_placeholder) in CONTEXT_TARGETS {
        let key = create_hkcu_key(subkey)?;
        set_reg_sz(key.0, None, MENU_LABEL)?;
        set_reg_sz(key.0, Some("Icon"), &icon_val)?;
        if arg_placeholder == "%1" {
            set_reg_sz(key.0, Some("MultiSelectModel"), "Player")?;
        }

        let cmd_subkey = format!(r"{subkey}\command");
        let cmd_key = create_hkcu_key(&cmd_subkey)?;
        let command_line = format!("\"{exe_str}\" \"{arg_placeholder}\"");
        set_reg_sz(cmd_key.0, None, &command_line)?;
    }

    Ok(())
}

/// Removes all HKCU Explorer context menu entries registered by File Locksmith.
pub fn uninstall_context_menu() -> Result<()> {
    for &(subkey, _) in CONTEXT_TARGETS {
        let wide = to_wide_null(subkey);
        let status = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            return Err(LocksmithError::Registry(format!(
                "RegDeleteTreeW({subkey}) failed with code {status}"
            )));
        }
    }
    Ok(())
}

/// Returns `true` if all HKCU context menu entries are currently registered.
pub fn is_context_menu_installed() -> bool {
    CONTEXT_TARGETS.iter().all(|&(subkey, _)| {
        let cmd_subkey = format!(r"{subkey}\command");
        let wide = to_wide_null(&cmd_subkey);
        let mut hkey: HKEY = ptr::null_mut();
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS {
            let _guard = RegKeyGuard(hkey);
            true
        } else {
            false
        }
    })
}

fn create_hkcu_key(subkey: &str) -> Result<RegKeyGuard> {
    let wide = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            ptr::null_mut(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(LocksmithError::Registry(format!(
            "RegCreateKeyExW({subkey}) failed with code {status}"
        )));
    }
    Ok(RegKeyGuard(hkey))
}

fn set_reg_sz(hkey: HKEY, value_name: Option<&str>, data: &str) -> Result<()> {
    let wide_name = value_name.map(to_wide_null);
    let wide_data = to_wide_null(data);
    let byte_len = (wide_data.len() * std::mem::size_of::<u16>()) as u32;

    let status = unsafe {
        RegSetValueExW(
            hkey,
            wide_name.as_ref().map_or(ptr::null(), |v| v.as_ptr()),
            0,
            REG_SZ,
            wide_data.as_ptr().cast(),
            byte_len,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(LocksmithError::Registry(format!(
            "RegSetValueExW({value_name:?}) failed with code {status}"
        )));
    }
    Ok(())
}
