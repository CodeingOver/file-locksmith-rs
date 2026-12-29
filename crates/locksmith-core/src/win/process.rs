//! Windows process metadata, privilege elevation, termination, Explorer restart, and UAC helpers.

use super::ntdll::{OwnedHandle, last_os_error_message, to_wide_null};
use crate::{LocksmithError, Result, write_temp_paths_file};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, LUID, LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupAccountSidW,
    LookupPrivilegeValueW, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, SID_NAME_USE,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
    TokenElevation, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn system_root_file(relative: &str) -> PathBuf {
    let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(windir).join(relative)
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn query_handle_creation_time(proc_handle: HANDLE) -> Option<u64> {
    let mut created = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exited = created;
    let mut kernel = created;
    let mut user = created;
    let ok = unsafe {
        GetProcessTimes(
            proc_handle,
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    if ok != 0 {
        Some(filetime_to_u64(created))
    } else {
        None
    }
}

/// Returns the 64-bit Windows creation timestamp (`FILETIME`) for `pid`, if accessible.
pub fn process_creation_time(pid: u32) -> Option<u64> {
    if pid == 0 || pid == 4 {
        return None;
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = OwnedHandle::from_raw(raw)?;
    query_handle_creation_time(handle.raw())
}

/// Attempts to enable `SeDebugPrivilege` on the current process token (best-effort; succeeds when elevated).
pub fn enable_debug_privilege() {
    unsafe {
        let mut raw_token: HANDLE = ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        ) == 0
        {
            return;
        }
        let Some(token) = OwnedHandle::from_raw(raw_token) else {
            return;
        };

        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(ptr::null(), SE_DEBUG_NAME, &mut luid) == 0 {
            return;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        AdjustTokenPrivileges(
            token.raw(),
            0,
            &tp,
            std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
            ptr::null_mut(),
            ptr::null_mut(),
        );
    }
}

/// Returns `true` if the current process is running elevated as Administrator.
pub fn is_elevated() -> bool {
    unsafe {
        let mut raw_token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) == 0 {
            return false;
        }
        let Some(token) = OwnedHandle::from_raw(raw_token) else {
            return false;
        };

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token.raw(),
            TokenElevation,
            ptr::addr_of_mut!(elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[derive(Debug, Default, Clone)]
pub struct ProcessOwner {
    pub user: String,
    pub sid: Option<String>,
}

/// Resolves the Windows account name and SID string for a process ID.
pub fn pid_to_owner(pid: u32) -> ProcessOwner {
    let mut owner = ProcessOwner::default();
    if pid == 0 || pid == 4 {
        owner.user = "SYSTEM".to_string();
        return owner;
    }

    let proc_raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(proc_handle) = OwnedHandle::from_raw(proc_raw) else {
        return owner;
    };

    let mut raw_token: HANDLE = ptr::null_mut();
    if unsafe { OpenProcessToken(proc_handle.raw(), TOKEN_QUERY, &mut raw_token) } == 0 {
        return owner;
    }
    let Some(token) = OwnedHandle::from_raw(raw_token) else {
        return owner;
    };

    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return owner;
    }

    // Use 8-byte aligned storage for TOKEN_USER.
    let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf_bytes,
            &mut needed,
        )
    };
    if ok == 0 {
        return owner;
    }

    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let psid = token_user.User.Sid;

    let mut sid_ptr: *mut u16 = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(psid, &mut sid_ptr) } != 0 && !sid_ptr.is_null() {
        let len = unsafe {
            let mut l = 0usize;
            while *sid_ptr.add(l) != 0 {
                l += 1;
            }
            l
        };
        let slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
        owner.sid = Some(String::from_utf16_lossy(slice));
        unsafe {
            LocalFree(sid_ptr.cast());
        }
    }

    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use: SID_NAME_USE = 0;
    unsafe {
        LookupAccountSidW(
            ptr::null(),
            psid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut sid_use,
        );
    }
    if name_len == 0 || domain_len == 0 {
        return owner;
    }

    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len as usize];
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            psid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok != 0 {
        let user = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain_buf[..domain_len as usize]);
        owner.user = if domain.is_empty() {
            user
        } else {
            format!("{domain}\\{user}")
        };
    }

    owner
}

/// Terminates the process identified by `pid`, optionally verifying its Windows creation timestamp
/// to avoid terminating an unrelated process if Windows reused the PID after the last scan.
pub fn terminate_process_checked(pid: u32, expected_creation_time: Option<u64>) -> Result<()> {
    let desired_access = if expected_creation_time.is_some() {
        PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    } else {
        PROCESS_TERMINATE | PROCESS_SYNCHRONIZE
    };
    let raw = unsafe { OpenProcess(desired_access, 0, pid) };
    let handle = OwnedHandle::from_raw(raw).ok_or_else(|| LocksmithError::OpenProcessFailed {
        pid,
        message: last_os_error_message(),
    })?;

    if let Some(expected) = expected_creation_time
        && let Some(actual) = query_handle_creation_time(handle.raw())
        && actual != expected
    {
        return Err(LocksmithError::TerminateFailed {
            pid,
            message: "Process already exited and its PID was reused by a different process. Click Reload to refresh.".into(),
        });
    }

    let ok = unsafe { TerminateProcess(handle.raw(), 1) };
    if ok == 0 {
        return Err(LocksmithError::TerminateFailed {
            pid,
            message: last_os_error_message(),
        });
    }

    let wait = unsafe { WaitForSingleObject(handle.raw(), 2500) };
    if wait != WAIT_OBJECT_0 {
        return Err(LocksmithError::TerminateFailed {
            pid,
            message: "Process did not exit within timeout".into(),
        });
    }

    Ok(())
}

/// Terminates all running `explorer.exe` instances and lets Winlogon (`AutoRestartShell`)
/// relaunch the shell at its proper Medium integrity level before falling back to spawning it.
pub fn restart_explorer() -> Result<()> {
    let processes = super::modules::enumerate_processes()?;
    let explorer_pids: Vec<u32> = processes
        .into_iter()
        .filter(|p| p.name.eq_ignore_ascii_case("explorer.exe"))
        .map(|p| p.pid)
        .collect();

    for pid in &explorer_pids {
        let _ = terminate_process_checked(*pid, None);
    }

    // Give Winlogon up to ~1.8s to automatically restart explorer.exe at normal Medium IL
    // (avoids spawning an elevated shell or an extra blank Explorer window when GUI runs as Admin).
    for _ in 0..12 {
        std::thread::sleep(std::time::Duration::from_millis(150));
        if let Ok(current) = super::modules::enumerate_processes()
            && current.iter().any(|p| {
                p.name.eq_ignore_ascii_case("explorer.exe") && !explorer_pids.contains(&p.pid)
            })
        {
            return Ok(());
        }
    }

    // Fallback when AutoRestartShell is disabled: launch %SystemRoot%\explorer.exe explicitly.
    Command::new(system_root_file("explorer.exe")).spawn()?;
    Ok(())
}

/// Launches Windows Explorer (`%SystemRoot%\explorer.exe`) highlighting the specified file path.
pub fn open_file_location(path: &Path) -> Result<()> {
    let clean = path.to_string_lossy().replace('"', "");
    Command::new(system_root_file("explorer.exe"))
        .raw_arg(format!("/select,\"{clean}\""))
        .spawn()?;
    Ok(())
}

/// Relaunches the executable elevated via UAC (`ShellExecuteW("runas")`) passing target paths
/// via a temporary UTF-8 file to avoid command-line length and quoting limits.
pub fn relaunch_elevated(exe_path: &Path, paths: &[PathBuf]) -> Result<()> {
    let paths_file = write_temp_paths_file(paths)?;
    let verb = to_wide_null("runas");
    let file = to_wide_null(exe_path.as_os_str());
    let params = to_wide_null(format!("--paths-file \"{}\"", paths_file.to_string_lossy()));

    let res = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };

    if (res as isize) <= 32 {
        let _ = std::fs::remove_file(&paths_file);
        return Err(LocksmithError::WinApi(format!(
            "UAC elevation canceled or failed (ShellExecuteW code {})",
            res as isize
        )));
    }

    Ok(())
}
