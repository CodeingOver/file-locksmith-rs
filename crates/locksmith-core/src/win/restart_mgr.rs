//! Windows Restart Manager supplementary scanner (`RmStartSession` -> `RmRegisterResources` ->
//! `RmGetList` -> `RmEndSession`).
//!
//! Restart Manager only accepts files (not directories), so we use it strictly as a fast
//! supplement for file targets—particularly helpful when running without Administrator privileges
//! to surface services or elevated processes locking a specific file.

use super::ntdll::{to_wide_null, wide_buf_to_string};
use crate::matcher::normalize_windows_path;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};

struct RmSessionGuard(u32);

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        unsafe {
            RmEndSession(self.0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct RmProcessHit {
    pub app_name: String,
    pub files: BTreeSet<String>,
}

/// Queries Restart Manager for each target file (directories are skipped).
pub fn scan_files_with_restart_manager(paths: &[PathBuf]) -> BTreeMap<u32, RmProcessHit> {
    let mut hits: BTreeMap<u32, RmProcessHit> = BTreeMap::new();
    let self_pid = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };

    let files: Vec<&PathBuf> = paths.iter().filter(|p| p.is_file()).collect();
    if files.is_empty() {
        return hits;
    }

    // Query each target file individually (capped at 32) so we can map each RM process to exact files.
    for file in files.into_iter().take(32) {
        let display_path = normalize_windows_path(&file.to_string_lossy());
        for (pid, app_name) in query_single_file(file) {
            if pid == 0 || pid == self_pid {
                continue;
            }
            let entry = hits.entry(pid).or_insert_with(|| RmProcessHit {
                app_name,
                files: BTreeSet::new(),
            });
            entry.files.insert(display_path.clone());
        }
    }

    hits
}

fn query_single_file(path: &Path) -> Vec<(u32, String)> {
    let mut session: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let start_err = unsafe { RmStartSession(&mut session, 0, session_key.as_mut_ptr()) };
    if start_err != ERROR_SUCCESS {
        return Vec::new();
    }
    let _guard = RmSessionGuard(session);

    let wide_path = to_wide_null(path.as_os_str());
    let file_ptrs = [wide_path.as_ptr()];
    let reg_err = unsafe {
        RmRegisterResources(
            session,
            file_ptrs.len() as u32,
            file_ptrs.as_ptr(),
            0,
            ptr::null(),
            0,
            ptr::null(),
        )
    };
    if reg_err != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;

    let first_err = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            ptr::null_mut(),
            &mut reboot_reasons,
        )
    };

    if first_err != ERROR_MORE_DATA || needed == 0 {
        return Vec::new();
    }

    // Add slight headroom in case another process opens the file between calls.
    count = needed + 8;
    let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { std::mem::zeroed() }; count as usize];

    let second_err = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            infos.as_mut_ptr(),
            &mut reboot_reasons,
        )
    };

    if second_err != ERROR_SUCCESS {
        return Vec::new();
    }

    infos.truncate(count as usize);
    infos
        .into_iter()
        .map(|info| {
            let pid = info.Process.dwProcessId;
            let app_name = wide_buf_to_string(&info.strAppName);
            (pid, app_name)
        })
        .collect()
}
