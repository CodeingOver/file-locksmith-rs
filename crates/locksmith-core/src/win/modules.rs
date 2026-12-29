//! Process enumeration (`SystemProcessInformation`) and loaded DLL/EXE module scanning
//! (`EnumProcessModulesEx` with `LIST_MODULES_ALL`) to catch memory-mapped image locks.

use super::ntdll::{
    OwnedHandle, SYSTEM_PROCESS_INFORMATION_CLASS, SystemProcessInformation,
    nt_query_system_information_loop, path_to_kernel_name, wide_buf_to_string,
};
use crate::Result;
use crate::matcher::PathMatcher;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW,
};

#[derive(Debug, Clone)]
pub struct RawProcessEntry {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
}

/// Enumerates all running Windows processes using `NtQuerySystemInformation(SystemProcessInformation)`.
pub fn enumerate_processes() -> Result<Vec<RawProcessEntry>> {
    let buf = nt_query_system_information_loop(SYSTEM_PROCESS_INFORMATION_CLASS, 512 * 1024)?;
    let byte_len = buf.len() * std::mem::size_of::<u64>();
    let base_ptr = buf.as_ptr().cast::<u8>();
    let min_entry_size = std::mem::size_of::<SystemProcessInformation>();
    let mut result = Vec::new();
    let mut offset = 0usize;

    while offset + min_entry_size <= byte_len {
        let info = unsafe {
            std::ptr::read_unaligned(base_ptr.add(offset).cast::<SystemProcessInformation>())
        };
        let pid = info.unique_process_id as usize as u32;
        let name = unsafe { info.image_name.to_string_lossy() };
        let display_name = if name.is_empty() {
            if pid == 0 {
                "System Idle Process".to_string()
            } else if pid == 4 {
                "System".to_string()
            } else {
                format!("PID {pid}")
            }
        } else {
            name
        };

        let exe_path = query_process_image_path(pid);
        result.push(RawProcessEntry {
            pid,
            name: display_name,
            exe_path,
        });

        let step = info.next_entry_offset as usize;
        if step == 0 || step < min_entry_size {
            break;
        }
        let Some(next_offset) = offset.checked_add(step) else {
            break;
        };
        offset = next_offset;
    }

    Ok(result)
}

/// Queries the full Win32 executable path for a PID using `PROCESS_QUERY_LIMITED_INFORMATION`.
pub fn query_process_image_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = OwnedHandle::from_raw(raw)?;

    let mut buf = vec![0u16; 4096];
    let mut size = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle.raw(),
            PROCESS_NAME_WIN32,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    if ok == 0 || size == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..size as usize]))
}

/// Scans all loaded modules (EXE/DLLs) across processes and matches them against `matcher`.
pub fn scan_loaded_modules(
    processes: &[RawProcessEntry],
    matcher: &PathMatcher,
) -> BTreeMap<u32, BTreeSet<String>> {
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut pid_files: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let mut path_match_cache: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();

    for proc_entry in processes {
        let pid = proc_entry.pid;
        if pid == 0 || pid == 4 || pid == self_pid {
            continue;
        }

        // First check the process executable path itself (works even when VM_READ is denied).
        if let Some(exe) = &proc_entry.exe_path
            && let Some(matched) = match_module_path_cached(matcher, exe, &mut path_match_cache)
        {
            pid_files.entry(pid).or_default().insert(matched);
        }

        for mod_path in enumerate_process_modules(pid) {
            if let Some(matched) =
                match_module_path_cached(matcher, &mod_path, &mut path_match_cache)
            {
                pid_files.entry(pid).or_default().insert(matched);
            }
        }
    }

    pid_files
}

fn match_module_path_cached(
    matcher: &PathMatcher,
    module_path: &str,
    cache: &mut std::collections::HashMap<String, Option<String>>,
) -> Option<String> {
    let key = module_path.to_ascii_lowercase();
    if let Some(cached) = cache.get(&key) {
        return cached.clone();
    }

    let matched = matcher.match_dos_path(module_path).or_else(|| {
        let kernel = path_to_kernel_name(Path::new(module_path))?;
        matcher.match_kernel_path(&kernel)
    });
    cache.insert(key, matched.clone());
    matched
}

fn enumerate_process_modules(pid: u32) -> Vec<String> {
    const MAX_RETRIES: usize = 4;
    let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    let Some(handle) = OwnedHandle::from_raw(raw) else {
        return Vec::new();
    };

    let mut modules: Vec<HMODULE> = vec![std::ptr::null_mut(); 256];
    let mut needed: u32 = 0;

    for attempt in 0..MAX_RETRIES {
        let byte_size = (modules.len() * std::mem::size_of::<HMODULE>()) as u32;
        let ok = unsafe {
            EnumProcessModulesEx(
                handle.raw(),
                modules.as_mut_ptr(),
                byte_size,
                &mut needed,
                LIST_MODULES_ALL,
            )
        };
        if ok == 0 {
            return Vec::new();
        }
        let count = (needed as usize) / std::mem::size_of::<HMODULE>();
        if count <= modules.len() {
            modules.truncate(count);
            break;
        }
        if attempt + 1 == MAX_RETRIES {
            // Keep what fit in the buffer on the final retry rather than looping forever.
            break;
        }
        modules.resize(count, std::ptr::null_mut());
    }

    let mut path_buf = vec![0u16; 4096];
    let mut out = Vec::with_capacity(modules.len());
    for hmod in modules {
        let mut len = unsafe {
            GetModuleFileNameExW(
                handle.raw(),
                hmod,
                path_buf.as_mut_ptr(),
                path_buf.len() as u32,
            )
        } as usize;
        if len >= path_buf.len() - 1 && path_buf.len() < 32768 {
            path_buf.resize(32768, 0);
            len = unsafe {
                GetModuleFileNameExW(
                    handle.raw(),
                    hmod,
                    path_buf.as_mut_ptr(),
                    path_buf.len() as u32,
                )
            } as usize;
        }
        if len > 0 {
            out.push(wide_buf_to_string(&path_buf[..len.min(path_buf.len())]));
        }
    }
    out
}
