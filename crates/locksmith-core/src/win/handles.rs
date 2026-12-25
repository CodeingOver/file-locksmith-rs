//! Kernel handle-table scanner (`SystemExtendedHandleInformation`) with dynamic `File`
//! `ObjectTypeIndex` filtering and stall-safe name resolution.

use super::ntdll::{
    OBJECT_TYPE_INFORMATION_CLASS, ObjectTypeInformation, OwnedHandle,
    SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS, SystemHandleInformationEx,
    SystemHandleTableEntryInfoEx, nt_query_system_information_loop, nt_success, ntdll,
    to_wide_null,
};
use super::worker::{FileNameQueryWorker, QueryOutcome};
use crate::Result;
use crate::matcher::PathMatcher;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ptr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, PROCESS_DUP_HANDLE,
};

pub struct HandleScanStats {
    pub pid_files: BTreeMap<u32, BTreeSet<String>>,
    pub stalled_handles_skipped: usize,
    pub inaccessible_processes: usize,
}

/// Scans all open kernel `File` handles across running processes and matches them against `matcher`.
pub fn scan_open_handles(
    matcher: &PathMatcher,
    stall_timeout: Duration,
) -> Result<HandleScanStats> {
    let api = ntdll()?;
    let self_pid = unsafe { GetCurrentProcessId() };
    let current_process = unsafe { GetCurrentProcess() };

    // Open a probe File handle (`NUL`) so we can identify the boot-specific kernel `File`
    // ObjectTypeIndex directly from the handle snapshot without duplicating non-File handles.
    let probe_handle = open_nul_probe();
    let probe_raw_val = probe_handle.as_ref().map(|h| h.raw() as usize);

    let snapshot = nt_query_system_information_loop(
        SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS,
        4 * 1024 * 1024,
    )?;

    // Drop probe handle once snapshot is captured.
    drop(probe_handle);

    let header_size = std::mem::size_of::<usize>() * 2;
    if snapshot.len() < header_size {
        return Ok(HandleScanStats {
            pid_files: BTreeMap::new(),
            stalled_handles_skipped: 0,
            inaccessible_processes: 0,
        });
    }

    let info_ptr = snapshot.as_ptr().cast::<SystemHandleInformationEx>();
    let total_handles = unsafe { (*info_ptr).number_of_handles };
    let entry_size = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let max_entries = snapshot.len().saturating_sub(header_size) / entry_size;
    let count = total_handles.min(max_entries);

    let entries: &[SystemHandleTableEntryInfoEx] = unsafe {
        let first = ptr::addr_of!((*info_ptr).handles).cast::<SystemHandleTableEntryInfoEx>();
        std::slice::from_raw_parts(first, count)
    };

    // Fast O(N) lookup of our probe handle's ObjectTypeIndex.
    let mut file_type_index: Option<u16> = probe_raw_val.and_then(|probe_val| {
        entries
            .iter()
            .find(|e| e.unique_process_id == self_pid as usize && e.handle_value == probe_val)
            .map(|e| e.object_type_index)
    });

    let debug = std::env::var_os("LOCKSMITH_DEBUG").is_some();
    if debug {
        eprintln!(
            "[locksmith-debug] total_handles={total_handles} count={count} probe_raw={probe_raw_val:?} file_type_index={file_type_index:?}"
        );
    }

    let mut proc_handles: HashMap<u32, Option<OwnedHandle>> = HashMap::new();
    let mut pid_files: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let mut type_info_buf = vec![0u8; 4096];
    let mut worker = FileNameQueryWorker::new(api.nt_query_object, stall_timeout);
    let mut stalled_handles_skipped = 0usize;
    let mut inaccessible_processes = 0usize;
    let mut duplicated_ok = 0usize;
    let mut resolved_names = 0usize;
    let debug_pid: Option<u32> = std::env::var("LOCKSMITH_DEBUG_PID")
        .ok()
        .and_then(|s| s.parse().ok());

    for entry in entries {
        let pid = entry.unique_process_id as u32;
        if pid == 0 || pid == self_pid {
            continue;
        }

        let trace_this = debug_pid == Some(pid);

        // Skip non-File kernel objects immediately once File ObjectTypeIndex is known.
        if let Some(known_idx) = file_type_index
            && entry.object_type_index != known_idx
        {
            if trace_this {
                eprintln!(
                    "[locksmith-debug] pid={pid} skipped non-file handle=0x{:X} type_idx={} (want {})",
                    entry.handle_value, entry.object_type_index, known_idx
                );
            }
            continue;
        }

        let proc_handle = match proc_handles.entry(pid) {
            std::collections::hash_map::Entry::Occupied(o) => match o.into_mut() {
                Some(h) => h.raw(),
                None => continue,
            },
            std::collections::hash_map::Entry::Vacant(v) => {
                let raw = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
                match OwnedHandle::from_raw(raw) {
                    Some(owned) => {
                        let raw_h = owned.raw();
                        v.insert(Some(owned));
                        raw_h
                    }
                    None => {
                        if trace_this {
                            eprintln!(
                                "[locksmith-debug] pid={pid} OpenProcess(PROCESS_DUP_HANDLE) failed: {}",
                                super::ntdll::last_os_error_message()
                            );
                        }
                        inaccessible_processes += 1;
                        v.insert(None);
                        continue;
                    }
                }
            }
        };

        let mut dup_raw: HANDLE = ptr::null_mut();
        let dup_ok = unsafe {
            DuplicateHandle(
                proc_handle,
                entry.handle_value as HANDLE,
                current_process,
                &mut dup_raw,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if dup_ok == 0 {
            if trace_this {
                eprintln!(
                    "[locksmith-debug] pid={pid} DuplicateHandle(0x{:X}) failed: {}",
                    entry.handle_value,
                    super::ntdll::last_os_error_message()
                );
            }
            continue;
        }
        let Some(dup_handle) = OwnedHandle::from_raw(dup_raw) else {
            continue;
        };
        duplicated_ok += 1;

        // Fallback dynamic discovery if probe handle was not present in snapshot.
        if file_type_index.is_none() {
            let mut ret_len: u32 = 0;
            let status = unsafe {
                (api.nt_query_object)(
                    dup_handle.raw(),
                    OBJECT_TYPE_INFORMATION_CLASS,
                    type_info_buf.as_mut_ptr().cast(),
                    type_info_buf.len() as u32,
                    &mut ret_len,
                )
            };
            if !nt_success(status) {
                continue;
            }
            let type_info = unsafe { &*(type_info_buf.as_ptr().cast::<ObjectTypeInformation>()) };
            let is_file = unsafe { type_info.type_name.eq_ascii("File") };
            if !is_file {
                continue;
            }
            file_type_index = Some(entry.object_type_index);
            if debug {
                eprintln!(
                    "[locksmith-debug] discovered fallback file_type_index={file_type_index:?}"
                );
            }
        }

        match worker.query(dup_handle) {
            QueryOutcome::Resolved(Some(kernel_name)) => {
                resolved_names += 1;
                if trace_this {
                    eprintln!(
                        "[locksmith-debug] pid={pid} handle=0x{:X} type_idx={} kernel_name={kernel_name}",
                        entry.handle_value, entry.object_type_index
                    );
                }
                if let Some(matched_display) = matcher.match_kernel_path(&kernel_name) {
                    pid_files.entry(pid).or_default().insert(matched_display);
                }
            }
            QueryOutcome::Resolved(None) => {
                if trace_this {
                    eprintln!(
                        "[locksmith-debug] pid={pid} handle=0x{:X} type_idx={} resolved=None",
                        entry.handle_value, entry.object_type_index
                    );
                }
            }
            QueryOutcome::Stalled => {
                if trace_this {
                    eprintln!(
                        "[locksmith-debug] pid={pid} handle=0x{:X} type_idx={} STALLED",
                        entry.handle_value, entry.object_type_index
                    );
                }
                stalled_handles_skipped += 1;
            }
        }
    }

    if debug {
        eprintln!(
            "[locksmith-debug] scan_open_handles done: duplicated_ok={duplicated_ok} resolved_names={resolved_names} stalled={stalled_handles_skipped} inaccessible_procs={inaccessible_processes} matched_pids={}",
            pid_files.len()
        );
    }

    Ok(HandleScanStats {
        pid_files,
        stalled_handles_skipped,
        inaccessible_processes,
    })
}

fn open_nul_probe() -> Option<OwnedHandle> {
    let wide = to_wide_null(r"\\.\NUL");
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    OwnedHandle::from_raw(raw)
}
