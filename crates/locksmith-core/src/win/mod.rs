//! Windows platform orchestration combining kernel handles, loaded modules, and Restart Manager.

mod handles;
mod icon;
mod ipc;
mod modules;
mod ntdll;
mod process;
mod registry;
mod restart_mgr;
mod theme;
mod win11_menu;
mod worker;

use crate::matcher::{PathMatcher, TargetEntry, normalize_windows_path};
use crate::safety::classify_process;
use crate::{LockSource, LockingProcess, LocksmithError, Result, ScanOptions, ScanReport};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::time::Instant;

pub use icon::extract_process_icon;
pub use ipc::{IpcServerInner, init_single_instance_ipc};
pub use process::{
    is_elevated, open_file_location, relaunch_elevated, restart_explorer, terminate_process_checked,
};
pub use registry::{install_context_menu, is_context_menu_installed, uninstall_context_menu};
pub use theme::is_windows_dark_mode;
pub use win11_menu::{
    install_win11_context_menu, is_developer_mode_enabled, is_win11_context_menu_installed,
    is_windows_11, uninstall_win11_context_menu,
};

#[derive(Default)]
struct MergedLock {
    files: BTreeSet<String>,
    sources: BTreeSet<LockSource>,
    fallback_name: Option<String>,
}

pub fn scan_paths(paths: &[PathBuf], options: &ScanOptions) -> Result<ScanReport> {
    let started = Instant::now();
    process::enable_debug_privilege();

    let mut entries = Vec::with_capacity(paths.len());
    let mut display_targets = Vec::with_capacity(paths.len());

    for raw_path in paths {
        let meta = std::fs::metadata(raw_path)
            .map_err(|_| LocksmithError::PathNotFound(raw_path.to_string_lossy().into_owned()))?;

        let canonical = std::fs::canonicalize(raw_path).unwrap_or_else(|_| raw_path.clone());
        let display_path = normalize_windows_path(&canonical.to_string_lossy());
        let kernel_path =
            ntdll::path_to_kernel_name(&canonical).or_else(|| ntdll::path_to_kernel_name(raw_path));

        display_targets.push(display_path.clone());
        entries.push(TargetEntry {
            display_path,
            kernel_path,
            is_dir: meta.is_dir(),
        });
    }

    let matcher = PathMatcher::new(entries);
    let mut merged: BTreeMap<u32, MergedLock> = BTreeMap::new();

    // 1. Kernel open file & directory handle table scan (covers files, folders, and process CWD).
    let handle_stats = handles::scan_open_handles(&matcher, options.handle_query_timeout)?;
    for (pid, files) in handle_stats.pid_files {
        let rec = merged.entry(pid).or_default();
        rec.files.extend(files);
        rec.sources.insert(LockSource::Handle);
    }

    // 2. Enumerate running processes & optionally inspect loaded DLL/EXE modules.
    let all_processes = modules::enumerate_processes()?;
    if options.scan_loaded_modules {
        let mod_hits = modules::scan_loaded_modules(&all_processes, &matcher);
        for (pid, files) in mod_hits {
            let rec = merged.entry(pid).or_default();
            rec.files.extend(files);
            rec.sources.insert(LockSource::LoadedModule);
        }
    }

    // 3. Optional Restart Manager supplement for file targets.
    if options.use_restart_manager {
        let rm_hits = restart_mgr::scan_files_with_restart_manager(paths);
        for (pid, hit) in rm_hits {
            let rec = merged.entry(pid).or_default();
            rec.files.extend(hit.files);
            rec.sources.insert(LockSource::RestartManager);
            if !hit.app_name.is_empty() {
                rec.fallback_name = Some(hit.app_name);
            }
        }
    }

    let proc_map: HashMap<u32, modules::RawProcessEntry> =
        all_processes.into_iter().map(|p| (p.pid, p)).collect();

    let mut locking_processes: Vec<LockingProcess> = merged
        .into_iter()
        .map(|(pid, lock)| {
            let raw = proc_map.get(&pid);
            let name = raw
                .map(|r| r.name.clone())
                .or(lock.fallback_name)
                .unwrap_or_else(|| format!("PID {pid}"));
            let exe_path = raw
                .and_then(|r| r.exe_path.clone())
                .or_else(|| modules::query_process_image_path(pid));
            let owner = process::pid_to_owner(pid);
            let risk = classify_process(pid, &name);
            let creation_time = process::process_creation_time(pid);

            LockingProcess {
                pid,
                name,
                exe_path,
                user: owner.user,
                user_sid: owner.sid,
                locked_files: lock.files.into_iter().collect(),
                sources: lock.sources.into_iter().collect(),
                risk,
                creation_time,
            }
        })
        .collect();

    locking_processes.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.pid.cmp(&b.pid))
    });

    Ok(ScanReport {
        target_paths: display_targets,
        processes: locking_processes,
        is_elevated: process::is_elevated(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        stalled_handles_skipped: handle_stats.stalled_handles_skipped,
        inaccessible_processes: handle_stats.inaccessible_processes,
    })
}
