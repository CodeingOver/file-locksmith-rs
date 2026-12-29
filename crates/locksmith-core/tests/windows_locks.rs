#![cfg(windows)]

use locksmith_core::{
    IpcStartup, ScanOptions, init_single_instance_ipc, install_context_menu,
    is_context_menu_installed, scan_paths, terminate_process, uninstall_context_menu,
};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "locksmith-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn spawn_lock_holder(mode: &str, target: &Path, ready_file: &Path) -> Child {
    let exe = std::env::current_exe().expect("current test exe");
    let mut child = Command::new(exe)
        .args(["--exact", "helper_hold_lock", "--ignored", "--nocapture"])
        .env("LOCKSMITH_HOLD_MODE", mode)
        .env("LOCKSMITH_HOLD_TARGET", target)
        .env("LOCKSMITH_READY_FILE", ready_file)
        .spawn()
        .expect("spawn helper lock holder");

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if ready_file.exists() {
            return child;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let _ = child.kill();
    let _ = child.wait();
    panic!("helper process did not signal readiness in time");
}

#[test]
#[ignore]
fn helper_hold_lock() {
    let mode = std::env::var("LOCKSMITH_HOLD_MODE").expect("LOCKSMITH_HOLD_MODE");
    let target =
        PathBuf::from(std::env::var("LOCKSMITH_HOLD_TARGET").expect("LOCKSMITH_HOLD_TARGET"));
    let ready = PathBuf::from(std::env::var("LOCKSMITH_READY_FILE").expect("LOCKSMITH_READY_FILE"));

    let _held_file = match mode.as_str() {
        "file" => {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&target)
                .expect("open target file");
            Some(f)
        }
        "cwd" => {
            std::env::set_current_dir(&target).expect("set current dir");
            None
        }
        other => panic!("unknown LOCKSMITH_HOLD_MODE: {other}"),
    };

    fs::write(&ready, "ready").expect("write ready sentinel");
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn detects_open_file_lock_and_releases_after_terminate() {
    let dir = unique_temp_dir("file-lock");
    let locked_file = dir.join("locked.dat");
    let ready_file = dir.join("ready.flag");
    fs::write(&locked_file, b"hello lock").expect("seed file");

    let mut child = spawn_lock_holder("file", &locked_file, &ready_file);
    let child_pid = child.id();

    let report = scan_paths(std::slice::from_ref(&locked_file), &ScanOptions::default())
        .expect("scan_paths should succeed");
    let found = report
        .processes
        .iter()
        .find(|p| p.pid == child_pid)
        .unwrap_or_else(|| {
            panic!(
                "Expected child PID {child_pid} to lock {}, got {:?}",
                locked_file.display(),
                report.processes
            )
        });
    assert!(
        found.sources.contains(&locksmith_core::LockSource::Handle),
        "Expected Handle lock source (not only Restart Manager), got {:?}",
        found.sources
    );
    let creation_time = found
        .creation_time
        .expect("Windows scan must populate process creation_time");

    // Verify PID-reuse guard refuses termination when creation_time does not match.
    assert!(
        locksmith_core::terminate_process_checked(child_pid, Some(creation_time ^ 1)).is_err(),
        "terminate_process_checked must refuse to kill when creation_time mismatches"
    );

    locksmith_core::terminate_process_checked(child_pid, Some(creation_time))
        .expect("terminate_process_checked should kill child when creation_time matches");
    let _ = child.wait();

    let after = scan_paths(std::slice::from_ref(&locked_file), &ScanOptions::default())
        .expect("re-scan after kill should succeed");
    assert!(
        !after.processes.iter().any(|p| p.pid == child_pid),
        "Child PID {child_pid} should no longer lock the file after termination"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_nested_file_lock_when_scanning_parent_folder() {
    let dir = unique_temp_dir("nested-folder");
    let sub = dir.join("nested").join("deep");
    fs::create_dir_all(&sub).expect("create nested dir");
    let locked_file = sub.join("report.bin");
    let ready_file = dir.join("ready.flag");
    fs::write(&locked_file, b"nested data").expect("seed nested file");

    let mut child = spawn_lock_holder("file", &locked_file, &ready_file);
    let child_pid = child.id();

    let report = scan_paths(std::slice::from_ref(&dir), &ScanOptions::default())
        .expect("folder scan_paths should succeed");
    let proc_hit = report
        .processes
        .iter()
        .find(|p| p.pid == child_pid)
        .expect("parent folder scan must find child holding nested file");

    assert!(
        proc_hit
            .locked_files
            .iter()
            .any(|p| p.to_ascii_lowercase().ends_with("report.bin")),
        "expected nested path report.bin in {:?}",
        proc_hit.locked_files
    );

    let _ = terminate_process(child_pid);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_folder_lock_from_process_working_directory() {
    let dir = unique_temp_dir("cwd-folder");
    let target_dir = dir.join("held_dir");
    fs::create_dir_all(&target_dir).expect("create held_dir");
    let ready_file = dir.join("ready.flag");

    let mut child = spawn_lock_holder("cwd", &target_dir, &ready_file);
    let child_pid = child.id();

    let report = scan_paths(std::slice::from_ref(&target_dir), &ScanOptions::default())
        .expect("cwd folder scan should succeed");
    assert!(
        report.processes.iter().any(|p| p.pid == child_pid),
        "Expected CWD holder PID {child_pid} in {:?}",
        report.processes
    );

    let _ = terminate_process(child_pid);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn installs_and_uninstalls_hkcu_context_menu_cleanly() {
    let dummy_exe = PathBuf::from(r"C:\Tools\file-locksmith.exe");
    install_context_menu(&dummy_exe).expect("install_context_menu");
    assert!(
        is_context_menu_installed(),
        "context menu should report installed after install"
    );

    uninstall_context_menu().expect("uninstall_context_menu");
    assert!(
        !is_context_menu_installed(),
        "context menu should report not installed after uninstall"
    );
}

#[test]
fn ipc_merges_secondary_paths_into_primary_instance() {
    let pipe_id = format!(
        "FileLocksmithRsTest_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );

    let first_paths = vec![PathBuf::from(r"C:\Temp\a.txt")];
    let primary = init_single_instance_ipc(&first_paths, Some(&pipe_id)).expect("primary ipc");

    let (rx, _guard) = match primary {
        IpcStartup::Primary { receiver, server } => (receiver, server),
        IpcStartup::ForwardedToExisting => panic!("first instance must become Primary"),
    };

    let second_paths = vec![
        PathBuf::from(r"C:\Temp\b.txt"),
        PathBuf::from(r"C:\Temp\c.txt"),
    ];
    let secondary = init_single_instance_ipc(&second_paths, Some(&pipe_id)).expect("secondary ipc");
    assert!(
        matches!(secondary, IpcStartup::ForwardedToExisting),
        "second instance must forward to existing primary"
    );

    let received = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("primary should receive forwarded paths");
    assert_eq!(received, second_paths);
}
