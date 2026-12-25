#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod theme;

use app::LocksmithApp;
use locksmith_core::{
    IpcStartup, init_single_instance_ipc, install_context_menu, read_and_remove_paths_file,
    uninstall_context_menu,
};
use std::path::PathBuf;

enum LaunchAction {
    RunGui(Vec<PathBuf>),
    InstallContextMenu,
    UninstallContextMenu,
}

fn parse_args() -> LaunchAction {
    let mut args = std::env::args_os().skip(1);
    let mut paths = Vec::new();

    while let Some(arg) = args.next() {
        let text = arg.to_string_lossy();
        match text.as_ref() {
            "--install" | "install" => return LaunchAction::InstallContextMenu,
            "--uninstall" | "uninstall" => return LaunchAction::UninstallContextMenu,
            "--paths-file" => {
                if let Some(file_arg) = args.next()
                    && let Ok(loaded) = read_and_remove_paths_file(&PathBuf::from(file_arg))
                {
                    paths.extend(loaded);
                }
            }
            _ => {
                let cleaned = text.trim_matches('"');
                if !cleaned.is_empty() {
                    paths.push(PathBuf::from(cleaned));
                }
            }
        }
    }

    LaunchAction::RunGui(paths)
}

fn main() {
    match parse_args() {
        LaunchAction::InstallContextMenu => {
            let res = std::env::current_exe()
                .map_err(locksmith_core::LocksmithError::from)
                .and_then(|exe| install_context_menu(&exe));
            match res {
                Ok(()) => show_message_box(
                    "File Locksmith",
                    "Installed \"Unlock with File Locksmith\" in Windows Explorer context menu.",
                    false,
                ),
                Err(err) => show_message_box(
                    "File Locksmith",
                    &format!("Failed to install context menu:\n{err}"),
                    true,
                ),
            }
        }
        LaunchAction::UninstallContextMenu => match uninstall_context_menu() {
            Ok(()) => show_message_box(
                "File Locksmith",
                "Removed \"Unlock with File Locksmith\" from Windows Explorer context menu.",
                false,
            ),
            Err(err) => show_message_box(
                "File Locksmith",
                &format!("Failed to uninstall context menu:\n{err}"),
                true,
            ),
        },
        LaunchAction::RunGui(paths) => run_gui(paths),
    }
}

fn run_gui(paths: Vec<PathBuf>) {
    // Merge simultaneous multi-selected Explorer launches into a single GUI window.
    let (ipc_rx, ipc_guard) = match init_single_instance_ipc(&paths, None) {
        Ok(IpcStartup::ForwardedToExisting) => return,
        Ok(IpcStartup::Primary { receiver, server }) => (Some(receiver), Some(server)),
        Err(_) => (None, None),
    };

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("File Locksmith")
            .with_inner_size([740.0, 520.0])
            .with_min_inner_size([560.0, 380.0]),
        ..Default::default()
    };

    let _ = eframe::run_native(
        "File Locksmith",
        native_options,
        Box::new(move |cc| Ok(Box::new(LocksmithApp::new(cc, paths, ipc_rx, ipc_guard)))),
    );
}

#[cfg(windows)]
fn show_message_box(title: &str, body: &str, is_error: bool) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MessageBoxW,
    };

    let wide_title: Vec<u16> = OsStr::new(title).encode_wide().chain(Some(0)).collect();
    let wide_body: Vec<u16> = OsStr::new(body).encode_wide().chain(Some(0)).collect();
    let flags = MB_OK
        | if is_error {
            MB_ICONERROR
        } else {
            MB_ICONINFORMATION
        };
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide_body.as_ptr(),
            wide_title.as_ptr(),
            flags,
        );
    }
}

#[cfg(not(windows))]
fn show_message_box(title: &str, body: &str, is_error: bool) {
    if is_error {
        eprintln!("[{title}] {body}");
    } else {
        println!("[{title}] {body}");
    }
}
