#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod theme;

use app::LocksmithApp;
use locksmith_core::{
    IpcStartup, init_single_instance_ipc, install_context_menu, install_win11_context_menu,
    is_win11_context_menu_installed, is_windows_11, read_and_remove_paths_file,
    uninstall_context_menu, uninstall_win11_context_menu,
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
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(err) => {
                    show_message_box(
                        "File Locksmith",
                        &format!("Failed to locate executable:\n{err}"),
                        true,
                    );
                    return;
                }
            };
            let dir = exe.parent().unwrap_or_else(|| std::path::Path::new("."));
            let use_win11 = is_windows_11() && dir.join("locksmith_shell_ext.dll").exists();

            let msg_res = if use_win11 {
                install_win11_context_menu(dir).map(|_| {
                    let _ = uninstall_context_menu();
                    "Installed \"Unlock with File Locksmith\" in the Windows 11 top-level context menu.\n\nIf it does not appear immediately, restart Windows Explorer (locksmith.exe restart-explorer)."
                })
            } else {
                install_context_menu(&exe).map(|()| {
                    "Installed \"Unlock with File Locksmith\" in Windows Explorer context menu."
                })
            };

            match msg_res {
                Ok(msg) => show_message_box("File Locksmith", msg, false),
                Err(err) => show_message_box(
                    "File Locksmith",
                    &format!("Failed to install context menu:\n{err}"),
                    true,
                ),
            }
        }
        LaunchAction::UninstallContextMenu => {
            let win11_err = if is_win11_context_menu_installed() {
                uninstall_win11_context_menu().err()
            } else {
                None
            };
            let classic_res = uninstall_context_menu();

            match (win11_err, classic_res) {
                (None, Ok(())) => show_message_box(
                    "File Locksmith",
                    "Removed \"Unlock with File Locksmith\" from Windows Explorer context menus.",
                    false,
                ),
                (Some(err), _) | (_, Err(err)) => show_message_box(
                    "File Locksmith",
                    &format!("Failed to fully uninstall context menu:\n{err}"),
                    true,
                ),
            }
        }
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
