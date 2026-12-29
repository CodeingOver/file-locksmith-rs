#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod theme;

use app::LocksmithApp;
use locksmith_core::{
    IpcStartup, check_install_files, init_single_instance_ipc, install_context_menu,
    install_win11_context_menu, is_win11_context_menu_installed, is_windows_11,
    read_and_remove_paths_file, uninstall_context_menu, uninstall_win11_context_menu,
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
            let health = check_install_files(dir);
            let use_win11 = is_windows_11() && health.is_win11_complete();

            let msg_res = if use_win11 {
                install_win11_context_menu(dir).map(|_| {
                    let _ = uninstall_context_menu();
                    "Installed \"Unlock with File Locksmith\" in the Windows 11 top-level context menu.\n\nIf it does not appear immediately, restart Windows Explorer (locksmith.exe restart-explorer).".to_string()
                })
            } else {
                let win11_warn = if is_windows_11() && !health.missing_win11_files.is_empty() {
                    format!(
                        "\n\nWarning: Installed classic menu only because Windows 11 shell files are missing:\n  {}",
                        health.missing_win11_files.join(", ")
                    )
                } else {
                    String::new()
                };
                install_context_menu(&exe).map(|()| {
                    format!(
                        "Installed \"Unlock with File Locksmith\" in Windows Explorer classic context menu.{win11_warn}"
                    )
                })
            };

            match msg_res {
                Ok(msg) => show_message_box("File Locksmith", &msg, false),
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
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_title("File Locksmith")
            .with_icon(std::sync::Arc::new(build_window_icon()))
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

/// Generates the 32x32 RGBA Fluent blue padlock icon for the window titlebar and Alt+Tab switcher.
fn build_window_icon() -> egui::IconData {
    const SIZE: u32 = 32;
    let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);

    for y in 0..SIZE {
        let ny = (y as f32 + 0.5) / SIZE as f32;
        for x in 0..SIZE {
            let nx = (x as f32 + 0.5) / SIZE as f32;
            let (mut r, mut g, mut b, mut a) = (0u8, 0u8, 0u8, 0u8);

            // Shackle arch
            let dist = ((nx - 0.5).powi(2) + (ny - 0.36).powi(2)).sqrt();
            let in_arch = ny <= 0.44 && (0.16..=0.25).contains(&dist);
            let in_left_leg = (0.25..=0.34).contains(&nx) && (0.36..=0.50).contains(&ny);
            let in_right_leg = (0.66..=0.75).contains(&nx) && (0.36..=0.50).contains(&ny);
            if in_arch || in_left_leg || in_right_leg {
                (r, g, b, a) = (96, 205, 255, 255);
            }

            // Rounded padlock body
            let (bx0, bx1, by0, by1, rad) = (0.16f32, 0.84f32, 0.44f32, 0.90f32, 0.10f32);
            if (bx0..=bx1).contains(&nx) && (by0..=by1).contains(&ny) {
                let dx = (bx0 + rad - nx).max(0.0).max(nx - (bx1 - rad));
                let dy = (by0 + rad - ny).max(0.0).max(ny - (by1 - rad));
                if dx * dx + dy * dy <= rad * rad {
                    let t = (ny - by0) / (by1 - by0);
                    r = 0;
                    g = (120.0 * (1.0 - t) + 90.0 * t) as u8;
                    b = (212.0 * (1.0 - t) + 175.0 * t) as u8;
                    a = 255;

                    let kh_dist = ((nx - 0.5).powi(2) + (ny - 0.63).powi(2)).sqrt();
                    let in_slot = (0.465..=0.535).contains(&nx) && (0.64..=0.78).contains(&ny);
                    if kh_dist <= 0.075 || in_slot {
                        (r, g, b, a) = (243, 248, 255, 255);
                    }
                }
            }

            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }

    egui::IconData {
        rgba,
        width: SIZE,
        height: SIZE,
    }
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
