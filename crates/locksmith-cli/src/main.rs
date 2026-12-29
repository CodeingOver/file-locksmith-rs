use clap::{Parser, Subcommand, ValueEnum};
use locksmith_core::{
    BUILD_COMMIT, BUILD_DATE, BUILD_VERSION, BUILD_VERSION_FULL, LockSource, LockingProcess,
    ProcessRisk, ScanOptions, Win11InstallMethod, check_install_files, install_context_menu,
    install_win11_context_menu, is_context_menu_installed, is_developer_mode_enabled, is_elevated,
    is_win11_context_menu_installed, is_windows_11, restart_explorer, risk_warning, scan_paths,
    terminate_process_checked, uninstall_context_menu, uninstall_win11_context_menu,
};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum InstallMode {
    /// Automatically install the Windows 11 modern top-level menu on Windows 11 (falls back to classic on Windows 10)
    Auto,
    /// Install the Windows 11 modern top-level File Explorer menu (IExplorerCommand + Sparse MSIX)
    Win11,
    /// Install the classic HKCU Registry menu (under "Show more options" on Windows 11)
    Classic,
    /// Install both the Windows 11 modern menu and the classic HKCU menu
    Both,
}

#[derive(Debug, Parser)]
#[command(
    name = "locksmith",
    version = BUILD_VERSION_FULL,
    about = "Zero-background-RAM Windows File Locksmith CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan files and/or folders for locking processes (exit 0 = unlocked, 2 = locked, 1 = error)
    Check {
        /// One or more file or directory paths to inspect
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,

        /// Skip Restart Manager supplementary scan
        #[arg(long)]
        no_restart_manager: bool,

        /// Skip loaded DLL/EXE module scan
        #[arg(long)]
        no_modules: bool,

        /// Stall timeout (milliseconds) per kernel handle name query
        #[arg(long, default_value_t = 75)]
        timeout_ms: u64,
    },

    /// Terminate processes locking the specified files or folders
    Kill {
        /// One or more file or directory paths to unlock
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,

        /// Allow terminating critical Windows system processes (DANGEROUS)
        #[arg(long)]
        force_critical: bool,

        /// Automatically restart explorer.exe if it holds a lock
        #[arg(long)]
        restart_explorer: bool,
    },

    /// Cleanly restart Windows Explorer (explorer.exe)
    RestartExplorer,

    /// Install "Unlock with File Locksmith" into the Windows Explorer right-click menu
    Install {
        /// Menu integration mode: auto (default), win11, classic, or both
        #[arg(long, value_enum, default_value_t = InstallMode::Auto)]
        mode: InstallMode,

        /// Explicit path to file-locksmith.exe (defaults to sibling of locksmith.exe)
        #[arg(long)]
        gui_path: Option<PathBuf>,

        /// Restart Windows Explorer right after installing so the menu refreshes immediately
        #[arg(long)]
        restart_explorer: bool,
    },

    /// Remove "Unlock with File Locksmith" from both Windows 11 modern and classic Explorer menus
    Uninstall {
        /// Restart Windows Explorer right after uninstalling
        #[arg(long)]
        restart_explorer: bool,
    },

    /// Show current privilege level, file integrity, and Explorer context menu registration status
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    run(cli)
}

fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Commands::Check {
            paths,
            json,
            no_restart_manager,
            no_modules,
            timeout_ms,
        } => {
            let options = ScanOptions {
                handle_query_timeout: Duration::from_millis(timeout_ms),
                use_restart_manager: !no_restart_manager,
                scan_loaded_modules: !no_modules,
            };

            match scan_paths(&paths, &options) {
                Ok(report) => {
                    if json {
                        match serde_json::to_string_pretty(&report) {
                            Ok(s) => println!("{s}"),
                            Err(e) => {
                                eprintln!("Error serializing JSON: {e}");
                                return ExitCode::from(1);
                            }
                        }
                    } else {
                        print_report(&report.processes, report.is_elevated, report.elapsed_ms);
                    }

                    if report.processes.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    }
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Kill {
            paths,
            yes,
            force_critical,
            restart_explorer: allow_restart_explorer,
        } => {
            let report = match scan_paths(&paths, &ScanOptions::default()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::from(1);
                }
            };

            if report.processes.is_empty() {
                println!("No processes are locking the specified path(s).");
                return ExitCode::SUCCESS;
            }

            print_report(&report.processes, report.is_elevated, report.elapsed_ms);

            if !yes && !confirm("Terminate matching process(es)? [y/N]: ") {
                println!("Aborted.");
                return ExitCode::SUCCESS;
            }

            let mut had_error = false;
            let mut need_explorer_restart = false;

            for proc in &report.processes {
                match proc.risk {
                    ProcessRisk::Critical if !force_critical => {
                        eprintln!(
                            "SKIPPED critical process {} (PID {}): {}",
                            proc.name,
                            proc.pid,
                            risk_warning(proc.risk, &proc.name).unwrap_or_default()
                        );
                        eprintln!("        Re-run with --force-critical to override.");
                        had_error = true;
                    }
                    ProcessRisk::Explorer => {
                        if allow_restart_explorer {
                            need_explorer_restart = true;
                        } else {
                            eprintln!(
                                "SKIPPED {} (PID {}): pass --restart-explorer or run `locksmith restart-explorer`.",
                                proc.name, proc.pid
                            );
                            had_error = true;
                        }
                    }
                    _ => match terminate_process_checked(proc.pid, proc.creation_time) {
                        Ok(()) => println!("Ended {} (PID {})", proc.name, proc.pid),
                        Err(e) => {
                            eprintln!("Failed to end {} (PID {}): {e}", proc.name, proc.pid);
                            had_error = true;
                        }
                    },
                }
            }

            if need_explorer_restart {
                match restart_explorer() {
                    Ok(()) => println!("Restarted Windows Explorer."),
                    Err(e) => {
                        eprintln!("Failed to restart Explorer: {e}");
                        had_error = true;
                    }
                }
            }

            if had_error {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }

        Commands::RestartExplorer => match restart_explorer() {
            Ok(()) => {
                println!("Windows Explorer restarted successfully.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::from(1)
            }
        },

        Commands::Install {
            mode,
            gui_path,
            restart_explorer: should_restart,
        } => {
            let explicit_gui = gui_path.is_some();
            let target_gui = match gui_path.or_else(default_gui_exe_path) {
                Some(p) => p,
                None => {
                    eprintln!(
                        "Error: Unable to determine path to file-locksmith.exe; specify --gui-path."
                    );
                    return ExitCode::from(1);
                }
            };

            let install_dir = target_gui
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let health = check_install_files(&install_dir);

            if !target_gui.is_file() {
                eprintln!(
                    "Error: Missing {} (check Windows Security Quarantine, run .\\update.ps1, or re-extract the full release zip).",
                    target_gui.display()
                );
                return ExitCode::from(1);
            }

            let effective_mode = match mode {
                InstallMode::Auto => {
                    if is_windows_11() && health.is_win11_complete() {
                        InstallMode::Win11
                    } else {
                        if is_windows_11()
                            && !explicit_gui
                            && !health.missing_win11_files.is_empty()
                        {
                            eprintln!(
                                "Warning: Missing Windows 11 shell extension file(s) in {}: {}",
                                health.install_dir,
                                health.missing_win11_files.join(", ")
                            );
                            eprintln!(
                                "         Falling back to classic HKCU menu (Show more options). Keep all release files together for the Windows 11 top-level menu."
                            );
                        }
                        InstallMode::Classic
                    }
                }
                explicit => explicit,
            };

            match effective_mode {
                InstallMode::Win11 => match install_win11_context_menu(&install_dir) {
                    Ok(method) => {
                        // Remove legacy HKCU classic menu to avoid duplicate entries under Show more options.
                        let _ = uninstall_context_menu();
                        let method_desc = match method {
                            Win11InstallMethod::DeveloperModeManifest => {
                                "Developer Mode loose manifest (AppxManifest.xml)"
                            }
                            Win11InstallMethod::SignedSparseMsix => "Signed Sparse MSIX package",
                        };
                        println!(
                            "Installed Windows 11 top-level menu \"Unlock with File Locksmith\" via {method_desc}."
                        );
                    }
                    Err(e) => {
                        eprintln!("Error installing Windows 11 modern menu: {e}");
                        return ExitCode::from(1);
                    }
                },
                InstallMode::Classic => match install_context_menu(&target_gui) {
                    Ok(()) => {
                        println!(
                            "Installed classic HKCU menu \"Unlock with File Locksmith\" -> {}",
                            target_gui.display()
                        );
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::from(1);
                    }
                },
                InstallMode::Both => {
                    if let Err(e) = install_win11_context_menu(&install_dir) {
                        eprintln!("Error installing Windows 11 modern menu: {e}");
                        return ExitCode::from(1);
                    }
                    if let Err(e) = install_context_menu(&target_gui) {
                        eprintln!("Error installing classic HKCU menu: {e}");
                        return ExitCode::from(1);
                    }
                    println!(
                        "Installed both Windows 11 modern top-level menu and classic HKCU menu."
                    );
                }
                InstallMode::Auto => unreachable!(),
            }

            if should_restart {
                match restart_explorer() {
                    Ok(()) => println!("Restarted Windows Explorer."),
                    Err(e) => eprintln!("Warning: Failed to restart Explorer: {e}"),
                }
            } else if matches!(effective_mode, InstallMode::Win11 | InstallMode::Both) {
                println!(
                    "Tip: If the menu item does not appear immediately, run `locksmith restart-explorer`."
                );
            }

            ExitCode::SUCCESS
        }

        Commands::Uninstall {
            restart_explorer: should_restart,
        } => {
            let mut had_error = false;
            if is_win11_context_menu_installed() {
                match uninstall_win11_context_menu() {
                    Ok(()) => println!("Removed Windows 11 modern context menu package."),
                    Err(e) => {
                        eprintln!("Warning: Failed to remove Windows 11 menu package: {e}");
                        had_error = true;
                    }
                }
            }
            match uninstall_context_menu() {
                Ok(()) => println!("Removed classic HKCU context menu entries."),
                Err(e) => {
                    eprintln!("Error removing classic HKCU menu: {e}");
                    had_error = true;
                }
            }

            if should_restart {
                let _ = restart_explorer();
            }

            if had_error {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }

        Commands::Status { json } => {
            let elevated = is_elevated();
            let win11 = is_windows_11();
            let dev_mode = is_developer_mode_enabled();
            let win11_installed = is_win11_context_menu_installed();
            let classic_installed = is_context_menu_installed();
            let install_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("."));
            let health = check_install_files(&install_dir);
            let missing_files: Vec<&str> = if win11 {
                health.all_missing()
            } else {
                health
                    .missing_gui_files
                    .iter()
                    .map(String::as_str)
                    .collect()
            };
            let files_ok = missing_files.is_empty();

            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "version": BUILD_VERSION,
                        "commit": BUILD_COMMIT,
                        "build_date": BUILD_DATE,
                        "version_full": BUILD_VERSION_FULL,
                        "elevated": elevated,
                        "windows_11": win11,
                        "developer_mode": dev_mode,
                        "win11_context_menu_installed": win11_installed,
                        "classic_context_menu_installed": classic_installed,
                        "install_dir": health.install_dir,
                        "install_files_ok": files_ok,
                        "missing_files": missing_files,
                    })
                );
            } else {
                println!("Version                  : {BUILD_VERSION_FULL}");
                println!(
                    "Administrator privileges : {}",
                    if elevated { "Yes" } else { "No" }
                );
                println!(
                    "Windows 11 detected      : {}",
                    if win11 { "Yes" } else { "No" }
                );
                println!(
                    "Developer Mode           : {}",
                    if dev_mode { "Enabled" } else { "Disabled" }
                );
                println!(
                    "Win11 Modern Menu (MSIX) : {}",
                    if win11_installed {
                        "Installed"
                    } else {
                        "Not installed"
                    }
                );
                println!(
                    "Classic Menu (HKCU)      : {}",
                    if classic_installed {
                        "Installed"
                    } else {
                        "Not installed"
                    }
                );
                if files_ok {
                    println!("Install files            : OK ({})", health.install_dir);
                } else {
                    println!(
                        "Install files            : MISSING ({})",
                        missing_files.join(", ")
                    );
                    println!(
                        "Tip: Check Windows Security -> Protection history or run .\\update.ps1 to restore missing files."
                    );
                }
            }
            ExitCode::SUCCESS
        }
    }
}

fn default_gui_exe_path() -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    let dir = current.parent()?;
    Some(dir.join("file-locksmith.exe"))
}

fn confirm(prompt: &str) -> bool {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn print_report(processes: &[LockingProcess], elevated: bool, elapsed_ms: u64) {
    if processes.is_empty() {
        println!("No processes are locking these paths (scanned in {elapsed_ms} ms).");
        if !elevated {
            println!(
                "Tip: Run from an elevated terminal if an Administrator or SYSTEM process may hold the lock."
            );
        }
        return;
    }

    println!(
        "Found {} locking process(es) in {elapsed_ms} ms{}:",
        processes.len(),
        if elevated { " [Administrator]" } else { "" }
    );
    println!();

    for p in processes {
        let risk_tag = match p.risk {
            ProcessRisk::Normal => "",
            ProcessRisk::Explorer => " [EXPLORER]",
            ProcessRisk::Critical => " [CRITICAL]",
        };
        let sources = p
            .sources
            .iter()
            .map(|s| match s {
                LockSource::Handle => "handle",
                LockSource::LoadedModule => "module",
                LockSource::RestartManager => "rm",
            })
            .collect::<Vec<_>>()
            .join(",");

        let user_display = if p.user.is_empty() {
            "Unknown"
        } else {
            &p.user
        };
        println!(
            "  {} (PID {}){risk_tag}  |  User: {}  |  Sources: [{}]",
            p.name, p.pid, user_display, sources
        );
        if let Some(exe) = &p.exe_path {
            println!("    Exe  : {exe}");
        }
        for file in &p.locked_files {
            println!("    Lock : {file}");
        }
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_check_subcommand_with_flags() {
        let cli = Cli::try_parse_from([
            "locksmith",
            "check",
            r"C:\Temp\demo.txt",
            r"D:\Folder",
            "--json",
            "--timeout-ms",
            "120",
        ])
        .expect("should parse check args");

        match cli.command {
            Commands::Check {
                paths,
                json,
                timeout_ms,
                no_restart_manager,
                no_modules,
            } => {
                assert_eq!(paths.len(), 2);
                assert!(json);
                assert_eq!(timeout_ms, 120);
                assert!(!no_restart_manager);
                assert!(!no_modules);
            }
            _ => panic!("expected Check command"),
        }
    }

    #[test]
    fn parses_kill_and_install_subcommands() {
        let kill_cli = Cli::try_parse_from([
            "locksmith",
            "kill",
            r"C:\Temp\lock.bin",
            "-y",
            "--restart-explorer",
        ])
        .expect("should parse kill args");

        match kill_cli.command {
            Commands::Kill {
                yes,
                force_critical,
                restart_explorer,
                ..
            } => {
                assert!(yes);
                assert!(!force_critical);
                assert!(restart_explorer);
            }
            _ => panic!("expected Kill command"),
        }

        let install_cli = Cli::try_parse_from([
            "locksmith",
            "install",
            "--mode",
            "win11",
            "--restart-explorer",
        ])
        .expect("should parse install args");
        assert!(matches!(
            install_cli.command,
            Commands::Install {
                mode: InstallMode::Win11,
                gui_path: None,
                restart_explorer: true,
            }
        ));
    }
}
