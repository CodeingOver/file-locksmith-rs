use clap::{Parser, Subcommand};
use locksmith_core::{
    LockSource, LockingProcess, ProcessRisk, ScanOptions, install_context_menu,
    is_context_menu_installed, is_elevated, restart_explorer, risk_warning, scan_paths,
    terminate_process, uninstall_context_menu,
};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "locksmith",
    version,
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

    /// Install "Unlock with File Locksmith" into HKCU Windows Explorer right-click menu
    Install {
        /// Explicit path to file-locksmith.exe (defaults to sibling of locksmith.exe)
        #[arg(long)]
        gui_path: Option<PathBuf>,
    },

    /// Remove "Unlock with File Locksmith" from HKCU Windows Explorer right-click menu
    Uninstall,

    /// Show current privilege level and Explorer context menu registration status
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
                    _ => match terminate_process(proc.pid) {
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

        Commands::Install { gui_path } => {
            let target = match gui_path.or_else(default_gui_exe_path) {
                Some(p) => p,
                None => {
                    eprintln!(
                        "Error: Unable to determine path to file-locksmith.exe; specify --gui-path."
                    );
                    return ExitCode::from(1);
                }
            };

            if !target.exists() {
                eprintln!(
                    "Warning: {} does not exist yet, registering path anyway.",
                    target.display()
                );
            }

            match install_context_menu(&target) {
                Ok(()) => {
                    println!(
                        "Installed \"Unlock with File Locksmith\" context menu -> {}",
                        target.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Uninstall => match uninstall_context_menu() {
            Ok(()) => {
                println!("Removed \"Unlock with File Locksmith\" from Explorer context menu.");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Error: {e}");
                ExitCode::from(1)
            }
        },

        Commands::Status { json } => {
            let elevated = is_elevated();
            let menu_installed = is_context_menu_installed();
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "elevated": elevated,
                        "context_menu_installed": menu_installed,
                    })
                );
            } else {
                println!(
                    "Administrator privileges : {}",
                    if elevated { "Yes" } else { "No" }
                );
                println!(
                    "Explorer context menu    : {}",
                    if menu_installed {
                        "Installed (HKCU)"
                    } else {
                        "Not installed"
                    }
                );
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

        let install_cli =
            Cli::try_parse_from(["locksmith", "install"]).expect("should parse install args");
        assert!(matches!(
            install_cli.command,
            Commands::Install { gui_path: None }
        ));
    }
}
