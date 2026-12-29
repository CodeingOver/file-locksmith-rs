//! Main egui application replicating PowerToys File Locksmith with async scanning,
//! single-instance multi-select merging, process icons, safety confirmations, and quick filtering.

use crate::theme::{FluentPalette, apply_fluent_theme};
use egui::{
    Align, Color32, ColorImage, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
    TextureHandle, TextureOptions, Vec2,
};
use locksmith_core::{
    IpcServerGuard, LockSource, LockingProcess, ProcessRisk, ScanOptions, ScanReport,
    extract_process_icon, is_elevated, is_windows_dark_mode, open_file_location, relaunch_elevated,
    restart_explorer, risk_warning, scan_paths, terminate_process_checked,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

struct Toast {
    message: String,
    is_error: bool,
    expires_at: Instant,
}

#[derive(Clone)]
struct PendingCriticalConfirm {
    pid: u32,
    creation_time: Option<u64>,
    name: String,
    warning: String,
}

type ScanResultMessage = (u64, locksmith_core::Result<ScanReport>);

pub struct LocksmithApp {
    palette: FluentPalette,
    dark_mode: bool,
    elevated: bool,

    target_paths: Vec<PathBuf>,
    manual_path_input: String,
    search_query: String,

    scanning: bool,
    scan_generation: u64,
    scan_rx: Option<mpsc::Receiver<ScanResultMessage>>,
    report: Option<Arc<ScanReport>>,
    last_error: Option<String>,

    ipc_rx: Option<mpsc::Receiver<Vec<PathBuf>>>,
    ipc_guard: Option<IpcServerGuard>,
    pending_ipc_rescan_at: Option<Instant>,

    expanded_pids: HashSet<u32>,
    icon_cache: HashMap<String, Option<TextureHandle>>,
    confirm_critical: Option<PendingCriticalConfirm>,
    toast: Option<Toast>,
}

impl LocksmithApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        initial_paths: Vec<PathBuf>,
        ipc_rx: Option<mpsc::Receiver<Vec<PathBuf>>>,
        ipc_guard: Option<IpcServerGuard>,
    ) -> Self {
        let dark_mode = is_windows_dark_mode();
        let palette = apply_fluent_theme(&cc.egui_ctx, dark_mode);
        let elevated = is_elevated();

        // Bridge incoming Explorer multi-select IPC batches so egui wakes up immediately.
        let bridged_ipc_rx = ipc_rx.map(|raw_rx| {
            let (tx, rx) = mpsc::channel();
            let ctx = cc.egui_ctx.clone();
            std::thread::Builder::new()
                .name("locksmith-ipc-wake".into())
                .spawn(move || {
                    while let Ok(paths) = raw_rx.recv() {
                        if tx.send(paths).is_err() {
                            break;
                        }
                        ctx.request_repaint();
                    }
                })
                .ok();
            rx
        });

        let mut app = Self {
            palette,
            dark_mode,
            elevated,
            target_paths: dedup_paths(initial_paths),
            manual_path_input: String::new(),
            search_query: String::new(),
            scanning: false,
            scan_generation: 0,
            scan_rx: None,
            report: None,
            last_error: None,
            ipc_rx: bridged_ipc_rx,
            ipc_guard,
            pending_ipc_rescan_at: None,
            expanded_pids: HashSet::new(),
            icon_cache: HashMap::new(),
            confirm_critical: None,
            toast: None,
        };

        if !app.target_paths.is_empty() {
            app.start_scan(&cc.egui_ctx);
        }

        app
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.target_paths.is_empty() {
            self.report = None;
            self.last_error = None;
            self.scanning = false;
            return;
        }

        self.scan_generation = self.scan_generation.wrapping_add(1);
        let generation = self.scan_generation;
        let paths = self.target_paths.clone();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        self.scanning = true;
        self.last_error = None;
        self.scan_rx = Some(rx);
        self.pending_ipc_rescan_at = None;

        std::thread::Builder::new()
            .name("locksmith-scanner".into())
            .spawn(move || {
                let result = scan_paths(&paths, &ScanOptions::default());
                let _ = tx.send((generation, result));
                repaint_ctx.request_repaint();
            })
            .ok();
    }

    fn show_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: msg.into(),
            is_error,
            expires_at: Instant::now() + Duration::from_secs(3),
        });
    }

    fn poll_background_events(&mut self, ctx: &egui::Context) {
        // 1. Poll async scan completion (ignore stale results from superseded scans).
        if let Some(rx) = &self.scan_rx
            && let Ok((generation, result)) = rx.try_recv()
            && generation == self.scan_generation
        {
            self.scanning = false;
            self.scan_rx = None;
            match result {
                Ok(report) => {
                    self.elevated = report.is_elevated;
                    self.report = Some(Arc::new(report));
                    self.last_error = None;
                }
                Err(err) => {
                    self.last_error = Some(err.to_string());
                }
            }
        }

        // 2. Poll multi-select paths forwarded by sibling Explorer instances via IPC.
        let mut added = 0usize;
        if let Some(rx) = &self.ipc_rx {
            while let Ok(batch) = rx.try_recv() {
                for path in batch {
                    if !self.target_paths.iter().any(|p| {
                        p.to_string_lossy()
                            .eq_ignore_ascii_case(&path.to_string_lossy())
                    }) {
                        self.target_paths.push(path);
                        added += 1;
                    }
                }
            }
        }
        if added > 0 {
            self.pending_ipc_rescan_at = Some(Instant::now() + Duration::from_millis(120));
            self.show_toast(
                format!("Added {added} item(s) from Explorer selection"),
                false,
            );
        }

        // 3. Debounced re-scan once sibling Explorer paths finish arriving.
        if let Some(deadline) = self.pending_ipc_rescan_at {
            if Instant::now() >= deadline {
                self.start_scan(ctx);
            } else {
                ctx.request_repaint_after(Duration::from_millis(40));
            }
        }

        // 4. Accept files/folders dropped directly onto the window.
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() {
            self.target_paths = dedup_paths(dropped);
            self.expanded_pids.clear();
            self.start_scan(ctx);
        }

        // 5. Expire toast cleanly.
        if let Some(t) = &self.toast {
            if Instant::now() >= t.expires_at {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
    }

    fn get_or_load_icon(
        &mut self,
        ctx: &egui::Context,
        exe_path: Option<&str>,
    ) -> Option<TextureHandle> {
        let key = exe_path?;
        if let Some(cached) = self.icon_cache.get(key) {
            return cached.clone();
        }

        let texture = extract_process_icon(Path::new(key)).map(|icon| {
            let color_img = ColorImage::from_rgba_unmultiplied(
                [icon.width as usize, icon.height as usize],
                &icon.rgba,
            );
            ctx.load_texture(
                format!("proc-icon:{key}"),
                color_img,
                TextureOptions::LINEAR,
            )
        });

        self.icon_cache.insert(key.to_string(), texture.clone());
        texture
    }

    fn handle_end_task(&mut self, ctx: &egui::Context, proc: &LockingProcess) {
        if proc.risk == ProcessRisk::Critical {
            self.confirm_critical = Some(PendingCriticalConfirm {
                pid: proc.pid,
                creation_time: proc.creation_time,
                name: proc.name.clone(),
                warning: risk_warning(proc.risk, &proc.name).unwrap_or_else(|| {
                    "Ending this system process may destabilize Windows.".into()
                }),
            });
            return;
        }

        match terminate_process_checked(proc.pid, proc.creation_time) {
            Ok(()) => {
                self.show_toast(format!("Ended {} (PID {})", proc.name, proc.pid), false);
                self.start_scan(ctx);
            }
            Err(err) => {
                self.show_toast(format!("Failed to end {}: {err}", proc.name), true);
            }
        }
    }

    fn handle_end_all_normal(&mut self, ctx: &egui::Context) {
        let Some(report) = &self.report else {
            return;
        };
        let targets: Vec<(u32, Option<u64>)> = report
            .processes
            .iter()
            .filter(|p| p.risk == ProcessRisk::Normal)
            .map(|p| (p.pid, p.creation_time))
            .collect();

        if targets.is_empty() {
            self.show_toast("Only Explorer or critical system processes remain.", false);
            return;
        }

        let mut ended = 0usize;
        let mut failed = 0usize;
        for (pid, creation_time) in targets {
            match terminate_process_checked(pid, creation_time) {
                Ok(()) => ended += 1,
                Err(_) => failed += 1,
            }
        }

        if failed == 0 {
            self.show_toast(format!("Ended {ended} process(es)"), false);
        } else {
            self.show_toast(
                format!("Ended {ended} process(es), {failed} failed (try Administrator mode)"),
                true,
            );
        }
        self.start_scan(ctx);
    }

    fn handle_restart_explorer(&mut self, ctx: &egui::Context) {
        match restart_explorer() {
            Ok(()) => {
                self.show_toast("Restarted Windows Explorer", false);
                self.start_scan(ctx);
            }
            Err(err) => {
                self.show_toast(format!("Failed to restart Explorer: {err}"), true);
            }
        }
    }

    fn handle_elevate(&mut self, ctx: &egui::Context) {
        let Ok(current_exe) = std::env::current_exe() else {
            self.show_toast("Could not locate current executable path", true);
            return;
        };

        // Release our Named Pipe listener BEFORE launching the elevated process so the new
        // elevated instance becomes the primary window instead of forwarding back to us.
        self.ipc_guard.take();
        self.ipc_rx.take();

        match relaunch_elevated(&current_exe, &self.target_paths) {
            Ok(()) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(err) => {
                self.show_toast(err.to_string(), true);
            }
        }
    }

    fn render_header(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("File Locksmith")
                    .size(20.0)
                    .strong()
                    .color(self.palette.text_primary),
            );

            if self.elevated {
                badge(
                    ui,
                    "Administrator",
                    self.palette.banner_bg,
                    self.palette.accent,
                );
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                // Theme toggle button
                let theme_label = if self.dark_mode { "Light" } else { "Dark" };
                if ui
                    .button(theme_label)
                    .on_hover_text("Toggle Dark / Light theme")
                    .clicked()
                {
                    self.dark_mode = !self.dark_mode;
                    self.palette = apply_fluent_theme(ctx, self.dark_mode);
                }

                // Reload button
                let reload_enabled = !self.scanning && !self.target_paths.is_empty();
                if ui
                    .add_enabled(reload_enabled, egui::Button::new("Reload"))
                    .on_hover_text("Re-scan all watched files and folders (F5)")
                    .clicked()
                {
                    self.start_scan(ctx);
                }

                // Compact Restart as administrator button (matches PowerToys top toolbar; hidden when elevated)
                if !self.elevated
                    && !self.target_paths.is_empty()
                    && ui
                        .button("Restart as administrator")
                        .on_hover_text(
                            "Reopen elevated via UAC to inspect Administrator and SYSTEM processes",
                        )
                        .clicked()
                {
                    self.handle_elevate(ctx);
                }

                // End all (safe: normal processes only)
                let normal_count = self
                    .report
                    .as_ref()
                    .map(|r| {
                        r.processes
                            .iter()
                            .filter(|p| p.risk == ProcessRisk::Normal)
                            .count()
                    })
                    .unwrap_or(0);
                if normal_count > 1 && ui.button(format!("End all ({normal_count})")).clicked() {
                    self.handle_end_all_normal(ctx);
                }
            });
        });

        // Target path summary + filter search box
        if !self.target_paths.is_empty() {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let summary = format_targets_summary(&self.target_paths);
                let tooltip = self
                    .target_paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.label(
                    RichText::new(summary)
                        .size(12.5)
                        .color(self.palette.text_secondary),
                )
                .on_hover_text(tooltip);

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !self.search_query.is_empty()
                        && ui.small_button("×").on_hover_text("Clear filter").clicked()
                    {
                        self.search_query.clear();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search_query)
                            .hint_text("Filter by process, PID, user, or file...")
                            .desired_width(240.0),
                    );
                });
            });
        }
    }

    fn render_empty_dropzone(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        ui.add_space(24.0);
        Frame::NONE
            .fill(self.palette.surface)
            .stroke(Stroke::new(1.0, self.palette.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(24, 24))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Drop files or folders here to inspect locks")
                            .size(16.0)
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Or right-click any file/folder in Windows Explorer and choose \"Unlock with File Locksmith\".",
                        )
                        .size(13.0)
                        .color(self.palette.text_secondary),
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        let edit = ui.add(
                            egui::TextEdit::singleline(&mut self.manual_path_input)
                                .hint_text(r"Enter a file or folder path (e.g. C:\Temp\locked.txt)")
                                .desired_width(420.0),
                        );
                        let enter_pressed =
                            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.button("Scan").clicked() || enter_pressed)
                            && !self.manual_path_input.trim().is_empty()
                        {
                            let cleaned = self
                                .manual_path_input
                                .trim()
                                .trim_matches('"')
                                .to_string();
                            self.target_paths = vec![PathBuf::from(cleaned)];
                            self.start_scan(ctx);
                        }
                    });
                });
            });
    }

    fn render_process_list(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        if self.scanning {
            ui.add_space(36.0);
            ui.vertical_centered(|ui| {
                ui.spinner();
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Scanning open handles and loaded modules...")
                        .size(14.0)
                        .color(self.palette.text_secondary),
                );
            });
            return;
        }

        if let Some(err) = &self.last_error {
            Frame::NONE
                .fill(self.palette.warning_bg)
                .stroke(Stroke::new(1.0, self.palette.danger_bg))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Scan failed: {err}"))
                            .color(self.palette.danger_text),
                    );
                });
            return;
        }

        let Some(report) = self.report.clone() else {
            return;
        };

        if report.processes.is_empty() {
            ui.add_space(36.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("No processes are locking these files")
                        .size(16.0)
                        .strong()
                        .color(self.palette.success_text),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "You can safely rename, move, or delete them. Click Reload to check again.",
                    )
                    .size(13.0)
                    .color(self.palette.text_secondary),
                );
            });
            return;
        }

        let query = self.search_query.trim().to_ascii_lowercase();
        let filtered: Vec<&LockingProcess> = report
            .processes
            .iter()
            .filter(|p| matches_filter(p, &query))
            .collect();

        if filtered.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("No locking processes match your filter.")
                        .color(self.palette.text_secondary),
                );
            });
            return;
        }

        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for proc in filtered {
                    self.render_process_card(ctx, ui, proc);
                    ui.add_space(8.0);
                }
            });
    }

    fn render_process_card(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        proc: &LockingProcess,
    ) {
        let icon_tex = self.get_or_load_icon(ctx, proc.exe_path.as_deref());
        let is_expanded = self.expanded_pids.contains(&proc.pid);

        Frame::NONE
            .fill(self.palette.surface)
            .stroke(Stroke::new(1.0, self.palette.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // App icon (32x32) or crisp monogram tile
                    if let Some(tex) = &icon_tex {
                        ui.add(egui::Image::new(tex).fit_to_exact_size(Vec2::splat(32.0)));
                    } else {
                        render_monogram_icon(ui, &proc.name, self.palette);
                    }

                    ui.add_space(6.0);

                    // Left metadata block
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(&proc.name)
                                    .size(14.5)
                                    .strong()
                                    .color(self.palette.text_primary),
                            );

                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!("PID {}", proc.pid))
                                            .size(11.5)
                                            .color(self.palette.text_secondary),
                                    )
                                    .fill(self.palette.chip_bg)
                                    .stroke(Stroke::NONE),
                                )
                                .on_hover_text("Click to copy PID")
                                .clicked()
                            {
                                ctx.copy_text(proc.pid.to_string());
                                self.show_toast(format!("Copied PID {}", proc.pid), false);
                            }

                            if !proc.user.is_empty() {
                                badge(
                                    ui,
                                    &proc.user,
                                    self.palette.chip_bg,
                                    self.palette.text_secondary,
                                );
                            }

                            match proc.risk {
                                ProcessRisk::Explorer => {
                                    badge(
                                        ui,
                                        "Explorer",
                                        self.palette.warning_bg,
                                        self.palette.warning_text,
                                    );
                                }
                                ProcessRisk::Critical => {
                                    badge(
                                        ui,
                                        "System Critical",
                                        self.palette.warning_bg,
                                        self.palette.danger_text,
                                    );
                                }
                                ProcessRisk::Normal => {}
                            }
                        });

                        ui.horizontal_wrapped(|ui| {
                            let files_label = if proc.locked_files.len() == 1 {
                                "1 locked file".to_string()
                            } else {
                                format!("{} locked files", proc.locked_files.len())
                            };
                            ui.label(
                                RichText::new(files_label)
                                    .size(12.0)
                                    .color(self.palette.text_secondary),
                            );

                            for src in &proc.sources {
                                let tag = match src {
                                    LockSource::Handle => "Handle",
                                    LockSource::LoadedModule => "Module",
                                    LockSource::RestartManager => "RM",
                                };
                                ui.label(
                                    RichText::new(format!("• {tag}"))
                                        .size(11.5)
                                        .color(self.palette.text_secondary),
                                );
                            }
                        });

                        if let Some(exe) = &proc.exe_path {
                            let short = truncate_middle(exe, 62);
                            ui.label(
                                RichText::new(short)
                                    .size(11.5)
                                    .monospace()
                                    .color(self.palette.text_secondary),
                            )
                            .on_hover_text(exe);
                        }
                    });

                    // Right action buttons
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if proc.risk == ProcessRisk::Explorer {
                            let btn = egui::Button::new(
                                RichText::new("Restart Explorer")
                                    .strong()
                                    .color(self.palette.accent_text),
                            )
                            .fill(self.palette.accent);
                            if ui
                                .add(btn)
                                .on_hover_text("Safely restart explorer.exe to release locks")
                                .clicked()
                            {
                                self.handle_restart_explorer(ctx);
                            }
                        } else {
                            let btn = if proc.risk == ProcessRisk::Critical {
                                egui::Button::new(
                                    RichText::new("End task")
                                        .strong()
                                        .color(self.palette.danger_text),
                                )
                                .fill(self.palette.warning_bg)
                                .stroke(Stroke::new(1.0, self.palette.danger_bg))
                            } else {
                                egui::Button::new(
                                    RichText::new("End task").strong().color(Color32::WHITE),
                                )
                                .fill(self.palette.danger_bg)
                            };
                            if ui.add(btn).clicked() {
                                self.handle_end_task(ctx, proc);
                            }
                        }

                        let toggle_text = if is_expanded {
                            "Hide details"
                        } else {
                            "Show details"
                        };
                        if ui.button(toggle_text).clicked() {
                            if is_expanded {
                                self.expanded_pids.remove(&proc.pid);
                            } else {
                                self.expanded_pids.insert(proc.pid);
                            }
                        }
                    });
                });

                // Secondary utility row + expandable locked files drawer
                if is_expanded {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(4.0);

                    ui.horizontal_wrapped(|ui| {
                        if let Some(exe) = &proc.exe_path {
                            if ui.small_button("Open file location").clicked()
                                && let Err(err) = open_file_location(Path::new(exe))
                            {
                                self.show_toast(format!("Failed to open Explorer: {err}"), true);
                            }
                            if ui.small_button("Copy executable path").clicked() {
                                ctx.copy_text(exe.clone());
                                self.show_toast("Copied executable path", false);
                            }
                        }
                        if ui.small_button("Copy PID").clicked() {
                            ctx.copy_text(proc.pid.to_string());
                            self.show_toast(format!("Copied PID {}", proc.pid), false);
                        }
                    });

                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Files held by this process:")
                            .size(12.0)
                            .strong()
                            .color(self.palette.text_secondary),
                    );
                    ui.add_space(2.0);

                    for file in &proc.locked_files {
                        ui.horizontal(|ui| {
                            if ui.small_button("Copy").clicked() {
                                ctx.copy_text(file.clone());
                                self.show_toast("Copied file path", false);
                            }
                            ui.label(
                                RichText::new(file)
                                    .size(12.0)
                                    .monospace()
                                    .color(self.palette.text_primary),
                            );
                        });
                    }
                }
            });
    }

    fn render_critical_modal(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.confirm_critical.clone() else {
            return;
        };

        egui::Window::new("Warning: Critical System Process")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .max_width(430.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("{} (PID {})", pending.name, pending.pid))
                        .size(15.0)
                        .strong()
                        .color(self.palette.danger_text),
                );
                ui.add_space(6.0);
                ui.label(RichText::new(&pending.warning).size(13.0));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let force_btn = egui::Button::new(
                            RichText::new("End task anyway")
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(self.palette.danger_bg);
                        if ui.add(force_btn).clicked() {
                            self.confirm_critical = None;
                            match terminate_process_checked(pending.pid, pending.creation_time) {
                                Ok(()) => {
                                    self.show_toast(
                                        format!("Ended {} (PID {})", pending.name, pending.pid),
                                        false,
                                    );
                                    self.start_scan(ctx);
                                }
                                Err(err) => {
                                    self.show_toast(
                                        format!("Failed to end {}: {err}", pending.name),
                                        true,
                                    );
                                }
                            }
                        }

                        if ui.button("Cancel").clicked() {
                            self.confirm_critical = None;
                        }
                    });
                });
            });
    }

    fn render_footer(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if let Some(report) = &self.report {
                let mut status = format!(
                    "Scanned in {} ms  •  {} process(es)",
                    report.elapsed_ms,
                    report.processes.len()
                );
                if report.stalled_handles_skipped > 0 {
                    status.push_str(&format!(
                        "  •  {} stalled handle(s) skipped",
                        report.stalled_handles_skipped
                    ));
                }
                ui.label(
                    RichText::new(status)
                        .size(11.5)
                        .color(self.palette.text_secondary),
                );
            } else {
                ui.label(
                    RichText::new("0 MB background RAM — exits completely when closed")
                        .size(11.5)
                        .color(self.palette.text_secondary),
                );
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(toast) = &self.toast {
                    let color = if toast.is_error {
                        self.palette.danger_text
                    } else {
                        self.palette.accent
                    };
                    ui.label(RichText::new(&toast.message).size(12.0).color(color));
                } else {
                    ui.label(
                        RichText::new(format!(
                            "v{} ({})",
                            locksmith_core::BUILD_VERSION,
                            locksmith_core::BUILD_COMMIT
                        ))
                        .size(11.0)
                        .color(self.palette.text_secondary),
                    )
                    .on_hover_text(format!("Build: {}", locksmith_core::BUILD_VERSION_FULL));
                }
            });
        });
    }
}

impl eframe::App for LocksmithApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_background_events(&ctx);

        // Keyboard shortcut: F5 to reload.
        if ctx.input(|i| i.key_pressed(egui::Key::F5))
            && !self.scanning
            && !self.target_paths.is_empty()
        {
            self.start_scan(&ctx);
        }

        egui::Panel::top("header_panel")
            .frame(
                Frame::NONE
                    .fill(self.palette.canvas)
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                self.render_header(&ctx, ui);
            });

        egui::Panel::bottom("footer_panel")
            .frame(
                Frame::NONE
                    .fill(self.palette.surface)
                    .stroke(Stroke::new(1.0, self.palette.border))
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ui, |ui| {
                self.render_footer(ui);
            });

        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(self.palette.canvas).inner_margin(Margin {
                left: 16,
                right: 16,
                top: 4,
                bottom: 12,
            }))
            .show(ui, |ui| {
                if self.target_paths.is_empty() {
                    self.render_empty_dropzone(&ctx, ui);
                } else {
                    self.render_process_list(&ctx, ui);
                }
            });

        self.render_critical_modal(&ctx);
    }
}

fn badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    Frame::NONE
        .fill(bg)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(fg));
        });
}

fn render_monogram_icon(ui: &mut egui::Ui, name: &str, palette: FluentPalette) {
    let ch = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .unwrap_or('?')
        .to_ascii_uppercase();
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), palette.chip_bg);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        ch.to_string(),
        egui::FontId::proportional(15.0),
        palette.accent,
    );
}

fn matches_filter(proc: &LockingProcess, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    proc.name.to_ascii_lowercase().contains(query)
        || proc.pid.to_string().contains(query)
        || proc.user.to_ascii_lowercase().contains(query)
        || proc
            .exe_path
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains(query))
        || proc
            .locked_files
            .iter()
            .any(|f| f.to_ascii_lowercase().contains(query))
}

fn format_targets_summary(paths: &[PathBuf]) -> String {
    if paths.len() == 1 {
        let full = paths[0].to_string_lossy();
        format!("Target: {}", truncate_middle(&full, 66))
    } else {
        let first = paths[0]
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| paths[0].to_string_lossy().into_owned());
        format!("Targets: {} (+{} more)", first, paths.len() - 1)
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return s.to_string();
    }
    let keep = (max_chars - 3) / 2;
    let start: String = chars[..keep].iter().collect();
    let end: String = chars[chars.len() - keep..].iter().collect();
    format!("{start}...{end}")
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        if !out.iter().any(|e| {
            e.to_string_lossy()
                .eq_ignore_ascii_case(&p.to_string_lossy())
        }) {
            out.push(p);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_processes_by_name_pid_user_and_locked_file() {
        let proc = LockingProcess {
            pid: 4242,
            name: "Code.exe".into(),
            exe_path: Some(r"C:\Programs\VSCode\Code.exe".into()),
            user: r"DESKTOP\Alice".into(),
            user_sid: None,
            locked_files: vec![r"D:\Repo\target\app.dll".into()],
            sources: vec![LockSource::Handle],
            risk: ProcessRisk::Normal,
            creation_time: None,
        };

        assert!(matches_filter(&proc, ""));
        assert!(matches_filter(&proc, "code"));
        assert!(matches_filter(&proc, "4242"));
        assert!(matches_filter(&proc, "alice"));
        assert!(matches_filter(&proc, "app.dll"));
        assert!(!matches_filter(&proc, "notepad"));
    }

    #[test]
    fn dedups_paths_case_insensitively_and_truncates_middle() {
        let deduped = dedup_paths(vec![
            PathBuf::from(r"C:\Temp\Demo.txt"),
            PathBuf::from(r"c:\temp\demo.txt"),
            PathBuf::from(r"C:\Temp\Other.txt"),
        ]);
        assert_eq!(deduped.len(), 2);

        let truncated = truncate_middle("abcdefghijklmnopqrstuvwxyz", 13);
        assert!(truncated.contains("..."));
        assert_eq!(truncated.chars().count(), 13);
    }
}
