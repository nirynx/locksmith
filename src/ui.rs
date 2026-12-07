use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};
use locksmith::explorer_integration::{
    is_context_menu_registered, is_startup_enabled, register_context_menu, relaunch_elevated,
    set_startup_enabled, unregister_context_menu,
};
use locksmith::file_operations::{
    copy_resource, delete_resource, move_resource, rename_resource,
};
use locksmith::forced_mode::{build_forced_candidates, execute_forced_unlock, ForcedProcessCandidate};
use locksmith::logging::{clear_events, recent_events, record_event, LogLevel};
use locksmith::process_detection::{scan_resource, LockState, ResourceScanResult};
use locksmith::recovery_manager::schedule_delete_on_reboot;
use locksmith::safety::{clean_display_path, is_process_elevated};
use locksmith::settings::{AppSettings, ThemeMode};
use locksmith::unlock_engine::unlock_normal;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAction {
    Unlock,
    Delete,
    Rename,
    Move,
    Copy,
}

impl PendingAction {
    fn label(self) -> &'static str {
        match self {
            Self::Unlock => "Unlock",
            Self::Delete => "Unlock & Delete",
            Self::Rename => "Unlock & Rename",
            Self::Move => "Unlock & Move",
            Self::Copy => "Unlock & Copy",
        }
    }
}

struct ForcedConfirmDialog {
    action: PendingAction,
    targets: Vec<PathBuf>,
    candidates: Vec<ForcedProcessCandidate>,
    selected_pids: HashSet<u32>,
    dest_dir: Option<PathBuf>,
    rename_input: String,
}

struct RenameDialogState {
    targets: Vec<PathBuf>,
    new_name: String,
    batch_prefix: String,
    batch_suffix: String,
    preserve_ext: bool,
}

struct DeleteConfirmDialog {
    targets: Vec<PathBuf>,
}

struct OverwriteConfirmDialog {
    action: PendingAction,
    targets: Vec<PathBuf>,
    dest_dir: PathBuf,
    existing_names: Vec<String>,
}

struct RebootConfirmDialog {
    targets: Vec<PathBuf>,
}

pub struct LockSmithApp {
    items: Vec<ResourceScanResult>,
    checked_paths: HashSet<PathBuf>,
    focused_path: Option<PathBuf>,
    settings: AppSettings,
    is_elevated: bool,
    status_message: String,
    status_level: LogLevel,
    show_activity_log: bool,
    show_settings: bool,
    context_menu_registered: bool,
    startup_enabled: bool,
    ipc_rx: mpsc::Receiver<Vec<PathBuf>>,

    // Modal states
    forced_dialog: Option<ForcedConfirmDialog>,
    rename_dialog: Option<RenameDialogState>,
    delete_dialog: Option<DeleteConfirmDialog>,
    overwrite_dialog: Option<OverwriteConfirmDialog>,
    reboot_dialog: Option<RebootConfirmDialog>,
}

struct Palette {
    bg: Color32,
    surface: Color32,
    surface_alt: Color32,
    border: Color32,
    text: Color32,
    text_muted: Color32,
    accent: Color32,
    ok: Color32,
    warn: Color32,
    danger: Color32,
    selected_row: Color32,
}

impl Palette {
    fn for_theme(theme: ThemeMode) -> Self {
        match theme {
            ThemeMode::Dark => Self {
                bg: Color32::from_rgb(20, 21, 24),
                surface: Color32::from_rgb(27, 29, 33),
                surface_alt: Color32::from_rgb(35, 38, 44),
                border: Color32::from_rgb(46, 50, 58),
                text: Color32::from_rgb(230, 232, 236),
                text_muted: Color32::from_rgb(155, 161, 172),
                accent: Color32::from_rgb(76, 139, 245),
                ok: Color32::from_rgb(63, 185, 80),
                warn: Color32::from_rgb(210, 153, 34),
                danger: Color32::from_rgb(248, 81, 73),
                selected_row: Color32::from_rgb(38, 47, 62),
            },
            ThemeMode::Light => Self {
                bg: Color32::from_rgb(244, 245, 247),
                surface: Color32::from_rgb(255, 255, 255),
                surface_alt: Color32::from_rgb(236, 239, 243),
                border: Color32::from_rgb(214, 218, 224),
                text: Color32::from_rgb(28, 32, 38),
                text_muted: Color32::from_rgb(96, 104, 117),
                accent: Color32::from_rgb(45, 108, 223),
                ok: Color32::from_rgb(26, 127, 55),
                warn: Color32::from_rgb(154, 103, 0),
                danger: Color32::from_rgb(207, 34, 46),
                selected_row: Color32::from_rgb(225, 235, 250),
            },
        }
    }
}

impl LockSmithApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        initial_paths: Vec<PathBuf>,
        ipc_rx: mpsc::Receiver<Vec<PathBuf>>,
    ) -> Self {
        let settings = AppSettings::load();
        apply_visuals(&cc.egui_ctx, settings.theme);

        let mut app = Self {
            items: Vec::new(),
            checked_paths: HashSet::new(),
            focused_path: None,
            settings,
            is_elevated: is_process_elevated(),
            status_message: "Ready. Add files or folders, or drag and drop them here.".to_string(),
            status_level: LogLevel::Info,
            show_activity_log: false,
            show_settings: false,
            context_menu_registered: is_context_menu_registered(),
            startup_enabled: is_startup_enabled(),
            ipc_rx,
            forced_dialog: None,
            rename_dialog: None,
            delete_dialog: None,
            overwrite_dialog: None,
            reboot_dialog: None,
        };

        if !initial_paths.is_empty() {
            app.add_paths(initial_paths);
        }
        app
    }

    fn set_status(&mut self, level: LogLevel, msg: impl Into<String>) {
        let s = msg.into();
        record_event(level, &s);
        self.status_level = level;
        self.status_message = s;
    }

    fn add_paths(&mut self, paths: Vec<PathBuf>) {
        let mut added = 0usize;
        for raw in paths {
            let clean = clean_display_path(&raw);
            if self.items.iter().any(|i| i.path == clean) {
                continue;
            }
            let scan = scan_resource(&clean, self.settings.scan_directory_depth);
            self.checked_paths.insert(scan.path.clone());
            if self.focused_path.is_none() {
                self.focused_path = Some(scan.path.clone());
            }
            self.items.push(scan);
            added += 1;
        }
        if added > 0 {
            let locked_count = self
                .items
                .iter()
                .filter(|i| matches!(i.state, LockState::LockedKnown | LockState::LockedUnknownOwner))
                .count();
            if locked_count > 0 {
                self.set_status(
                    LogLevel::Warning,
                    format!("Scanned {} item(s). {} locked resource(s) detected.", self.items.len(), locked_count),
                );
            } else {
                self.set_status(
                    LogLevel::Success,
                    format!("Added {} item(s). No locking processes detected.", added),
                );
            }
        }
    }

    fn refresh_all(&mut self) {
        let depth = self.settings.scan_directory_depth;
        for item in &mut self.items {
            *item = scan_resource(&item.path, depth);
        }
        let locked_count = self
            .items
            .iter()
            .filter(|i| matches!(i.state, LockState::LockedKnown | LockState::LockedUnknownOwner))
            .count();
        if locked_count > 0 {
            self.set_status(
                LogLevel::Warning,
                format!("Refreshed. {} resource(s) remain locked.", locked_count),
            );
        } else if self.items.is_empty() {
            self.set_status(LogLevel::Info, "Ready.");
        } else {
            self.set_status(LogLevel::Success, "Refreshed. All listed resources are available.");
        }
    }

    fn remove_path(&mut self, path: &PathBuf) {
        self.items.retain(|i| &i.path != path);
        self.checked_paths.remove(path);
        if self.focused_path.as_ref() == Some(path) {
            self.focused_path = self.items.first().map(|i| i.path.clone());
        }
    }

    fn selected_targets(&self) -> Vec<PathBuf> {
        let checked: Vec<PathBuf> = self
            .items
            .iter()
            .filter(|i| self.checked_paths.contains(&i.path))
            .map(|i| i.path.clone())
            .collect();
        if !checked.is_empty() {
            return checked;
        }
        if let Some(focused) = &self.focused_path {
            return vec![focused.clone()];
        }
        Vec::new()
    }

    fn trigger_action(&mut self, action: PendingAction, targets: Vec<PathBuf>) {
        if targets.is_empty() {
            self.set_status(LogLevel::Warning, "Select at least one file or folder first.");
            return;
        }

        match action {
            PendingAction::Unlock => {
                self.run_unlock_and_then(PendingAction::Unlock, targets, None, String::new(), false);
            }
            PendingAction::Delete => {
                if self.settings.confirm_delete {
                    self.delete_dialog = Some(DeleteConfirmDialog { targets });
                } else {
                    self.run_unlock_and_then(PendingAction::Delete, targets, None, String::new(), false);
                }
            }
            PendingAction::Rename => {
                let initial_name = if targets.len() == 1 {
                    let p = &targets[0];
                    if self.settings.preserve_extension_on_rename && p.is_file() {
                        p.file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default()
                    } else {
                        p.file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default()
                    }
                } else {
                    String::new()
                };
                self.rename_dialog = Some(RenameDialogState {
                    targets,
                    new_name: initial_name,
                    batch_prefix: String::new(),
                    batch_suffix: "_renamed".to_string(),
                    preserve_ext: self.settings.preserve_extension_on_rename,
                });
            }
            PendingAction::Move | PendingAction::Copy => {
                if let Some(dest) = rfd::FileDialog::new().set_title("Select Destination Folder").pick_folder() {
                    if self.settings.confirm_overwrite {
                        let existing: Vec<String> = targets
                            .iter()
                            .filter_map(|t| t.file_name().map(|n| (n, dest.join(n))))
                            .filter(|(_, d)| d.exists())
                            .map(|(n, _)| n.to_string_lossy().to_string())
                            .collect();
                        if !existing.is_empty() {
                            self.overwrite_dialog = Some(OverwriteConfirmDialog {
                                action,
                                targets,
                                dest_dir: dest,
                                existing_names: existing,
                            });
                            return;
                        }
                    }
                    self.run_unlock_and_then(action, targets, Some(dest), String::new(), false);
                }
            }
        }
    }

    fn run_unlock_and_then(
        &mut self,
        action: PendingAction,
        targets: Vec<PathBuf>,
        dest_dir: Option<PathBuf>,
        rename_input: String,
        overwrite: bool,
    ) {
        let depth = self.settings.scan_directory_depth;

        // If Forced Mode is enabled and any target has non-critical locking processes,
        // prompt the user with the Forced Mode confirmation dialog first.
        if self.settings.forced_mode && action != PendingAction::Copy {
            let mut all_candidates = Vec::new();
            let mut seen_pids = HashSet::new();
            let mut default_selected = HashSet::new();

            for t in &targets {
                let scan = scan_resource(t, depth);
                for cand in build_forced_candidates(&scan) {
                    if seen_pids.insert(cand.info.pid) {
                        if cand.selectable {
                            default_selected.insert(cand.info.pid);
                        }
                        all_candidates.push(cand);
                    }
                }
            }

            if !all_candidates.is_empty() {
                self.forced_dialog = Some(ForcedConfirmDialog {
                    action,
                    targets,
                    candidates: all_candidates,
                    selected_pids: default_selected,
                    dest_dir,
                    rename_input,
                });
                return;
            }
        }

        // Normal Mode: unlock first (except Copy which doesn't require exclusive lock release unless locked exclusively)
        let mut unlocked_targets = Vec::new();
        let mut errors = Vec::new();

        for t in &targets {
            let scan = scan_resource(t, depth);
            if action == PendingAction::Copy && scan.state == LockState::Available {
                unlocked_targets.push(t.clone());
                continue;
            }
            if scan.state == LockState::Available {
                unlocked_targets.push(t.clone());
                continue;
            }

            let outcome = unlock_normal(&scan, depth);
            if let Some(item) = self.items.iter_mut().find(|i| &i.path == t) {
                *item = outcome.updated_scan.clone();
            }
            if outcome.released || action == PendingAction::Copy {
                unlocked_targets.push(t.clone());
            } else {
                errors.push(format!("{}: {}", t.display(), outcome.summary));
            }
        }

        self.execute_file_action(action, &unlocked_targets, dest_dir.as_deref(), &rename_input, overwrite, errors);
    }

    fn execute_file_action(
        &mut self,
        action: PendingAction,
        targets: &[PathBuf],
        dest_dir: Option<&std::path::Path>,
        rename_input: &str,
        overwrite: bool,
        mut errors: Vec<String>,
    ) {
        let mut successes = 0usize;

        match action {
            PendingAction::Unlock => {
                successes = targets.len();
            }
            PendingAction::Delete => {
                for t in targets {
                    match delete_resource(t) {
                        Ok(()) => {
                            successes += 1;
                            self.remove_path(t);
                        }
                        Err(e) => errors.push(format!("Delete {}: {}", t.display(), e)),
                    }
                }
            }
            PendingAction::Rename => {
                for t in targets {
                    match rename_resource(t, rename_input, self.settings.preserve_extension_on_rename) {
                        Ok(new_path) => {
                            successes += 1;
                            if let Some(item) = self.items.iter_mut().find(|i| &i.path == t) {
                                *item = scan_resource(&new_path, self.settings.scan_directory_depth);
                            }
                            if self.checked_paths.remove(t) {
                                self.checked_paths.insert(new_path.clone());
                            }
                            if self.focused_path.as_ref() == Some(t) {
                                self.focused_path = Some(new_path);
                            }
                        }
                        Err(e) => errors.push(format!("Rename {}: {}", t.display(), e)),
                    }
                }
            }
            PendingAction::Move => {
                if let Some(dest) = dest_dir {
                    for t in targets {
                        match move_resource(t, dest, overwrite) {
                            Ok(_) => {
                                successes += 1;
                                self.remove_path(t);
                            }
                            Err(e) => errors.push(format!("Move {}: {}", t.display(), e)),
                        }
                    }
                }
            }
            PendingAction::Copy => {
                if let Some(dest) = dest_dir {
                    for t in targets {
                        match copy_resource(t, dest, overwrite) {
                            Ok(_) => successes += 1,
                            Err(e) => errors.push(format!("Copy {}: {}", t.display(), e)),
                        }
                    }
                }
            }
        }

        if errors.is_empty() && successes > 0 {
            self.set_status(
                LogLevel::Success,
                format!("{} completed for {} item(s).", action.label(), successes),
            );
        } else if !errors.is_empty() {
            for err in &errors {
                record_event(LogLevel::Error, err);
            }
            self.set_status(LogLevel::Error, errors[0].clone());
        }
    }
}

impl eframe::App for LockSmithApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Drain any paths forwarded by secondary instances via IPC
        let mut incoming = Vec::new();
        while let Ok(batch) = self.ipc_rx.try_recv() {
            incoming.extend(batch);
        }
        if !incoming.is_empty() {
            self.add_paths(incoming);
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        // Handle drag-and-drop
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            self.add_paths(dropped);
        }
        let is_hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

        let pal = Palette::for_theme(self.settings.theme);

        // Top toolbar
        egui::TopBottomPanel::top("toolbar")
            .frame(
                egui::Frame::none()
                    .fill(pal.surface)
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                    .stroke(Stroke::new(1.0, pal.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("LockSmith").strong().size(15.0).color(pal.text));
                    ui.separator();

                    if ui.button("+ Add Files").clicked() {
                        if let Some(files) = rfd::FileDialog::new().set_title("Select Files").pick_files() {
                            self.add_paths(files);
                        }
                    }
                    if ui.button("+ Add Folder").clicked() {
                        if let Some(folder) = rfd::FileDialog::new().set_title("Select Folder").pick_folder() {
                            self.add_paths(vec![folder]);
                        }
                    }
                    if ui.button("Refresh").clicked() {
                        self.refresh_all();
                    }
                    if !self.items.is_empty() && ui.button("Clear").clicked() {
                        self.items.clear();
                        self.checked_paths.clear();
                        self.focused_path = None;
                        self.set_status(LogLevel::Info, "Cleared resource list.");
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_label = match self.settings.theme {
                            ThemeMode::Dark => "Light Theme",
                            ThemeMode::Light => "Dark Theme",
                        };
                        if ui.button(theme_label).clicked() {
                            self.settings.theme = match self.settings.theme {
                                ThemeMode::Dark => ThemeMode::Light,
                                ThemeMode::Light => ThemeMode::Dark,
                            };
                            self.settings.save();
                            apply_visuals(ctx, self.settings.theme);
                        }

                        if ui.selectable_label(self.show_settings, "Settings").clicked() {
                            self.show_settings = !self.show_settings;
                        }

                        if self.is_elevated {
                            ui.label(RichText::new("Administrator").color(pal.ok).small());
                        } else if ui
                            .button("Restart as Admin")
                            .on_hover_text("Elevate via UAC to inspect protected processes or schedule reboot operations")
                            .clicked()
                        {
                            let paths: Vec<PathBuf> = self.items.iter().map(|i| i.path.clone()).collect();
                            match relaunch_elevated(&paths) {
                                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(e) => self.set_status(LogLevel::Error, e.to_string()),
                            }
                        }
                    });
                });
            });

        // Bottom action bar & status strip
        egui::TopBottomPanel::bottom("action_bar")
            .frame(
                egui::Frame::none()
                    .fill(pal.surface)
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                    .stroke(Stroke::new(1.0, pal.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let targets = self.selected_targets();
                    let has_targets = !targets.is_empty();

                    let unlock_btn = egui::Button::new(RichText::new("Unlock").strong().color(Color32::WHITE))
                        .fill(pal.accent);
                    if ui.add_enabled(has_targets, unlock_btn).clicked() {
                        self.trigger_action(PendingAction::Unlock, targets.clone());
                    }

                    ui.separator();

                    if ui.add_enabled(has_targets, egui::Button::new("Delete")).clicked() {
                        self.trigger_action(PendingAction::Delete, targets.clone());
                    }
                    if ui.add_enabled(has_targets, egui::Button::new("Rename")).clicked() {
                        self.trigger_action(PendingAction::Rename, targets.clone());
                    }
                    if ui.add_enabled(has_targets, egui::Button::new("Move")).clicked() {
                        self.trigger_action(PendingAction::Move, targets.clone());
                    }
                    if ui.add_enabled(has_targets, egui::Button::new("Copy")).clicked() {
                        self.trigger_action(PendingAction::Copy, targets.clone());
                    }

                    ui.separator();

                    let mut forced = self.settings.forced_mode;
                    let forced_color = if forced { pal.warn } else { pal.text };
                    if ui
                        .checkbox(&mut forced, RichText::new("Forced Mode").color(forced_color))
                        .on_hover_text("When enabled, prompts to terminate user-selected locking processes")
                        .changed()
                    {
                        self.settings.forced_mode = forced;
                        self.settings.save();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.selectable_label(self.show_activity_log, "Activity Log").clicked() {
                            self.show_activity_log = !self.show_activity_log;
                        }
                        if ui
                            .add_enabled(has_targets, egui::Button::new("Schedule Delete on Reboot"))
                            .on_hover_text("Uses MoveFileExW (MOVEFILE_DELAY_UNTIL_REBOOT) for stubborn files. Requires Administrator.")
                            .clicked()
                        {
                            self.reboot_dialog = Some(RebootConfirmDialog { targets });
                        }
                    });
                });

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);

                // Status strip
                ui.horizontal(|ui| {
                    let dot_color = match self.status_level {
                        LogLevel::Info => pal.text_muted,
                        LogLevel::Success => pal.ok,
                        LogLevel::Warning => pal.warn,
                        LogLevel::Error => pal.danger,
                    };
                    ui.label(RichText::new("●").color(dot_color).small());
                    ui.label(RichText::new(&self.status_message).color(pal.text).small());
                });

                if self.show_activity_log {
                    ui.add_space(6.0);
                    egui::Frame::none()
                        .fill(pal.bg)
                        .stroke(Stroke::new(1.0, pal.border))
                        .inner_margin(6.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Recent Activity").strong().small());
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.small_button("Clear Log").clicked() {
                                        clear_events();
                                    }
                                });
                            });
                            egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                                for entry in recent_events().iter().rev().take(40) {
                                    let c = match entry.level {
                                        LogLevel::Info => pal.text_muted,
                                        LogLevel::Success => pal.ok,
                                        LogLevel::Warning => pal.warn,
                                        LogLevel::Error => pal.danger,
                                    };
                                    ui.label(
                                        RichText::new(format!(
                                            "[{}] {}",
                                            entry.timestamp.format("%H:%M:%S"),
                                            entry.message
                                        ))
                                        .color(c)
                                        .monospace()
                                        .small(),
                                    );
                                }
                            });
                        });
                }
            });

        // Optional Settings side panel
        if self.show_settings {
            egui::SidePanel::right("settings_panel")
                .min_width(270.0)
                .frame(
                    egui::Frame::none()
                        .fill(pal.surface)
                        .inner_margin(12.0)
                        .stroke(Stroke::new(1.0, pal.border)),
                )
                .show(ctx, |ui| {
                    ui.label(RichText::new("Settings & Integration").strong().size(14.0));
                    ui.separator();

                    ui.label(RichText::new("Windows Integration").strong().small().color(pal.text_muted));
                    let mut ctx_reg = self.context_menu_registered;
                    if ui
                        .checkbox(&mut ctx_reg, "Explorer context menu (\"Unlock with LockSmith\")")
                        .changed()
                    {
                        let res = if ctx_reg {
                            register_context_menu()
                        } else {
                            unregister_context_menu()
                        };
                        match res {
                            Ok(()) => {
                                self.context_menu_registered = ctx_reg;
                                self.set_status(
                                    LogLevel::Success,
                                    if ctx_reg {
                                        "Registered Explorer context menu."
                                    } else {
                                        "Removed Explorer context menu."
                                    },
                                );
                            }
                            Err(e) => self.set_status(LogLevel::Error, e.to_string()),
                        }
                    }

                    let mut startup = self.startup_enabled;
                    if ui.checkbox(&mut startup, "Launch at Windows sign-in").changed() {
                        match set_startup_enabled(startup) {
                            Ok(()) => {
                                self.startup_enabled = startup;
                                self.set_status(LogLevel::Success, "Updated startup setting.");
                            }
                            Err(e) => self.set_status(LogLevel::Error, e.to_string()),
                        }
                    }

                    ui.add_space(10.0);
                    ui.label(RichText::new("Behavior").strong().small().color(pal.text_muted));
                    if ui
                        .checkbox(&mut self.settings.confirm_delete, "Confirm before deleting")
                        .changed()
                    {
                        self.settings.save();
                    }
                    if ui
                        .checkbox(&mut self.settings.confirm_overwrite, "Confirm before overwriting")
                        .changed()
                    {
                        self.settings.save();
                    }
                    if ui
                        .checkbox(&mut self.settings.preserve_extension_on_rename, "Preserve file extension on rename")
                        .changed()
                    {
                        self.settings.save();
                    }
                });
        }

        // Main central area: Resource list + Process inspector
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(pal.bg).inner_margin(12.0))
            .show(ctx, |ui| {
                let avail_height = ui.available_height();
                let list_height = (avail_height * 0.54).max(150.0);

                // Resource List Card
                egui::Frame::none()
                    .fill(pal.surface)
                    .stroke(Stroke::new(
                        if is_hovering_files { 1.5 } else { 1.0 },
                        if is_hovering_files { pal.accent } else { pal.border },
                    ))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.set_min_height(list_height);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Target Resources").strong());
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if !self.items.is_empty() {
                                    if ui.small_button("None").clicked() {
                                        self.checked_paths.clear();
                                    }
                                    if ui.small_button("All").clicked() {
                                        for item in &self.items {
                                            self.checked_paths.insert(item.path.clone());
                                        }
                                    }
                                }
                            });
                        });
                        ui.separator();

                        if self.items.is_empty() {
                            ui.centered_and_justified(|ui| {
                                ui.label(
                                    RichText::new("Drag and drop files or folders here, or use + Add Files / + Add Folder.")
                                        .color(pal.text_muted),
                                );
                            });
                        } else {
                            let mut to_remove: Option<PathBuf> = None;
                            let mut ctx_action: Option<(PendingAction, PathBuf)> = None;

                            egui::ScrollArea::vertical().max_height(list_height - 42.0).show(ui, |ui| {
                                for item in &self.items {
                                    let is_focused = self.focused_path.as_ref() == Some(&item.path);
                                    let row_bg = if is_focused { pal.selected_row } else { Color32::TRANSPARENT };

                                    let resp = egui::Frame::none()
                                        .fill(row_bg)
                                        .rounding(Rounding::same(3.0))
                                        .inner_margin(egui::Margin::symmetric(6.0, 4.0))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                let mut checked = self.checked_paths.contains(&item.path);
                                                if ui.checkbox(&mut checked, "").changed() {
                                                    if checked {
                                                        self.checked_paths.insert(item.path.clone());
                                                    } else {
                                                        self.checked_paths.remove(&item.path);
                                                    }
                                                }

                                                let (dot_col, status_txt) = match &item.state {
                                                    LockState::Available => (pal.ok, "Available".to_string()),
                                                    LockState::LockedKnown => (
                                                        pal.danger,
                                                        format!("Locked ({})", item.processes.len()),
                                                    ),
                                                    LockState::LockedUnknownOwner => (pal.warn, "Locked (Unknown)".to_string()),
                                                    LockState::PermissionRestricted => (pal.warn, "Restricted".to_string()),
                                                    LockState::NotFound => (pal.text_muted, "Not Found".to_string()),
                                                    LockState::Error(_) => (pal.danger, "Error".to_string()),
                                                };
                                                ui.label(RichText::new("●").color(dot_col).small());
                                                ui.add_sized(
                                                    Vec2::new(112.0, 18.0),
                                                    egui::Label::new(RichText::new(status_txt).color(dot_col).small()),
                                                );

                                                let kind_tag = if item.is_dir { "[DIR]" } else { "[FILE]" };
                                                ui.label(RichText::new(kind_tag).color(pal.text_muted).monospace().small());

                                                let name = item
                                                    .path
                                                    .file_name()
                                                    .map(|n| n.to_string_lossy().to_string())
                                                    .unwrap_or_else(|| item.path.display().to_string());

                                                if ui
                                                    .selectable_label(is_focused, RichText::new(name).strong())
                                                    .clicked()
                                                {
                                                    self.focused_path = Some(item.path.clone());
                                                }

                                                ui.label(
                                                    RichText::new(item.path.display().to_string())
                                                        .color(pal.text_muted)
                                                        .small(),
                                                );

                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                    if ui.small_button("×").on_hover_text("Remove from list").clicked() {
                                                        to_remove = Some(item.path.clone());
                                                    }
                                                });
                                            });
                                        })
                                        .response;

                                    resp.context_menu(|ui| {
                                        if ui.button("Unlock").clicked() {
                                            ctx_action = Some((PendingAction::Unlock, item.path.clone()));
                                            ui.close_menu();
                                        }
                                        if ui.button("Unlock & Delete").clicked() {
                                            ctx_action = Some((PendingAction::Delete, item.path.clone()));
                                            ui.close_menu();
                                        }
                                        if ui.button("Unlock & Rename").clicked() {
                                            ctx_action = Some((PendingAction::Rename, item.path.clone()));
                                            ui.close_menu();
                                        }
                                        if ui.button("Unlock & Move").clicked() {
                                            ctx_action = Some((PendingAction::Move, item.path.clone()));
                                            ui.close_menu();
                                        }
                                        if ui.button("Unlock & Copy").clicked() {
                                            ctx_action = Some((PendingAction::Copy, item.path.clone()));
                                            ui.close_menu();
                                        }
                                        ui.separator();
                                        if ui.button("Remove from List").clicked() {
                                            to_remove = Some(item.path.clone());
                                            ui.close_menu();
                                        }
                                    });
                                }
                            });

                            if let Some(p) = to_remove {
                                self.remove_path(&p);
                            }
                            if let Some((act, p)) = ctx_action {
                                self.trigger_action(act, vec![p]);
                            }
                        }
                    });

                ui.add_space(8.0);

                // Process Inspector Panel
                egui::Frame::none()
                    .fill(pal.surface)
                    .stroke(Stroke::new(1.0, pal.border))
                    .rounding(Rounding::same(4.0))
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.set_min_height(ui.available_height());
                        ui.label(RichText::new("Process Inspector").strong());
                        ui.separator();

                        let focused_item = self
                            .focused_path
                            .as_ref()
                            .and_then(|fp| self.items.iter().find(|i| &i.path == fp));

                        match focused_item {
                            None => {
                                ui.label(
                                    RichText::new("Select a resource above to inspect locking processes.")
                                        .color(pal.text_muted),
                                );
                            }
                            Some(item) => {
                                for note in &item.notes {
                                    ui.label(RichText::new(format!("Note: {}", note)).color(pal.warn).small());
                                }
                                if item.processes.is_empty() {
                                    let msg = match &item.state {
                                        LockState::Available => "No locking processes detected. Resource is available.",
                                        LockState::LockedUnknownOwner => "Resource is locked, but no owning user-mode process was reported by Restart Manager.",
                                        LockState::PermissionRestricted => "Access restricted. Try restarting LockSmith as Administrator.",
                                        LockState::NotFound => "Resource does not exist.",
                                        LockState::Error(e) => e.as_str(),
                                        LockState::LockedKnown => "No processes listed.",
                                    };
                                    ui.label(RichText::new(msg).color(pal.text_muted));
                                } else {
                                    egui::ScrollArea::vertical().show(ui, |ui| {
                                        egui::Grid::new("process_grid")
                                            .striped(true)
                                            .spacing([12.0, 4.0])
                                            .show(ui, |ui| {
                                                ui.label(RichText::new("PID").strong().small());
                                                ui.label(RichText::new("Process").strong().small());
                                                ui.label(RichText::new("Type").strong().small());
                                                ui.label(RichText::new("Association").strong().small());
                                                ui.label(RichText::new("Status").strong().small());
                                                ui.label(RichText::new("Owner").strong().small());
                                                ui.label(RichText::new("Executable Path").strong().small());
                                                ui.end_row();

                                                for p in &item.processes {
                                                    ui.label(RichText::new(p.pid.to_string()).monospace().small());
                                                    ui.label(RichText::new(&p.display_name).small());
                                                    ui.label(RichText::new(p.app_kind.label()).color(pal.text_muted).small());
                                                    ui.label(RichText::new(p.association.label()).small());
                                                    let st_col = if p.is_critical || p.requires_elevation {
                                                        pal.warn
                                                    } else {
                                                        pal.text
                                                    };
                                                    ui.label(RichText::new(&p.status_label).color(st_col).small());
                                                    ui.label(
                                                        RichText::new(p.owner.as_deref().unwrap_or("—"))
                                                            .color(pal.text_muted)
                                                            .small(),
                                                    );
                                                    let path_txt = p
                                                        .exe_path
                                                        .as_ref()
                                                        .map(|ep| ep.display().to_string())
                                                        .unwrap_or_else(|| "Unavailable (restricted)".to_string());
                                                    ui.label(RichText::new(path_txt).color(pal.text_muted).small());
                                                    ui.end_row();
                                                }
                                            });
                                    });
                                }
                            }
                        }
                    });
            });

        // Render modal dialogs
        self.render_dialogs(ctx, &pal);
    }
}

impl LockSmithApp {
    fn render_dialogs(&mut self, ctx: &egui::Context, pal: &Palette) {
        // 1. Forced Mode confirmation dialog
        if let Some(mut dlg) = self.forced_dialog.take() {
            let mut keep_open = true;
            let mut confirm = false;
            egui::Window::new("Confirm Forced Process Termination")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("Warning: Terminating processes may cause unsaved data loss or application instability.")
                            .color(pal.warn)
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.label("Select which non-critical processes to terminate:");
                    ui.add_space(6.0);

                    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                        for cand in &dlg.candidates {
                            ui.horizontal(|ui| {
                                let mut checked = dlg.selected_pids.contains(&cand.info.pid);
                                let resp = ui.add_enabled(
                                    cand.selectable,
                                    egui::Checkbox::new(
                                        &mut checked,
                                        format!("{} (PID {})", cand.info.display_name, cand.info.pid),
                                    ),
                                );
                                if resp.changed() {
                                    if checked {
                                        dlg.selected_pids.insert(cand.info.pid);
                                    } else {
                                        dlg.selected_pids.remove(&cand.info.pid);
                                    }
                                }
                                if let Some(reason) = &cand.blocked_reason {
                                    ui.label(RichText::new(reason).color(pal.danger).small());
                                } else if cand.info.requires_elevation {
                                    ui.label(RichText::new("Requires Admin").color(pal.warn).small());
                                }
                            });
                        }
                    });

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new(format!("Terminate Selected & {}", dlg.action.label())).color(pal.danger))
                            .clicked()
                        {
                            confirm = true;
                            keep_open = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep_open = false;
                        }
                    });
                });

            if confirm {
                let depth = self.settings.scan_directory_depth;
                let mut unlocked = Vec::new();
                let mut errors = Vec::new();
                for t in &dlg.targets {
                    let scan = scan_resource(t, depth);
                    let outcome = execute_forced_unlock(&scan, &dlg.selected_pids, depth);
                    if let Some(item) = self.items.iter_mut().find(|i| &i.path == t) {
                        *item = outcome.updated_scan.clone();
                    }
                    if outcome.released || dlg.action == PendingAction::Copy {
                        unlocked.push(t.clone());
                    } else {
                        errors.push(outcome.summary);
                    }
                }
                self.execute_file_action(
                    dlg.action,
                    &unlocked,
                    dlg.dest_dir.as_deref(),
                    &dlg.rename_input,
                    false,
                    errors,
                );
            } else if keep_open {
                self.forced_dialog = Some(dlg);
            }
        }

        // 2. Delete confirmation dialog
        if let Some(dlg) = self.delete_dialog.take() {
            let mut keep_open = true;
            let mut confirm = false;
            egui::Window::new("Confirm Unlock & Delete")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!(
                        "Permanently delete {} selected item(s)?",
                        dlg.targets.len()
                    ));
                    ui.add_space(4.0);
                    for t in dlg.targets.iter().take(6) {
                        ui.label(RichText::new(t.display().to_string()).color(pal.text_muted).small());
                    }
                    if dlg.targets.len() > 6 {
                        ui.label(RichText::new(format!("...and {} more", dlg.targets.len() - 6)).small());
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Delete").color(pal.danger)).clicked() {
                            confirm = true;
                            keep_open = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep_open = false;
                        }
                    });
                });

            if confirm {
                self.run_unlock_and_then(PendingAction::Delete, dlg.targets, None, String::new(), false);
            } else if keep_open {
                self.delete_dialog = Some(dlg);
            }
        }

        // 3. Rename dialog (supports single & batch rename)
        if let Some(mut dlg) = self.rename_dialog.take() {
            let mut keep_open = true;
            let mut confirm = false;
            let is_batch = dlg.targets.len() > 1;

            egui::Window::new(if is_batch { "Batch Unlock & Rename" } else { "Unlock & Rename" })
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    if is_batch {
                        ui.label(format!("Renaming {} selected items:", dlg.targets.len()));
                        ui.horizontal(|ui| {
                            ui.label("Prefix:");
                            ui.text_edit_singleline(&mut dlg.batch_prefix);
                        });
                        ui.horizontal(|ui| {
                            ui.label("Suffix:");
                            ui.text_edit_singleline(&mut dlg.batch_suffix);
                        });
                    } else {
                        ui.label("New filename:");
                        ui.text_edit_singleline(&mut dlg.new_name);
                        ui.checkbox(&mut dlg.preserve_ext, "Preserve original file extension");
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Rename").clicked() {
                            confirm = true;
                            keep_open = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep_open = false;
                        }
                    });
                });

            if confirm {
                if !is_batch {
                    self.settings.preserve_extension_on_rename = dlg.preserve_ext;
                    self.run_unlock_and_then(PendingAction::Rename, dlg.targets, None, dlg.new_name, false);
                } else {
                    for t in dlg.targets {
                        let stem = t.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                        let ext = t.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
                        let new_name = format!("{}{}{}{}", dlg.batch_prefix, stem, dlg.batch_suffix, ext);
                        self.run_unlock_and_then(PendingAction::Rename, vec![t], None, new_name, false);
                    }
                }
            } else if keep_open {
                self.rename_dialog = Some(dlg);
            }
        }

        // 4. Overwrite confirmation dialog
        if let Some(dlg) = self.overwrite_dialog.take() {
            let mut keep_open = true;
            let mut confirm = false;
            egui::Window::new("Confirm Overwrite")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("The following item(s) already exist at the destination:");
                    for n in dlg.existing_names.iter().take(5) {
                        ui.label(RichText::new(n).color(pal.warn).small());
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Overwrite").clicked() {
                            confirm = true;
                            keep_open = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep_open = false;
                        }
                    });
                });

            if confirm {
                self.run_unlock_and_then(dlg.action, dlg.targets, Some(dlg.dest_dir), String::new(), true);
            } else if keep_open {
                self.overwrite_dialog = Some(dlg);
            }
        }

        // 5. Schedule Delete on Reboot confirmation dialog
        if let Some(dlg) = self.reboot_dialog.take() {
            let mut keep_open = true;
            let mut confirm = false;
            egui::Window::new("Schedule Deletion on Next Reboot")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new("Recovery Mode: Uses Windows MoveFileExW (MOVEFILE_DELAY_UNTIL_REBOOT).")
                            .strong(),
                    );
                    ui.label("The selected file(s) will be deleted when Windows restarts. A reboot is required for this to take effect.");
                    if !self.is_elevated {
                        ui.label(
                            RichText::new("Administrator privileges are required to schedule reboot operations.")
                                .color(pal.danger),
                        );
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.add_enabled(self.is_elevated, egui::Button::new("Schedule on Reboot")).clicked() {
                            confirm = true;
                            keep_open = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep_open = false;
                        }
                    });
                });

            if confirm {
                let mut scheduled = 0usize;
                let mut last_err = None;
                for t in &dlg.targets {
                    match schedule_delete_on_reboot(t) {
                        Ok(()) => scheduled += 1,
                        Err(e) => last_err = Some(e.to_string()),
                    }
                }
                if let Some(err) = last_err {
                    self.set_status(LogLevel::Error, err);
                } else {
                    self.set_status(
                        LogLevel::Warning,
                        format!(
                            "{} item(s) scheduled for deletion after restart. Reboot Windows to complete.",
                            scheduled
                        ),
                    );
                }
            } else if keep_open {
                self.reboot_dialog = Some(dlg);
            }
        }
    }
}

fn apply_visuals(ctx: &egui::Context, theme: ThemeMode) {
    let mut visuals = match theme {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    let pal = Palette::for_theme(theme);
    visuals.window_fill = pal.bg;
    visuals.panel_fill = pal.surface;
    visuals.widgets.noninteractive.bg_fill = pal.surface;
    visuals.widgets.inactive.bg_fill = pal.surface_alt;
    visuals.widgets.hovered.bg_fill = pal.surface_alt;
    visuals.widgets.active.bg_fill = pal.accent;
    visuals.selection.bg_fill = pal.accent;
    visuals.window_rounding = Rounding::same(4.0);
    visuals.widgets.noninteractive.rounding = Rounding::same(3.0);
    visuals.widgets.inactive.rounding = Rounding::same(3.0);
    visuals.widgets.hovered.rounding = Rounding::same(3.0);
    visuals.widgets.active.rounding = Rounding::same(3.0);
    ctx.set_visuals(visuals);
}
