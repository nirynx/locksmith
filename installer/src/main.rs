#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod install_ops;

use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};
use install_ops::{
    default_install_dir, detect_existing_install, launch_installed_app, perform_install,
    perform_uninstall, InstallOptions, APP_NAME, APP_VERSION, PAYLOAD_EXE,
};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Page {
    Configure,
    Complete(PathBuf),
    UninstallPrompt(PathBuf),
    Uninstalled,
    Error(String),
}

struct SetupApp {
    page: Page,
    opts: InstallOptions,
    dir_text: String,
    existing_install: Option<PathBuf>,
}

impl SetupApp {
    fn new(cc: &eframe::CreationContext<'_>, uninstall_mode: bool) -> Self {
        apply_dark_theme(&cc.egui_ctx);
        let existing = detect_existing_install();
        let opts = InstallOptions {
            install_dir: existing.clone().unwrap_or_else(default_install_dir),
            ..Default::default()
        };
        let dir_text = opts.install_dir.to_string_lossy().to_string();

        let page = if uninstall_mode {
            Page::UninstallPrompt(existing.clone().unwrap_or_else(default_install_dir))
        } else {
            Page::Configure
        };

        Self {
            page,
            opts,
            dir_text,
            existing_install: existing,
        }
    }
}

impl eframe::App for SetupApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let bg = Color32::from_rgb(20, 21, 24);
        let surface = Color32::from_rgb(27, 29, 33);
        let border = Color32::from_rgb(46, 50, 58);
        let text = Color32::from_rgb(230, 232, 236);
        let muted = Color32::from_rgb(155, 161, 172);
        let accent = Color32::from_rgb(76, 139, 245);
        let ok = Color32::from_rgb(63, 185, 80);
        let danger = Color32::from_rgb(248, 81, 73);

        // Header
        egui::TopBottomPanel::top("setup_header")
            .frame(
                egui::Frame::none()
                    .fill(surface)
                    .inner_margin(egui::Margin::symmetric(20.0, 14.0))
                    .stroke(Stroke::new(1.0, border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!("{} Setup", APP_NAME))
                                .strong()
                                .size(17.0)
                                .color(text),
                        );
                        ui.label(
                            RichText::new(format!(
                                "Version {}  •  Native Windows File Unlocking Utility ({:.1} MB)",
                                APP_VERSION,
                                PAYLOAD_EXE.len() as f64 / (1024.0 * 1024.0)
                            ))
                            .small()
                            .color(muted),
                        );
                    });
                });
            });

        // Footer buttons
        egui::TopBottomPanel::bottom("setup_footer")
            .frame(
                egui::Frame::none()
                    .fill(surface)
                    .inner_margin(egui::Margin::symmetric(20.0, 12.0))
                    .stroke(Stroke::new(1.0, border)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if matches!(self.page, Page::Configure) {
                        if let Some(existing) = self.existing_install.clone() {
                            if ui
                                .button(RichText::new("Uninstall Existing").color(danger))
                                .clicked()
                            {
                                self.page = Page::UninstallPrompt(existing);
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match &self.page.clone() {
                            Page::Configure => {
                                let install_btn = egui::Button::new(
                                    RichText::new("Install").strong().color(Color32::WHITE),
                                )
                                .fill(accent)
                                .min_size(Vec2::new(96.0, 28.0));
                                if ui.add(install_btn).clicked() {
                                    self.opts.install_dir = PathBuf::from(self.dir_text.trim());
                                    match perform_install(&self.opts) {
                                        Ok(exe) => self.page = Page::Complete(exe),
                                        Err(e) => self.page = Page::Error(e),
                                    }
                                }
                                if ui.add_sized([84.0, 28.0], egui::Button::new("Cancel")).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            Page::Complete(exe) => {
                                let finish_btn = egui::Button::new(
                                    RichText::new("Finish").strong().color(Color32::WHITE),
                                )
                                .fill(accent)
                                .min_size(Vec2::new(96.0, 28.0));
                                if ui.add(finish_btn).clicked() {
                                    if self.opts.launch_after_install {
                                        launch_installed_app(exe);
                                    }
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            Page::UninstallPrompt(dir) => {
                                let uninst_btn = egui::Button::new(
                                    RichText::new("Uninstall").strong().color(Color32::WHITE),
                                )
                                .fill(danger)
                                .min_size(Vec2::new(96.0, 28.0));
                                if ui.add(uninst_btn).clicked() {
                                    match perform_uninstall(dir) {
                                        Ok(()) => self.page = Page::Uninstalled,
                                        Err(e) => self.page = Page::Error(e),
                                    }
                                }
                                if ui.add_sized([84.0, 28.0], egui::Button::new("Cancel")).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            Page::Uninstalled => {
                                let close_btn = egui::Button::new(
                                    RichText::new("Close").strong().color(Color32::WHITE),
                                )
                                .fill(accent)
                                .min_size(Vec2::new(96.0, 28.0));
                                if ui.add(close_btn).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            Page::Error(_) => {
                                if ui.add_sized([84.0, 28.0], egui::Button::new("Back")).clicked() {
                                    self.page = Page::Configure;
                                }
                                if ui.add_sized([84.0, 28.0], egui::Button::new("Close")).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                        }
                    });
                });
            });

        // Main body
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(bg).inner_margin(20.0))
            .show(ctx, |ui| {
                match &self.page {
                    Page::Configure => {
                        ui.label(RichText::new("Destination Folder").strong().color(text));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let edit = egui::TextEdit::singleline(&mut self.dir_text)
                                .desired_width(ui.available_width() - 88.0);
                            ui.add(edit);
                            if ui.add_sized([80.0, 24.0], egui::Button::new("Browse...")).clicked() {
                                if let Some(folder) = rfd::FileDialog::new()
                                    .set_title("Choose Installation Folder")
                                    .pick_folder()
                                {
                                    let chosen = if folder.ends_with("LockSmith") {
                                        folder
                                    } else {
                                        folder.join("LockSmith")
                                    };
                                    self.dir_text = chosen.to_string_lossy().to_string();
                                }
                            }
                        });

                        ui.add_space(16.0);
                        ui.label(RichText::new("Installation Options").strong().color(text));
                        ui.add_space(6.0);

                        egui::Frame::none()
                            .fill(surface)
                            .stroke(Stroke::new(1.0, border))
                            .rounding(Rounding::same(4.0))
                            .inner_margin(12.0)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.checkbox(
                                    &mut self.opts.add_context_menu,
                                    "Add \"Unlock with LockSmith\" to Windows Explorer context menu",
                                );
                                ui.add_space(4.0);
                                ui.checkbox(
                                    &mut self.opts.create_start_menu,
                                    "Create Start Menu shortcut",
                                );
                                ui.add_space(4.0);
                                ui.checkbox(
                                    &mut self.opts.create_desktop_shortcut,
                                    "Create Desktop shortcut",
                                );
                            });

                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("Per-user installation (no administrator prompt required). Registered in Windows Apps & Features for clean removal.")
                                .small()
                                .color(muted),
                        );
                    }
                    Page::Complete(exe) => {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("● Installation Complete")
                                .strong()
                                .size(16.0)
                                .color(ok),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!("LockSmith has been installed to:\n{}", exe.parent().unwrap_or(exe).display()))
                                .color(text),
                        );
                        ui.add_space(16.0);
                        ui.checkbox(&mut self.opts.launch_after_install, "Launch LockSmith now");
                    }
                    Page::UninstallPrompt(dir) => {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("Uninstall LockSmith")
                                .strong()
                                .size(16.0)
                                .color(text),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "This will remove LockSmith from:\n{}\n\nAll shortcuts, Explorer context menu entries, and Windows Uninstall registration will be cleanly removed.",
                                dir.display()
                            ))
                            .color(muted),
                        );
                    }
                    Page::Uninstalled => {
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("● LockSmith Uninstalled")
                                .strong()
                                .size(16.0)
                                .color(ok),
                        );
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("All application files, shortcuts, and registry entries have been removed.")
                                .color(text),
                        );
                    }
                    Page::Error(err) => {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("● Operation Failed")
                                .strong()
                                .size(16.0)
                                .color(danger),
                        );
                        ui.add_space(10.0);
                        ui.label(RichText::new(err).color(text));
                    }
                }
            });
    }
}

fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::from_rgb(20, 21, 24);
    visuals.panel_fill = Color32::from_rgb(27, 29, 33);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(35, 38, 44);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 48, 56);
    visuals.widgets.active.bg_fill = Color32::from_rgb(76, 139, 245);
    visuals.window_rounding = Rounding::same(4.0);
    visuals.widgets.inactive.rounding = Rounding::same(3.0);
    visuals.widgets.hovered.rounding = Rounding::same(3.0);
    visuals.widgets.active.rounding = Rounding::same(3.0);
    ctx.set_visuals(visuals);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let silent = args.iter().any(|a| a == "--silent" || a == "/S");
    let uninstall = args.iter().any(|a| a == "--uninstall" || a == "/U");

    if silent && uninstall {
        let dir = detect_existing_install().unwrap_or_else(default_install_dir);
        if let Err(e) = perform_uninstall(&dir) {
            eprintln!("Uninstall failed: {}", e);
            std::process::exit(1);
        }
        return;
    }

    if silent {
        let mut opts = InstallOptions::default();
        opts.launch_after_install = false;
        if let Err(e) = perform_install(&opts) {
            eprintln!("Install failed: {}", e);
            std::process::exit(1);
        }
        return;
    }

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([520.0, 380.0])
            .with_resizable(false)
            .with_maximize_button(false)
            .with_title("LockSmith Setup"),
        ..Default::default()
    };

    let _ = eframe::run_native(
        "LockSmith Setup",
        native_options,
        Box::new(move |cc| Ok(Box::new(SetupApp::new(cc, uninstall)))),
    );
}
