#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ui;

use locksmith::command_line::CliOptions;
use locksmith::explorer_integration::{
    register_context_menu, set_startup_enabled, unregister_context_menu,
};
use locksmith::logging::init_logging;
use locksmith::process_detection::scan_resource;
use locksmith::single_instance::{
    acquire_primary_instance, send_paths_to_primary, start_ipc_listener,
};
use ui::LockSmithApp;

fn main() {
    init_logging();
    let opts = CliOptions::parse_from_env();

    if opts.show_help {
        println!("{}", CliOptions::help_text());
        return;
    }

    if opts.register_context_menu {
        match register_context_menu() {
            Ok(()) => println!("Registered 'Unlock with LockSmith' Explorer context menu."),
            Err(e) => {
                eprintln!("Failed to register context menu: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    if opts.unregister_context_menu {
        match unregister_context_menu() {
            Ok(()) => println!("Removed 'Unlock with LockSmith' Explorer context menu."),
            Err(e) => {
                eprintln!("Failed to unregister context menu: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    if opts.enable_startup {
        if let Err(e) = set_startup_enabled(true) {
            eprintln!("Failed to enable startup: {}", e);
            std::process::exit(1);
        }
        println!("Enabled LockSmith launch at Windows sign-in.");
        return;
    }

    if opts.disable_startup {
        if let Err(e) = set_startup_enabled(false) {
            eprintln!("Failed to disable startup: {}", e);
            std::process::exit(1);
        }
        println!("Disabled LockSmith launch at Windows sign-in.");
        return;
    }

    if opts.headless_scan {
        for p in &opts.paths {
            let res = scan_resource(p, 6);
            println!("{} -> {}", res.path.display(), res.state.label());
            for proc in &res.processes {
                println!(
                    "  [{}] {} (PID {}) - {} | {}",
                    proc.association.label(),
                    proc.display_name,
                    proc.pid,
                    proc.status_label,
                    proc.exe_path
                        .as_ref()
                        .map(|ep| ep.display().to_string())
                        .unwrap_or_else(|| "Restricted".to_string())
                );
            }
        }
        return;
    }

    // Single-instance check for GUI mode
    let _instance_guard = match acquire_primary_instance() {
        Some(g) => g,
        None => {
            if !opts.paths.is_empty() {
                let _ = send_paths_to_primary(&opts.paths);
            }
            return;
        }
    };

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([980.0, 640.0])
            .with_min_inner_size([720.0, 460.0])
            .with_title("LockSmith"),
        ..Default::default()
    };

    let initial_paths = opts.paths;
    let _ = eframe::run_native(
        "LockSmith",
        native_options,
        Box::new(move |cc| {
            let ctx_clone = cc.egui_ctx.clone();
            let ipc_rx = start_ipc_listener(move || {
                ctx_clone.request_repaint();
            });
            Ok(Box::new(LockSmithApp::new(cc, initial_paths, ipc_rx)))
        }),
    );
}
