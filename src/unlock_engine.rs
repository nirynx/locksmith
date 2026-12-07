use crate::logging::{record_event, LogLevel};
use crate::process_detection::{scan_resource, LockState, ResourceScanResult};
use crate::process_management::request_graceful_close;
use crate::restart_manager::RestartManagerSession;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct UnlockOutcome {
    pub released: bool,
    pub updated_scan: ResourceScanResult,
    pub summary: String,
    pub details: Vec<String>,
}

/// Attempts to release locks on `scan.path` using Normal Mode:
/// 1. Request graceful window closure (`WM_CLOSE`) for non-critical locking processes.
/// 2. If still locked and non-critical processes remain, attempt `RmShutdown` (graceful, flags = 0).
/// 3. Re-scan the resource to verify whether the lock was actually released.
pub fn unlock_normal(scan: &ResourceScanResult, max_dir_depth: usize) -> UnlockOutcome {
    if scan.state == LockState::Available {
        return UnlockOutcome {
            released: true,
            updated_scan: scan.clone(),
            summary: "Resource is already available (not locked).".to_string(),
            details: Vec::new(),
        };
    }

    let mut details = Vec::new();
    let non_critical: Vec<_> = scan
        .processes
        .iter()
        .filter(|p| !p.is_critical)
        .cloned()
        .collect();

    if non_critical.is_empty() {
        let updated = scan_resource(&scan.path, max_dir_depth);
        let summary = match updated.state {
            LockState::Available => "Resource is now available.".to_string(),
            LockState::LockedUnknownOwner => {
                "Resource remains locked with no identifiable user-mode owner. Consider Forced Mode only if a process is identified, or Schedule on Reboot."
                    .to_string()
            }
            LockState::PermissionRestricted => {
                "Access restricted. Restart LockSmith as Administrator to inspect or unlock this resource."
                    .to_string()
            }
            _ => "Only critical/protected system processes are associated with this resource; Normal Mode will not stop them.".to_string(),
        };
        record_event(LogLevel::Warning, format!("{}: {}", scan.path.display(), summary));
        return UnlockOutcome {
            released: updated.state == LockState::Available,
            updated_scan: updated,
            summary,
            details,
        };
    }

    // Step 1: Graceful WM_CLOSE on windowed applications
    for proc_info in &non_critical {
        match request_graceful_close(proc_info, Duration::from_millis(1800)) {
            Ok(true) => {
                details.push(format!(
                    "Closed {} (PID {}) gracefully.",
                    proc_info.display_name, proc_info.pid
                ));
            }
            Ok(false) => {}
            Err(e) => {
                details.push(format!(
                    "Skipped {} (PID {}): {}",
                    proc_info.display_name, proc_info.pid, e
                ));
            }
        }
    }

    // Re-check before invoking Restart Manager shutdown
    let mid_scan = scan_resource(&scan.path, max_dir_depth);
    if mid_scan.state == LockState::Available {
        let msg = format!("Unlocked {} via graceful application close.", scan.path.display());
        record_event(LogLevel::Success, &msg);
        return UnlockOutcome {
            released: true,
            updated_scan: mid_scan,
            summary: msg,
            details,
        };
    }

    // Step 2: Try Restart Manager graceful shutdown if it's a single file
    if !scan.is_dir {
        if let Ok(session) = RestartManagerSession::start() {
            if session.register_files(&[scan.path.as_path()]).is_ok() {
                match session.shutdown_graceful() {
                    Ok(()) => {
                        details.push("Requested Restart Manager graceful shutdown.".to_string());
                    }
                    Err(e) => {
                        details.push(format!("Restart Manager graceful shutdown could not close all apps: {}", e));
                    }
                }
            }
        }
    }

    // Step 3: Final verification scan
    let final_scan = scan_resource(&scan.path, max_dir_depth);
    let released = final_scan.state == LockState::Available;
    let summary = if released {
        let msg = format!("Unlocked {} successfully.", scan.path.display());
        record_event(LogLevel::Success, &msg);
        msg
    } else {
        let msg = format!(
            "Normal Mode could not release all locks on {}. Use Forced Mode (with confirmation) or Schedule on Reboot.",
            scan.path.display()
        );
        record_event(LogLevel::Warning, &msg);
        msg
    };

    UnlockOutcome {
        released,
        updated_scan: final_scan,
        summary,
        details,
    }
}
