use crate::logging::{record_event, LogLevel};
use crate::process_detection::{scan_resource, LockState, LockingProcessInfo, ResourceScanResult};
use crate::process_management::terminate_process_safe;
use crate::unlock_engine::UnlockOutcome;
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct ForcedProcessCandidate {
    pub info: LockingProcessInfo,
    pub selectable: bool,
    pub blocked_reason: Option<String>,
}

/// Builds the list of processes that would be affected by Forced Mode,
/// clearly marking critical/protected processes as non-selectable.
pub fn build_forced_candidates(scan: &ResourceScanResult) -> Vec<ForcedProcessCandidate> {
    scan.processes
        .iter()
        .map(|p| {
            if p.is_critical {
                ForcedProcessCandidate {
                    info: p.clone(),
                    selectable: false,
                    blocked_reason: Some("Critical Windows process (protected)".to_string()),
                }
            } else {
                ForcedProcessCandidate {
                    info: p.clone(),
                    selectable: true,
                    blocked_reason: None,
                }
            }
        })
        .collect()
}

/// Executes Forced Mode termination ONLY for the explicitly user-selected PIDs,
/// then re-scans the resource to report the true post-termination state.
pub fn execute_forced_unlock(
    scan: &ResourceScanResult,
    selected_pids: &HashSet<u32>,
    max_dir_depth: usize,
) -> UnlockOutcome {
    let mut details = Vec::new();
    let mut terminated_any = false;

    for proc_info in &scan.processes {
        if !selected_pids.contains(&proc_info.pid) {
            continue;
        }
        if proc_info.is_critical {
            details.push(format!(
                "Blocked termination of critical process {} (PID {}).",
                proc_info.display_name, proc_info.pid
            ));
            continue;
        }

        match terminate_process_safe(proc_info) {
            Ok(()) => {
                terminated_any = true;
                let msg = format!(
                    "Terminated {} (PID {}).",
                    proc_info.display_name, proc_info.pid
                );
                record_event(LogLevel::Warning, &msg);
                details.push(msg);
            }
            Err(e) => {
                let msg = format!(
                    "Failed to terminate {} (PID {}): {}",
                    proc_info.display_name, proc_info.pid, e
                );
                record_event(LogLevel::Error, &msg);
                details.push(msg);
            }
        }
    }

    let updated_scan = scan_resource(&scan.path, max_dir_depth);
    let released = updated_scan.state == LockState::Available;

    let summary = if released {
        let msg = format!(
            "Forced unlock succeeded for {}.",
            scan.path.display()
        );
        record_event(LogLevel::Success, &msg);
        msg
    } else if !terminated_any && selected_pids.is_empty() {
        "No processes were selected for termination.".to_string()
    } else {
        let msg = format!(
            "Resource {} remains {} after Forced Mode.",
            scan.path.display(),
            updated_scan.state.label()
        );
        record_event(LogLevel::Warning, &msg);
        msg
    };

    UnlockOutcome {
        released,
        updated_scan,
        summary,
        details,
    }
}
