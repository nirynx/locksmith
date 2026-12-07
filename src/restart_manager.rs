use crate::error_handling::{format_win32_message, Result, UnlockerError};
use crate::safety::to_wide_str;
use std::path::Path;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmShutdown, RmStartSession,
    CCH_RM_SESSION_KEY, RM_APP_TYPE, RM_PROCESS_INFO,
    RmConsole, RmCritical, RmExplorer, RmMainWindow, RmOtherWindow, RmService, RmUnknownApp,
};
use windows::core::{PCWSTR, PWSTR};

/// Classified application type reported by Windows Restart Manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RmAppKind {
    MainWindow,
    OtherWindow,
    Service,
    Explorer,
    Console,
    Critical,
    Unknown,
}

impl From<RM_APP_TYPE> for RmAppKind {
    fn from(value: RM_APP_TYPE) -> Self {
        match value {
            x if x == RmMainWindow => Self::MainWindow,
            x if x == RmOtherWindow => Self::OtherWindow,
            x if x == RmService => Self::Service,
            x if x == RmExplorer => Self::Explorer,
            x if x == RmConsole => Self::Console,
            x if x == RmCritical => Self::Critical,
            x if x == RmUnknownApp => Self::Unknown,
            _ => Self::Unknown,
        }
    }
}

impl RmAppKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::MainWindow => "GUI Application",
            Self::OtherWindow => "Background Window",
            Self::Service => "Windows Service",
            Self::Explorer => "Windows Explorer",
            Self::Console => "Console Application",
            Self::Critical => "Critical System Process",
            Self::Unknown => "Process",
        }
    }
}

/// Raw entry returned by `RmGetList`.
#[derive(Debug, Clone)]
pub struct RmProcessEntry {
    pub pid: u32,
    pub start_time_low: u32,
    pub start_time_high: u32,
    pub app_name: String,
    pub service_short_name: Option<String>,
    pub app_kind: RmAppKind,
    pub app_status: u32,
    pub restartable: bool,
}

/// Safe RAII wrapper around a Windows Restart Manager session.
pub struct RestartManagerSession {
    handle: u32,
}

impl RestartManagerSession {
    /// Starts a new Restart Manager session.
    pub fn start() -> Result<Self> {
        let mut handle = 0u32;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY + 1) as usize];
        let err = unsafe { RmStartSession(&mut handle, 0, PWSTR(session_key.as_mut_ptr())) };
        if err != ERROR_SUCCESS {
            return Err(UnlockerError::RestartManager {
                code: err.0,
                message: format_win32_message(err.0),
            });
        }
        Ok(Self { handle })
    }

    /// Registers one or more file paths with the Restart Manager session.
    pub fn register_files(&self, paths: &[&Path]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        // Keep wide strings alive for the duration of RmRegisterResources.
        let wide_storage: Vec<Vec<u16>> = paths
            .iter()
            .map(|p| to_wide_str(&p.to_string_lossy()))
            .collect();
        let ptrs: Vec<PCWSTR> = wide_storage
            .iter()
            .map(|w| PCWSTR(w.as_ptr()))
            .collect();

        let err = unsafe {
            RmRegisterResources(
                self.handle,
                Some(&ptrs),
                None,
                None,
            )
        };
        if err != ERROR_SUCCESS {
            return Err(UnlockerError::RestartManager {
                code: err.0,
                message: format_win32_message(err.0),
            });
        }
        Ok(())
    }

    /// Queries the list of processes currently using the registered resources.
    /// Returns `(entries, reboot_reasons)`.
    pub fn get_list(&self) -> Result<(Vec<RmProcessEntry>, u32)> {
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut reboot_reasons = 0u32;

        loop {
            let mut buffer: Vec<RM_PROCESS_INFO> = if count > 0 {
                vec![RM_PROCESS_INFO::default(); count as usize]
            } else {
                Vec::new()
            };

            let err = unsafe {
                RmGetList(
                    self.handle,
                    &mut needed,
                    &mut count,
                    if buffer.is_empty() {
                        None
                    } else {
                        Some(buffer.as_mut_ptr())
                    },
                    &mut reboot_reasons,
                )
            };

            if err == ERROR_MORE_DATA {
                count = needed;
                continue;
            }
            if err != ERROR_SUCCESS {
                return Err(UnlockerError::RestartManager {
                    code: err.0,
                    message: format_win32_message(err.0),
                });
            }

            let entries = buffer
                .into_iter()
                .take(count as usize)
                .map(|info| {
                    let app_name = utf16_array_to_string(&info.strAppName);
                    let svc = utf16_array_to_string(&info.strServiceShortName);
                    RmProcessEntry {
                        pid: info.Process.dwProcessId,
                        start_time_low: info.Process.ProcessStartTime.dwLowDateTime,
                        start_time_high: info.Process.ProcessStartTime.dwHighDateTime,
                        app_name,
                        service_short_name: if svc.is_empty() { None } else { Some(svc) },
                        app_kind: RmAppKind::from(info.ApplicationType),
                        app_status: info.AppStatus,
                        restartable: info.bRestartable.as_bool(),
                    }
                })
                .collect();

            return Ok((entries, reboot_reasons));
        }
    }

    /// Requests graceful shutdown of registered non-critical applications via `RmShutdown`.
    /// Uses `flags = 0` for normal graceful shutdown (never forces critical processes).
    pub fn shutdown_graceful(&self) -> Result<()> {
        let err = unsafe { RmShutdown(self.handle, 0, None) };
        if err != ERROR_SUCCESS {
            return Err(UnlockerError::RestartManager {
                code: err.0,
                message: format_win32_message(err.0),
            });
        }
        Ok(())
    }
}

impl Drop for RestartManagerSession {
    fn drop(&mut self) {
        unsafe {
            let _ = RmEndSession(self.handle);
        }
    }
}

fn utf16_array_to_string(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

/// Formats `RM_REBOOT_REASON` bitmask into a human-readable explanation if non-zero.
pub fn describe_reboot_reason(reasons: u32) -> Option<String> {
    if reasons == 0 {
        return None;
    }
    let mut parts = Vec::new();
    // Standard RM_REBOOT_REASON flags from RestartManager.h
    if (reasons & 0x1) != 0 {
        parts.push("permission denied");
    }
    if (reasons & 0x2) != 0 {
        parts.push("session mismatch");
    }
    if (reasons & 0x4) != 0 {
        parts.push("critical process");
    }
    if (reasons & 0x8) != 0 {
        parts.push("critical service");
    }
    if (reasons & 0x10) != 0 {
        parts.push("detected system/in-use component");
    }
    if parts.is_empty() {
        Some(format!("Restart Manager flagged reboot reason 0x{:X}", reasons))
    } else {
        Some(parts.join(", "))
    }
}
