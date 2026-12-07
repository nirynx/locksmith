use crate::restart_manager::{describe_reboot_reason, RestartManagerSession, RmAppKind, RmProcessEntry};
use crate::safety::{clean_display_path, is_critical_process, is_process_elevated, is_reparse_point, to_wide_path};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    MAX_PATH,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::core::{PCWSTR, PWSTR};

/// How a process is associated with the scanned resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessAssociation {
    /// Confirmed by Restart Manager or executable match to be locking/using the resource.
    Confirmed,
    /// Reported by Restart Manager as affected (e.g. child/dependent or shared-mode user).
    AffectedByRestartManager,
    /// Process could not be fully inspected due to permission restrictions.
    InspectionRestricted,
}

impl ProcessAssociation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::AffectedByRestartManager => "Affected (RM)",
            Self::InspectionRestricted => "Restricted",
        }
    }
}

/// Detailed metadata for a process locking or using a resource.
#[derive(Debug, Clone)]
pub struct LockingProcessInfo {
    pub pid: u32,
    pub start_time_low: u32,
    pub start_time_high: u32,
    pub name: String,
    pub display_name: String,
    pub exe_path: Option<PathBuf>,
    pub app_kind: RmAppKind,
    pub status_label: String,
    pub owner: Option<String>,
    pub requires_elevation: bool,
    pub is_critical: bool,
    pub association: ProcessAssociation,
    pub service_name: Option<String>,
    pub restartable: bool,
}

/// Overall lock state of a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    Available,
    LockedKnown,
    LockedUnknownOwner,
    PermissionRestricted,
    NotFound,
    Error(String),
}

impl LockState {
    pub fn label(&self) -> &str {
        match self {
            Self::Available => "Available",
            Self::LockedKnown => "Locked",
            Self::LockedUnknownOwner => "Locked (Unknown Owner)",
            Self::PermissionRestricted => "Access Restricted",
            Self::NotFound => "Not Found",
            Self::Error(_) => "Scan Error",
        }
    }
}

/// Result of scanning a single file or directory.
#[derive(Debug, Clone)]
pub struct ResourceScanResult {
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub state: LockState,
    pub processes: Vec<LockingProcessInfo>,
    pub notes: Vec<String>,
}

/// Direct Win32 file/directory lock probe result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Available,
    SharingOrLockViolation,
    AccessDenied,
    NotFound,
    OtherError(u32),
}

/// Scans a single file or directory for locking processes and accessibility.
pub fn scan_resource(path: &Path, max_dir_depth: usize) -> ResourceScanResult {
    let display_path = clean_display_path(path);
    let mut notes = Vec::new();

    if !display_path.exists() {
        return ResourceScanResult {
            path: display_path,
            is_dir: false,
            is_reparse: false,
            state: LockState::NotFound,
            processes: Vec::new(),
            notes: vec!["The specified path does not exist or is unreachable.".to_string()],
        };
    }

    let is_dir = display_path.is_dir();
    let is_reparse = is_reparse_point(&display_path);

    // 1. Collect files to register with Restart Manager.
    let files_to_check: Vec<PathBuf> = if is_dir {
        collect_files_bounded(&display_path, max_dir_depth, 256)
    } else {
        vec![display_path.clone()]
    };

    // 2. Query Windows Restart Manager.
    let mut rm_entries: Vec<RmProcessEntry> = Vec::new();
    let mut reboot_reason = 0u32;
    if !files_to_check.is_empty() {
        match RestartManagerSession::start() {
            Ok(session) => {
                let refs: Vec<&Path> = files_to_check.iter().map(|p| p.as_path()).collect();
                // Register in chunks of 64 to keep calls fast and bounded.
                for chunk in refs.chunks(64) {
                    if let Err(e) = session.register_files(chunk) {
                        notes.push(format!("Restart Manager registration note: {}", e));
                    }
                }
                match session.get_list() {
                    Ok((entries, reasons)) => {
                        rm_entries = entries;
                        reboot_reason = reasons;
                    }
                    Err(e) => {
                        notes.push(format!("Restart Manager query failed: {}", e));
                    }
                }
            }
            Err(e) => {
                notes.push(format!("Could not start Restart Manager session: {}", e));
            }
        }
    }

    if let Some(reason_desc) = describe_reboot_reason(reboot_reason) {
        notes.push(format!("Restart Manager note: {}", reason_desc));
    }

    // 3. Probe direct Win32 lock state so we never falsely report "Available"
    //    when Restart Manager returns 0 results (e.g. directory handle, SMB lock, or kernel lock).
    let probe = probe_resource_lock(&display_path, is_dir);
    if is_dir && probe == ProbeOutcome::Available {
        // Also check if any collected child file is locked by direct probe
        for f in files_to_check.iter().take(64) {
            if probe_resource_lock(f, false) == ProbeOutcome::SharingOrLockViolation {
                notes.push(format!("Locked child file detected: {}", f.display()));
                break;
            }
        }
    }

    // 4. Enrich RM entries with Win32 process metadata, ownership, and elevation status.
    let current_elevated = is_process_elevated();
    let mut proc_map: HashMap<u32, LockingProcessInfo> = HashMap::new();
    for entry in rm_entries {
        if proc_map.contains_key(&entry.pid) {
            continue;
        }
        let info = enrich_process_info(entry, current_elevated, probe);
        proc_map.insert(info.pid, info);
    }

    let mut processes: Vec<LockingProcessInfo> = proc_map.into_values().collect();
    processes.sort_by_key(|p| p.pid);

    // 5. Determine accurate LockState.
    let state = match probe {
        ProbeOutcome::NotFound => LockState::NotFound,
        ProbeOutcome::AccessDenied => {
            if processes.is_empty() {
                notes.push("Access denied when probing resource. Elevation may be required.".to_string());
                LockState::PermissionRestricted
            } else {
                LockState::LockedKnown
            }
        }
        ProbeOutcome::SharingOrLockViolation => {
            if processes.is_empty() {
                notes.push(
                    "Resource is locked, but Windows Restart Manager did not identify an owning user-mode process (possible directory handle, background service, driver, or cross-session lock)."
                        .to_string(),
                );
                LockState::LockedUnknownOwner
            } else {
                LockState::LockedKnown
            }
        }
        ProbeOutcome::Available => {
            if processes.is_empty() {
                // Double-check if any child file inside a directory was locked
                let child_locked = is_dir
                    && files_to_check
                        .iter()
                        .take(64)
                        .any(|f| probe_resource_lock(f, false) == ProbeOutcome::SharingOrLockViolation);
                if child_locked {
                    notes.push("One or more files inside this directory are locked without an identifiable owner.".to_string());
                    LockState::LockedUnknownOwner
                } else {
                    LockState::Available
                }
            } else {
                // RM reported processes (e.g. open with FILE_SHARE_DELETE or shared read)
                LockState::LockedKnown
            }
        }
        ProbeOutcome::OtherError(code) => {
            if processes.is_empty() {
                LockState::Error(format!("Probe returned Win32 error {}", code))
            } else {
                LockState::LockedKnown
            }
        }
    };

    ResourceScanResult {
        path: display_path,
        is_dir,
        is_reparse,
        state,
        processes,
        notes,
    }
}

/// Probes whether a file or directory can be opened with `DELETE` access (or exclusive read).
fn probe_resource_lock(path: &Path, is_dir: bool) -> ProbeOutcome {
    let wide = to_wide_path(path);
    let flags = if is_dir {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        FILE_ATTRIBUTE_NORMAL
    };

    // First probe: request DELETE access (required for delete/rename/move).
    unsafe {
        let handle = CreateFileW(
            PCWSTR(wide.as_ptr()),
            DELETE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            HANDLE::default(),
        );

        match handle {
            Ok(h) if h != INVALID_HANDLE_VALUE => {
                let _ = CloseHandle(h);
            }
            _ => {
                let code = GetLastError().0;
                return classify_probe_error(code);
            }
        }

        // Second probe for files: check if any process holds a handle even with FILE_SHARE_DELETE
        // by requesting exclusive read (dwShareMode = 0).
        if !is_dir {
            let excl = CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            );
            match excl {
                Ok(h) if h != INVALID_HANDLE_VALUE => {
                    let _ = CloseHandle(h);
                }
                _ => {
                    let code = GetLastError().0;
                    if code == ERROR_SHARING_VIOLATION.0 || code == ERROR_LOCK_VIOLATION.0 {
                        return ProbeOutcome::SharingOrLockViolation;
                    }
                }
            }
        }
    }

    ProbeOutcome::Available
}

fn classify_probe_error(code: u32) -> ProbeOutcome {
    if code == ERROR_SHARING_VIOLATION.0 || code == ERROR_LOCK_VIOLATION.0 {
        ProbeOutcome::SharingOrLockViolation
    } else if code == ERROR_ACCESS_DENIED.0 {
        ProbeOutcome::AccessDenied
    } else if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 {
        ProbeOutcome::NotFound
    } else {
        ProbeOutcome::OtherError(code)
    }
}

/// Enriches a Restart Manager process entry with Win32 executable path, owner, and elevation info.
fn enrich_process_info(
    entry: RmProcessEntry,
    current_elevated: bool,
    probe: ProbeOutcome,
) -> LockingProcessInfo {
    let mut exe_path: Option<PathBuf> = None;
    let mut owner: Option<String> = None;
    let mut target_elevated = false;
    let mut open_denied = false;

    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, entry.pid) {
            Ok(h) if !h.is_invalid() => {
                // Query executable path
                let mut buf = [0u16; MAX_PATH as usize * 2];
                let mut size = buf.len() as u32;
                if QueryFullProcessImageNameW(
                    h,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut size,
                )
                .is_ok()
                {
                    let s = String::from_utf16_lossy(&buf[..size as usize]);
                    if !s.is_empty() {
                        exe_path = Some(PathBuf::from(s));
                    }
                }

                // Query token user & elevation
                let mut token = HANDLE::default();
                if OpenProcessToken(h, TOKEN_QUERY, &mut token).is_ok() {
                    owner = query_token_owner(token);
                    target_elevated = query_token_elevated(token);
                    let _ = CloseHandle(token);
                }

                let _ = CloseHandle(h);
            }
            _ => {
                let err = GetLastError().0;
                if err == ERROR_ACCESS_DENIED.0 {
                    open_denied = true;
                }
            }
        }
    }

    let exe_name = exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| {
            if !entry.app_name.is_empty() {
                entry.app_name.clone()
            } else {
                format!("PID {}", entry.pid)
            }
        });

    let display_name = if entry.app_name.is_empty() {
        exe_name.clone()
    } else {
        entry.app_name.clone()
    };

    let is_rm_critical = entry.app_kind == RmAppKind::Critical;
    let is_critical = is_critical_process(entry.pid, &exe_name, is_rm_critical);

    let requires_elevation = open_denied || (target_elevated && !current_elevated);

    let association = if open_denied {
        ProcessAssociation::InspectionRestricted
    } else if probe == ProbeOutcome::SharingOrLockViolation {
        ProcessAssociation::Confirmed
    } else {
        ProcessAssociation::AffectedByRestartManager
    };

    let status_label = format_rm_status(entry.app_status, is_critical, open_denied);

    LockingProcessInfo {
        pid: entry.pid,
        start_time_low: entry.start_time_low,
        start_time_high: entry.start_time_high,
        name: exe_name,
        display_name,
        exe_path,
        app_kind: entry.app_kind,
        status_label,
        owner,
        requires_elevation,
        is_critical,
        association,
        service_name: entry.service_short_name,
        restartable: entry.restartable,
    }
}

fn format_rm_status(app_status: u32, is_critical: bool, open_denied: bool) -> String {
    if is_critical {
        return "Critical (Protected)".to_string();
    }
    if open_denied {
        return "Running (Access Restricted)".to_string();
    }
    if (app_status & 0x1) != 0 {
        if (app_status & 0x10) != 0 {
            return "Running (Error on Stop)".to_string();
        }
        return "Running".to_string();
    }
    if (app_status & 0x2) != 0 || (app_status & 0x4) != 0 {
        return "Stopped".to_string();
    }
    if (app_status & 0x8) != 0 {
        return "Restarted".to_string();
    }
    "Active".to_string()
}

unsafe fn query_token_elevated(token: HANDLE) -> bool {
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret = 0u32;
    if GetTokenInformation(
        token,
        TokenElevation,
        Some(&mut elevation as *mut _ as *mut _),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut ret,
    )
    .is_ok()
    {
        elevation.TokenIsElevated != 0
    } else {
        false
    }
}

unsafe fn query_token_owner(token: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    if GetTokenInformation(
        token,
        TokenUser,
        Some(buf.as_mut_ptr() as *mut _),
        needed,
        &mut needed,
    )
    .is_err()
    {
        return None;
    }
    let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
    let sid = token_user.User.Sid;

    let mut name_len = 128u32;
    let mut domain_len = 128u32;
    let mut name_buf = vec![0u16; name_len as usize];
    let mut domain_buf = vec![0u16; domain_len as usize];
    let mut use_type = SID_NAME_USE::default();

    if LookupAccountSidW(
        PCWSTR::null(),
        sid,
        PWSTR(name_buf.as_mut_ptr()),
        &mut name_len,
        PWSTR(domain_buf.as_mut_ptr()),
        &mut domain_len,
        &mut use_type,
    )
    .is_ok()
    {
        let domain = String::from_utf16_lossy(&domain_buf[..domain_len as usize]);
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if domain.is_empty() {
            Some(name)
        } else {
            Some(format!("{}\\{}", domain, name))
        }
    } else {
        None
    }
}

/// Collects regular files inside a directory up to `max_files` and `max_depth`,
/// without following reparse points (junctions/symlinks).
fn collect_files_bounded(root: &Path, max_depth: usize, max_files: usize) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0usize));

    while let Some((dir, depth)) = queue.pop_front() {
        if result.len() >= max_files {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if result.len() >= max_files {
                break;
            }
            let p = entry.path();
            if is_reparse_point(&p) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                result.push(p);
            } else if ft.is_dir() && depth < max_depth {
                queue.push_back((p, depth + 1));
            }
        }
    }
    result
}
