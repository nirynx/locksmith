use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

/// Converts a `Path` to a null-terminated UTF-16 vector, applying `\\?\` prefix
/// when the path is long (>= 240 chars) and not already prefixed or UNC.
pub fn to_wide_path(path: &Path) -> Vec<u16> {
    let s = path.to_string_lossy();
    let normalized = if s.len() >= 240 && !s.starts_with(r"\\?\") && !s.starts_with(r"\\.\") {
        if let Some(rest) = s.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{}", rest)
        } else {
            format!(r"\\?\{}", s)
        }
    } else {
        s.into_owned()
    };
    OsStr::new(&normalized)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Converts a `Path` to a null-terminated UTF-16 vector without `\\?\` prefix
/// (useful for APIs like Restart Manager or ShellExecute that expect standard paths).
pub fn to_wide_str(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Strips `\\?\` or `\\?\UNC\` prefix for clean display.
pub fn clean_display_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{}", rest))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Returns true if the current process is running with elevated (Administrator) privileges.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Checks if a path is a reparse point (symbolic link, junction, mount point).
pub fn is_reparse_point(path: &Path) -> bool {
    let wide = to_wide_path(path);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
}

/// Returns true if the given PID or executable name belongs to a critical Windows process
/// that must never be terminated by LockSmith.
pub fn is_critical_process(pid: u32, name: &str, is_rm_critical: bool) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    if is_rm_critical {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "registry"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "lsaiso.exe"
            | "winlogon.exe"
            | "fontdrvhost.exe"
            | "dwm.exe"
            | "memory compression"
            | "secure system"
            | "idle"
    )
}

/// Checks whether a path is a sensitive Windows system location or drive root
/// that must be protected from dangerous operations (like delete or reboot-scheduled deletion).
pub fn is_protected_system_path(path: &Path) -> Option<String> {
    let clean = clean_display_path(path);
    let norm = clean.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let trimmed = norm.trim_end_matches('\\');

    // Drive roots like "c:" or "d:"
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        return Some(format!("Drive root '{}' cannot be targeted.", clean.display()));
    }

    if let Some(win_dir) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let win_lower = PathBuf::from(win_dir)
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();

        if trimmed == win_lower
            || trimmed == format!("{}\\system32", win_lower)
            || trimmed == format!("{}\\syswow64", win_lower)
            || trimmed == format!("{}\\winsxs", win_lower)
            || trimmed == format!("{}\\boot", win_lower)
            || trimmed == format!("{}\\system32\\config", win_lower)
        {
            return Some(format!(
                "Protected Windows system directory '{}' cannot be modified.",
                clean.display()
            ));
        }
    }

    None
}
