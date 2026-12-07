use std::path::PathBuf;
use thiserror::Error;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DISK_FULL, ERROR_FILE_EXISTS,
    ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD,
    ERROR_SHARING_VIOLATION, ERROR_WRITE_PROTECT, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Debug::{
    FormatMessageW, FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_SYSTEM,
    FORMAT_MESSAGE_IGNORE_INSERTS,
};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::core::PWSTR;

/// Structured error type for all LockSmith operations.
#[derive(Debug, Error)]
pub enum UnlockerError {
    #[error("Resource not found: {0}")]
    NotFound(PathBuf),

    #[error("Access denied: {context}. Administrator privileges may be required.")]
    AccessDenied { context: String },

    #[error("Resource is locked by another process: {0}")]
    Locked(String),

    #[error("Destination already exists: {0}")]
    AlreadyExists(PathBuf),

    #[error("Operation blocked by safety guard: {0}")]
    SafetyBlocked(String),

    #[error("Process is protected or critical and cannot be terminated: {0}")]
    ProtectedProcess(String),

    #[error("Restart Manager API error ({code}): {message}")]
    RestartManager { code: u32, message: String },

    #[error("Windows API error in {operation} (code {code}): {message}")]
    Win32 {
        operation: String,
        code: u32,
        message: String,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid input: {0}")]
    InvalidInput(String),
}

impl UnlockerError {
    /// Converts a raw Win32 error code into an actionable `UnlockerError`.
    pub fn from_win32(operation: impl Into<String>, code: u32, target: Option<&PathBuf>) -> Self {
        let op = operation.into();
        let err = WIN32_ERROR(code);
        if err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD {
            return Self::AccessDenied {
                context: format!(
                    "{}{}",
                    op,
                    target
                        .map(|p| format!(" ({})", p.display()))
                        .unwrap_or_default()
                ),
            };
        }
        if err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION {
            return Self::Locked(
                target
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| op.clone()),
            );
        }
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            if let Some(p) = target {
                return Self::NotFound(p.clone());
            }
        }
        if err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS {
            if let Some(p) = target {
                return Self::AlreadyExists(p.clone());
            }
        }
        if err == ERROR_WRITE_PROTECT {
            return Self::AccessDenied {
                context: format!("Media is write-protected during {}", op),
            };
        }

        Self::Win32 {
            operation: op,
            code,
            message: format_win32_message(code),
        }
    }

    /// Returns true if this error indicates elevated (Administrator) privileges may help.
    pub fn suggests_elevation(&self) -> bool {
        matches!(self, Self::AccessDenied { .. })
    }
}

/// Formats a Win32 error code into a human-readable string using `FormatMessageW`.
pub fn format_win32_message(code: u32) -> String {
    unsafe {
        let mut buf: PWSTR = PWSTR::null();
        let len = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER
                | FORMAT_MESSAGE_FROM_SYSTEM
                | FORMAT_MESSAGE_IGNORE_INSERTS,
            None,
            code,
            0,
            PWSTR(&mut buf.0 as *mut _ as *mut u16),
            0,
            None,
        );
        if len == 0 || buf.is_null() {
            return format!("Win32 error 0x{:08X}", code);
        }
        let slice = std::slice::from_raw_parts(buf.0, len as usize);
        let msg = String::from_utf16_lossy(slice).trim().to_string();
        let _ = LocalFree(HLOCAL(buf.0 as *mut _));
        if msg.is_empty() {
            format!("Win32 error 0x{:08X}", code)
        } else {
            msg
        }
    }
}

/// Formats a `std::io::Error` into an actionable user-facing string.
pub fn describe_io_error(err: &std::io::Error) -> String {
    if let Some(raw) = err.raw_os_error() {
        let code = raw as u32;
        if code == ERROR_SHARING_VIOLATION.0 {
            return "File is currently in use by another process (sharing violation).".to_string();
        }
        if code == ERROR_LOCK_VIOLATION.0 {
            return "A byte-range or file lock prevented access (lock violation).".to_string();
        }
        if code == ERROR_ACCESS_DENIED.0 {
            return "Access denied. Check permissions or restart as Administrator.".to_string();
        }
        if code == ERROR_DISK_FULL.0 {
            return "Insufficient disk space on the destination volume.".to_string();
        }
        return format!("{} (OS error {})", err, code);
    }
    err.to_string()
}

pub type Result<T> = std::result::Result<T, UnlockerError>;
