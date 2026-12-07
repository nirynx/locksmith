use crate::error_handling::{Result, UnlockerError};
use crate::logging::{record_event, LogLevel};
use crate::safety::{is_process_elevated, is_protected_system_path, to_wide_path};
use std::path::Path;
use windows::Win32::Foundation::GetLastError;
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING,
};
use windows::core::PCWSTR;

/// Schedules a file or empty directory to be deleted on the next Windows reboot
/// using `MoveFileExW` with `MOVEFILE_DELAY_UNTIL_REBOOT`.
/// Requires Administrator privileges and blocks protected Windows system paths.
pub fn schedule_delete_on_reboot(path: &Path) -> Result<()> {
    if let Some(reason) = is_protected_system_path(path) {
        return Err(UnlockerError::SafetyBlocked(reason));
    }
    if !is_process_elevated() {
        return Err(UnlockerError::AccessDenied {
            context: "Scheduling a reboot-time operation requires Administrator privileges (HKLM PendingFileRenameOperations)".to_string(),
        });
    }

    let wide_src = to_wide_path(path);
    unsafe {
        MoveFileExW(
            PCWSTR(wide_src.as_ptr()),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
        .map_err(|_| {
            UnlockerError::from_win32(
                "MoveFileExW (schedule delete on reboot)",
                GetLastError().0,
                Some(&path.to_path_buf()),
            )
        })?;
    }

    record_event(
        LogLevel::Warning,
        format!("Scheduled for deletion on next reboot: {}", path.display()),
    );
    Ok(())
}

/// Schedules a file to be moved/replaced on the next Windows reboot.
pub fn schedule_move_on_reboot(src: &Path, dest: &Path, replace_existing: bool) -> Result<()> {
    if let Some(reason) = is_protected_system_path(src) {
        return Err(UnlockerError::SafetyBlocked(reason));
    }
    if let Some(reason) = is_protected_system_path(dest) {
        return Err(UnlockerError::SafetyBlocked(reason));
    }
    if !is_process_elevated() {
        return Err(UnlockerError::AccessDenied {
            context: "Scheduling a reboot-time move requires Administrator privileges".to_string(),
        });
    }

    let wide_src = to_wide_path(src);
    let wide_dst = to_wide_path(dest);
    let mut flags = MOVEFILE_DELAY_UNTIL_REBOOT;
    if replace_existing {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }

    unsafe {
        MoveFileExW(
            PCWSTR(wide_src.as_ptr()),
            PCWSTR(wide_dst.as_ptr()),
            flags,
        )
        .map_err(|_| {
            UnlockerError::from_win32(
                "MoveFileExW (schedule move on reboot)",
                GetLastError().0,
                Some(&src.to_path_buf()),
            )
        })?;
    }

    record_event(
        LogLevel::Warning,
        format!(
            "Scheduled move on next reboot: {} -> {}",
            src.display(),
            dest.display()
        ),
    );
    Ok(())
}
