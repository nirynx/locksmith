use crate::error_handling::{Result, UnlockerError};
use crate::process_detection::LockingProcessInfo;
use crate::safety::is_critical_process;
use std::time::Duration;
use windows::Win32::Foundation::{BOOL, CloseHandle, FILETIME, GetLastError, HANDLE, HWND, LPARAM, WAIT_OBJECT_0, WPARAM};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE};

struct EnumData {
    target_pid: u32,
    posted: usize,
}

unsafe extern "system" fn enum_windows_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let data = &mut *(lparam.0 as *mut EnumData);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if pid == data.target_pid {
        if PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok() {
            data.posted += 1;
        }
    }
    BOOL(1)
}

/// Verifies that the opened process handle still matches the expected creation timestamp
/// to guard against PID reuse.
unsafe fn verify_process_identity(handle: HANDLE, proc_info: &LockingProcessInfo) -> bool {
    if proc_info.start_time_low == 0 && proc_info.start_time_high == 0 {
        return true;
    }
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).is_err() {
        return true; // If we can't query times, don't falsely reject if handle is valid
    }
    creation.dwLowDateTime == proc_info.start_time_low
        && creation.dwHighDateTime == proc_info.start_time_high
}

/// Sends a graceful `WM_CLOSE` to all top-level windows owned by `proc_info.pid`
/// and waits up to `timeout` for the process to exit.
/// Returns `Ok(true)` if the process exited, `Ok(false)` if it is still running or had no windows.
pub fn request_graceful_close(proc_info: &LockingProcessInfo, timeout: Duration) -> Result<bool> {
    if proc_info.is_critical || is_critical_process(proc_info.pid, &proc_info.name, false) {
        return Err(UnlockerError::ProtectedProcess(format!(
            "{} (PID {})",
            proc_info.display_name, proc_info.pid
        )));
    }

    let mut data = EnumData {
        target_pid: proc_info.pid,
        posted: 0,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_windows_cb), LPARAM(&mut data as *mut _ as isize));
    }
    if data.posted == 0 {
        return Ok(false);
    }

    unsafe {
        match OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            proc_info.pid,
        ) {
            Ok(h) if !h.is_invalid() => {
                if !verify_process_identity(h, proc_info) {
                    let _ = CloseHandle(h);
                    return Ok(true); // Original process already exited
                }
                let wait_res = WaitForSingleObject(h, timeout.as_millis() as u32);
                let _ = CloseHandle(h);
                Ok(wait_res == WAIT_OBJECT_0)
            }
            _ => Ok(false),
        }
    }
}

/// Terminates a single, user-confirmed, non-critical process using `TerminateProcess`.
/// Never terminates critical Windows processes or bypasses protected-process boundaries.
pub fn terminate_process_safe(proc_info: &LockingProcessInfo) -> Result<()> {
    if proc_info.is_critical || is_critical_process(proc_info.pid, &proc_info.name, false) {
        return Err(UnlockerError::ProtectedProcess(format!(
            "{} (PID {}) is a critical Windows process and cannot be terminated.",
            proc_info.display_name, proc_info.pid
        )));
    }

    unsafe {
        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            proc_info.pid,
        )
        .map_err(|_| {
            let code = GetLastError().0;
            UnlockerError::from_win32(
                format!("OpenProcess for termination ({} PID {})", proc_info.name, proc_info.pid),
                code,
                None,
            )
        })?;

        if !verify_process_identity(handle, proc_info) {
            let _ = CloseHandle(handle);
            return Ok(()); // Original process already exited
        }

        let term_res = TerminateProcess(handle, 1);
        if term_res.is_err() {
            let code = GetLastError().0;
            let _ = CloseHandle(handle);
            return Err(UnlockerError::from_win32(
                format!("TerminateProcess ({} PID {})", proc_info.name, proc_info.pid),
                code,
                None,
            ));
        }

        let _ = WaitForSingleObject(handle, 2000);
        let _ = CloseHandle(handle);
    }

    Ok(())
}
