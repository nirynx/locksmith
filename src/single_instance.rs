use crate::safety::to_wide_str;
use std::path::PathBuf;
use std::sync::mpsc;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_MODE, OPEN_EXISTING,
    PIPE_ACCESS_INBOUND, ReadFile, WriteFile,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
    PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::PCWSTR;

const MUTEX_NAME: &str = r"Local\LockSmith_SingleInstance_Mutex_v1";
const PIPE_NAME: &str = r"\\.\pipe\LockSmith_IPC_v1";

pub struct SingleInstanceGuard {
    _mutex: HANDLE,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self._mutex.is_invalid() {
            unsafe {
                let _ = CloseHandle(self._mutex);
            }
        }
    }
}

/// Acquires the single-instance mutex.
/// Returns `Some(guard)` if this is the primary instance, or `None` if another instance is already running.
pub fn acquire_primary_instance() -> Option<SingleInstanceGuard> {
    let wide = to_wide_str(MUTEX_NAME);
    unsafe {
        let handle = CreateMutexW(None, false, PCWSTR(wide.as_ptr())).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(SingleInstanceGuard { _mutex: handle })
    }
}

/// Forwards paths from a secondary instance to the running primary instance via named pipe.
pub fn send_paths_to_primary(paths: &[PathBuf]) -> bool {
    let wide_pipe = to_wide_str(PIPE_NAME);
    let payload = paths
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("\n");

    // Retry briefly in case the primary instance is still initializing its pipe server
    for _ in 0..10 {
        unsafe {
            let handle = CreateFileW(
                PCWSTR(wide_pipe.as_ptr()),
                FILE_GENERIC_WRITE.0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            );

            if let Ok(h) = handle {
                if h != INVALID_HANDLE_VALUE {
                    let bytes = payload.as_bytes();
                    let mut written = 0u32;
                    let _ = WriteFile(h, Some(bytes), Some(&mut written), None);
                    let _ = CloseHandle(h);
                    return true;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
    false
}

/// Starts a lightweight background thread listening for paths sent by secondary instances.
pub fn start_ipc_listener(on_receive: impl Fn() + Send + 'static) -> mpsc::Receiver<Vec<PathBuf>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let wide_pipe = to_wide_str(PIPE_NAME);
        loop {
            unsafe {
                let pipe = CreateNamedPipeW(
                    PCWSTR(wide_pipe.as_ptr()),
                    PIPE_ACCESS_INBOUND,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4,
                    4096,
                    4096,
                    0,
                    None,
                );
                if pipe == INVALID_HANDLE_VALUE {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }

                let connected = ConnectNamedPipe(pipe, None).is_ok();
                if connected {
                    let mut buf = [0u8; 8192];
                    let mut read = 0u32;
                    if ReadFile(pipe, Some(&mut buf), Some(&mut read), None).is_ok() && read > 0 {
                        let text = String::from_utf8_lossy(&buf[..read as usize]);
                        let paths: Vec<PathBuf> = text
                            .lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .map(PathBuf::from)
                            .collect();
                        if !paths.is_empty() {
                            let _ = tx.send(paths);
                            on_receive();
                        }
                    }
                    let _ = DisconnectNamedPipe(pipe);
                }
                let _ = CloseHandle(pipe);
            }
        }
    });
    rx
}
