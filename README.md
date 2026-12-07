# LockSmith

A modern, lightweight, native Windows file unlocking utility written in Rust, inspired by IObit Unlocker.

## Features

- **Process Detection Engine**: Uses Windows Restart Manager (`RmStartSession`, `RmRegisterResources`, `RmGetList`) combined with direct Win32 `CreateFileW` lock probing and `OpenProcess` / `QueryFullProcessImageNameW` / `TokenUser` metadata enrichment.
- **Honest Lock Reporting**: Distinguishes between `Available`, `Locked (Known Process)`, `Locked (Unknown Owner)`, `Access Restricted`, and `Not Found`. Never reports a resource as unlocked merely because Restart Manager returned zero entries.
- **Normal Mode & Forced Mode**:
  - *Normal Mode* attempts graceful closure (`WM_CLOSE` + `RmShutdown`) without forcing critical processes.
  - *Forced Mode* presents all detected processes, blocks critical Windows processes from selection, warns about unsaved data, and terminates only user-selected processes after explicit confirmation.
- **Recovery Mode**: Optional `MoveFileExW` (`MOVEFILE_DELAY_UNTIL_REBOOT`) scheduling for stubborn files that require a reboot (requires Administrator privileges and blocks protected system paths).
- **File Operations**: Unlock, Unlock & Delete (with safe reparse-point/junction handling), Unlock & Rename (with extension preservation and batch mode), Unlock & Move (cross-volume aware), and Unlock & Copy (preserving directory structure and timestamps).
- **Windows Integration**: Drag-and-drop, multi-file CLI arguments, single-instance IPC over a Windows named pipe, optional `"Unlock with LockSmith"` Explorer context menu (HKCU), optional startup toggle, and on-demand UAC elevation.

## Architecture

- `src/restart_manager.rs` — Safe RAII wrapper around Windows Restart Manager APIs.
- `src/process_detection.rs` — Process metadata, ownership, elevation, and direct Win32 lock probing.
- `src/process_management.rs` — Graceful `WM_CLOSE` and safe `TerminateProcess` with PID-start-time verification.
- `src/unlock_engine.rs` — Normal Mode unlocking workflow.
- `src/forced_mode.rs` — Forced Mode candidate building and user-confirmed termination.
- `src/file_operations.rs` — Safe Delete, Rename, Move, and Copy operations.
- `src/recovery_manager.rs` — `MOVEFILE_DELAY_UNTIL_REBOOT` recovery scheduling.
- `src/explorer_integration.rs` — HKCU Explorer context menu, startup key, and UAC `runas` relaunch.
- `src/single_instance.rs` — Named mutex + named pipe IPC for multi-file Explorer invocations.
- `src/command_line.rs` — CLI argument parsing and headless `--scan` mode.
- `src/safety.rs` — Critical process guards, protected system path guards, long-path (`\\?\`) helpers, and reparse-point checks.
- `src/ui.rs` — Native dark-first `eframe`/`egui` desktop interface.

## Windows Security & File-System Limitations

1. **Protected & Elevated Processes**: Standard (non-elevated) instances cannot inspect or terminate elevated processes or Protected Process Light (PPL) services. Restart LockSmith as Administrator when needed; critical Windows processes (`csrss.exe`, `lsass.exe`, `smss.exe`, `System`, etc.) are always blocked from termination.
2. **Kernel / Driver / Cross-Session Locks**: Some locks (e.g., kernel-mode drivers, memory-mapped system files, or SMB server locks) are not owned by a user-mode Restart Manager application. LockSmith reports these honestly as `Locked (Unknown Owner)` rather than claiming they are unlocked.
3. **Reboot-Scheduled Operations**: `MoveFileExW` with `MOVEFILE_DELAY_UNTIL_REBOOT` writes to `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`, which requires Administrator privileges and a Windows reboot to take effect.

## Building & Testing

```powershell
cargo test
cargo build --release
```
