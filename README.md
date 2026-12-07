# LockSmith

A lightweight, native Windows file unlocker written in Rust, inspired by IObit Unlocker.

When Windows won't let you delete, rename, or move a file because another program is holding onto it, LockSmith shows you what's locking it and lets you close the lock cleanly—or force-close it if needed.

## What it does

- **Find what's locking a file or folder** using the Windows Restart Manager API and direct Win32 file-handle checks. If a lock has no identifiable user-mode owner (for example, a driver or kernel lock), LockSmith tells you instead of pretending the file is free.
- **Unlock, Delete, Rename, Move, or Copy** locked files and directories, with support for drag-and-drop, multi-select, batch renaming, and long/Unicode paths.
- **Normal & Forced Mode**: Normal mode asks applications to close gracefully (`WM_CLOSE` / `RmShutdown`). Forced mode lets you pick which non-critical processes to terminate after an explicit confirmation prompt.
- **Reboot Recovery**: For stubborn files that can't be removed while Windows is running, you can schedule deletion on the next reboot (`MoveFileExW` with `MOVEFILE_DELAY_UNTIL_REBOOT`, requires Administrator).
- **Explorer Integration**: Optional `"Unlock with LockSmith"` right-click menu entry for files and folders.

## Limitations

- **Admin & Protected Processes**: Running as a standard user won't let you inspect or terminate elevated processes or protected Windows services. Critical system processes (`csrss.exe`, `lsass.exe`, `System`, etc.) are always blocked from termination.
- **Kernel / Driver Locks**: Locks held by kernel drivers or remote SMB sessions don't belong to a user-mode process, so LockSmith will report them as `Locked (Unknown Owner)`.

## Building from source

```powershell
# Run tests
cargo test

# Build LockSmith
cargo build --release

# Build the standalone installer (embeds target\release\locksmith.exe)
cd installer
cargo build --release
```
