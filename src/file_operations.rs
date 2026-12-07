use crate::error_handling::{describe_io_error, Result, UnlockerError};
use crate::safety::{is_protected_system_path, is_reparse_point, to_wide_path};
use std::fs;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::Storage::FileSystem::{
    DeleteFileW, GetFileAttributesW, MoveFileExW, RemoveDirectoryW, SetFileAttributesW,
    FILE_ATTRIBUTE_READONLY, INVALID_FILE_ATTRIBUTES, MOVEFILE_COPY_ALLOWED,
    MOVEFILE_REPLACE_EXISTING,
};
use windows::core::PCWSTR;

/// Clears `FILE_ATTRIBUTE_READONLY` if present on a file or directory.
fn clear_readonly_if_needed(path: &Path) {
    let wide = to_wide_path(path);
    unsafe {
        let attrs = GetFileAttributesW(PCWSTR(wide.as_ptr()));
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
            let new_attrs = attrs & !FILE_ATTRIBUTE_READONLY.0;
            let _ = SetFileAttributesW(
                PCWSTR(wide.as_ptr()),
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(new_attrs),
            );
        }
    }
}

/// Safely deletes a file, directory, or reparse point (junction/symlink).
/// Never follows junctions or symlinks into external directories.
pub fn delete_resource(path: &Path) -> Result<()> {
    if let Some(reason) = is_protected_system_path(path) {
        return Err(UnlockerError::SafetyBlocked(reason));
    }
    if !path.exists() && !is_reparse_point(path) {
        return Err(UnlockerError::NotFound(path.to_path_buf()));
    }

    // Handle reparse points (symlinks / junctions) without recursing into their targets
    if is_reparse_point(path) {
        let wide = to_wide_path(path);
        if path.is_dir() {
            unsafe {
                RemoveDirectoryW(PCWSTR(wide.as_ptr())).map_err(|_| {
                    UnlockerError::from_win32("RemoveDirectoryW (reparse)", GetLastError().0, Some(&path.to_path_buf()))
                })?;
            }
        } else {
            unsafe {
                DeleteFileW(PCWSTR(wide.as_ptr())).map_err(|_| {
                    UnlockerError::from_win32("DeleteFileW (symlink)", GetLastError().0, Some(&path.to_path_buf()))
                })?;
            }
        }
        return Ok(());
    }

    if path.is_dir() {
        delete_dir_recursive_safe(path)
    } else {
        clear_readonly_if_needed(path);
        fs::remove_file(path).map_err(|e| {
            if let Some(raw) = e.raw_os_error() {
                UnlockerError::from_win32("delete file", raw as u32, Some(&path.to_path_buf()))
            } else {
                UnlockerError::Io(e)
            }
        })
    }
}

fn delete_dir_recursive_safe(dir: &Path) -> Result<()> {
    let entries = fs::read_dir(dir).map_err(|e| {
        if let Some(raw) = e.raw_os_error() {
            UnlockerError::from_win32("read directory", raw as u32, Some(&dir.to_path_buf()))
        } else {
            UnlockerError::Io(e)
        }
    })?;

    for entry in entries {
        let entry = entry?;
        let child = entry.path();
        if is_reparse_point(&child) {
            delete_resource(&child)?;
        } else if child.is_dir() {
            delete_dir_recursive_safe(&child)?;
        } else {
            clear_readonly_if_needed(&child);
            fs::remove_file(&child).map_err(|e| {
                if let Some(raw) = e.raw_os_error() {
                    UnlockerError::from_win32("delete file", raw as u32, Some(&child))
                } else {
                    UnlockerError::Io(e)
                }
            })?;
        }
    }

    clear_readonly_if_needed(dir);
    fs::remove_dir(dir).map_err(|e| {
        if let Some(raw) = e.raw_os_error() {
            UnlockerError::from_win32("remove directory", raw as u32, Some(&dir.to_path_buf()))
        } else {
            UnlockerError::Io(e)
        }
    })
}

/// Computes the target path for a rename operation, preserving the original extension
/// by default for files if the new name does not specify one.
pub fn compute_rename_target(original: &Path, new_name: &str, preserve_extension: bool) -> Result<PathBuf> {
    let trimmed = new_name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('\\')
        || trimmed.contains('/')
    {
        return Err(UnlockerError::InvalidInput(
            "Filename must be a valid single name without path separators.".to_string(),
        ));
    }

    let parent = original.parent().ok_or_else(|| {
        UnlockerError::InvalidInput("Cannot rename a path without a parent directory.".to_string())
    })?;

    let final_name = if preserve_extension && original.is_file() {
        let new_has_ext = Path::new(trimmed).extension().is_some();
        if !new_has_ext {
            if let Some(orig_ext) = original.extension() {
                format!("{}.{}", trimmed, orig_ext.to_string_lossy())
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };

    Ok(parent.join(final_name))
}

/// Renames a file or directory without overwriting an existing target.
pub fn rename_resource(path: &Path, new_name: &str, preserve_extension: bool) -> Result<PathBuf> {
    if let Some(reason) = is_protected_system_path(path) {
        return Err(UnlockerError::SafetyBlocked(reason));
    }
    let dest = compute_rename_target(path, new_name, preserve_extension)?;
    if dest.exists() {
        return Err(UnlockerError::AlreadyExists(dest));
    }

    let wide_src = to_wide_path(path);
    let wide_dst = to_wide_path(&dest);
    unsafe {
        MoveFileExW(
            PCWSTR(wide_src.as_ptr()),
            PCWSTR(wide_dst.as_ptr()),
            windows::Win32::Storage::FileSystem::MOVE_FILE_FLAGS(0),
        )
        .map_err(|_| UnlockerError::from_win32("MoveFileExW (rename)", GetLastError().0, Some(&path.to_path_buf())))?;
    }
    Ok(dest)
}

/// Moves a file or directory into `dest_dir`.
pub fn move_resource(path: &Path, dest_dir: &Path, overwrite: bool) -> Result<PathBuf> {
    if let Some(reason) = is_protected_system_path(path) {
        return Err(UnlockerError::SafetyBlocked(reason));
    }
    let name = path
        .file_name()
        .ok_or_else(|| UnlockerError::InvalidInput("Source path has no filename.".to_string()))?;
    let dest = dest_dir.join(name);

    if dest == path {
        return Err(UnlockerError::InvalidInput(
            "Source and destination paths are identical.".to_string(),
        ));
    }
    if dest.exists() && !overwrite {
        return Err(UnlockerError::AlreadyExists(dest));
    }

    let wide_src = to_wide_path(path);
    let wide_dst = to_wide_path(&dest);
    let mut flags = MOVEFILE_COPY_ALLOWED;
    if overwrite {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }

    unsafe {
        MoveFileExW(PCWSTR(wide_src.as_ptr()), PCWSTR(wide_dst.as_ptr()), flags).map_err(|_| {
            UnlockerError::from_win32("MoveFileExW (move)", GetLastError().0, Some(&path.to_path_buf()))
        })?;
    }
    Ok(dest)
}

/// Copies a file or directory into `dest_dir`, preserving directory structure and file timestamps.
pub fn copy_resource(path: &Path, dest_dir: &Path, overwrite: bool) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| UnlockerError::InvalidInput("Source path has no filename.".to_string()))?;
    let dest = dest_dir.join(name);

    if dest == path {
        return Err(UnlockerError::InvalidInput(
            "Source and destination paths are identical.".to_string(),
        ));
    }
    if dest.exists() && !overwrite {
        return Err(UnlockerError::AlreadyExists(dest));
    }

    if path.is_dir() {
        copy_dir_recursive(path, &dest, overwrite)?;
    } else {
        copy_file_with_metadata(path, &dest)?;
    }

    Ok(dest)
}

fn copy_file_with_metadata(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst).map_err(|e| {
        if let Some(raw) = e.raw_os_error() {
            UnlockerError::from_win32("copy file", raw as u32, Some(&src.to_path_buf()))
        } else {
            UnlockerError::InvalidInput(describe_io_error(&e))
        }
    })?;

    // Preserve modified/accessed timestamps and permissions where supported
    if let Ok(meta) = fs::metadata(src) {
        if let Ok(dst_file) = fs::OpenOptions::new().write(true).open(dst) {
            let mut times = fs::FileTimes::new();
            if let Ok(m) = meta.modified() {
                times = times.set_modified(m);
            }
            if let Ok(a) = meta.accessed() {
                times = times.set_accessed(a);
            }
            let _ = dst_file.set_times(times);
        }
        let _ = fs::set_permissions(dst, meta.permissions());
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path, overwrite: bool) -> Result<()> {
    // Guard against copying a directory into its own subdirectory
    if let (Ok(canon_src), Ok(canon_dst_parent)) = (
        fs::canonicalize(src),
        dst.parent().map(fs::canonicalize).transpose(),
    ) {
        if let Some(p) = canon_dst_parent {
            if p.starts_with(&canon_src) {
                return Err(UnlockerError::SafetyBlocked(
                    "Cannot copy a directory into its own subdirectory.".to_string(),
                ));
            }
        }
    }

    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let child_src = entry.path();
        if is_reparse_point(&child_src) {
            continue; // Do not traverse junctions/symlinks during recursive copy
        }
        let child_dst = dst.join(entry.file_name());
        if child_src.is_dir() {
            copy_dir_recursive(&child_src, &child_dst, overwrite)?;
        } else {
            if child_dst.exists() && !overwrite {
                return Err(UnlockerError::AlreadyExists(child_dst));
            }
            copy_file_with_metadata(&child_src, &child_dst)?;
        }
    }
    Ok(())
}
