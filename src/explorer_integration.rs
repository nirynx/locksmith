use crate::error_handling::{Result, UnlockerError};
use crate::safety::to_wide_str;
use std::path::PathBuf;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;

const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\LockSmith";
const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\LockSmith";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "LockSmith";

/// Returns the path of the current LockSmith executable.
fn current_exe_str() -> Result<String> {
    let exe = std::env::current_exe()?;
    Ok(exe.to_string_lossy().to_string())
}

/// Checks whether the Explorer context menu entry is currently registered for the current user.
pub fn is_context_menu_registered() -> bool {
    key_exists(HKEY_CURRENT_USER, FILE_SHELL_KEY) && key_exists(HKEY_CURRENT_USER, DIR_SHELL_KEY)
}

/// Registers "Unlock with LockSmith" for files and folders under HKCU\Software\Classes.
pub fn register_context_menu() -> Result<()> {
    let exe = current_exe_str()?;
    let command = format!("\"{}\" \"%1\"", exe);
    let icon = format!("{},0", exe);

    for base_key in [FILE_SHELL_KEY, DIR_SHELL_KEY] {
        set_reg_sz(HKEY_CURRENT_USER, base_key, None, "Unlock with LockSmith")?;
        set_reg_sz(HKEY_CURRENT_USER, base_key, Some("Icon"), &icon)?;
        set_reg_sz(HKEY_CURRENT_USER, base_key, Some("MultiSelectModel"), "Player")?;
        let cmd_key = format!(r"{}\command", base_key);
        set_reg_sz(HKEY_CURRENT_USER, &cmd_key, None, &command)?;
    }

    Ok(())
}

/// Cleanly removes all Explorer context menu registry keys created by LockSmith.
pub fn unregister_context_menu() -> Result<()> {
    for base_key in [FILE_SHELL_KEY, DIR_SHELL_KEY] {
        delete_reg_tree_if_exists(HKEY_CURRENT_USER, base_key)?;
    }
    Ok(())
}

/// Checks whether LockSmith is registered in the current user's Windows Startup Run key.
pub fn is_startup_enabled() -> bool {
    let wide_subkey = to_wide_str(RUN_KEY);
    let wide_val = to_wide_str(RUN_VALUE_NAME);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(wide_subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let res = RegQueryValueExW(
            hkey,
            PCWSTR(wide_val.as_ptr()),
            None,
            None,
            None,
            None,
        );
        let _ = RegCloseKey(hkey);
        res.is_ok()
    }
}

/// Enables or disables launching LockSmith at Windows sign-in (HKCU Run).
pub fn set_startup_enabled(enabled: bool) -> Result<()> {
    if enabled {
        let exe = current_exe_str()?;
        let val = format!("\"{}\"", exe);
        set_reg_sz(HKEY_CURRENT_USER, RUN_KEY, Some(RUN_VALUE_NAME), &val)?;
    } else {
        let wide_subkey = to_wide_str(RUN_KEY);
        let wide_val = to_wide_str(RUN_VALUE_NAME);
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(wide_subkey.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
            .is_ok()
            {
                let res = RegDeleteValueW(hkey, PCWSTR(wide_val.as_ptr()));
                let _ = RegCloseKey(hkey);
                if res.is_err() && res != ERROR_FILE_NOT_FOUND {
                    return Err(UnlockerError::from_win32("RegDeleteValueW", res.0 as u32, None));
                }
            }
        }
    }
    Ok(())
}

/// Relaunches LockSmith with UAC elevation (`runas`), forwarding any currently loaded paths.
pub fn relaunch_elevated(paths: &[PathBuf]) -> Result<()> {
    let exe = current_exe_str()?;
    let args = paths
        .iter()
        .map(|p| format!("\"{}\"", p.display()))
        .collect::<Vec<_>>()
        .join(" ");

    let wide_verb = to_wide_str("runas");
    let wide_exe = to_wide_str(&exe);
    let wide_args = to_wide_str(&args);

    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(wide_verb.as_ptr()),
            PCWSTR(wide_exe.as_ptr()),
            if args.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(wide_args.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };

    if (res.0 as isize) <= 32 {
        return Err(UnlockerError::Win32 {
            operation: "ShellExecuteW (runas)".to_string(),
            code: res.0 as u32,
            message: "UAC elevation was cancelled or failed.".to_string(),
        });
    }
    Ok(())
}

fn key_exists(root: HKEY, subkey: &str) -> bool {
    let wide = to_wide_str(subkey);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut hkey).is_ok() {
            let _ = RegCloseKey(hkey);
            true
        } else {
            false
        }
    }
}

fn set_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>, data: &str) -> Result<()> {
    let wide_subkey = to_wide_str(subkey);
    let wide_val = value_name.map(to_wide_str);
    let wide_data = to_wide_str(data);
    let byte_len = (wide_data.len() * 2) as u32;

    unsafe {
        let mut hkey = HKEY::default();
        let res = RegCreateKeyExW(
            root,
            PCWSTR(wide_subkey.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if res != ERROR_SUCCESS {
            return Err(UnlockerError::from_win32("RegCreateKeyExW", res.0 as u32, None));
        }

        let bytes = std::slice::from_raw_parts(wide_data.as_ptr() as *const u8, byte_len as usize);
        let set_res = RegSetValueExW(
            hkey,
            wide_val
                .as_ref()
                .map(|v| PCWSTR(v.as_ptr()))
                .unwrap_or(PCWSTR::null()),
            0,
            REG_SZ,
            Some(bytes),
        );
        let _ = RegCloseKey(hkey);

        if set_res != ERROR_SUCCESS {
            return Err(UnlockerError::from_win32("RegSetValueExW", set_res.0 as u32, None));
        }
    }
    Ok(())
}

fn delete_reg_tree_if_exists(root: HKEY, subkey: &str) -> Result<()> {
    let wide = to_wide_str(subkey);
    unsafe {
        let res = RegDeleteTreeW(root, PCWSTR(wide.as_ptr()));
        if res != ERROR_SUCCESS && res != ERROR_FILE_NOT_FOUND {
            return Err(UnlockerError::from_win32("RegDeleteTreeW", res.0 as u32, None));
        }
    }
    Ok(())
}
