use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE,
    REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{Interface, PCWSTR};

pub const APP_NAME: &str = "LockSmith";
pub const APP_VERSION: &str = "0.1.0";
pub const PAYLOAD_EXE: &[u8] = include_bytes!("../../target/release/locksmith.exe");

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\LockSmith";
const FILE_SHELL_KEY: &str = r"Software\Classes\*\shell\LockSmith";
const DIR_SHELL_KEY: &str = r"Software\Classes\Directory\shell\LockSmith";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub install_dir: PathBuf,
    pub add_context_menu: bool,
    pub create_start_menu: bool,
    pub create_desktop_shortcut: bool,
    pub launch_after_install: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            install_dir: default_install_dir(),
            add_context_menu: true,
            create_start_menu: true,
            create_desktop_shortcut: false,
            launch_after_install: true,
        }
    }
}

pub fn default_install_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"))
        .join("Programs")
        .join("LockSmith")
}

pub fn start_menu_shortcut_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("LockSmith.lnk"))
}

pub fn desktop_shortcut_path() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .map(|p| p.join("Desktop").join("LockSmith.lnk"))
}

/// Checks if LockSmith is already installed and returns its InstallLocation if found.
pub fn detect_existing_install() -> Option<PathBuf> {
    let wide_subkey = to_wide(UNINSTALL_KEY);
    let wide_val = to_wide("InstallLocation");
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wide_subkey.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut byte_len = (buf.len() * 2) as u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(wide_val.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut byte_len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if ok && byte_len >= 2 {
            let count = (byte_len as usize / 2).saturating_sub(1);
            let s = String::from_utf16_lossy(&buf[..count]);
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
        None
    }
}

pub fn perform_install(opts: &InstallOptions) -> Result<PathBuf, String> {
    fs::create_dir_all(&opts.install_dir)
        .map_err(|e| format!("Failed to create install directory '{}': {}", opts.install_dir.display(), e))?;

    let target_exe = opts.install_dir.join("locksmith.exe");
    fs::write(&target_exe, PAYLOAD_EXE)
        .map_err(|e| format!("Failed to write '{}': {}. Make sure LockSmith is closed.", target_exe.display(), e))?;

    // Copy this installer as LockSmith-Uninstall.exe
    let uninstall_exe = opts.install_dir.join("LockSmith-Uninstall.exe");
    if let Ok(current_exe) = std::env::current_exe() {
        if current_exe != uninstall_exe {
            let _ = fs::copy(&current_exe, &uninstall_exe);
        }
    }

    // Shortcuts
    if opts.create_start_menu {
        if let Some(lnk) = start_menu_shortcut_path() {
            if let Some(parent) = lnk.parent() {
                let _ = fs::create_dir_all(parent);
            }
            create_shortcut(&target_exe, &lnk, "LockSmith - Native Windows File Unlocker")?;
        }
    }

    if opts.create_desktop_shortcut {
        if let Some(lnk) = desktop_shortcut_path() {
            create_shortcut(&target_exe, &lnk, "LockSmith - Native Windows File Unlocker")?;
        }
    }

    // Explorer context menu
    if opts.add_context_menu {
        register_context_menu(&target_exe)?;
    } else {
        let _ = unregister_context_menu();
    }

    // Add/Remove Programs (HKCU Uninstall)
    let estimated_kb = ((PAYLOAD_EXE.len() + 1023) / 1024) as u32;
    register_uninstall_entry(&opts.install_dir, &target_exe, &uninstall_exe, estimated_kb)?;

    Ok(target_exe)
}

pub fn perform_uninstall(install_dir: &Path) -> Result<(), String> {
    let _ = unregister_context_menu();
    let _ = remove_startup_entry();
    let _ = delete_reg_tree(HKEY_CURRENT_USER, UNINSTALL_KEY);

    if let Some(lnk) = start_menu_shortcut_path() {
        let _ = fs::remove_file(lnk);
    }
    if let Some(lnk) = desktop_shortcut_path() {
        let _ = fs::remove_file(lnk);
    }

    let main_exe = install_dir.join("locksmith.exe");
    if main_exe.exists() {
        fs::remove_file(&main_exe)
            .map_err(|e| format!("Failed to remove '{}': {}. Close LockSmith first.", main_exe.display(), e))?;
    }

    let uninst_exe = install_dir.join("LockSmith-Uninstall.exe");
    let current_exe = std::env::current_exe().ok();
    if current_exe.as_deref() == Some(uninst_exe.as_path()) {
        // Schedule self-deletion and folder cleanup after process exits
        let cmd = format!(
            "ping 127.0.0.1 -n 2 > nul & del /F /Q \"{}\" & rmdir \"{}\"",
            uninst_exe.display(),
            install_dir.display()
        );
        let _ = Command::new("cmd.exe").args(["/C", &cmd]).spawn();
    } else {
        let _ = fs::remove_file(&uninst_exe);
        let _ = fs::remove_dir(install_dir);
    }

    Ok(())
}

pub fn launch_installed_app(exe_path: &Path) {
    let _ = Command::new(exe_path).spawn();
}

fn create_shortcut(target: &Path, shortcut_path: &Path, description: &str) -> Result<(), String> {
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr.is_ok();

        let res = (|| -> Result<(), String> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("CoCreateInstance(ShellLink) failed: {}", e))?;

            let wide_target = to_wide(&target.to_string_lossy());
            link.SetPath(PCWSTR(wide_target.as_ptr()))
                .map_err(|e| format!("IShellLinkW::SetPath failed: {}", e))?;

            if let Some(parent) = target.parent() {
                let wide_dir = to_wide(&parent.to_string_lossy());
                let _ = link.SetWorkingDirectory(PCWSTR(wide_dir.as_ptr()));
            }

            let wide_desc = to_wide(description);
            let _ = link.SetDescription(PCWSTR(wide_desc.as_ptr()));

            let persist: IPersistFile = link
                .cast()
                .map_err(|e| format!("QueryInterface(IPersistFile) failed: {}", e))?;
            let wide_lnk = to_wide(&shortcut_path.to_string_lossy());
            persist
                .Save(PCWSTR(wide_lnk.as_ptr()), true)
                .map_err(|e| format!("IPersistFile::Save failed: {}", e))?;

            Ok(())
        })();

        if should_uninit {
            CoUninitialize();
        }
        res
    }
}

fn register_context_menu(exe_path: &Path) -> Result<(), String> {
    let exe_str = exe_path.to_string_lossy();
    let command = format!("\"{}\" \"%1\"", exe_str);
    let icon = format!("{},0", exe_str);

    for base_key in [FILE_SHELL_KEY, DIR_SHELL_KEY] {
        set_reg_sz(HKEY_CURRENT_USER, base_key, None, "Unlock with LockSmith")?;
        set_reg_sz(HKEY_CURRENT_USER, base_key, Some("Icon"), &icon)?;
        set_reg_sz(HKEY_CURRENT_USER, base_key, Some("MultiSelectModel"), "Player")?;
        let cmd_key = format!(r"{}\command", base_key);
        set_reg_sz(HKEY_CURRENT_USER, &cmd_key, None, &command)?;
    }
    Ok(())
}

fn unregister_context_menu() -> Result<(), String> {
    delete_reg_tree(HKEY_CURRENT_USER, FILE_SHELL_KEY)?;
    delete_reg_tree(HKEY_CURRENT_USER, DIR_SHELL_KEY)?;
    Ok(())
}

fn remove_startup_entry() -> Result<(), String> {
    let wide_subkey = to_wide(RUN_KEY);
    let wide_val = to_wide("LockSmith");
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wide_subkey.as_ptr()), 0, KEY_WRITE, &mut hkey).is_ok() {
            let res = RegDeleteValueW(hkey, PCWSTR(wide_val.as_ptr()));
            let _ = RegCloseKey(hkey);
            if res.is_err() && res != ERROR_FILE_NOT_FOUND {
                return Err(format!("Failed to remove startup entry (code {})", res.0));
            }
        }
    }
    Ok(())
}

fn register_uninstall_entry(
    install_dir: &Path,
    main_exe: &Path,
    uninstall_exe: &Path,
    estimated_kb: u32,
) -> Result<(), String> {
    set_reg_sz(HKEY_CURRENT_USER, UNINSTALL_KEY, Some("DisplayName"), APP_NAME)?;
    set_reg_sz(HKEY_CURRENT_USER, UNINSTALL_KEY, Some("DisplayVersion"), APP_VERSION)?;
    set_reg_sz(HKEY_CURRENT_USER, UNINSTALL_KEY, Some("Publisher"), "LockSmith")?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        UNINSTALL_KEY,
        Some("DisplayIcon"),
        &format!("{},0", main_exe.display()),
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        UNINSTALL_KEY,
        Some("InstallLocation"),
        &install_dir.to_string_lossy(),
    )?;
    set_reg_sz(
        HKEY_CURRENT_USER,
        UNINSTALL_KEY,
        Some("UninstallString"),
        &format!("\"{}\" --uninstall", uninstall_exe.display()),
    )?;
    set_reg_dword(HKEY_CURRENT_USER, UNINSTALL_KEY, "EstimatedSize", estimated_kb)?;
    set_reg_dword(HKEY_CURRENT_USER, UNINSTALL_KEY, "NoModify", 1)?;
    set_reg_dword(HKEY_CURRENT_USER, UNINSTALL_KEY, "NoRepair", 1)?;
    Ok(())
}

fn set_reg_sz(root: HKEY, subkey: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
    let wide_subkey = to_wide(subkey);
    let wide_val = value_name.map(to_wide);
    let wide_data = to_wide(data);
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
            return Err(format!("RegCreateKeyExW({}) failed with code {}", subkey, res.0));
        }
        let bytes = std::slice::from_raw_parts(wide_data.as_ptr() as *const u8, byte_len as usize);
        let set_res = RegSetValueExW(
            hkey,
            wide_val.as_ref().map(|v| PCWSTR(v.as_ptr())).unwrap_or(PCWSTR::null()),
            0,
            REG_SZ,
            Some(bytes),
        );
        let _ = RegCloseKey(hkey);
        if set_res != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({}) failed with code {}", subkey, set_res.0));
        }
    }
    Ok(())
}

fn set_reg_dword(root: HKEY, subkey: &str, value_name: &str, data: u32) -> Result<(), String> {
    let wide_subkey = to_wide(subkey);
    let wide_val = to_wide(value_name);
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
            return Err(format!("RegCreateKeyExW({}) failed with code {}", subkey, res.0));
        }
        let bytes = data.to_le_bytes();
        let set_res = RegSetValueExW(
            hkey,
            PCWSTR(wide_val.as_ptr()),
            0,
            REG_DWORD,
            Some(&bytes),
        );
        let _ = RegCloseKey(hkey);
        if set_res != ERROR_SUCCESS {
            return Err(format!("RegSetValueExW({}) failed with code {}", subkey, set_res.0));
        }
    }
    Ok(())
}

fn delete_reg_tree(root: HKEY, subkey: &str) -> Result<(), String> {
    let wide = to_wide(subkey);
    unsafe {
        let res = RegDeleteTreeW(root, PCWSTR(wide.as_ptr()));
        if res != ERROR_SUCCESS && res != ERROR_FILE_NOT_FOUND {
            return Err(format!("RegDeleteTreeW({}) failed with code {}", subkey, res.0));
        }
    }
    Ok(())
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}
