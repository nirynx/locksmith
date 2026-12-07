use locksmith::command_line::CliOptions;
use locksmith::error_handling::UnlockerError;
use locksmith::file_operations::{
    compute_rename_target, copy_resource, delete_resource, move_resource, rename_resource,
};
use locksmith::forced_mode::{build_forced_candidates, execute_forced_unlock};
use locksmith::process_detection::{scan_resource, LockState, LockingProcessInfo};
use locksmith::process_management::terminate_process_safe;
use locksmith::recovery_manager::schedule_delete_on_reboot;
use locksmith::restart_manager::RmAppKind;
use locksmith::safety::{is_critical_process, is_protected_system_path, to_wide_path};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("locksmith_test_{}_{}", prefix, nanos));
        fs::create_dir_all(&root).expect("create temp test workspace");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Spawns a disposable PowerShell process that holds an exclusive lock on `file_path`
/// (with FileShare::None) until killed or signaled.
fn spawn_file_locker(file_path: &Path) -> Child {
    let escaped = file_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$fs = [System.IO.File]::Open('{}', [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None); \
         Write-Output 'LOCKED'; \
         [Console]::Out.Flush(); \
         Start-Sleep -Seconds 30",
        escaped
    );
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn powershell locker");

    // Wait until PowerShell prints LOCKED so the handle is guaranteed open
    if let Some(stdout) = child.stdout.as_mut() {
        use std::io::Read;
        let mut buf = [0u8; 32];
        let _ = stdout.read(&mut buf);
    }
    std::thread::sleep(Duration::from_millis(150));
    child
}

/// Spawns a disposable PowerShell process whose CurrentDirectory is `dir_path`.
fn spawn_dir_locker(dir_path: &Path) -> Child {
    let mut child = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "Write-Output 'DIRLOCKED'; [Console]::Out.Flush(); Start-Sleep -Seconds 30"])
        .current_dir(dir_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn powershell dir locker");

    if let Some(stdout) = child.stdout.as_mut() {
        use std::io::Read;
        let mut buf = [0u8; 32];
        let _ = stdout.read(&mut buf);
    }
    std::thread::sleep(Duration::from_millis(150));
    child
}

#[test]
fn test_scan_available_and_not_found() {
    let ws = TempWorkspace::new("avail");
    let file = ws.path().join("clean.txt");
    fs::write(&file, b"hello").unwrap();

    let scan = scan_resource(&file, 4);
    assert_eq!(scan.state, LockState::Available);
    assert!(scan.processes.is_empty());

    let missing = ws.path().join("does_not_exist.txt");
    let scan_missing = scan_resource(&missing, 4);
    assert_eq!(scan_missing.state, LockState::NotFound);
}

#[test]
fn test_detect_locked_file_and_forced_unlock() {
    let ws = TempWorkspace::new("locked_file");
    let locked_file = ws.path().join("locked_doc.txt");
    let innocent_file = ws.path().join("untouched.txt");
    fs::write(&locked_file, b"locked content").unwrap();
    fs::write(&innocent_file, b"innocent content").unwrap();

    let mut locker = spawn_file_locker(&locked_file);
    let locker_pid = locker.id();

    let scan = scan_resource(&locked_file, 4);
    assert!(
        matches!(scan.state, LockState::LockedKnown | LockState::LockedUnknownOwner),
        "Expected locked state, got {:?}",
        scan.state
    );

    // Restart Manager normally identifies powershell.exe
    if scan.state == LockState::LockedKnown {
        assert!(
            scan.processes.iter().any(|p| p.pid == locker_pid),
            "Expected locker PID {} in {:?}",
            locker_pid,
            scan.processes
        );

        let candidates = build_forced_candidates(&scan);
        assert!(candidates.iter().any(|c| c.info.pid == locker_pid && c.selectable));

        let mut selected = HashSet::new();
        selected.insert(locker_pid);
        let outcome = execute_forced_unlock(&scan, &selected, 4);
        assert!(outcome.released, "Expected file to be released: {}", outcome.summary);
        assert_eq!(outcome.updated_scan.state, LockState::Available);
    } else {
        let _ = locker.kill();
    }
    let _ = locker.wait();

    // Now delete locked_file and verify innocent_file is completely untouched
    delete_resource(&locked_file).expect("delete unlocked file");
    assert!(!locked_file.exists());
    assert!(innocent_file.exists());
    assert_eq!(fs::read(&innocent_file).unwrap(), b"innocent content");
}

#[test]
fn test_locked_directory_detection() {
    let ws = TempWorkspace::new("locked_dir");
    let sub = ws.path().join("held_folder");
    fs::create_dir_all(&sub).unwrap();
    let inner = sub.join("inner.txt");
    fs::write(&inner, b"inside").unwrap();

    let mut locker = spawn_dir_locker(&sub);
    let scan = scan_resource(&sub, 4);
    assert!(
        scan.state != LockState::Available,
        "Expected locked directory not to be reported as Available"
    );

    let _ = locker.kill();
    let _ = locker.wait();

    let rescan = scan_resource(&sub, 4);
    assert_eq!(rescan.state, LockState::Available);
}

#[test]
fn test_read_only_unicode_and_long_path_operations() {
    let ws = TempWorkspace::new("unicode_long");

    // 1. Read-only file deletion
    let ro_file = ws.path().join("readonly.txt");
    fs::write(&ro_file, b"ro").unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();
    delete_resource(&ro_file).expect("delete read-only file");
    assert!(!ro_file.exists());

    // 2. Unicode filename: rename preserving extension, copy, move, delete
    let uni = ws.path().join("测试_файл_data.txt");
    fs::write(&uni, b"unicode payload").unwrap();
    let scan = scan_resource(&uni, 4);
    assert_eq!(scan.state, LockState::Available);

    let renamed = rename_resource(&uni, "renamed_uni", true).expect("rename unicode");
    assert_eq!(renamed.file_name().unwrap().to_string_lossy(), "renamed_uni.txt");
    assert!(!uni.exists());
    assert!(renamed.exists());

    let dest_dir = ws.path().join("dest");
    fs::create_dir_all(&dest_dir).unwrap();
    let copied = copy_resource(&renamed, &dest_dir, false).expect("copy unicode");
    assert!(copied.exists());
    assert!(renamed.exists());

    let move_dir = ws.path().join("moved");
    fs::create_dir_all(&move_dir).unwrap();
    let moved = move_resource(&renamed, &move_dir, false).expect("move unicode");
    assert!(moved.exists());
    assert!(!renamed.exists());

    // 3. Long path (> 250 chars)
    let mut long_dir = ws.path().to_path_buf();
    for i in 0..6 {
        long_dir = long_dir.join(format!("nested_segment_{}_abcdefghijklmnop", i));
    }
    let wide = to_wide_path(&long_dir);
    assert!(wide.len() > 240);
    fs::create_dir_all(&long_dir).unwrap();
    let long_file = long_dir.join("long_target_file.txt");
    let mut f = File::create(&long_file).unwrap();
    writeln!(f, "long path test").unwrap();
    drop(f);

    let long_scan = scan_resource(&long_file, 4);
    assert_eq!(long_scan.state, LockState::Available);
    delete_resource(&long_file).expect("delete long path file");
    assert!(!long_file.exists());
}

#[test]
fn test_safety_guards_block_critical_processes_and_system_paths() {
    assert!(is_critical_process(0, "System Idle Process", false));
    assert!(is_critical_process(4, "System", false));
    assert!(is_critical_process(500, "csrss.exe", false));
    assert!(is_critical_process(600, "lsass.exe", false));
    assert!(is_critical_process(9999, "custom.exe", true));
    assert!(!is_critical_process(99999, "notepad.exe", false));

    let fake_critical = LockingProcessInfo {
        pid: 4,
        start_time_low: 0,
        start_time_high: 0,
        name: "System".to_string(),
        display_name: "System".to_string(),
        exe_path: None,
        app_kind: RmAppKind::Critical,
        status_label: "Critical".to_string(),
        owner: None,
        requires_elevation: true,
        is_critical: true,
        association: locksmith::process_detection::ProcessAssociation::Confirmed,
        service_name: None,
        restartable: false,
    };
    let err = terminate_process_safe(&fake_critical).unwrap_err();
    assert!(matches!(err, UnlockerError::ProtectedProcess(_)));

    assert!(is_protected_system_path(Path::new(r"C:\")).is_some());
    assert!(is_protected_system_path(Path::new(r"C:\Windows\System32")).is_some());

    let del_err = delete_resource(Path::new(r"C:\Windows\System32")).unwrap_err();
    assert!(matches!(del_err, UnlockerError::SafetyBlocked(_)));

    let reboot_err = schedule_delete_on_reboot(Path::new(r"C:\Windows\System32")).unwrap_err();
    assert!(matches!(reboot_err, UnlockerError::SafetyBlocked(_)));
}

#[test]
fn test_rename_extension_preservation_and_no_silent_overwrite() {
    let ws = TempWorkspace::new("rename_collision");
    let a = ws.path().join("alpha.log");
    let b = ws.path().join("beta.log");
    fs::write(&a, b"a").unwrap();
    fs::write(&b, b"b").unwrap();

    let target = compute_rename_target(&a, "gamma", true).unwrap();
    assert_eq!(target.file_name().unwrap().to_string_lossy(), "gamma.log");

    let collision = rename_resource(&a, "beta", true).unwrap_err();
    assert!(matches!(collision, UnlockerError::AlreadyExists(_)));
    assert_eq!(fs::read(&b).unwrap(), b"b");
}

#[test]
fn test_cli_parsing() {
    let opts = CliOptions::parse_args([
        "--scan",
        r"C:\temp\a.txt",
        r"C:\temp\folder",
        "--register-context-menu",
    ]);
    assert!(opts.headless_scan);
    assert!(opts.register_context_menu);
    assert_eq!(opts.paths.len(), 2);
}
