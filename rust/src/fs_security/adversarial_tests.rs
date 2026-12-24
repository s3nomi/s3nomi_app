use super::*;
use crate::errors::S3nomiErrorCode;

#[cfg(not(target_arch = "wasm32"))]
fn unique_adversarial_sandbox(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "s3nomi_fs_adv_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create adversarial sandbox dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
            .expect("pin sandbox 0755 permissions");
    }
    dir
}

#[cfg(unix)]
struct UmaskDropGuard {
    prev_mask: libc::mode_t,
}

#[cfg(unix)]
impl UmaskDropGuard {
    fn set(new_mask: libc::mode_t) -> Self {
        let prev_mask = unsafe { libc::umask(new_mask) };
        Self { prev_mask }
    }
}

#[cfg(unix)]
impl Drop for UmaskDropGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.prev_mask);
        }
    }
}

#[test]
fn test_windows_component_rejects_nul_and_control_chars() {
    assert_eq!(
        validate_windows_normal_component("bad\0name.txt")
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        validate_windows_normal_component("\0").unwrap_err().code,
        S3nomiErrorCode::FilesystemSecurity
    );
    for ctrl in ['\x01', '\x07', '\x1b', '\x1f', '\x7f'] {
        let s = format!("file{ctrl}name.bin");
        assert_eq!(
            validate_windows_normal_component(&s).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity
        );
    }
}

#[test]
fn test_windows_component_rejects_ads_colons_wildcards_and_trailing_dots_spaces() {
    for bad in [
        "report.pdf:Zone.Identifier",
        "C:escape.exe",
        ":leading_ads",
        "bad<name>.txt",
        "bad>name.txt",
        "bad\"name.txt",
        "bad|name.txt",
        "bad?name.txt",
        "bad*name.txt",
        "trailing_dot.",
        "trailing_space ",
        "...",
        "   ",
    ] {
        assert_eq!(
            validate_windows_normal_component(bad).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity,
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn test_windows_component_rejects_all_dos_device_names_and_extensions() {
    let mut reserved_stems = vec![
        "CON".to_string(),
        "PRN".to_string(),
        "AUX".to_string(),
        "NUL".to_string(),
        "COM\u{00B9}".to_string(),
        "COM\u{00B2}".to_string(),
        "COM\u{00B3}".to_string(),
        "LPT\u{00B9}".to_string(),
        "LPT\u{00B2}".to_string(),
        "LPT\u{00B3}".to_string(),
    ];
    for idx in 1..=9 {
        reserved_stems.push(format!("COM{idx}"));
        reserved_stems.push(format!("LPT{idx}"));
    }

    for stem in &reserved_stems {
        let lower = stem.to_lowercase();
        for variant in [
            stem.clone(),
            lower.clone(),
            format!("{stem}.txt"),
            format!("{lower}.tar.gz"),
            format!(" {stem} .log"),
            format!("\u{FEFF}{stem}.bin"),
        ] {
            assert_eq!(
                validate_windows_normal_component(&variant)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::FilesystemSecurity,
                "expected DOS device variant '{variant}' to be rejected"
            );
        }
    }
}

#[test]
fn test_windows_component_allows_safe_lookalikes() {
    for safe in [
        "CONSOLIDATED.txt",
        "NUL_data.bin",
        "COM10.log",
        "LPT0.txt",
        "my.report.v3.pdf",
    ] {
        assert!(
            validate_windows_normal_component(safe).is_ok(),
            "expected safe component '{safe}' to pass"
        );
    }
}

#[cfg(unix)]
#[test]
fn test_nofollow_write_and_daemon_reject_live_symlink() {
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("live_symlink");
    let live_target = sandbox.join("live_target.txt");
    std::fs::write(&live_target, b"VICTIM_LIVE").expect("write live target");

    let live_sym = sandbox.join("live_sym.txt");
    symlink(&live_target, &live_sym).expect("create live symlink");

    assert_eq!(
        open_verified_file_write_nofollow(&live_sym, &live_sym)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        open_secure_daemon_file_write(&live_sym).unwrap_err().code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        read_secure_daemon_file_to_string(&live_sym, 4096)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(std::fs::read(&live_target).unwrap(), b"VICTIM_LIVE");

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_nofollow_write_and_daemon_reject_dangling_symlink() {
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("dangling_symlink");
    let missing_target = sandbox.join("dangling_missing.txt");
    let dangling_sym = sandbox.join("dangling_sym.txt");
    symlink(&missing_target, &dangling_sym).expect("create dangling symlink");

    assert_eq!(
        open_verified_file_write_nofollow(&dangling_sym, &dangling_sym)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        open_secure_daemon_file_write(&dangling_sym)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        read_secure_daemon_file_to_string(&dangling_sym, 4096)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert!(!missing_target.exists());

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_unopened_mkfifo_rejected_nonblocking_across_all_openers() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    let sandbox = unique_adversarial_sandbox("fifo_nonblock");
    let fifo_path = sandbox.join("trap_unopened.fifo");
    let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).expect("fifo CString");
    assert_eq!(
        unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) },
        0,
        "mkfifo must succeed in sandbox"
    );

    let start = Instant::now();
    assert_eq!(
        open_verified_file_write_nofollow(&fifo_path, &fifo_path)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        open_secure_daemon_file_write(&fifo_path).unwrap_err().code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        read_secure_daemon_file_to_string(&fifo_path, 4096)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert_eq!(
        open_verified_regular_file_read(&fifo_path.to_string_lossy(), 4096)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "O_NONBLOCK FIFO rejection must complete immediately without blocking"
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_daemon_read_rejects_world_writable_0666() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = unique_adversarial_sandbox("daemon_0666");
    let creds_666 = sandbox.join("creds_666.env");
    std::fs::write(&creds_666, b"AWS_ACCESS_KEY_ID=\"TEST\"\n").unwrap();
    std::fs::set_permissions(&creds_666, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        read_secure_daemon_file_to_string(&creds_666, 4096)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_daemon_read_rejects_group_writable_0620() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = unique_adversarial_sandbox("daemon_0620");
    let creds_620 = sandbox.join("creds_620.env");
    std::fs::write(&creds_620, b"AWS_ACCESS_KEY_ID=\"TEST\"\n").unwrap();
    std::fs::set_permissions(&creds_620, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(
        read_secure_daemon_file_to_string(&creds_620, 4096)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );
    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_daemon_read_rejects_oversized_max_bytes_and_accepts_exact_bound() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = unique_adversarial_sandbox("daemon_max_bytes");
    let oversized_daemon = sandbox.join("oversized.pid");
    std::fs::write(&oversized_daemon, vec![b'9'; 129]).unwrap();
    std::fs::set_permissions(&oversized_daemon, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_secure_daemon_file_to_string(&oversized_daemon, 128)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );
    assert_eq!(
        open_verified_regular_file_read(&oversized_daemon.to_string_lossy(), 128)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );

    let exact_daemon = sandbox.join("exact.pid");
    std::fs::write(&exact_daemon, vec![b'7'; 128]).unwrap();
    std::fs::set_permissions(&exact_daemon, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_secure_daemon_file_to_string(&exact_daemon, 128)
            .unwrap()
            .len(),
        128
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_permissive_umask_0000_enforces_strict_0600_in_isolated_subprocess() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    const SUBPROCESS_ENV: &str = "S3NOMI_IN_UMASK_0000_SUBPROCESS";
    const VERIFIED_MARKER: &str = "S3NOMI_UMASK_0000_CHILD_VERIFIED_OK";
    const EXACT_FILTER: &str =
        "fs_security::adversarial_tests::test_permissive_umask_0000_enforces_strict_0600_in_isolated_subprocess";

    if std::env::var_os(SUBPROCESS_ENV).as_deref() != Some(std::ffi::OsStr::new("1")) {
        let exe = std::env::current_exe().expect("resolve current test binary");
        let output = std::process::Command::new(exe)
            .env(SUBPROCESS_ENV, "1")
            .args(["--exact", EXACT_FILTER, "--test-threads=1", "--nocapture"])
            .output()
            .expect("spawn isolated umask=0000 subprocess");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "isolated umask=0000 child failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains(VERIFIED_MARKER) && stdout.contains("1 passed"),
            "isolated umask=0000 child must actually execute the exact test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        return;
    }

    let sandbox = unique_adversarial_sandbox("umask_0000_child");
    {
        let _umask_guard = UmaskDropGuard::set(0o000);

        let nofollow_path = sandbox.join("umask_nofollow.bin");
        let mut nf_file =
            open_verified_file_write_nofollow(&nofollow_path, &nofollow_path).unwrap();
        nf_file.write_all(b"strict-0600").unwrap();
        nf_file.sync_all().unwrap();
        assert_eq!(nf_file.metadata().unwrap().mode() & 0o777, 0o600);
        drop(nf_file);
        assert_eq!(
            std::fs::symlink_metadata(&nofollow_path).unwrap().mode() & 0o777,
            0o600
        );

        let daemon_path = sandbox.join("umask_daemon.env");
        let mut d_file = open_secure_daemon_file_write(&daemon_path).unwrap();
        d_file.write_all(b"AWS_SECRET_ACCESS_KEY=\"S\"\n").unwrap();
        d_file.sync_all().unwrap();
        assert_eq!(d_file.metadata().unwrap().mode() & 0o777, 0o600);
        drop(d_file);
        assert_eq!(
            read_secure_daemon_file_to_string(&daemon_path, 4096).unwrap(),
            "AWS_SECRET_ACCESS_KEY=\"S\"\n"
        );

        let part_target = sandbox.join("umask_part_target.bin");
        let mut part = AtomicPartFile::create_sibling(&sandbox, &part_target).unwrap();
        part.file_mut().unwrap().write_all(b"part-0600").unwrap();
        assert_eq!(
            part.file_mut().unwrap().metadata().unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::symlink_metadata(part.path()).unwrap().mode() & 0o777,
            0o600
        );
        part.commit_to_target(&part_target, &part_target, false)
            .expect("commit AtomicPartFile under umask 0000");
        assert_eq!(
            std::fs::symlink_metadata(&part_target).unwrap().mode() & 0o777,
            0o600
        );
    }

    let _ = std::fs::remove_dir_all(&sandbox);
    println!("{VERIFIED_MARKER}");
}

#[cfg(unix)]
#[test]
fn test_toctou_parent_symlink_swap_before_create_sibling_fails_closed() {
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("parent_swap_before_create");
    let external_dir = sandbox.join("external_dir");
    std::fs::create_dir_all(&external_dir).unwrap();
    let external_victim = external_dir.join("victim.bin");
    std::fs::write(&external_victim, b"EXTERNAL_UNTOUCHED").unwrap();

    let staging_parent = sandbox.join("downloads");
    let target = staging_parent.join("report.bin");
    let resolved = prepare_canonical_parent_and_leaf(&target, false).unwrap();
    let canonical_parent = resolved.parent().unwrap().to_path_buf();

    // Attacker replaces canonical_parent with a symlink to external_dir BEFORE `create_sibling`.
    let moved_parent = sandbox.join("downloads_moved");
    std::fs::rename(&canonical_parent, &moved_parent).unwrap();
    symlink(&external_dir, &canonical_parent).unwrap();

    let err = match AtomicPartFile::create_sibling(&canonical_parent, &resolved) {
        Ok(_) => panic!("create_sibling must fail closed when parent_dir became a symlink"),
        Err(e) => e,
    };
    assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);

    // Zero `.s3nomi.part` files may ever be created or left inside `external_dir`.
    let external_entries: Vec<String> = std::fs::read_dir(&external_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(external_entries, vec!["victim.bin".to_string()]);
    assert_eq!(
        std::fs::read(&external_victim).unwrap(),
        b"EXTERNAL_UNTOUCHED"
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_toctou_leaf_symlink_swap_before_create_sibling_fails_closed() {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("leaf_swap_before_create");
    let external_dir = sandbox.join("external_dir");
    std::fs::create_dir_all(&external_dir).unwrap();
    let external_victim = external_dir.join("victim.bin");
    std::fs::write(&external_victim, b"EXTERNAL_SECRET_INTACT").unwrap();

    for overwrite in [false, true] {
        let sub = sandbox.join(format!("dl_{overwrite}"));
        let leaf = sub.join("report.bin");
        let resolved = prepare_canonical_parent_and_leaf(&leaf, overwrite).unwrap();
        let parent = resolved.parent().unwrap().to_path_buf();

        // Attacker places symlink at target leaf right after `prepare_canonical_parent_and_leaf`.
        symlink(&external_victim, &resolved).unwrap();

        let mut part = AtomicPartFile::create_sibling(&parent, &resolved).unwrap();
        let part_path = part.path().to_path_buf();
        part.file_mut()
            .unwrap()
            .write_all(b"ATTACKER_DATA")
            .unwrap();

        let err = part
            .commit_to_target(&resolved, &leaf, overwrite)
            .expect_err("commit_to_target must fail closed when leaf became a symlink");
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(!part_path.exists());
        assert_eq!(
            std::fs::read(&external_victim).unwrap(),
            b"EXTERNAL_SECRET_INTACT"
        );
    }

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_toctou_create_sibling_rejects_regular_file_or_fifo_as_parent_dir() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let sandbox = unique_adversarial_sandbox("non_dir_parent");
    let regular_parent = sandbox.join("not_a_dir.txt");
    std::fs::write(&regular_parent, b"regular").unwrap();
    let err_file = match AtomicPartFile::create_sibling(&regular_parent, &regular_parent.join("x"))
    {
        Ok(_) => panic!("regular file parent must be rejected"),
        Err(e) => e,
    };
    assert_eq!(err_file.code, S3nomiErrorCode::FilesystemSecurity);

    let fifo_parent = sandbox.join("parent.fifo");
    let fifo_c = CString::new(fifo_parent.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let err_fifo = match AtomicPartFile::create_sibling(&fifo_parent, &fifo_parent.join("x")) {
        Ok(_) => panic!("FIFO parent must be rejected"),
        Err(e) => e,
    };
    assert_eq!(err_fifo.code, S3nomiErrorCode::FilesystemSecurity);

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_toctou_leaf_symlink_swap_before_commit_fails_closed_and_cleans_part() {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("leaf_swap_commit");
    let external_dir = sandbox.join("external_vault");
    std::fs::create_dir_all(&external_dir).unwrap();
    let external_victim = external_dir.join("victim.bin");
    std::fs::write(&external_victim, b"EXTERNAL_SECRET_INTACT").unwrap();

    for overwrite in [false, true] {
        let leaf = sandbox.join(format!("download_{overwrite}.bin"));
        let resolved_target = prepare_canonical_parent_and_leaf(&leaf, overwrite).unwrap();
        let parent = resolved_target.parent().unwrap().to_path_buf();

        let mut part = AtomicPartFile::create_sibling(&parent, &resolved_target).unwrap();
        let part_path = part.path().to_path_buf();
        part.file_mut()
            .unwrap()
            .write_all(b"ATTACKER_DATA")
            .unwrap();

        symlink(&external_victim, &resolved_target).unwrap();

        let err = part
            .commit_to_target(&resolved_target, &leaf, overwrite)
            .expect_err("mid-flight leaf symlink swap must fail closed");
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert_eq!(
            std::fs::read(&external_victim).unwrap(),
            b"EXTERNAL_SECRET_INTACT"
        );
        assert!(!part_path.exists());
        let _ = std::fs::remove_file(&resolved_target);
    }

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_toctou_parent_symlink_swap_before_commit_fails_closed() {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("parent_symlink_commit");
    let external_dir = sandbox.join("external_vault");
    std::fs::create_dir_all(&external_dir).unwrap();
    let external_victim = external_dir.join("victim.bin");
    std::fs::write(&external_victim, b"EXTERNAL_SECRET_INTACT").unwrap();

    let race_parent = sandbox.join("race_parent_symlink");
    let target_b = race_parent.join("victim.bin");
    let resolved_b = prepare_canonical_parent_and_leaf(&target_b, true).unwrap();
    let parent_b = resolved_b.parent().unwrap().to_path_buf();

    let mut part_b = AtomicPartFile::create_sibling(&parent_b, &resolved_b).unwrap();
    part_b
        .file_mut()
        .unwrap()
        .write_all(b"OVERWRITE_ATTEMPT")
        .unwrap();

    let moved_parent = sandbox.join("race_parent_moved");
    std::fs::rename(&parent_b, &moved_parent).unwrap();
    symlink(&external_dir, &parent_b).unwrap();

    let err_b = part_b
        .commit_to_target(&resolved_b, &target_b, true)
        .expect_err("mid-flight parent symlink swap must fail closed");
    assert_eq!(err_b.code, S3nomiErrorCode::FilesystemSecurity);
    assert_eq!(
        std::fs::read(&external_victim).unwrap(),
        b"EXTERNAL_SECRET_INTACT"
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_toctou_parent_inode_swap_before_commit_fails_closed() {
    use std::io::Write;

    let sandbox = unique_adversarial_sandbox("parent_ino_commit");
    let race_dir_c = sandbox.join("race_parent_ino");
    let target_c = race_dir_c.join("item.bin");
    let resolved_c = prepare_canonical_parent_and_leaf(&target_c, false).unwrap();
    let parent_c = resolved_c.parent().unwrap().to_path_buf();

    let mut part_c = AtomicPartFile::create_sibling(&parent_c, &resolved_c).unwrap();
    part_c
        .file_mut()
        .unwrap()
        .write_all(b"INODE_CHECK_PAYLOAD")
        .unwrap();

    let moved_c = sandbox.join("race_parent_ino_moved");
    std::fs::rename(&parent_c, &moved_c).unwrap();
    std::fs::create_dir_all(&parent_c).unwrap();

    let err_c = part_c
        .commit_to_target(&resolved_c, &target_c, false)
        .expect_err("mid-flight parent directory inode swap must fail closed");
    assert_eq!(err_c.code, S3nomiErrorCode::FilesystemSecurity);

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(unix)]
#[test]
fn test_toctou_part_inode_and_symlink_swap_before_commit_fails_closed() {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    let sandbox = unique_adversarial_sandbox("part_ino_commit");
    let external_victim = sandbox.join("external_victim.bin");
    std::fs::write(&external_victim, b"EXTERNAL_SECRET_INTACT").unwrap();

    let race_dir_d = sandbox.join("race_part_ino");
    let target_d = race_dir_d.join("item.bin");
    let resolved_d = prepare_canonical_parent_and_leaf(&target_d, true).unwrap();
    let parent_d = resolved_d.parent().unwrap().to_path_buf();

    let mut part_d = AtomicPartFile::create_sibling(&parent_d, &resolved_d).unwrap();
    let part_d_path = part_d.path().to_path_buf();
    part_d
        .file_mut()
        .unwrap()
        .write_all(b"REAL_STAGED")
        .unwrap();
    part_d.sync_and_close().unwrap();

    std::fs::remove_file(&part_d_path).unwrap();
    symlink(&external_victim, &part_d_path).unwrap();

    let err_d = part_d
        .commit_to_target(&resolved_d, &target_d, true)
        .expect_err("swapped .s3nomi.part symlink must fail closed");
    assert_eq!(err_d.code, S3nomiErrorCode::FilesystemSecurity);
    assert!(!resolved_d.exists());
    assert_eq!(
        std::fs::read(&external_victim).unwrap(),
        b"EXTERNAL_SECRET_INTACT"
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_atomic_part_file_drop_without_commit_unlinks_staging_part() {
    use std::io::Write;

    let sandbox = unique_adversarial_sandbox("drop_cleanup");
    let target = sandbox.join("abandoned.bin");
    let part_path = {
        let mut part = AtomicPartFile::create_sibling(&sandbox, &target).unwrap();
        part.file_mut().unwrap().write_all(b"uncommitted").unwrap();
        let p = part.path().to_path_buf();
        assert!(p.exists());
        p
    };
    assert!(!part_path.exists());
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_is_hard_link_unsupported_error_classifies_exdev_eperm_fuse_variants() {
    for kind in [
        std::io::ErrorKind::Unsupported,
        std::io::ErrorKind::PermissionDenied,
    ] {
        assert!(is_hard_link_unsupported_error(&std::io::Error::from(kind)));
    }
    #[cfg(unix)]
    for code in [
        libc::EPERM,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
        libc::EXDEV,
        libc::EMLINK,
    ] {
        assert!(
            is_hard_link_unsupported_error(&std::io::Error::from_raw_os_error(code)),
            "expected errno {code} to trigger no-hardlink fallback"
        );
    }
    assert!(!is_hard_link_unsupported_error(&std::io::Error::from(
        std::io::ErrorKind::NotFound
    )));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_commit_part_file_exclusive_copy_fresh_collision_and_symlink_guards() {
    let sandbox = unique_adversarial_sandbox("exclusive_copy");

    let part_copy = sandbox.join(".copy.s3nomi.part");
    std::fs::write(&part_copy, b"exclusive-copy-bytes").unwrap();
    let target_copy = sandbox.join("copied.bin");
    commit_part_file_exclusive_copy(&part_copy, &target_copy, &target_copy, true)
        .expect("exclusive copy fresh target must succeed");
    assert!(!part_copy.exists());
    assert_eq!(
        std::fs::read(&target_copy).unwrap(),
        b"exclusive-copy-bytes"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&target_copy)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let part_keep = sandbox.join(".keep.s3nomi.part");
    std::fs::write(&part_keep, b"NEW_DATA_MUST_NOT_CLOBBER").unwrap();
    let err_keep = commit_part_file_exclusive_copy(&part_keep, &target_copy, &target_copy, false)
        .expect_err("exclusive copy must not overwrite existing file");
    assert_eq!(err_keep.code, S3nomiErrorCode::AlreadyExists);
    assert!(part_keep.exists());
    assert_eq!(
        std::fs::read(&target_copy).unwrap(),
        b"exclusive-copy-bytes"
    );

    let err_drop = commit_part_file_exclusive_copy(&part_keep, &target_copy, &target_copy, true)
        .expect_err("exclusive copy must not overwrite existing file");
    assert_eq!(err_drop.code, S3nomiErrorCode::AlreadyExists);
    assert!(!part_keep.exists());
    assert_eq!(
        std::fs::read(&target_copy).unwrap(),
        b"exclusive-copy-bytes"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let part_sym = sandbox.join(".sym.s3nomi.part");
        std::fs::write(&part_sym, b"SYMLINK_OVERWRITE_ATTEMPT").unwrap();
        let sym_dest = sandbox.join("sym_exclusive_dest.bin");
        symlink(&target_copy, &sym_dest).unwrap();
        let err_sym = commit_part_file_exclusive_copy(&part_sym, &sym_dest, &sym_dest, false)
            .expect_err("exclusive copy must reject symlink target with FilesystemSecurity");
        assert_eq!(err_sym.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(!part_sym.exists());
        assert_eq!(
            std::fs::read(&target_copy).unwrap(),
            b"exclusive-copy-bytes"
        );
    }

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_commit_part_file_without_hard_link_fresh_collision_and_symlink_guards() {
    let sandbox = unique_adversarial_sandbox("without_hard_link");

    let part_nohl = sandbox.join(".nohl.s3nomi.part");
    std::fs::write(&part_nohl, b"no-hardlink-commit-bytes").unwrap();
    let target_nohl = sandbox.join("nohl.bin");
    commit_part_file_without_hard_link(&part_nohl, &target_nohl, &target_nohl, true)
        .expect("no-hardlink commit on fresh target must succeed");
    assert!(!part_nohl.exists());
    assert_eq!(
        std::fs::read(&target_nohl).unwrap(),
        b"no-hardlink-commit-bytes"
    );

    let part_nohl_col = sandbox.join(".nohl_col.s3nomi.part");
    std::fs::write(&part_nohl_col, b"COLLIDING_PAYLOAD").unwrap();
    let err_nohl_keep =
        commit_part_file_without_hard_link(&part_nohl_col, &target_nohl, &target_nohl, false)
            .expect_err("no-hardlink commit must not overwrite existing target");
    assert_eq!(err_nohl_keep.code, S3nomiErrorCode::AlreadyExists);
    assert!(part_nohl_col.exists());
    assert_eq!(
        std::fs::read(&target_nohl).unwrap(),
        b"no-hardlink-commit-bytes"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dest = sandbox.join("sym_dest.bin");
        symlink(&target_nohl, &sym_dest).unwrap();
        let err_sym =
            commit_part_file_without_hard_link(&part_nohl_col, &sym_dest, &sym_dest, false)
                .expect_err(
                    "no-hardlink commit must reject symlink target with FilesystemSecurity",
                );
        assert_eq!(err_sym.code, S3nomiErrorCode::FilesystemSecurity);
        assert_eq!(
            std::fs::read(&target_nohl).unwrap(),
            b"no-hardlink-commit-bytes"
        );
    }

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_try_commit_non_overwriting_preserves_bytes_bit_for_bit_and_commits_disambiguated() {
    use std::io::Write;

    let sandbox = unique_adversarial_sandbox("try_non_overwriting");
    let existing = sandbox.join("preserve_me.bin");
    let original_bytes: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(&existing, &original_bytes).unwrap();

    let mut part_retry = AtomicPartFile::create_sibling(&sandbox, &existing).unwrap();
    let part_retry_path = part_retry.path().to_path_buf();
    part_retry
        .file_mut()
        .unwrap()
        .write_all(b"disambiguated-contents")
        .unwrap();
    let retry_err = part_retry
        .try_commit_non_overwriting(&existing)
        .expect_err("try_commit_non_overwriting must fail on collision");
    assert_eq!(retry_err.code, S3nomiErrorCode::AlreadyExists);
    assert!(part_retry_path.exists());
    assert_eq!(std::fs::read(&existing).unwrap(), original_bytes);

    let disambiguated = sandbox.join("preserve_me (1).bin");
    part_retry
        .try_commit_non_overwriting(&disambiguated)
        .expect("second slot commit must succeed");
    assert!(!part_retry_path.exists());
    assert_eq!(
        std::fs::read(&disambiguated).unwrap(),
        b"disambiguated-contents"
    );
    assert_eq!(std::fs::read(&existing).unwrap(), original_bytes);

    let _ = std::fs::remove_dir_all(&sandbox);
}

#[cfg(not(target_arch = "wasm32"))]
mod updater_extract_adversarial_tests {
    use super::unique_adversarial_sandbox;
    use crate::errors::S3nomiErrorCode;
    use crate::updater::extract::stage_and_extract_verified_update_bytes;
    use crate::updater::manifest::{
        ReleaseManifestV1, ReleaseTargetEntry, RELEASE_MANIFEST_SCHEMA_V1, TARGET_LINUX_X86_64,
        TARGET_WINDOWS_X86_64,
    };
    use crate::updater::verify::VerifiedReleaseManifest;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{System, ZipWriter};

    fn make_verified_manifest_for_archive(
        target_key: &str,
        filename: &str,
        archive_bytes: &[u8],
    ) -> VerifiedReleaseManifest {
        let sha = hex::encode(Sha256::digest(archive_bytes));
        let b3 = hex::encode(blake3::hash(archive_bytes).as_bytes());
        let mut targets = BTreeMap::new();
        targets.insert(
            target_key.to_string(),
            ReleaseTargetEntry {
                filename: filename.to_string(),
                sha256: sha,
                blake3: b3,
                size: archive_bytes.len() as u64,
                inner_binary_rel_path: None,
                inner_binary_blake3: None,
            },
        );
        let next_seq = crate::updater::COMPILED_MONOTONIC_SEQ + 1;
        let manifest = ReleaseManifestV1 {
            schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
            version: "2.0.0".to_string(),
            monotonic_seq: next_seq,
            min_allowed_seq: crate::updater::COMPILED_MONOTONIC_SEQ,
            issued_at_unix: 1_750_000_000,
            expires_at_unix: 1_752_000_000,
            targets,
            web_assets: None,
            ed25519_sig: "00".repeat(64),
            ml_dsa_65_sig: "00".repeat(3309),
        };
        VerifiedReleaseManifest {
            manifest,
            manifest_blake3: [0u8; 32],
            manifest_blake3_hex: "00".repeat(32),
            update_available: true,
            current_epoch_revoked: false,
            stale_manifest_warning: None,
            next_persisted_max_seen_seq: next_seq,
        }
    }

    fn write_octal(dst: &mut [u8], val: u64) {
        let s = format!("{val:0width$o}", width = dst.len() - 1);
        let bytes = s.as_bytes();
        let copy_len = bytes.len().min(dst.len() - 1);
        dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
        dst[dst.len() - 1] = 0;
    }

    type RawTarEntry<'a> = (&'a [u8], u8, u32, &'a [u8], Option<&'a [u8]>);

    fn build_raw_ustar_tar_gz(entries: &[RawTarEntry<'_>]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        for &(name, typeflag, mode, data, linkname) in entries {
            let mut hdr = [0u8; 512];
            let name_len = name.len().min(100);
            hdr[0..name_len].copy_from_slice(&name[..name_len]);
            write_octal(&mut hdr[100..108], u64::from(mode));
            write_octal(&mut hdr[108..116], 0);
            write_octal(&mut hdr[116..124], 0);
            write_octal(&mut hdr[124..136], data.len() as u64);
            write_octal(&mut hdr[136..148], 1_750_000_000);
            hdr[148..156].fill(b' ');
            hdr[156] = typeflag;
            if let Some(link) = linkname {
                let link_len = link.len().min(100);
                hdr[157..157 + link_len].copy_from_slice(&link[..link_len]);
            }
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let ck_str = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(ck_str.as_bytes());
            tar_bytes.extend_from_slice(&hdr);
            if !data.is_empty() {
                tar_bytes.extend_from_slice(data);
                let rem = data.len() % 512;
                if rem != 0 {
                    tar_bytes.extend(std::iter::repeat_n(0u8, 512 - rem));
                }
            }
        }
        tar_bytes.extend(std::iter::repeat_n(0u8, 1024));
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    fn build_raw_zip(entries: &[(&str, &[u8], u32, bool)]) -> Vec<u8> {
        let mut zw = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for &(name, data, mode, is_sym) in entries {
            let opts = if (mode & 0o170000) != 0 && !is_sym {
                SimpleFileOptions::default()
                    .unix_permissions(0o600)
                    .external_attributes(mode << 16)
            } else {
                SimpleFileOptions::default().unix_permissions(mode)
            };
            if is_sym {
                zw.add_symlink(name, "/etc/passwd", opts).unwrap();
            } else {
                zw.start_file(name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
        }
        zw.finish().unwrap().into_inner()
    }

    fn build_dos_raw_zip(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut zw = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for &(name, data, mode) in entries {
            let opts = SimpleFileOptions::default()
                .system(System::Dos)
                .external_attributes(mode << 16);
            if name.ends_with('/') {
                zw.add_directory(name, opts).unwrap();
            } else {
                zw.start_file(name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
        }
        zw.finish().unwrap().into_inner()
    }

    #[test]
    fn test_tar_gz_rejects_zipslip_absolute_windows_bidi_symlink_hardlink_device_and_duplicates() {
        let sandbox = unique_adversarial_sandbox("updater_adv_tar");
        let staging = sandbox.join("staging");

        let malicious_cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "parent_traversal",
                build_raw_ustar_tar_gz(&[(b"../escaped.txt", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "nested_traversal",
                build_raw_ustar_tar_gz(&[(b"bin/../../escaped.txt", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "leading_slash",
                build_raw_ustar_tar_gz(&[(b"/etc/shadow", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "leading_backslash",
                build_raw_ustar_tar_gz(&[(b"\\Windows\\evil.dll", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "windows_drive_colon",
                build_raw_ustar_tar_gz(&[(b"C:evil.exe", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "ntfs_ads_colon",
                build_raw_ustar_tar_gz(&[(b"app.bin:Zone.Identifier", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "dos_reserved_device",
                build_raw_ustar_tar_gz(&[(b"CON.txt", b'0', 0o644, b"pwn", None)]),
            ),
            (
                "bidi_rlo_spoof",
                build_raw_ustar_tar_gz(&[(
                    "invoice_\u{202e}fdp.exe".as_bytes(),
                    b'0',
                    0o644,
                    b"pwn",
                    None,
                )]),
            ),
            (
                "symlink_entry",
                build_raw_ustar_tar_gz(&[(b"bin/link", b'2', 0o777, b"", Some(b"/etc/passwd"))]),
            ),
            (
                "hardlink_entry",
                build_raw_ustar_tar_gz(&[
                    (b"bin/real", b'0', 0o644, b"ok", None),
                    (b"bin/hard", b'1', 0o644, b"", Some(b"/etc/passwd")),
                ]),
            ),
            (
                "fifo_entry",
                build_raw_ustar_tar_gz(&[(b"bin/pipe", b'6', 0o600, b"", None)]),
            ),
            (
                "char_device_entry",
                build_raw_ustar_tar_gz(&[(b"bin/tty", b'3', 0o600, b"", None)]),
            ),
            (
                "duplicate_normalized_path",
                build_raw_ustar_tar_gz(&[
                    (b"./bin/s3nomi", b'0', 0o755, b"one", None),
                    (b"bin/s3nomi", b'0', 0o755, b"two", None),
                ]),
            ),
            (
                "case_colliding_path",
                build_raw_ustar_tar_gz(&[
                    (b"bin/s3nomi", b'0', 0o755, b"one", None),
                    (b"bin/s3nomi", b'0', 0o755, b"two", None),
                ]),
            ),
        ];

        for (label, bytes) in malicious_cases {
            let vm = make_verified_manifest_for_archive(
                TARGET_LINUX_X86_64,
                "s3nomi-bad.tar.gz",
                &bytes,
            );
            let err = stage_and_extract_verified_update_bytes(
                &bytes,
                &vm,
                TARGET_LINUX_X86_64,
                &staging,
                None,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                S3nomiErrorCode::UpdateArchiveTampered,
                "tar.gz adversarial case '{label}' must fail with UpdateArchiveTampered, got {err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_zip_rejects_zipslip_unc_symlink_fifo_mode_duplicates_and_entry_bomb() {
        let sandbox = unique_adversarial_sandbox("updater_adv_zip");
        let staging = sandbox.join("staging");

        let malicious_zips: Vec<(&str, Vec<u8>)> = vec![
            (
                "zipslip_parent",
                build_raw_zip(&[("../escaped.exe", b"pwn", 0o644, false)]),
            ),
            (
                "zip_leading_slash",
                build_raw_zip(&[("/etc/passwd", b"pwn", 0o644, false)]),
            ),
            (
                "zip_unc_backslash",
                build_raw_zip(&[("\\\\attacker\\share\\evil.dll", b"pwn", 0o644, false)]),
            ),
            (
                "zip_drive_prefix",
                build_raw_zip(&[("C:\\Windows\\evil.dll", b"pwn", 0o644, false)]),
            ),
            (
                "zip_symlink",
                build_raw_zip(&[("bin/sym", b"", 0o777, true)]),
            ),
            (
                "zip_fifo_mode",
                build_raw_zip(&[("bin/fifo", b"", 0o010600, false)]),
            ),
            (
                "zip_dos_system_fifo_mode",
                build_dos_raw_zip(&[("bin/fifo_dos", b"", 0o010600)]),
            ),
            (
                "zip_dos_system_symlink_mode",
                build_dos_raw_zip(&[("bin/sym_dos", b"/etc/passwd", 0o120777)]),
            ),
            (
                "zip_dos_system_dir_with_symlink_mode",
                build_dos_raw_zip(&[("evil_dir/", b"", 0o120777)]),
            ),
            (
                "zip_dos_system_file_with_dir_mode",
                build_dos_raw_zip(&[("bin/fake_dir", b"payload", 0o040755)]),
            ),
            (
                "zip_duplicate_path",
                build_raw_zip(&[
                    ("./bin/app.exe", b"a", 0o755, false),
                    ("bin/app.exe", b"b", 0o755, false),
                ]),
            ),
            (
                "zip_case_collision",
                build_raw_zip(&[
                    ("Bin/App.exe", b"a", 0o755, false),
                    ("bin/app.exe", b"b", 0o755, false),
                ]),
            ),
        ];

        for (label, bytes) in malicious_zips {
            let vm =
                make_verified_manifest_for_archive(TARGET_WINDOWS_X86_64, "s3nomi-bad.zip", &bytes);
            let err = stage_and_extract_verified_update_bytes(
                &bytes,
                &vm,
                TARGET_WINDOWS_X86_64,
                &staging,
                None,
            )
            .unwrap_err();
            assert_eq!(
                err.code,
                S3nomiErrorCode::UpdateArchiveTampered,
                "zip adversarial case '{label}' must fail with UpdateArchiveTampered, got {err:?}"
            );
        }

        // Entry-count bomb (> 512 entries)
        let mut bomb_zw = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default();
        for i in 0..520usize {
            bomb_zw.start_file(format!("f_{i}.txt"), opts).unwrap();
            bomb_zw.write_all(b"x").unwrap();
        }
        let bomb_zip = bomb_zw.finish().unwrap().into_inner();
        let bomb_vm =
            make_verified_manifest_for_archive(TARGET_WINDOWS_X86_64, "s3nomi-bomb.zip", &bomb_zip);
        assert_eq!(
            stage_and_extract_verified_update_bytes(
                &bomb_zip,
                &bomb_vm,
                TARGET_WINDOWS_X86_64,
                &staging,
                None,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn extracts_dos_system_regular_files_and_directories_without_false_positives() {
        let sandbox = unique_adversarial_sandbox("updater_dos_regular_zip");
        let staging = sandbox.join("staging");

        let dir_name = "bin/";
        let plain_name = "bin/plain_dos.txt";
        let plain_bytes = b"dos-plain-content";
        let mode_name = "bin/regular_mode_dos.txt";
        let mode_bytes = b"dos-regular-mode-content";

        let mut zw = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zw.add_directory(
            dir_name,
            SimpleFileOptions::default()
                .system(System::Dos)
                .external_attributes((0o040755 << 16) | 0x10),
        )
        .unwrap();
        zw.start_file(
            plain_name,
            SimpleFileOptions::default()
                .system(System::Dos)
                .external_attributes(0x20),
        )
        .unwrap();
        zw.write_all(plain_bytes).unwrap();
        zw.start_file(
            mode_name,
            SimpleFileOptions::default()
                .system(System::Dos)
                .external_attributes((0o100644 << 16) | 0x20),
        )
        .unwrap();
        zw.write_all(mode_bytes).unwrap();
        let bytes = zw.finish().unwrap().into_inner();

        // Confirm archive metadata exercises System::Dos directory and regular-file shapes.
        {
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&bytes)).unwrap();
            let dir = archive.by_name(dir_name).unwrap();
            assert!(dir.is_dir());
            assert_eq!(dir.system(), System::Dos);
            assert_eq!(dir.external_attributes() >> 16, 0o040755);
            drop(dir);
            let plain = archive.by_name(plain_name).unwrap();
            assert_eq!(plain.system(), System::Dos);
            assert_eq!(plain.external_attributes() >> 16, 0);
            drop(plain);
            let mode = archive.by_name(mode_name).unwrap();
            assert_eq!(mode.system(), System::Dos);
            assert_eq!(mode.external_attributes() >> 16, 0o100644);
        }

        let vm =
            make_verified_manifest_for_archive(TARGET_WINDOWS_X86_64, "s3nomi-dos.zip", &bytes);
        let bundle = stage_and_extract_verified_update_bytes(
            &bytes,
            &vm,
            TARGET_WINDOWS_X86_64,
            &staging,
            None,
        )
        .expect("benign System::Dos directory and regular files must extract cleanly");

        assert!(bundle.extracted_dir.join(dir_name).is_dir());
        assert_eq!(bundle.extracted_files.len(), 2);
        assert_eq!(
            std::fs::read(bundle.extracted_dir.join(plain_name)).unwrap(),
            plain_bytes
        );
        assert_eq!(
            std::fs::read(bundle.extracted_dir.join(mode_name)).unwrap(),
            mode_bytes
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn test_tar_gz_decompression_bomb_and_unsafe_staging_dir_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let sandbox = unique_adversarial_sandbox("updater_bomb_dir");
        // Test tar.gz entry-count bomb (> 512 entries)
        let mut raw_entries_storage = Vec::with_capacity(520);
        for i in 0..520usize {
            raw_entries_storage.push(format!("e_{i}.txt").into_bytes());
        }
        let mut tar_refs = Vec::with_capacity(520);
        for name in &raw_entries_storage {
            tar_refs.push((name.as_slice(), b'0', 0o644, b"x".as_slice(), None));
        }
        let bomb_tar_gz = build_raw_ustar_tar_gz(&tar_refs);
        let vm =
            make_verified_manifest_for_archive(TARGET_LINUX_X86_64, "bomb.tar.gz", &bomb_tar_gz);
        let good_staging = sandbox.join("good_staging");
        assert_eq!(
            stage_and_extract_verified_update_bytes(
                &bomb_tar_gz,
                &vm,
                TARGET_LINUX_X86_64,
                &good_staging,
                None,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered
        );

        // Symlinked staging directory must fail with FilesystemSecurity.
        let real_dir = sandbox.join("real_dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sym_staging = sandbox.join("sym_staging");
        symlink(&real_dir, &sym_staging).unwrap();
        let valid_tar = build_raw_ustar_tar_gz(&[(b"s3nomi", b'0', 0o755, b"ok", None)]);
        let valid_vm =
            make_verified_manifest_for_archive(TARGET_LINUX_X86_64, "valid.tar.gz", &valid_tar);
        assert_eq!(
            stage_and_extract_verified_update_bytes(
                &valid_tar,
                &valid_vm,
                TARGET_LINUX_X86_64,
                &sym_staging,
                None,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        // World-writable 0777 staging directory must fail with FilesystemSecurity.
        let insecure_staging = sandbox.join("insecure_0777");
        std::fs::create_dir_all(&insecure_staging).unwrap();
        std::fs::set_permissions(&insecure_staging, std::fs::Permissions::from_mode(0o777))
            .unwrap();
        assert_eq!(
            stage_and_extract_verified_update_bytes(
                &valid_tar,
                &valid_vm,
                TARGET_LINUX_X86_64,
                &insecure_staging,
                None,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        // Real 513 MiB gzip decompression bomb streamed with ~64 KiB RAM (exceeds 512 MiB cap).
        let bomb_entry_size = crate::updater::extract::MAX_UPDATE_EXTRACTED_BYTES + 1024 * 1024;
        let mut hdr = [0u8; 512];
        hdr[0..8].copy_from_slice(b"bomb.bin");
        write_octal(&mut hdr[100..108], 0o644);
        write_octal(&mut hdr[108..116], 0);
        write_octal(&mut hdr[116..124], 0);
        write_octal(&mut hdr[124..136], bomb_entry_size);
        write_octal(&mut hdr[136..148], 1_750_000_000);
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let ck_str = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(ck_str.as_bytes());
        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::fast());
        gz_bomb.write_all(&hdr).unwrap();
        let zero_chunk = [0u8; 64 * 1024];
        let mut remaining = bomb_entry_size;
        while remaining > 0 {
            let n = (remaining as usize).min(zero_chunk.len());
            gz_bomb.write_all(&zero_chunk[..n]).unwrap();
            remaining -= n as u64;
        }
        let trailer = [0u8; 1024];
        gz_bomb.write_all(&trailer).unwrap();
        let bomb_stream_bytes = gz_bomb.finish().unwrap();
        let bomb_stream_vm = make_verified_manifest_for_archive(
            TARGET_LINUX_X86_64,
            "bomb_stream.tar.gz",
            &bomb_stream_bytes,
        );
        assert_eq!(
            stage_and_extract_verified_update_bytes(
                &bomb_stream_bytes,
                &bomb_stream_vm,
                TARGET_LINUX_X86_64,
                &good_staging,
                None,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn test_sealed_profile_0600_under_umask_000_symlink_rejection_and_epoch_anti_downgrade() {
    use crate::crypto_v3::derive_master_key_from_vault_key;
    use crate::local_profile::{
        seal_profile_bytes_with_epoch, unseal_profile_bytes_with_epoch, ProfilePathMode,
        SealedProfilePayload, COMPILED_SECURITY_EPOCH,
    };
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};

    let sandbox = unique_adversarial_sandbox("sealed_profile_adv");
    let cfg_dir = sandbox.join("app_cfg").join("s3nomi");
    let profile_path = cfg_dir.join(SEALED_PROFILE_FILENAME);

    let vk = [0x6Bu8; 32];
    let tid = "adv-tenant";
    let mk = derive_master_key_from_vault_key(&vk, tid).expect("mk");
    let payload = SealedProfilePayload {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: tid.to_string(),
        bucket: "vault-adv".to_string(),
        access_key: "AKIA_ADV".to_string(),
        secret_key: "SK_ADV_SECRET".to_string(),
        vault_key: Some(vk),
        master_key: mk,
        path_mode: ProfilePathMode::Siv,
    };
    let pass = "CorrectHorseBatteryStaple!99";
    let sealed_epoch1 =
        seal_profile_bytes_with_epoch(&payload, pass, false, None, None, COMPILED_SECURITY_EPOCH)
            .expect("seal epoch 1");

    // 1. Atomic write creates 0700 parent dir and 0600 profile even under umask(0o000).
    #[cfg(unix)]
    let _umask = UmaskDropGuard::set(0o000);
    let written_str =
        write_sealed_profile_atomic(&profile_path, &sealed_epoch1).expect("atomic write");
    #[cfg(unix)]
    drop(_umask);

    let written_path = std::path::Path::new(&written_str);
    assert!(sealed_profile_exists(written_path));
    #[cfg(unix)]
    {
        let dir_mode = std::fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(written_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "newly created app config dir must be 0700");
        assert_eq!(
            file_mode, 0o600,
            ".s3nomi-profile.v3 must be 0600 under umask(000)"
        );
    }

    // 2. Reading back via O_NOFOLLOW unseals cleanly; secure delete scrubs & removes.
    let disk_bytes = read_sealed_profile_bytes(written_path).expect("read sealed profile");
    assert_eq!(disk_bytes.as_slice(), sealed_epoch1.as_slice());
    let unsealed = unseal_profile_bytes_with_epoch(
        &disk_bytes,
        pass,
        tid,
        None,
        None,
        COMPILED_SECURITY_EPOCH,
    )
    .expect("unseal disk bytes");
    assert_eq!(unsealed.payload, payload);

    // 3. Epoch-2 profile rejected by Epoch-1 binary before Argon2id; header-epoch tamper rejected by AEAD.
    let sealed_epoch2 =
        seal_profile_bytes_with_epoch(&payload, pass, false, None, None, 2).expect("seal e2");
    write_sealed_profile_atomic(&profile_path, &sealed_epoch2).expect("write epoch 2");
    let e2_disk = read_sealed_profile_bytes(written_path).expect("read epoch 2");
    assert_eq!(
        unseal_profile_bytes_with_epoch(&e2_disk, pass, tid, None, None, 1)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ProfileSecurityEpochDowngrade
    );

    let mut tampered = e2_disk.to_vec();
    tampered[8..12].copy_from_slice(&1u32.to_be_bytes());
    write_sealed_profile_atomic(&profile_path, &tampered).expect("write tampered");
    let tampered_disk = read_sealed_profile_bytes(written_path).expect("read tampered");
    assert_eq!(
        unseal_profile_bytes_with_epoch(&tampered_disk, pass, tid, None, None, 1)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    assert!(secure_delete_sealed_profile(written_path).expect("secure delete"));
    assert!(!sealed_profile_exists(written_path));
    assert!(!secure_delete_sealed_profile(written_path).expect("delete missing returns false"));

    // 4. Symlink rejection across read, write, and delete (preserving victim target).
    #[cfg(unix)]
    {
        let victim = sandbox.join("victim.txt");
        std::fs::write(&victim, b"DO_NOT_TOUCH").unwrap();

        let leaf_sym = cfg_dir.join("sym_profile.v3");
        symlink(&victim, &leaf_sym).unwrap();
        assert!(!sealed_profile_exists(&leaf_sym));
        assert_eq!(
            write_sealed_profile_atomic(&leaf_sym, &sealed_epoch1)
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            read_sealed_profile_bytes(&leaf_sym).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            secure_delete_sealed_profile(&leaf_sym).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO_NOT_TOUCH");

        let outside_dir = sandbox.join("outside_dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let dir_sym = sandbox.join("dir_sym");
        symlink(&outside_dir, &dir_sym).unwrap();
        let via_dir_sym = dir_sym.join(".s3nomi-profile.v3");
        assert_eq!(
            write_sealed_profile_atomic(&via_dir_sym, &sealed_epoch1)
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            read_sealed_profile_bytes(&via_dir_sym).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            secure_delete_sealed_profile(&via_dir_sym).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity
        );
    }

    // 5. Oversized file (> 64 KiB) rejected cleanly.
    let oversized = vec![0xABu8; (SEALED_PROFILE_MAX_BYTES as usize) + 1];
    assert_eq!(
        write_sealed_profile_atomic(&profile_path, &oversized)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );
    std::fs::write(&profile_path, &oversized).unwrap();
    assert_eq!(
        read_sealed_profile_bytes(&profile_path).unwrap_err().code,
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );

    let _ = std::fs::remove_dir_all(&sandbox);
}
