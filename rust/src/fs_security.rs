pub mod downloads_dir;
pub use downloads_dir::*;

#[cfg(not(target_arch = "wasm32"))]
pub mod collision_guard;
#[cfg(not(target_arch = "wasm32"))]
pub use collision_guard::*;

#[cfg(not(target_arch = "wasm32"))]
pub mod win32_security;
#[cfg(not(target_arch = "wasm32"))]
pub use win32_security::PrivateAclDisposition;

use crate::errors::S3nomiError;
#[cfg(not(target_arch = "wasm32"))]
use crate::errors::S3nomiErrorCode;

#[cfg(all(not(target_arch = "wasm32"), windows))]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = win32_security::FILE_FLAG_OPEN_REPARSE_POINT;

#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub fn is_symlink_or_reparse_metadata(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        win32_security::is_windows_reparse_point_metadata(meta)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
struct UnixDirGuard(*mut libc::DIR);

#[cfg(unix)]
impl UnixDirGuard {
    fn from_dup_fd(fd: libc::c_int) -> std::io::Result<Self> {
        let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dp = unsafe { libc::fdopendir(dup_fd) };
        if dp.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(dup_fd);
            }
            return Err(err);
        }
        Ok(Self(dp))
    }

    fn as_ptr(&self) -> *mut libc::DIR {
        self.0
    }
}

#[cfg(unix)]
impl Drop for UnixDirGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn open_dir_nofollow_unix(path_c: &std::ffi::CStr) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;

    let raw = loop {
        let rc = unsafe {
            libc::open(
                path_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if rc >= 0 {
            break rc;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    };
    // SAFETY: `raw` is a freshly opened valid descriptor returned by `open`.
    Ok(unsafe { std::fs::File::from_raw_fd(raw) })
}

#[cfg(unix)]
fn openat_dir_nofollow_unix(
    parent_fd: libc::c_int,
    name_c: &std::ffi::CStr,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;

    let raw = loop {
        let rc = unsafe {
            libc::openat(
                parent_fd,
                name_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if rc >= 0 {
            break rc;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    };
    // SAFETY: `raw` is a freshly opened valid descriptor returned by `openat`.
    Ok(unsafe { std::fs::File::from_raw_fd(raw) })
}

#[cfg(unix)]
fn fstat_fd_unix(fd: libc::c_int) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

#[cfg(unix)]
fn fstatat_nofollow_unix(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CStr,
) -> std::io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

#[cfg(unix)]
fn remove_dir_all_no_follow_unix(dir: &std::path::Path) -> Result<(), S3nomiError> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let Some(Component::Normal(root_name_os)) = dir.components().next_back() else {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to recursively remove invalid directory path '{}'",
            dir.display()
        )));
    };
    let root_name_c = CString::new(root_name_os.as_bytes()).map_err(|_| {
        S3nomiError::filesystem_security(format!(
            "Security error: directory name contains null byte in '{}'",
            dir.display()
        ))
    })?;
    let root_parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let root_parent_c = CString::new(root_parent.as_os_str().as_bytes()).map_err(|_| {
        S3nomiError::filesystem_security(format!(
            "Security error: parent path contains null byte in '{}'",
            dir.display()
        ))
    })?;

    let root_parent_file = match open_dir_nofollow_unix(&root_parent_c) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: refusing to remove '{}' through symlink or non-directory parent: {e}",
                dir.display()
            )));
        }
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed opening parent directory of '{}' before removal: {e}",
                dir.display()
            )));
        }
    };

    let root_lstat = match fstatat_nofollow_unix(root_parent_file.as_raw_fd(), &root_name_c) {
        Ok(st) => st,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed inspecting directory '{}' before removal: {e}",
                dir.display()
            )));
        }
    };
    if stat_file_type_bits(&root_lstat) == STAT_IFLNK {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to recursively remove symlink or reparse point '{}'",
            dir.display()
        )));
    }
    if stat_file_type_bits(&root_lstat) != STAT_IFDIR {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to recursively remove non-directory '{}'",
            dir.display()
        )));
    }

    let root_file = match openat_dir_nofollow_unix(root_parent_file.as_raw_fd(), &root_name_c) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: refusing to recursively remove symlink or non-directory '{}': {e}",
                dir.display()
            )));
        }
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed opening directory '{}' without following symlinks: {e}",
                dir.display()
            )));
        }
    };
    let root_fstat = fstat_fd_unix(root_file.as_raw_fd()).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed verifying descriptor identity for '{}': {e}",
            dir.display()
        ))
    })?;
    if stat_file_type_bits(&root_fstat) != STAT_IFDIR
        || root_fstat.st_dev != root_lstat.st_dev
        || root_fstat.st_ino != root_lstat.st_ino
    {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: directory '{}' changed identity before removal",
            dir.display()
        )));
    }

    struct UnixRemoveFrame {
        dir_file: std::fs::File,
        name_c: CString,
        dev: u64,
        ino: u64,
        pending_subdirs: Option<Vec<(CString, u64, u64)>>,
    }

    #[allow(clippy::unnecessary_cast)]
    let mut stack = vec![UnixRemoveFrame {
        dir_file: root_file,
        name_c: root_name_c,
        dev: root_fstat.st_dev as u64,
        ino: root_fstat.st_ino as u64,
        pending_subdirs: None,
    }];

    while let Some(mut frame) = stack.pop() {
        let dir_fd = frame.dir_file.as_raw_fd();
        if frame.pending_subdirs.is_none() {
            let dp = UnixDirGuard::from_dup_fd(dir_fd).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed enumerating directory descriptor during removal of '{}': {e}",
                    dir.display()
                ))
            })?;
            let mut subdirs: Vec<(CString, u64, u64)> = Vec::new();
            let mut leaf_entries: Vec<CString> = Vec::new();

            loop {
                unsafe { clear_unix_errno() };
                let ent = unsafe { libc::readdir(dp.as_ptr()) };
                if ent.is_null() {
                    let errno = unix_readdir_errno();
                    if errno != 0 {
                        let io_err = std::io::Error::from_raw_os_error(errno);
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed reading directory entry during removal of '{}': {io_err}",
                            dir.display()
                        )));
                    }
                    break;
                }
                let name_bytes = unsafe {
                    let d_name = &(*ent).d_name as *const _ as *const libc::c_char;
                    let len = libc::strlen(d_name);
                    std::slice::from_raw_parts(d_name as *const u8, len).to_vec()
                };
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let c_name = CString::new(name_bytes).map_err(|_| {
                    S3nomiError::filesystem_security(format!(
                        "Security error: encountered invalid directory entry name during removal of '{}'",
                        dir.display()
                    ))
                })?;
                let st = match fstatat_nofollow_unix(dir_fd, &c_name) {
                    Ok(st) => st,
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    Err(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed inspecting directory entry during removal of '{}': {e}",
                            dir.display()
                        )));
                    }
                };
                if stat_file_type_bits(&st) == STAT_IFDIR {
                    #[allow(clippy::unnecessary_cast)]
                    subdirs.push((c_name, st.st_dev as u64, st.st_ino as u64));
                } else {
                    leaf_entries.push(c_name);
                }
            }
            drop(dp);

            // Unlink non-directory entries after completing `readdir` so directory iteration never
            // skips entries on filesystems sensitive to concurrent unlinks.
            for leaf_name in leaf_entries {
                if unsafe { libc::unlinkat(dir_fd, leaf_name.as_ptr(), 0) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed unlinking entry during removal of '{}': {err}",
                            dir.display()
                        )));
                    }
                }
            }

            frame.pending_subdirs = Some(subdirs);
        }

        let next_subdir = frame.pending_subdirs.as_mut().and_then(Vec::pop);
        if let Some((child_name, child_dev, child_ino)) = next_subdir {
            match openat_dir_nofollow_unix(dir_fd, &child_name) {
                Ok(child_file) => {
                    let child_st = fstat_fd_unix(child_file.as_raw_fd()).map_err(|e| {
                        S3nomiError::filesystem_security(format!(
                            "Failed verifying subdirectory descriptor identity during removal of '{}': {e}",
                            dir.display()
                        ))
                    })?;
                    #[allow(clippy::unnecessary_cast)]
                    let child_dev_u64 = child_st.st_dev as u64;
                    #[allow(clippy::unnecessary_cast)]
                    let child_ino_u64 = child_st.st_ino as u64;
                    if stat_file_type_bits(&child_st) != STAT_IFDIR
                        || child_dev_u64 != child_dev
                        || child_ino_u64 != child_ino
                    {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Security error: subdirectory changed identity during removal of '{}'",
                            dir.display()
                        )));
                    }
                    stack.push(frame);
                    stack.push(UnixRemoveFrame {
                        dir_file: child_file,
                        name_c: child_name,
                        dev: child_dev_u64,
                        ino: child_ino_u64,
                        pending_subdirs: None,
                    });
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    stack.push(frame);
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                    // Entry raced into a symlink or non-directory between `fstatat` and `openat`:
                    // unlink the entry itself without ever traversing it.
                    if unsafe { libc::unlinkat(dir_fd, child_name.as_ptr(), 0) } != 0 {
                        let unlink_err = std::io::Error::last_os_error();
                        if unlink_err.raw_os_error() != Some(libc::ENOENT) {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed unlinking raced entry during removal of '{}': {unlink_err}",
                                dir.display()
                            )));
                        }
                    }
                    stack.push(frame);
                }
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed opening subdirectory without following symlinks during removal of '{}': {e}",
                        dir.display()
                    )));
                }
            }
            continue;
        }

        let parent_fd = stack
            .last()
            .map(|p| p.dir_file.as_raw_fd())
            .unwrap_or_else(|| root_parent_file.as_raw_fd());
        let verify_st = match fstatat_nofollow_unix(parent_fd, &frame.name_c) {
            Ok(st) => st,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Failed verifying directory identity before unlink during removal of '{}': {e}",
                    dir.display()
                )));
            }
        };
        #[allow(clippy::unnecessary_cast)]
        let verify_dev_u64 = verify_st.st_dev as u64;
        #[allow(clippy::unnecessary_cast)]
        let verify_ino_u64 = verify_st.st_ino as u64;
        if stat_file_type_bits(&verify_st) != STAT_IFDIR
            || verify_dev_u64 != frame.dev
            || verify_ino_u64 != frame.ino
        {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: directory entry changed identity before unlink in '{}'",
                dir.display()
            )));
        }
        drop(frame.dir_file);
        if unsafe { libc::unlinkat(parent_fd, frame.name_c.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(S3nomiError::filesystem_security(format!(
                    "Failed removing directory entry during removal of '{}': {err}",
                    dir.display()
                )));
            }
        }
    }

    Ok(())
}

#[cfg(unix)]
#[inline]
unsafe fn clear_unix_errno() {
    #[cfg(target_os = "linux")]
    {
        *libc::__errno_location() = 0;
    }
    #[cfg(target_os = "android")]
    {
        *libc::__errno() = 0;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        *libc::__error() = 0;
    }
}

#[cfg(unix)]
#[inline]
fn unix_readdir_errno() -> i32 {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    {
        0
    }
}

#[cfg(windows)]
fn remove_dir_all_no_follow_windows(dir: &std::path::Path) -> Result<(), S3nomiError> {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, OwnedHandle};

    let root_meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed inspecting directory '{}' before removal: {e}",
                dir.display()
            )));
        }
    };
    if is_symlink_or_reparse_metadata(&root_meta) {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to recursively remove symlink or reparse point '{}'",
            dir.display()
        )));
    }
    if !root_meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to recursively remove non-directory '{}'",
            dir.display()
        )));
    }

    let root_handle = match win32_security::open_handle_reparse_safe(
        dir,
        win32_security::FILE_READ_ATTRIBUTES,
        win32_security::FILE_SHARE_READ_WRITE,
    ) {
        Ok(h) => h,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed pinning directory '{}' without following reparse points: {e}",
                dir.display()
            )));
        }
    };
    let root_ident = win32_security::query_handle_identity_and_verify_no_reparse(
        root_handle.as_raw_handle(),
        &dir.display().to_string(),
    )?;
    if !root_ident.is_directory() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to recursively remove non-directory '{}'",
            dir.display()
        )));
    }

    struct WinRemoveFrame {
        path: std::path::PathBuf,
        expected_ident: win32_security::WinFileIdentity,
        pinned_handle: Option<OwnedHandle>,
        children_done: bool,
    }

    let mut stack = vec![WinRemoveFrame {
        path: dir.to_path_buf(),
        expected_ident: root_ident,
        pinned_handle: Some(root_handle),
        children_done: false,
    }];

    while let Some(frame) = stack.pop() {
        if frame.children_done {
            let cur_meta = match std::fs::symlink_metadata(&frame.path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed re-inspecting directory '{}' before removal: {e}",
                        frame.path.display()
                    )));
                }
            };
            if is_symlink_or_reparse_metadata(&cur_meta) {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: directory '{}' became a symlink or reparse point before removal",
                    frame.path.display()
                )));
            }
            let verify_handle = match win32_security::open_handle_reparse_safe(
                &frame.path,
                win32_security::FILE_READ_ATTRIBUTES,
                win32_security::FILE_SHARE_READ_WRITE,
            ) {
                Ok(h) => h,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed re-verifying directory '{}' before removal: {e}",
                        frame.path.display()
                    )));
                }
            };
            let verify_ident = win32_security::query_handle_identity_and_verify_no_reparse(
                verify_handle.as_raw_handle(),
                &frame.path.display().to_string(),
            )?;
            if !verify_ident.is_directory() || !verify_ident.matches_identity(&frame.expected_ident)
            {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: directory '{}' changed identity before removal",
                    frame.path.display()
                )));
            }
            // Drop the pinned handle (which withheld `FILE_SHARE_DELETE`) only immediately
            // before `remove_dir`, after identity and non-reparse verification succeed.
            // While `frame.path` is a subdirectory, its parent's pinned handle stays on `stack`.
            // The parent of the top-level `dir` is not pinned so shared parents such as `%TEMP%`
            // are not transiently blocked from unrelated concurrent operations.
            drop(verify_handle);
            drop(frame.pinned_handle);
            match std::fs::remove_dir(&frame.path) {
                Ok(()) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed removing directory '{}': {e}",
                        frame.path.display()
                    )));
                }
            }
        }

        let pinned_handle = match frame.pinned_handle {
            Some(h) => h,
            None => match win32_security::open_handle_reparse_safe(
                &frame.path,
                win32_security::FILE_READ_ATTRIBUTES,
                win32_security::FILE_SHARE_READ_WRITE,
            ) {
                Ok(h) => h,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed pinning directory '{}' during removal: {e}",
                        frame.path.display()
                    )));
                }
            },
        };
        let cur_ident = win32_security::query_handle_identity_and_verify_no_reparse(
            pinned_handle.as_raw_handle(),
            &frame.path.display().to_string(),
        )?;
        if !cur_ident.is_directory() || !cur_ident.matches_identity(&frame.expected_ident) {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: directory '{}' changed identity before enumeration",
                frame.path.display()
            )));
        }

        // Keep `pinned_handle` open on `stack` with `FILE_SHARE_READ_WRITE` (withholding
        // `FILE_SHARE_DELETE`) across `read_dir` and all descendant deletions so NTFS prevents
        // rename/delete swaps of any active ancestor during enumeration.
        let entries = match std::fs::read_dir(&frame.path) {
            Ok(it) => it,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Failed reading directory '{}' during removal: {e}",
                    frame.path.display()
                )));
            }
        };
        stack.push(WinRemoveFrame {
            path: frame.path,
            expected_ident: frame.expected_ident,
            pinned_handle: Some(pinned_handle),
            children_done: true,
        });
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed iterating directory entry during removal: {e}"
                ))
            })?;
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed inspecting '{}' during removal: {e}",
                        path.display()
                    )));
                }
            };
            if is_symlink_or_reparse_metadata(&meta) {
                // On Windows, `meta.file_type().is_dir()` returns `false` for directory symlinks
                // (`mklink /D`); inspect raw Win32 attributes to choose `RemoveDirectoryW` vs
                // `DeleteFileW`.
                if win32_security::is_windows_directory_attr(meta.file_attributes()) {
                    if let Err(e) = std::fs::remove_dir(&path) {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed removing directory reparse point '{}': {e}",
                                path.display()
                            )));
                        }
                    }
                } else if let Err(e) = std::fs::remove_file(&path) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed removing file reparse point '{}': {e}",
                            path.display()
                        )));
                    }
                }
            } else if meta.file_type().is_dir() {
                let child_handle = match win32_security::open_handle_reparse_safe(
                    &path,
                    win32_security::FILE_READ_ATTRIBUTES,
                    win32_security::FILE_SHARE_READ_WRITE,
                ) {
                    Ok(h) => h,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Failed pinning subdirectory '{}' during removal: {e}",
                            path.display()
                        )));
                    }
                };
                let child_ident = win32_security::query_handle_identity_and_verify_no_reparse(
                    child_handle.as_raw_handle(),
                    &path.display().to_string(),
                )?;
                if !child_ident.is_directory() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Security error: subdirectory '{}' is no longer a directory",
                        path.display()
                    )));
                }
                drop(child_handle);
                stack.push(WinRemoveFrame {
                    path,
                    expected_ident: child_ident,
                    pinned_handle: None,
                    children_done: false,
                });
            } else if let Err(e) = std::fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Failed removing file '{}': {e}",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Recursively removes `dir` without following symlinks or Windows NTFS directory junctions /
/// reparse points.
///
/// Missing paths return `Ok(())`. If `dir` itself is a symlink/reparse point or non-directory,
/// returns `FilesystemSecurity` without deleting it or touching its target. Nested symlink or
/// reparse entries are unlinked directly without recursing into their targets.
#[cfg(not(target_arch = "wasm32"))]
pub fn remove_dir_all_no_follow(dir: &std::path::Path) -> Result<(), S3nomiError> {
    #[cfg(unix)]
    {
        remove_dir_all_no_follow_unix(dir)
    }
    #[cfg(windows)]
    {
        remove_dir_all_no_follow_windows(dir)
    }
}

/// Canonicalizes `path` safely for >260-character Windows paths without retaining unnecessary `\\?\`
/// verbatim prefixes where not needed (`dunce::canonicalize`).
#[cfg(not(target_arch = "wasm32"))]
pub fn canonicalize_long_path_safe(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    dunce::canonicalize(path)
}

/// Simplifies Windows `\\?\` UNC/drive verbatim prefixes where safe (`dunce::simplified`).
#[cfg(not(target_arch = "wasm32"))]
pub fn simplify_verbatim_path(path: &std::path::Path) -> std::path::PathBuf {
    dunce::simplified(path).to_path_buf()
}

/// Apple extended attribute name marking directories and secret files excluded from Time Machine
/// and iCloud backups (`NSURLIsExcludedFromBackupKey` / `CSBackupSetItemExcluded`).
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const APPLE_BACKUP_EXCLUDE_XATTR_NAME: &str = "com.apple.metadata:com_apple_backup_excludeItem";

/// Standard 61-byte binary property list (`bplist00`) payload (`"com.apple.backupd"`) stored in
/// [`APPLE_BACKUP_EXCLUDE_XATTR_NAME`].
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const APPLE_BACKUP_EXCLUDE_PLIST_BYTES: [u8; 61] = [
    b'b', b'p', b'l', b'i', b's', b't', b'0', b'0', 0x5f, 0x10, 0x11, b'c', b'o', b'm', b'.', b'a',
    b'p', b'p', b'l', b'e', b'.', b'b', b'a', b'c', b'k', b'u', b'p', b'd', 0x08, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c,
];

/// Best-effort marks an open file descriptor excluded from Time Machine / iCloud backups on Apple.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn apply_apple_backup_exclusion_xattr_to_fd(file: &std::fs::File) {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let Ok(name_c) = CString::new(APPLE_BACKUP_EXCLUDE_XATTR_NAME) else {
        return;
    };
    unsafe {
        let _ = libc::fsetxattr(
            file.as_raw_fd(),
            name_c.as_ptr(),
            APPLE_BACKUP_EXCLUDE_PLIST_BYTES.as_ptr().cast(),
            APPLE_BACKUP_EXCLUDE_PLIST_BYTES.len(),
            0,
            0,
        );
    }
}

/// Best-effort marks `path` (without following symlinks) excluded from Time Machine / iCloud
/// backups on Apple platforms.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn apply_apple_backup_exclusion_xattr_to_path(path: &std::path::Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let (Ok(path_c), Ok(name_c)) = (
        CString::new(path.as_os_str().as_bytes()),
        CString::new(APPLE_BACKUP_EXCLUDE_XATTR_NAME),
    ) else {
        return;
    };
    unsafe {
        let _ = libc::setxattr(
            path_c.as_ptr(),
            name_c.as_ptr(),
            APPLE_BACKUP_EXCLUDE_PLIST_BYTES.as_ptr().cast(),
            APPLE_BACKUP_EXCLUDE_PLIST_BYTES.len(),
            0,
            libc::XATTR_NOFOLLOW,
        );
    }
}

/// Returns `true` when `path` carries [`APPLE_BACKUP_EXCLUDE_XATTR_NAME`] with the expected
/// `com.apple.backupd` binary plist payload (checked without following symlinks).
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn has_apple_backup_exclusion_xattr(path: &std::path::Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let (Ok(path_c), Ok(name_c)) = (
        CString::new(path.as_os_str().as_bytes()),
        CString::new(APPLE_BACKUP_EXCLUDE_XATTR_NAME),
    ) else {
        return false;
    };
    let mut buf = [0u8; 128];
    let n = unsafe {
        libc::getxattr(
            path_c.as_ptr(),
            name_c.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    n == APPLE_BACKUP_EXCLUDE_PLIST_BYTES.len() as isize
        && &buf[..APPLE_BACKUP_EXCLUDE_PLIST_BYTES.len()] == &APPLE_BACKUP_EXCLUDE_PLIST_BYTES
}

/// Returns `true` if `s` contains any C0/C1 control character (`0x00..=0x1F`, `0x7F`,
/// `U+0080..=U+009F`), Unicode bidirectional override/isolate/mark formatting codepoint
/// (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), or zero-width,
/// invisible `Cf` format, or Unicode Tag codepoint (`U+00AD`, `U+034F`, `U+180E`,
/// `U+200B..=U+200D`, `U+2060..=U+2064`, `U+206A..=U+206F`, `U+FEFF`, `U+FFF9..=U+FFFB`,
/// `U+E0000..=U+E007F`) (`36.2`).
#[inline]
pub fn contains_unsafe_path_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || crate::s3_utils::is_unicode_bidi_control(c)
            || crate::s3_utils::is_zero_width_spoof_char(c)
    })
}

/// Validates a single normal path component against Windows/NTFS/Win32 hazards:
/// - NTFS Alternate Data Streams or drive colons (`:`)
/// - Control characters, Unicode bidi overrides/isolates, zero-width spoofing chars, and
///   Win32 wildcard/reserved characters (`< > " | ? *`)
/// - Trailing dots or trailing spaces (silently stripped by Win32 normalization)
/// - Reserved DOS device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, superscripts)
pub fn validate_windows_normal_component(part: &str) -> Result<(), S3nomiError> {
    if part.contains(':') {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: NTFS Alternate Data Stream or colon is forbidden in Windows path component '{part}'"
        )));
    }
    if contains_unsafe_path_control_or_bidi(part)
        || part
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(S3nomiError::filesystem_security(format!(
            "Invalid characters in Windows target path component '{part}'"
        )));
    }
    if part.ends_with('.') || part.ends_with(' ') {
        return Err(S3nomiError::filesystem_security(format!(
            "Invalid Windows target path component '{part}': trailing dots or spaces are forbidden"
        )));
    }
    let stem = part.split('.').next().unwrap_or("");
    if crate::s3_utils::is_windows_reserved_device_stem(stem) {
        return Err(S3nomiError::filesystem_security(format!(
            "Invalid Windows target path component '{part}': reserved DOS device name"
        )));
    }
    Ok(())
}

#[cfg(all(not(target_arch = "wasm32"), windows))]
fn validate_windows_os_component(part: &std::ffi::OsStr) -> Result<(), S3nomiError> {
    let Some(part_str) = part.to_str() else {
        return Err(S3nomiError::filesystem_security(
            "Invalid non-UTF-8 characters in Windows path component",
        ));
    };
    validate_windows_normal_component(part_str)
}

#[cfg(not(target_arch = "wasm32"))]
fn is_os_symlink_open_error(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ELOOP) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(681 | 1920 | 4390)) {
        // ERROR_STOPPED_ON_SYMLINK (681), ERROR_CANT_ACCESS_FILE (1920), ERROR_NOT_A_REPARSE_POINT (4390)
        return true;
    }
    let _ = err;
    false
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
fn is_world_writable_non_sticky(mode: u32) -> bool {
    (mode & 0o002) != 0 && (mode & 0o1000) == 0
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
fn is_trusted_system_uid(uid: u32, trusted_root_uid: Option<u32>) -> bool {
    if uid == 0 {
        return true;
    }
    #[cfg(target_os = "android")]
    if uid == 1000 {
        return true;
    }
    trusted_root_uid.is_some_and(|root_uid| uid == root_uid)
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
fn is_safe_system_dir_metadata(meta: &std::fs::Metadata, trusted_root_uid: Option<u32>) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.file_type().is_dir()
        && !meta.file_type().is_symlink()
        && is_trusted_system_uid(meta.uid(), trusted_root_uid)
        && !is_world_writable_non_sticky(meta.mode())
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
fn is_safe_system_symlink_metadata(
    meta: &std::fs::Metadata,
    trusted_root_uid: Option<u32>,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.file_type().is_symlink() && is_trusted_system_uid(meta.uid(), trusted_root_uid)
}

#[cfg(all(not(target_arch = "wasm32"), unix))]
fn resolve_unix_system_symlink_target_rel(
    prefix_comps: &[std::ffi::OsString],
    target: &std::path::Path,
    fs_root: &std::path::Path,
) -> Option<Vec<std::ffi::OsString>> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    if target.as_os_str().as_bytes().contains(&0) {
        return None;
    }

    let mut resolved: Vec<OsString> = Vec::new();
    let tail: std::path::PathBuf;
    let comps: std::path::Components<'_> = if target.is_relative() {
        // Resolve relative symlink against its parent directory inside `fs_root`.
        if let Some((_, parent_comps)) = prefix_comps.split_last() {
            resolved.extend_from_slice(parent_comps);
        }
        target.components()
    } else if fs_root == std::path::Path::new("/") {
        tail = target.strip_prefix("/").ok()?.to_path_buf();
        tail.components()
    } else if let Ok(stripped) = target.strip_prefix(fs_root) {
        tail = stripped.to_path_buf();
        tail.components()
    } else if let Ok(stripped) = target.strip_prefix("/") {
        // Rebase OS-style absolute symlinks (e.g. `/var/home` or `/storage/emulated/0`)
        // into the injected `fs_root` test seam without escaping `fs_root`.
        tail = stripped.to_path_buf();
        tail.components()
    } else {
        return None;
    };

    for comp in comps {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // Reject `..` escaping above `fs_root`.
                resolved.pop()?;
            }
            Component::Normal(seg) => resolved.push(seg.to_os_string()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }

    if resolved.is_empty() || resolved == prefix_comps {
        return None;
    }
    Some(resolved)
}

/// Normalizes Apple Signed System Volume (SSV) root symlinks (`/var -> private/var`,
/// `/tmp -> private/tmp`, `/etc -> private/etc`) under `fs_root` after verifying that the
/// top-level symlink genuinely targets `private/<seg>` and both `private` and `private/<seg>`
/// are real non-symlink directories owned by a trusted system UID with safe permissions (`29.65`, `30.8`, `31.10`).
#[cfg(not(target_arch = "wasm32"))]
pub fn normalize_darwin_system_root_path(
    path: &std::path::Path,
    fs_root: &std::path::Path,
) -> std::path::PathBuf {
    use std::path::{Component, Path, PathBuf};

    let Ok(rel) = path.strip_prefix(fs_root) else {
        return path.to_path_buf();
    };
    let mut comps = rel.components();
    let Some(Component::Normal(first_os)) = comps.next() else {
        return path.to_path_buf();
    };
    let Some(first_str) = first_os.to_str() else {
        return path.to_path_buf();
    };
    if !matches!(first_str, "var" | "tmp" | "etc") {
        return path.to_path_buf();
    }

    let root_link = fs_root.join(first_str);
    let private_parent = fs_root.join("private");
    let private_target = private_parent.join(first_str);

    let Ok(link_meta) = root_link.symlink_metadata() else {
        return path.to_path_buf();
    };
    let Ok(private_meta) = private_parent.symlink_metadata() else {
        return path.to_path_buf();
    };
    let Ok(target_meta) = private_target.symlink_metadata() else {
        return path.to_path_buf();
    };

    #[cfg(unix)]
    let (link_safe, private_safe, target_safe) = {
        use std::os::unix::fs::MetadataExt;
        let Ok(fs_root_meta) = fs_root.symlink_metadata() else {
            return path.to_path_buf();
        };
        if !fs_root_meta.file_type().is_dir() || fs_root_meta.file_type().is_symlink() {
            return path.to_path_buf();
        }
        let trusted_root_uid = if fs_root == Path::new("/") {
            None
        } else {
            Some(fs_root_meta.uid())
        };
        (
            is_safe_system_symlink_metadata(&link_meta, trusted_root_uid),
            is_safe_system_dir_metadata(&private_meta, trusted_root_uid),
            is_safe_system_dir_metadata(&target_meta, trusted_root_uid),
        )
    };
    #[cfg(not(unix))]
    let (link_safe, private_safe, target_safe) = (
        link_meta.file_type().is_symlink(),
        private_meta.file_type().is_dir() && !private_meta.file_type().is_symlink(),
        target_meta.file_type().is_dir() && !target_meta.file_type().is_symlink(),
    );

    let is_expected_ssv_link = link_safe
        && std::fs::read_link(&root_link)
            .map(|target| {
                target == Path::new("private").join(first_str) || target == private_target
            })
            .unwrap_or(false)
        && private_safe
        && target_safe;

    if !is_expected_ssv_link {
        return path.to_path_buf();
    }

    let mut rewritten = PathBuf::from(&private_target);
    for rem in comps {
        rewritten.push(rem.as_os_str());
    }
    rewritten
}

/// Normalizes Unix/Linux/Android system and mount-point ancestor symlinks (such as ostree
/// `/home -> var/home`, `/var/roothome`, `/tmp`, `/var`, `/etc`, `/opt`, `/mnt`, `/media`,
/// `/run/media`, and Android `/sdcard -> /storage/self/primary -> /storage/emulated/0`) under
/// `fs_root` after verifying that both the symlink prefix and every directory in the resolved
/// target chain pass strict ownership (`uid == 0`, or `0 | 1000` on Android, or `fs_root` owner
/// in injected test roots) and non-sticky world-writable (`(mode & 0o002) != 0 && (mode & 0o1000) == 0`)
/// checks (`31.10`).
#[cfg(not(target_arch = "wasm32"))]
pub fn normalize_unix_system_root_path(
    path: &std::path::Path,
    fs_root: &std::path::Path,
) -> std::path::PathBuf {
    #[cfg(not(unix))]
    {
        let _ = fs_root;
        return path.to_path_buf();
    }
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::fs::MetadataExt;
        use std::path::{Component, Path, PathBuf};

        const MAX_SYSTEM_SYMLINK_HOPS: usize = 4;
        const ALLOWED_SYSTEM_PREFIXES: &[&[&str]] = &[
            &["home"],
            &["root"],
            &["var"],
            &["tmp"],
            &["etc"],
            &["opt"],
            &["mnt"],
            &["media"],
            &["sdcard"],
            &["var", "roothome"],
            &["var", "home"],
            &["var", "tmp"],
            &["run", "media"],
            &["mnt", "sdcard"],
            &["storage", "self", "primary"],
        ];

        let Ok(rel) = path.strip_prefix(fs_root) else {
            return path.to_path_buf();
        };

        let mut cur_rel: Vec<OsString> = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => cur_rel.push(seg.to_os_string()),
                Component::CurDir => {}
                Component::ParentDir | Component::Prefix(_) | Component::RootDir => {
                    return path.to_path_buf();
                }
            }
        }
        if cur_rel.is_empty() {
            return path.to_path_buf();
        }

        let Ok(fs_root_meta) = std::fs::symlink_metadata(fs_root) else {
            return path.to_path_buf();
        };
        if !fs_root_meta.file_type().is_dir() || fs_root_meta.file_type().is_symlink() {
            return path.to_path_buf();
        }
        let trusted_root_uid = if fs_root == Path::new("/") {
            None
        } else {
            Some(fs_root_meta.uid())
        };

        let is_allowed_prefix = |comps: &[OsString]| -> bool {
            ALLOWED_SYSTEM_PREFIXES.iter().any(|prefix| {
                prefix.len() == comps.len() && prefix.iter().zip(comps).all(|(p, c)| c == *p)
            })
        };
        let has_prefix_candidate = |comps: &[OsString]| -> bool {
            ALLOWED_SYSTEM_PREFIXES.iter().any(|prefix| {
                prefix.len() >= comps.len()
                    && prefix[..comps.len()]
                        .iter()
                        .zip(comps)
                        .all(|(p, c)| c == *p)
            })
        };

        let mut rewrote_any = false;
        let mut hops = 0usize;
        let mut verified_target_depth = 0usize;

        while hops < MAX_SYSTEM_SYMLINK_HOPS {
            let max_prefix_len = cur_rel.len().min(3);
            let mut matched_symlink_len: Option<usize> = None;

            let mut probe = fs_root.to_path_buf();
            for prefix_len in 1..=max_prefix_len {
                if !has_prefix_candidate(&cur_rel[..prefix_len]) {
                    break;
                }
                probe.push(&cur_rel[prefix_len - 1]);
                let Ok(meta) = std::fs::symlink_metadata(&probe) else {
                    break;
                };
                if meta.file_type().is_symlink() {
                    if is_allowed_prefix(&cur_rel[..prefix_len])
                        && is_safe_system_symlink_metadata(&meta, trusted_root_uid)
                    {
                        matched_symlink_len = Some(prefix_len);
                    } else {
                        return path.to_path_buf();
                    }
                    break;
                }
                if !meta.file_type().is_dir() {
                    break;
                }
                if !is_safe_system_dir_metadata(&meta, trusted_root_uid) {
                    return path.to_path_buf();
                }
            }

            let Some(sym_len) = matched_symlink_len else {
                break;
            };

            let sym_path: PathBuf = std::iter::once(fs_root.as_os_str())
                .chain(cur_rel[..sym_len].iter().map(|s| s.as_os_str()))
                .collect();
            let Ok(target) = std::fs::read_link(&sym_path) else {
                return path.to_path_buf();
            };
            let Some(target_rel) =
                resolve_unix_system_symlink_target_rel(&cur_rel[..sym_len], &target, fs_root)
            else {
                return path.to_path_buf();
            };

            let mut next_rel = Vec::with_capacity(target_rel.len() + (cur_rel.len() - sym_len));
            next_rel.extend(target_rel.iter().cloned());
            next_rel.extend_from_slice(&cur_rel[sym_len..]);

            verified_target_depth =
                verified_target_depth.saturating_sub(sym_len) + target_rel.len();
            cur_rel = next_rel;
            rewrote_any = true;
            hops += 1;
        }

        if !rewrote_any || hops >= MAX_SYSTEM_SYMLINK_HOPS {
            return path.to_path_buf();
        }

        let mut check_dir = fs_root.to_path_buf();
        for comp in &cur_rel[..verified_target_depth.min(cur_rel.len())] {
            check_dir.push(comp);
            let Ok(meta) = std::fs::symlink_metadata(&check_dir) else {
                return path.to_path_buf();
            };
            if !is_safe_system_dir_metadata(&meta, trusted_root_uid) {
                return path.to_path_buf();
            }
        }

        let mut rewritten = fs_root.to_path_buf();
        for comp in cur_rel {
            rewritten.push(comp);
        }
        rewritten
    }
}

/// Normalizes OS-managed root symlinks on the active target platform (`/var`, `/tmp`, `/etc`
/// on macOS/iOS; root-owned system and mount-point symlinks on Linux/Android/Unix; no-op on Windows).
#[cfg(not(target_arch = "wasm32"))]
pub fn normalize_platform_system_root_path(path: &std::path::Path) -> std::path::PathBuf {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        normalize_darwin_system_root_path(path, std::path::Path::new("/"))
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
    {
        normalize_unix_system_root_path(path, std::path::Path::new("/"))
    }
    #[cfg(not(unix))]
    {
        path.to_path_buf()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
enum SystemRootMode<'a> {
    Platform,
    Darwin(&'a std::path::Path),
    UnixSystem(&'a std::path::Path),
}

#[cfg(not(target_arch = "wasm32"))]
fn normalize_with_mode(path: &std::path::Path, mode: SystemRootMode<'_>) -> std::path::PathBuf {
    match mode {
        SystemRootMode::Platform => normalize_platform_system_root_path(path),
        SystemRootMode::Darwin(fs_root) => normalize_darwin_system_root_path(path, fs_root),
        SystemRootMode::UnixSystem(fs_root) => {
            let inner = normalize_unix_system_root_path(path, fs_root);
            if fs_root == std::path::Path::new("/") {
                inner
            } else {
                normalize_platform_system_root_path(&inner)
            }
        }
    }
}

/// Validates and normalizes a Downloads directory override path, rejecting empty inputs,
/// null bytes, `..` traversal, Windows ADS/DOS-device segments, symlinks, and non-directories.
pub fn validate_downloads_dir_path(raw: &str) -> Result<String, S3nomiError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        validate_downloads_dir_path_with_darwin_root(raw, None)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Downloads directory override cannot be empty",
            ));
        }
        if trimmed.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Downloads directory override cannot contain null bytes",
            ));
        }
        if contains_unsafe_path_control_or_bidi(trimmed) {
            return Err(S3nomiError::filesystem_security(
                "Downloads directory override cannot contain control, bidirectional, or zero-width characters",
            ));
        }
        if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: downloads directory override cannot contain '..' segments",
            ));
        }
        Ok(trimmed.to_string())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn validate_downloads_dir_path_with_darwin_root(
    raw: &str,
    darwin_fs_root: Option<&std::path::Path>,
) -> Result<String, S3nomiError> {
    let mode = match darwin_fs_root {
        Some(fs_root) => SystemRootMode::Darwin(fs_root),
        None => SystemRootMode::Platform,
    };
    validate_downloads_dir_path_with_mode(raw, mode)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn validate_downloads_dir_path_with_system_root(
    raw: &str,
    system_fs_root: Option<&std::path::Path>,
) -> Result<String, S3nomiError> {
    let mode = match system_fs_root {
        Some(fs_root) => SystemRootMode::UnixSystem(fs_root),
        None => SystemRootMode::Platform,
    };
    validate_downloads_dir_path_with_mode(raw, mode)
}

#[cfg(not(target_arch = "wasm32"))]
fn validate_downloads_dir_path_with_mode(
    raw: &str,
    mode: SystemRootMode<'_>,
) -> Result<String, S3nomiError> {
    use std::path::{Component, Path, PathBuf};

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Downloads directory override cannot be empty",
        ));
    }
    if trimmed.contains('\0') {
        return Err(S3nomiError::filesystem_security(
            "Downloads directory override cannot contain null bytes",
        ));
    }
    if contains_unsafe_path_control_or_bidi(trimmed) {
        return Err(S3nomiError::filesystem_security(
            "Downloads directory override cannot contain control, bidirectional, or zero-width characters",
        ));
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: downloads directory override cannot contain '..' segments",
        ));
    }

    let raw_path = Path::new(trimmed);
    let normalized_p = normalize_with_mode(raw_path, mode);

    let mut cur = PathBuf::new();
    for comp in normalized_p.components() {
        match comp {
            Component::Prefix(pref) => cur.push(pref.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: downloads directory override cannot contain '..' segments",
                ));
            }
            Component::Normal(seg) => {
                #[cfg(windows)]
                validate_windows_os_component(seg)?;
                cur.push(seg);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing symlink in downloads directory override '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Downloads directory override '{}' is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing symlink in downloads directory override '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(_) => {}
                }
            }
        }
    }
    Ok(normalized_p.to_string_lossy().to_string())
}

/// Walks every component of `file_path` (after platform/system root normalization), rejecting
/// `..` segments, null bytes, trailing directory slashes, Windows ADS/DOS-device components,
/// symlinks at any ancestor or leaf, non-directory ancestors, directory leaves, and
/// existing files when `overwrite == false`.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_path_no_symlinks(
    file_path: &std::path::Path,
    overwrite: bool,
) -> Result<(), S3nomiError> {
    verify_path_no_symlinks_with_mode(file_path, overwrite, SystemRootMode::Platform)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn verify_path_no_symlinks_with_darwin_root(
    file_path: &std::path::Path,
    overwrite: bool,
    darwin_fs_root: Option<&std::path::Path>,
) -> Result<(), S3nomiError> {
    let mode = match darwin_fs_root {
        Some(fs_root) => SystemRootMode::Darwin(fs_root),
        None => SystemRootMode::Platform,
    };
    verify_path_no_symlinks_with_mode(file_path, overwrite, mode)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn verify_path_no_symlinks_with_system_root(
    file_path: &std::path::Path,
    overwrite: bool,
    system_fs_root: Option<&std::path::Path>,
) -> Result<(), S3nomiError> {
    let mode = match system_fs_root {
        Some(fs_root) => SystemRootMode::UnixSystem(fs_root),
        None => SystemRootMode::Platform,
    };
    verify_path_no_symlinks_with_mode(file_path, overwrite, mode)
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_path_no_symlinks_with_mode(
    file_path: &std::path::Path,
    overwrite: bool,
    mode: SystemRootMode<'_>,
) -> Result<(), S3nomiError> {
    use std::path::{Component, PathBuf};

    if let Some(raw_s) = file_path.to_str() {
        if raw_s.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: target path cannot contain null bytes",
            ));
        }
        if contains_unsafe_path_control_or_bidi(raw_s) {
            return Err(S3nomiError::filesystem_security(
                "Path security error: target path cannot contain control, bidirectional, or zero-width characters",
            ));
        }
        if raw_s.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: target path cannot contain '..' segments",
            ));
        }
        if !raw_s.is_empty() && raw_s.ends_with(['/', '\\']) {
            return Err(S3nomiError::filesystem_security(
                "Target path cannot be a directory",
            ));
        }
    }

    let normalized = normalize_with_mode(file_path, mode);
    let scan_path = normalized.as_path();

    let _ = scan_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            S3nomiError::filesystem_security("Target path must specify a valid file name")
        })?;

    let mut cur = PathBuf::new();
    let mut components = scan_path.components().peekable();
    while let Some(comp) = components.next() {
        let is_last = components.peek().is_none();
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: target path cannot contain '..' segments",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                validate_windows_os_component(part)?;
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_metadata(&meta) {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if is_last {
                            if meta.file_type().is_dir() {
                                return Err(S3nomiError::filesystem_security(format!(
                                    "Target path '{}' is a directory",
                                    file_path.display()
                                )));
                            }
                            if !overwrite {
                                return Err(S3nomiError::already_exists(format!(
                                    "Refusing to overwrite existing file: {}",
                                    file_path.display()
                                )));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing to follow symlink at '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to inspect path component '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Ensures every parent directory of `file_path` exists as a verified non-symlink directory,
/// canonicalizes the parent directory, re-verifies no symlink components exist on either the
/// canonical or normalized path, and returns `<canonical_parent>/<file_name>`.
#[cfg(not(target_arch = "wasm32"))]
pub fn prepare_canonical_parent_and_leaf(
    file_path: &std::path::Path,
    overwrite: bool,
) -> Result<std::path::PathBuf, S3nomiError> {
    prepare_canonical_parent_and_leaf_with_mode(file_path, overwrite, SystemRootMode::Platform)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn prepare_canonical_parent_and_leaf_with_system_root(
    file_path: &std::path::Path,
    overwrite: bool,
    system_fs_root: Option<&std::path::Path>,
) -> Result<std::path::PathBuf, S3nomiError> {
    let mode = match system_fs_root {
        Some(fs_root) => SystemRootMode::UnixSystem(fs_root),
        None => SystemRootMode::Platform,
    };
    prepare_canonical_parent_and_leaf_with_mode(file_path, overwrite, mode)
}

#[cfg(not(target_arch = "wasm32"))]
fn prepare_canonical_parent_and_leaf_with_mode(
    file_path: &std::path::Path,
    overwrite: bool,
    mode: SystemRootMode<'_>,
) -> Result<std::path::PathBuf, S3nomiError> {
    use std::path::{Component, Path, PathBuf};

    if let Some(raw_s) = file_path.to_str() {
        if raw_s.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: target path cannot contain null bytes",
            ));
        }
        if contains_unsafe_path_control_or_bidi(raw_s) {
            return Err(S3nomiError::filesystem_security(
                "Path security error: target path cannot contain control, bidirectional, or zero-width characters",
            ));
        }
        if raw_s.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: target path cannot contain '..' segments",
            ));
        }
        if !raw_s.is_empty() && raw_s.ends_with(['/', '\\']) {
            return Err(S3nomiError::filesystem_security(
                "Target path cannot be a directory",
            ));
        }
    }

    let normalized = normalize_with_mode(file_path, mode);
    let scan_path = normalized.as_path();

    let file_name = scan_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| {
            S3nomiError::filesystem_security("Target path must specify a valid file name")
        })?;
    #[cfg(windows)]
    validate_windows_os_component(file_name)?;

    let parent = scan_path.parent().unwrap_or_else(|| Path::new(""));
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: target path cannot contain '..' segments",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                validate_windows_os_component(part)?;
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_metadata(&meta) {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Err(create_err) = std::fs::create_dir(&cur) {
                            if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(S3nomiError::internal(format!(
                                    "Failed to create parent directory: {create_err}"
                                )));
                            }
                        }
                        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                            S3nomiError::internal(format!(
                                "Failed to verify parent directory '{}': {e}",
                                cur.display()
                            ))
                        })?;
                        if is_symlink_or_reparse_metadata(&meta) {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing to follow symlink at '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to create parent directory: {e}"
                        )));
                    }
                }
            }
        }
    }

    let effective_parent = if cur.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cur.as_path()
    };

    let canonical_parent = canonicalize_long_path_safe(effective_parent).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed to canonicalize parent directory '{}': {e}",
            effective_parent.display()
        ))
    })?;

    let resolved_target = canonical_parent.join(file_name);
    verify_path_no_symlinks_with_mode(&resolved_target, overwrite, mode)?;
    verify_path_no_symlinks_with_mode(scan_path, overwrite, mode)?;

    Ok(resolved_target)
}

/// Validates and prepares a local download target path (`download_object_to_path` /
/// `write_downloaded_payload_to_path`), returning the canonicalized target `PathBuf`.
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_and_prepare_download_target(
    target_path: &str,
    overwrite: bool,
) -> Result<std::path::PathBuf, S3nomiError> {
    validate_and_prepare_download_target_with_mode(target_path, overwrite, SystemRootMode::Platform)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn validate_and_prepare_download_target_with_system_root(
    target_path: &str,
    overwrite: bool,
    system_fs_root: Option<&std::path::Path>,
) -> Result<std::path::PathBuf, S3nomiError> {
    let mode = match system_fs_root {
        Some(fs_root) => SystemRootMode::UnixSystem(fs_root),
        None => SystemRootMode::Platform,
    };
    validate_and_prepare_download_target_with_mode(target_path, overwrite, mode)
}

#[cfg(not(target_arch = "wasm32"))]
fn validate_and_prepare_download_target_with_mode(
    target_path: &str,
    overwrite: bool,
    mode: SystemRootMode<'_>,
) -> Result<std::path::PathBuf, S3nomiError> {
    if target_path.trim().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Target path cannot be empty",
        ));
    }
    if target_path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: target path cannot contain '..' segments",
        ));
    }
    if target_path.contains('\0') {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: target path cannot contain null bytes",
        ));
    }
    if contains_unsafe_path_control_or_bidi(target_path) {
        return Err(S3nomiError::filesystem_security(
            "Path security error: target path cannot contain control, bidirectional, or zero-width characters",
        ));
    }
    if target_path.ends_with(['/', '\\']) {
        return Err(S3nomiError::filesystem_security(
            "Target path cannot be a directory",
        ));
    }

    let file_path = std::path::Path::new(target_path);
    verify_path_no_symlinks_with_mode(file_path, overwrite, mode)?;
    let resolved_target = prepare_canonical_parent_and_leaf_with_mode(file_path, overwrite, mode)?;

    if !overwrite {
        match std::fs::symlink_metadata(&resolved_target) {
            Ok(meta) if is_symlink_or_reparse_metadata(&meta) => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}'",
                    file_path.display()
                )));
            }
            Ok(_) => {
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    file_path.display()
                )));
            }
            Err(_) => {}
        }
    } else if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
        if is_symlink_or_reparse_metadata(&existing_meta) {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{}'",
                file_path.display()
            )));
        }
        if existing_meta.file_type().is_dir() {
            return Err(S3nomiError::filesystem_security(format!(
                "Target path '{}' is a directory",
                file_path.display()
            )));
        }
    }

    Ok(resolved_target)
}

/// Low-level `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` read opener with post-open
/// `fd.metadata()` regular-file, Unix `(dev, ino)` TOCTOU, and optional UID ownership checks.
#[cfg(not(target_arch = "wasm32"))]
fn open_nofollow_read_fd(
    path: &std::path::Path,
    pre_meta: &std::fs::Metadata,
    display_label: &str,
    require_current_uid: bool,
) -> Result<(std::fs::File, std::fs::Metadata), S3nomiError> {
    if is_symlink_or_reparse_metadata(pre_meta) {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: refusing to follow symlink at '{display_label}'"
        )));
    }
    #[cfg(not(any(unix, windows)))]
    let _ = require_current_uid;

    #[cfg(windows)]
    let pre_ident = {
        use std::os::windows::io::AsRawHandle;
        let handle = match win32_security::open_handle_reparse_safe(
            path,
            win32_security::FILE_READ_ATTRIBUTES,
            win32_security::FILE_SHARE_ALL,
        ) {
            Ok(h) => h,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(S3nomiError::not_found(format!(
                    "File does not exist: {display_label}"
                )));
            }
            Err(ref e) if is_os_symlink_open_error(e) => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{display_label}': {e}"
                )));
            }
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Failed to inspect file {display_label}: {e}"
                )));
            }
        };
        win32_security::query_handle_identity_and_verify_no_reparse(
            handle.as_raw_handle(),
            display_label,
        )?
    };

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(ref e) if is_os_symlink_open_error(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{display_label}': {e}"
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(S3nomiError::not_found(format!(
                "File does not exist: {display_label}"
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed to read file {display_label}: {e}"
            )));
        }
    };

    let fd_meta = file.metadata().map_err(|e| {
        S3nomiError::internal(format!("Failed to read metadata for {display_label}: {e}"))
    })?;
    if is_symlink_or_reparse_metadata(&fd_meta) {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: refusing to follow symlink at '{display_label}'"
        )));
    }
    if !fd_meta.is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Path is not a regular file: {display_label}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.dev() != pre_meta.dev() || fd_meta.ino() != pre_meta.ino() {
            return Err(S3nomiError::filesystem_security(format!(
                "File changed concurrently during open (TOCTOU detected): {display_label}"
            )));
        }
        if require_current_uid {
            let current_uid = unsafe { libc::geteuid() };
            if fd_meta.uid() != current_uid {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: {display_label} is owned by UID {}, expected {}",
                    fd_meta.uid(),
                    current_uid
                )));
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let fd_ident = win32_security::query_handle_identity_and_verify_no_reparse(
            file.as_raw_handle(),
            display_label,
        )?;
        if fd_ident.is_directory() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path is not a regular file: {display_label}"
            )));
        }
        if !fd_ident.matches_identity(&pre_ident) {
            return Err(S3nomiError::filesystem_security(format!(
                "File changed concurrently during open (TOCTOU detected): {display_label}"
            )));
        }
        if require_current_uid {
            win32_security::verify_win32_owner_only_dacl_on_handle(
                file.as_raw_handle(),
                display_label,
            )?;
        }
    }

    Ok((file, fd_meta))
}

/// Opens a regular local file for reading with platform/system root normalization, component-by-component
/// symlink and Windows ADS/DOS-device rejection, `O_NOFOLLOW`, and Unix `(dev, ino)` TOCTOU verification.
#[cfg(not(target_arch = "wasm32"))]
pub fn open_verified_regular_file_read(
    file_path: &str,
    max_bytes: u64,
) -> Result<(std::fs::File, u64), S3nomiError> {
    open_verified_regular_file_read_with_mode(file_path, max_bytes, SystemRootMode::Platform)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn open_verified_regular_file_read_with_darwin_root(
    file_path: &str,
    max_bytes: u64,
    darwin_fs_root: Option<&std::path::Path>,
) -> Result<(std::fs::File, u64), S3nomiError> {
    let mode = match darwin_fs_root {
        Some(fs_root) => SystemRootMode::Darwin(fs_root),
        None => SystemRootMode::Platform,
    };
    open_verified_regular_file_read_with_mode(file_path, max_bytes, mode)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn open_verified_regular_file_read_with_system_root(
    file_path: &str,
    max_bytes: u64,
    system_fs_root: Option<&std::path::Path>,
) -> Result<(std::fs::File, u64), S3nomiError> {
    let mode = match system_fs_root {
        Some(fs_root) => SystemRootMode::UnixSystem(fs_root),
        None => SystemRootMode::Platform,
    };
    open_verified_regular_file_read_with_mode(file_path, max_bytes, mode)
}

#[cfg(not(target_arch = "wasm32"))]
fn open_verified_regular_file_read_with_mode(
    file_path: &str,
    max_bytes: u64,
    mode: SystemRootMode<'_>,
) -> Result<(std::fs::File, u64), S3nomiError> {
    use std::path::{Component, Path, PathBuf};

    if file_path.trim().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "File path cannot be empty",
        ));
    }
    let raw_label = file_path;
    if raw_label.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: file path cannot contain '..' segments",
        ));
    }
    if raw_label.contains('\0') {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: file path cannot contain null bytes",
        ));
    }

    let raw_path = Path::new(raw_label);
    let normalized = normalize_with_mode(raw_path, mode);
    let path = normalized.as_path();

    let mut cur = PathBuf::new();
    let mut comps = path.components().peekable();
    while let Some(comp) = comps.next() {
        let is_last = comps.peek().is_none();
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: file path cannot contain '..' segments",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                validate_windows_os_component(part)?;
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_metadata(&meta) {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            )));
                        }
                        if !is_last && !meta.file_type().is_dir() {
                            return Err(S3nomiError::not_found(format!(
                                "File does not exist: {raw_label} (parent '{}' is not a directory)",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(S3nomiError::not_found(format!(
                            "File does not exist: {raw_label}"
                        )));
                    }
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing to follow symlink at '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to read metadata for {raw_label}: {e}"
                        )));
                    }
                }
            }
        }
    }

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(S3nomiError::not_found(format!(
                "File does not exist: {raw_label}"
            )));
        }
        Err(ref e) if is_os_symlink_open_error(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{raw_label}': {e}"
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed to read metadata for {raw_label}: {e}"
            )));
        }
    };
    if is_symlink_or_reparse_metadata(&metadata) {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: refusing to follow symlink at '{raw_label}'"
        )));
    }
    if !metadata.is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Path is not a regular file: {raw_label}"
        )));
    }
    if metadata.len() > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "File size ({} MB) exceeds maximum permitted allocation of {} MB",
            metadata.len() / (1024 * 1024),
            max_bytes / (1024 * 1024)
        )));
    }

    let (file, fd_meta) = open_nofollow_read_fd(path, &metadata, raw_label, false)?;
    if fd_meta.len() > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "File size ({} MB) exceeds maximum permitted allocation of {} MB",
            fd_meta.len() / (1024 * 1024),
            max_bytes / (1024 * 1024)
        )));
    }
    Ok((file, fd_meta.len()))
}

/// Creates a brand-new regular file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW` / `0600` on Unix,
/// `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT | share_mode(0) | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`
/// + Protected Owner-Only NTFS DACL on Windows) and verifies post-open handle metadata/reparse state.
#[cfg(not(target_arch = "wasm32"))]
pub fn open_verified_file_write_nofollow(
    path: &std::path::Path,
    display_target: &std::path::Path,
) -> Result<std::fs::File, S3nomiError> {
    open_verified_file_write_nofollow_with_acl_policy(path, display_target, true)
}

#[cfg(not(target_arch = "wasm32"))]
fn open_verified_file_write_nofollow_with_acl_policy(
    path: &std::path::Path,
    display_target: &std::path::Path,
    allow_non_persistent_acl: bool,
) -> Result<std::fs::File, S3nomiError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.access_mode(win32_security::PRIVATE_FILE_CREATE_ACCESS)
            .share_mode(0)
            .attributes(win32_security::FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(existing) = std::fs::symlink_metadata(path) {
                if is_symlink_or_reparse_metadata(&existing) {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: refusing to follow symlink at '{}'",
                        display_target.display()
                    )));
                }
                if !existing.file_type().is_file() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Target path '{}' is not a regular file",
                        display_target.display()
                    )));
                }
            }
            return Err(S3nomiError::already_exists(format!(
                "Refusing to overwrite existing file: {}",
                display_target.display()
            )));
        }
        Err(ref e) if is_os_symlink_open_error(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{}': {e}",
                display_target.display()
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed to write to {}: {e}",
                display_target.display()
            )));
        }
    };

    let fd_meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(S3nomiError::internal(format!(
                "Failed to inspect created file for {}: {e}",
                display_target.display()
            )));
        }
    };
    if is_symlink_or_reparse_metadata(&fd_meta) || !fd_meta.file_type().is_file() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: opened file for '{}' is not a regular file",
            display_target.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        let _ = allow_non_persistent_acl;
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let label = display_target.display().to_string();
        if let Err(e) = win32_security::apply_win32_owner_only_dacl_on_handle(
            file.as_raw_handle(),
            false,
            allow_non_persistent_acl,
            &label,
        ) {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
    }
    Ok(file)
}

/// Securely creates/replaces a local s3nomi daemon state file (`credentials.env`, `server.pid`,
/// `server.log`) with `0600` (or Protected Owner-Only NTFS DACL) permissions, rejecting symlinks,
/// non-regular files, and foreign UIDs/owners.
#[cfg(not(target_arch = "wasm32"))]
pub fn open_secure_daemon_file_write(path: &std::path::Path) -> Result<std::fs::File, S3nomiError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_symlink_or_reparse_metadata(&meta) {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: refusing to write to symlink {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: server file path {} is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current_uid = unsafe { libc::geteuid() };
            if meta.uid() != current_uid {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: server file {} is owned by UID {}, expected {}",
                    path.display(),
                    meta.uid(),
                    current_uid
                )));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let label = path.display().to_string();
            let handle = win32_security::open_handle_reparse_safe(
                path,
                win32_security::READ_CONTROL | win32_security::FILE_READ_ATTRIBUTES,
                win32_security::FILE_SHARE_ALL,
            )
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Security error: failed inspecting server file {label}: {e}"
                ))
            })?;
            win32_security::verify_win32_owner_only_dacl_on_handle(handle.as_raw_handle(), &label)?;
        }
        let _ = std::fs::remove_file(path);
    }

    // Local daemon state files (credentials.env, server.pid, server.log) must never be written
    // onto non-ACL FAT32/exFAT volumes: fail closed and unlink before any bytes are written.
    open_verified_file_write_nofollow_with_acl_policy(path, path, false).map_err(|e| {
        if e.code == S3nomiErrorCode::FilesystemSecurity {
            e
        } else {
            S3nomiError::local_daemon(format!(
                "Failed to create secure file {}: {}",
                path.display(),
                e.message
            ))
        }
    })
}

/// Securely reads up to `max_bytes` of a local s3nomi daemon state file (`credentials.env`,
/// `server.pid`) using `O_NOFOLLOW` + `(dev, ino)` / 128-bit `FileIdInfo` + owner + `0o022`/NTFS
/// DACL + bounded pre-allocation size verification.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_secure_daemon_file_to_string(
    path: &std::path::Path,
    max_bytes: u64,
) -> Result<String, S3nomiError> {
    use std::io::Read;
    use zeroize::Zeroize;

    let display_str = path.display().to_string();
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        if is_os_symlink_open_error(&e) {
            S3nomiError::filesystem_security(format!(
                "Security error: refusing to read symlink {display_str}: {e}"
            ))
        } else {
            S3nomiError::local_daemon(format!("Failed to inspect {display_str}: {e}"))
        }
    })?;
    if is_symlink_or_reparse_metadata(&meta) {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: refusing to read symlink {display_str}"
        )));
    }
    if !meta.file_type().is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Security error: {display_str} is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = unsafe { libc::geteuid() };
        if meta.uid() != current_uid {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: {display_str} is owned by UID {}, expected {current_uid}",
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: {display_str} has unsafe group/world-writable mode {mode:04o}"
            )));
        }
    }
    if meta.len() > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Daemon file {display_str} size ({} bytes) exceeds maximum permitted {max_bytes} bytes",
            meta.len()
        )));
    }

    let (file, fd_meta) = open_nofollow_read_fd(path, &meta, &display_str, true).map_err(|e| {
        if e.code == S3nomiErrorCode::FilesystemSecurity {
            e
        } else {
            S3nomiError::local_daemon(format!("Failed to open {display_str}: {}", e.message))
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let fd_mode = fd_meta.mode() & 0o777;
        if (fd_mode & 0o022) != 0 {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: {display_str} has unsafe group/world-writable mode {fd_mode:04o}"
            )));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        win32_security::verify_win32_owner_only_dacl_on_handle(file.as_raw_handle(), &display_str)?;
    }
    if fd_meta.len() > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Daemon file {display_str} size ({} bytes) exceeds maximum permitted {max_bytes} bytes",
            fd_meta.len()
        )));
    }
    let mut out = String::new();
    let read_res = file
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut out);
    if let Err(e) = read_res {
        out.zeroize();
        return Err(S3nomiError::local_daemon(format!(
            "Failed to read {display_str}: {e}"
        )));
    }
    if (out.len() as u64) > max_bytes {
        out.zeroize();
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Daemon file {display_str} exceeded maximum permitted {max_bytes} bytes while reading"
        )));
    }
    Ok(out)
}

/// Returns `true` if `std::fs::hard_link` failed because the underlying mount or OS does not
/// support hard links (e.g. Android FUSE/`sdcardfs`, FAT32/exFAT, SMB, cross-mount).
#[cfg(not(target_arch = "wasm32"))]
pub fn is_hard_link_unsupported_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        if matches!(
            code,
            libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EXDEV | libc::EMLINK
        ) {
            return true;
        }
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        // ERROR_INVALID_FUNCTION (1), ERROR_ACCESS_DENIED (5), ERROR_NOT_SAME_DEVICE (17),
        // ERROR_NOT_SUPPORTED (50), ERROR_TOO_MANY_LINKS (1142)
        if matches!(code, 1 | 5 | 17 | 50 | 1142) {
            return true;
        }
    }
    false
}

/// Portable, symlink-safe, race-free non-overwriting fallback using `O_CREAT | O_EXCL | O_NOFOLLOW`
/// (`open_verified_file_write_nofollow`) + zeroized buffered copy + `sync_all()`, used when neither
/// `hard_link` nor kernel `RENAME_NOREPLACE`/`RENAME_EXCL` is supported by the mount.
#[cfg(not(target_arch = "wasm32"))]
pub fn commit_part_file_exclusive_copy(
    temp_path: &std::path::Path,
    resolved_target: &std::path::Path,
    original_file_path: &std::path::Path,
    remove_part_on_already_exists: bool,
) -> Result<(), S3nomiError> {
    use std::io::{Read, Write};
    use zeroize::Zeroize;

    let mut dest_file = match open_verified_file_write_nofollow(resolved_target, original_file_path)
    {
        Ok(f) => f,
        Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
            if remove_part_on_already_exists {
                let _ = std::fs::remove_file(temp_path);
            }
            return Err(e);
        }
        Err(e) => {
            let _ = std::fs::remove_file(temp_path);
            return Err(e);
        }
    };

    let copy_res: Result<(), S3nomiError> = (|| {
        let pre_meta = std::fs::symlink_metadata(temp_path).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed to inspect staged download for {}: {e}",
                original_file_path.display()
            ))
        })?;
        let (mut src_file, _) = open_nofollow_read_fd(
            temp_path,
            &pre_meta,
            &original_file_path.display().to_string(),
            false,
        )?;
        let mut buf = vec![0u8; 64 * 1024];
        let copy_inner: Result<(), S3nomiError> = (|| {
            loop {
                let n = src_file.read(&mut buf).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Failed to read staged download for {}: {e}",
                        original_file_path.display()
                    ))
                })?;
                if n == 0 {
                    break;
                }
                dest_file.write_all(&buf[..n]).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Failed to write to {}: {e}",
                        original_file_path.display()
                    ))
                })?;
            }
            dest_file.sync_all().map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to sync {}: {e}",
                    original_file_path.display()
                ))
            })
        })();
        buf.zeroize();
        copy_inner
    })();

    drop(dest_file);
    if let Err(e) = copy_res {
        let _ = std::fs::remove_file(resolved_target);
        let _ = std::fs::remove_file(temp_path);
        return Err(e);
    }
    let _ = std::fs::remove_file(temp_path);
    Ok(())
}

/// Commits `temp_path` to `resolved_target` without overwriting when `std::fs::hard_link` is
/// unsupported (`SYS_renameat2(RENAME_NOREPLACE)` on Linux/Android, `renamex_np(RENAME_EXCL)`
/// on macOS/iOS, falling back to `commit_part_file_exclusive_copy`).
#[cfg(not(target_arch = "wasm32"))]
pub fn commit_part_file_without_hard_link(
    temp_path: &std::path::Path,
    resolved_target: &std::path::Path,
    original_file_path: &std::path::Path,
    remove_part_on_already_exists: bool,
) -> Result<(), S3nomiError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::ffi::OsStrExt;
        const RENAME_NOREPLACE_FLAG: libc::c_uint = 1;
        if let (Ok(temp_c), Ok(target_c)) = (
            std::ffi::CString::new(temp_path.as_os_str().as_bytes()),
            std::ffi::CString::new(resolved_target.as_os_str().as_bytes()),
        ) {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    libc::AT_FDCWD,
                    temp_c.as_ptr(),
                    libc::AT_FDCWD,
                    target_c.as_ptr(),
                    RENAME_NOREPLACE_FLAG,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists
                || err.raw_os_error() == Some(libc::EEXIST)
            {
                if let Ok(existing) = std::fs::symlink_metadata(resolved_target) {
                    if existing.file_type().is_symlink() || !existing.file_type().is_file() {
                        let _ = std::fs::remove_file(temp_path);
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing non-regular or symlink target '{}'",
                            original_file_path.display()
                        )));
                    }
                }
                if remove_part_on_already_exists {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    original_file_path.display()
                )));
            }
            if err.raw_os_error() == Some(libc::ELOOP) {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}': {err}",
                    original_file_path.display()
                )));
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(temp_c), Ok(target_c)) = (
            std::ffi::CString::new(temp_path.as_os_str().as_bytes()),
            std::ffi::CString::new(resolved_target.as_os_str().as_bytes()),
        ) {
            let rc =
                unsafe { libc::renamex_np(temp_c.as_ptr(), target_c.as_ptr(), libc::RENAME_EXCL) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists
                || err.raw_os_error() == Some(libc::EEXIST)
            {
                if let Ok(existing) = std::fs::symlink_metadata(resolved_target) {
                    if is_symlink_or_reparse_metadata(&existing) || !existing.file_type().is_file()
                    {
                        let _ = std::fs::remove_file(temp_path);
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing non-regular or symlink target '{}'",
                            original_file_path.display()
                        )));
                    }
                }
                if remove_part_on_already_exists {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    original_file_path.display()
                )));
            }
            if err.raw_os_error() == Some(libc::ELOOP) {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}': {err}",
                    original_file_path.display()
                )));
            }
        }
    }

    #[cfg(windows)]
    {
        match win32_security::move_file_win32_write_through(temp_path, resolved_target, false) {
            Ok(()) => return Ok(()),
            Err(ref err)
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    || matches!(err.raw_os_error(), Some(80 | 183)) =>
            {
                if let Ok(existing) = std::fs::symlink_metadata(resolved_target) {
                    if is_symlink_or_reparse_metadata(&existing) || !existing.file_type().is_file()
                    {
                        let _ = std::fs::remove_file(temp_path);
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing non-regular or symlink target '{}'",
                            original_file_path.display()
                        )));
                    }
                }
                if remove_part_on_already_exists {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    original_file_path.display()
                )));
            }
            Err(ref err) if is_os_symlink_open_error(err) => {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}': {err}",
                    original_file_path.display()
                )));
            }
            Err(_) => {}
        }
    }

    commit_part_file_exclusive_copy(
        temp_path,
        resolved_target,
        original_file_path,
        remove_part_on_already_exists,
    )
}

/// Commits a verified, `sync_all()`-flushed sibling `.part` file to `resolved_target`.
/// When `overwrite == false`, uses `hard_link` + `remove_file` (or non-overwriting kernel/O_EXCL
/// fallbacks) so an existing file at `resolved_target` is never overwritten.
#[cfg(not(target_arch = "wasm32"))]
pub fn commit_part_file_to_target(
    temp_path: &std::path::Path,
    resolved_target: &std::path::Path,
    original_file_path: &std::path::Path,
    overwrite: bool,
    remove_part_on_already_exists: bool,
) -> Result<(), S3nomiError> {
    commit_part_file_to_target_with_system_root(
        temp_path,
        resolved_target,
        original_file_path,
        overwrite,
        remove_part_on_already_exists,
        None,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub fn commit_part_file_to_target_with_system_root(
    temp_path: &std::path::Path,
    resolved_target: &std::path::Path,
    original_file_path: &std::path::Path,
    overwrite: bool,
    remove_part_on_already_exists: bool,
    system_fs_root: Option<&std::path::Path>,
) -> Result<(), S3nomiError> {
    match std::fs::symlink_metadata(temp_path) {
        Ok(temp_meta) => {
            if is_symlink_or_reparse_metadata(&temp_meta) || !temp_meta.file_type().is_file() {
                if !temp_meta.file_type().is_dir() {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: staged staging file '{}' was replaced with symlink or non-regular file",
                    original_file_path.display()
                )));
            }
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed to inspect staged file for {}: {e}",
                original_file_path.display()
            )));
        }
    }

    if let Err(e) =
        verify_path_no_symlinks_with_system_root(resolved_target, overwrite, system_fs_root)
            .and_then(|()| {
                verify_path_no_symlinks_with_system_root(
                    original_file_path,
                    overwrite,
                    system_fs_root,
                )
            })
    {
        if remove_part_on_already_exists || e.code != S3nomiErrorCode::AlreadyExists {
            let _ = std::fs::remove_file(temp_path);
        }
        return Err(e);
    }

    if !overwrite {
        match std::fs::symlink_metadata(resolved_target) {
            Ok(meta) if is_symlink_or_reparse_metadata(&meta) => {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}'",
                    original_file_path.display()
                )));
            }
            Ok(_) => {
                if remove_part_on_already_exists {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    original_file_path.display()
                )));
            }
            Err(_) => {}
        }

        match std::fs::hard_link(temp_path, resolved_target) {
            Ok(()) => {
                let _ = std::fs::remove_file(temp_path);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if remove_part_on_already_exists {
                    let _ = std::fs::remove_file(temp_path);
                }
                return Err(S3nomiError::already_exists(format!(
                    "Refusing to overwrite existing file: {}",
                    original_file_path.display()
                )));
            }
            Err(ref e) if is_os_symlink_open_error(e) => {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to follow symlink at '{}': {e}",
                    original_file_path.display()
                )));
            }
            Err(ref e) if is_hard_link_unsupported_error(e) => {
                return commit_part_file_without_hard_link(
                    temp_path,
                    resolved_target,
                    original_file_path,
                    remove_part_on_already_exists,
                );
            }
            Err(e) => {
                let _ = std::fs::remove_file(temp_path);
                return Err(S3nomiError::internal(format!(
                    "Failed to write to {}: {e}",
                    original_file_path.display()
                )));
            }
        }
    }

    if let Ok(target_meta) = std::fs::symlink_metadata(resolved_target) {
        if is_symlink_or_reparse_metadata(&target_meta) {
            let _ = std::fs::remove_file(temp_path);
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{}'",
                original_file_path.display()
            )));
        }
        if target_meta.file_type().is_dir() {
            let _ = std::fs::remove_file(temp_path);
            return Err(S3nomiError::filesystem_security(format!(
                "Target path '{}' is a directory",
                original_file_path.display()
            )));
        }
        #[cfg(unix)]
        if target_meta.file_type().is_file() {
            let _ = std::fs::set_permissions(temp_path, target_meta.permissions());
        }
    }

    #[cfg(windows)]
    let rename_res =
        win32_security::move_file_win32_write_through(temp_path, resolved_target, true);
    #[cfg(not(windows))]
    let rename_res = std::fs::rename(temp_path, resolved_target);

    if let Err(e) = rename_res {
        let _ = std::fs::remove_file(temp_path);
        return Err(S3nomiError::internal(format!(
            "Failed to write to {}: {e}",
            original_file_path.display()
        )));
    }
    Ok(())
}

/// RAII sibling `.s3nomi.part` staging file (`0600`, `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`)
/// that automatically unlinks uncommitted staging data on drop and commits atomically once flushed.
#[cfg(not(target_arch = "wasm32"))]
pub struct AtomicPartFile {
    temp_path: std::path::PathBuf,
    display_target: std::path::PathBuf,
    file: Option<std::fs::File>,
    committed: bool,
    #[cfg(unix)]
    temp_dev_ino: (u64, u64),
    #[cfg(unix)]
    parent_dev_ino: (u64, u64),
    #[cfg(windows)]
    temp_identity: win32_security::WinFileIdentity,
    #[cfg(windows)]
    parent_identity: win32_security::WinFileIdentity,
}

#[cfg(not(target_arch = "wasm32"))]
impl AtomicPartFile {
    /// Creates a new `0600` (or exclusive `share_mode(0)` + Protected Owner-Only NTFS DACL)
    /// sibling `.s3nomi.part` file inside `parent_dir`, anchoring the directory identity
    /// (`(st_dev, st_ino)` on Unix, 128-bit `FileIdInfo` on Windows) so a mid-flight symlink or
    /// junction swap of `parent_dir` after `prepare_canonical_parent_and_leaf` can never create
    /// `.s3nomi.part` inside an external directory.
    pub fn create_sibling(
        parent_dir: &std::path::Path,
        display_target: &std::path::Path,
    ) -> Result<Self, S3nomiError> {
        let base_label = display_target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("download");
        let pid = std::process::id();

        let pre_parent_meta = std::fs::symlink_metadata(parent_dir).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Path traversal error: failed to inspect staging parent directory '{}': {e}",
                parent_dir.display()
            ))
        })?;
        if is_symlink_or_reparse_metadata(&pre_parent_meta) || !pre_parent_meta.file_type().is_dir()
        {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing symlink or non-directory staging parent '{}'",
                parent_dir.display()
            )));
        }

        #[cfg(windows)]
        let parent_identity = win32_security::query_path_identity_and_verify_no_reparse(
            parent_dir,
            Some(true),
            &parent_dir.display().to_string(),
        )?;

        #[cfg(unix)]
        let (parent_dir_guard, parent_dev_ino) = {
            use std::ffi::CString;
            use std::os::fd::FromRawFd;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::MetadataExt;

            let expected_parent_dev_ino = (pre_parent_meta.dev(), pre_parent_meta.ino());
            let parent_c = CString::new(parent_dir.as_os_str().as_bytes()).map_err(|_| {
                S3nomiError::filesystem_security(
                    "Path traversal error: staging parent directory contains null byte",
                )
            })?;
            let dir_fd = loop {
                let rc = unsafe {
                    libc::open(
                        parent_c.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if rc >= 0 {
                    break rc;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing to open staging parent '{}': {err}",
                    parent_dir.display()
                )));
            };
            let dir_file = unsafe { std::fs::File::from_raw_fd(dir_fd) };
            let fd_parent_meta = dir_file.metadata().map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Path traversal error: failed to stat staging parent '{}': {e}",
                    parent_dir.display()
                ))
            })?;
            if !fd_parent_meta.file_type().is_dir()
                || (fd_parent_meta.dev(), fd_parent_meta.ino()) != expected_parent_dev_ino
            {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: staging parent directory changed concurrently (TOCTOU detected) for '{}'",
                    display_target.display()
                )));
            }
            (dir_file, expected_parent_dev_ino)
        };

        for attempt in 0u8..8 {
            let mut rand_bytes = [0u8; 8];
            if getrandom::getrandom(&mut rand_bytes).is_err() {
                let fallback_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0)
                    ^ ((attempt as u64) << 56);
                rand_bytes = fallback_ns.to_le_bytes();
            }
            let rand_suffix = u64::from_le_bytes(rand_bytes);
            let temp_name = format!(".{base_label}.{pid}.{rand_suffix:016x}.s3nomi.part");
            let temp_path = parent_dir.join(&temp_name);

            #[cfg(unix)]
            {
                use std::ffi::CString;
                use std::os::fd::{AsRawFd, FromRawFd};
                use std::os::unix::fs::{MetadataExt, PermissionsExt};

                let temp_name_c = CString::new(temp_name.as_bytes()).map_err(|_| {
                    S3nomiError::filesystem_security(
                        "Path traversal error: staging filename contains null byte",
                    )
                })?;
                let raw_fd = loop {
                    let rc = unsafe {
                        libc::openat(
                            parent_dir_guard.as_raw_fd(),
                            temp_name_c.as_ptr(),
                            libc::O_WRONLY
                                | libc::O_CREAT
                                | libc::O_EXCL
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                            0o600 as libc::c_uint,
                        )
                    };
                    if rc >= 0 {
                        break rc;
                    }
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.kind() == std::io::ErrorKind::AlreadyExists {
                        if attempt < 7 {
                            break -2;
                        }
                        return Err(S3nomiError::internal(format!(
                            "Failed to allocate unique temporary staging file for {}",
                            display_target.display()
                        )));
                    }
                    if is_os_symlink_open_error(&err) {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing to follow symlink at '{}': {err}",
                            display_target.display()
                        )));
                    }
                    return Err(S3nomiError::internal(format!(
                        "Failed to write to {}: {err}",
                        display_target.display()
                    )));
                };
                if raw_fd == -2 {
                    continue;
                }

                let temp_file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
                let fd_meta = match temp_file.metadata() {
                    Ok(m) => m,
                    Err(e) => {
                        drop(temp_file);
                        unsafe {
                            libc::unlinkat(parent_dir_guard.as_raw_fd(), temp_name_c.as_ptr(), 0);
                        }
                        return Err(S3nomiError::internal(format!(
                            "Failed to inspect staged file {}: {e}",
                            display_target.display()
                        )));
                    }
                };
                if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
                    drop(temp_file);
                    unsafe {
                        libc::unlinkat(parent_dir_guard.as_raw_fd(), temp_name_c.as_ptr(), 0);
                    }
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: opened staging file for '{}' is not a regular file",
                        display_target.display()
                    )));
                }
                let _ = temp_file.set_permissions(std::fs::Permissions::from_mode(0o600));
                let temp_dev_ino = (fd_meta.dev(), fd_meta.ino());

                // Post-create check: ensure `parent_dir` was not replaced concurrently after opening.
                let post_parent_ok = std::fs::symlink_metadata(parent_dir).is_ok_and(|pm| {
                    !pm.file_type().is_symlink()
                        && pm.file_type().is_dir()
                        && (pm.dev(), pm.ino()) == parent_dev_ino
                });
                if !post_parent_ok {
                    drop(temp_file);
                    unsafe {
                        libc::unlinkat(parent_dir_guard.as_raw_fd(), temp_name_c.as_ptr(), 0);
                    }
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: staging parent directory changed concurrently (TOCTOU detected) for '{}'",
                        display_target.display()
                    )));
                }

                return Ok(Self {
                    temp_path,
                    display_target: display_target.to_path_buf(),
                    file: Some(temp_file),
                    committed: false,
                    temp_dev_ino,
                    parent_dev_ino,
                });
            }

            #[cfg(windows)]
            match open_verified_file_write_nofollow(&temp_path, display_target) {
                Ok(temp_file) => {
                    use std::os::windows::io::AsRawHandle;
                    let temp_identity =
                        match win32_security::query_handle_identity_and_verify_no_reparse(
                            temp_file.as_raw_handle(),
                            &display_target.display().to_string(),
                        ) {
                            Ok(id) => id,
                            Err(e) => {
                                drop(temp_file);
                                let _ = std::fs::remove_file(&temp_path);
                                return Err(e);
                            }
                        };
                    let post_parent_ok = win32_security::query_path_identity_and_verify_no_reparse(
                        parent_dir,
                        Some(true),
                        &parent_dir.display().to_string(),
                    )
                    .is_ok_and(|cur_pid| cur_pid.matches_identity(&parent_identity));
                    if !post_parent_ok {
                        drop(temp_file);
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: staging parent directory changed concurrently (TOCTOU detected) for '{}'",
                            display_target.display()
                        )));
                    }
                    return Ok(Self {
                        temp_path,
                        display_target: display_target.to_path_buf(),
                        file: Some(temp_file),
                        committed: false,
                        temp_identity,
                        parent_identity,
                    });
                }
                Err(e) if e.code == S3nomiErrorCode::AlreadyExists && attempt < 7 => continue,
                Err(e) if e.code == S3nomiErrorCode::FilesystemSecurity => return Err(e),
                Err(e) => {
                    return Err(S3nomiError::internal(e.message));
                }
            }

            #[cfg(not(any(unix, windows)))]
            match open_verified_file_write_nofollow(&temp_path, display_target) {
                Ok(temp_file) => {
                    let post_parent_ok = std::fs::symlink_metadata(parent_dir)
                        .is_ok_and(|pm| !pm.file_type().is_symlink() && pm.file_type().is_dir());
                    if !post_parent_ok {
                        drop(temp_file);
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: staging parent directory changed concurrently for '{}'",
                            display_target.display()
                        )));
                    }
                    return Ok(Self {
                        temp_path,
                        display_target: display_target.to_path_buf(),
                        file: Some(temp_file),
                        committed: false,
                    });
                }
                Err(e) if e.code == S3nomiErrorCode::AlreadyExists && attempt < 7 => continue,
                Err(e) if e.code == S3nomiErrorCode::FilesystemSecurity => return Err(e),
                Err(e) => {
                    return Err(S3nomiError::internal(e.message));
                }
            }
        }

        Err(S3nomiError::internal(format!(
            "Failed to allocate unique temporary staging file for {}",
            display_target.display()
        )))
    }

    #[cfg(unix)]
    fn verify_staging_identity_before_commit(
        &self,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
    ) -> Result<(), S3nomiError> {
        use std::os::unix::fs::MetadataExt;

        let (expected_pdev, expected_pino) = self.parent_dev_ino;
        if let Some(target_parent) = resolved_target.parent() {
            match std::fs::symlink_metadata(target_parent) {
                Ok(pmeta) => {
                    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: parent directory changed to symlink or non-directory for '{}'",
                            original_file_path.display()
                        )));
                    }
                    if (pmeta.dev(), pmeta.ino()) != (expected_pdev, expected_pino) {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: parent directory changed concurrently (TOCTOU detected) for '{}'",
                            original_file_path.display()
                        )));
                    }
                }
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: failed to inspect parent directory for '{}': {e}",
                        original_file_path.display()
                    )));
                }
            }
        }

        match std::fs::symlink_metadata(&self.temp_path) {
            Ok(tmeta) => {
                if tmeta.file_type().is_symlink() || !tmeta.file_type().is_file() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: staged .part file for '{}' was replaced with symlink or non-regular file",
                        original_file_path.display()
                    )));
                }
                if (tmeta.dev(), tmeta.ino()) != self.temp_dev_ino {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Path traversal error: staged .part file changed concurrently (TOCTOU detected) for '{}'",
                        original_file_path.display()
                    )));
                }
            }
            Err(e) => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: staged .part file missing or replaced for '{}': {e}",
                    original_file_path.display()
                )));
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn verify_staging_identity_before_commit(
        &self,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
    ) -> Result<(), S3nomiError> {
        let orig_label = original_file_path.display().to_string();
        if let Some(target_parent) = resolved_target.parent() {
            let pmeta = std::fs::symlink_metadata(target_parent).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Path traversal error: failed to inspect parent directory for '{orig_label}': {e}"
                ))
            })?;
            if is_symlink_or_reparse_metadata(&pmeta) || !pmeta.file_type().is_dir() {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: parent directory changed to symlink/reparse or non-directory for '{orig_label}'"
                )));
            }
            let current_parent_ident = win32_security::query_path_identity_and_verify_no_reparse(
                target_parent,
                Some(true),
                &orig_label,
            )?;
            if !current_parent_ident.matches_identity(&self.parent_identity) {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: parent directory changed concurrently (TOCTOU detected) for '{orig_label}'"
                )));
            }
        }

        let tmeta = std::fs::symlink_metadata(&self.temp_path).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Path traversal error: staged .part file missing or replaced for '{orig_label}': {e}"
            ))
        })?;
        if is_symlink_or_reparse_metadata(&tmeta) || !tmeta.file_type().is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: staged .part file for '{orig_label}' was replaced with symlink/reparse or non-regular file"
            )));
        }
        let current_temp_ident = win32_security::query_path_identity_and_verify_no_reparse(
            &self.temp_path,
            Some(false),
            &orig_label,
        )?;
        if !current_temp_ident.matches_identity(&self.temp_identity) {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: staged .part file changed concurrently (TOCTOU detected) for '{orig_label}'"
            )));
        }
        Ok(())
    }

    pub fn path(&self) -> &std::path::Path {
        &self.temp_path
    }

    pub fn file_mut(&mut self) -> Result<&mut std::fs::File, S3nomiError> {
        self.file.as_mut().ok_or_else(|| {
            S3nomiError::internal(format!(
                "Staging file handle already closed for {}",
                self.display_target.display()
            ))
        })
    }

    /// Flushes OS buffers via `sync_all()` and closes the file descriptor prior to link/rename.
    pub fn sync_and_close(&mut self) -> Result<(), S3nomiError> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to sync {}: {e}",
                    self.display_target.display()
                ))
            })?;
        }
        Ok(())
    }

    /// Commits the staged `.part` file to `resolved_target`, removing `.part` on error.
    pub fn commit_to_target(
        self,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
        overwrite: bool,
    ) -> Result<(), S3nomiError> {
        self.commit_to_target_with_system_root(resolved_target, original_file_path, overwrite, None)
    }

    pub fn commit_to_target_with_system_root(
        mut self,
        resolved_target: &std::path::Path,
        original_file_path: &std::path::Path,
        overwrite: bool,
        system_fs_root: Option<&std::path::Path>,
    ) -> Result<(), S3nomiError> {
        self.sync_and_close()?;
        #[cfg(any(unix, windows))]
        self.verify_staging_identity_before_commit(resolved_target, original_file_path)?;
        commit_part_file_to_target_with_system_root(
            &self.temp_path,
            resolved_target,
            original_file_path,
            overwrite,
            true,
            system_fs_root,
        )?;
        self.committed = true;
        Ok(())
    }

    /// Attempts a non-overwriting commit to `resolved_candidate`, keeping the staged `.part` file
    /// intact on `S3nomiErrorCode::AlreadyExists` so callers can retry `stem (n+1).ext` without
    /// re-downloading.
    pub fn try_commit_non_overwriting(
        &mut self,
        resolved_candidate: &std::path::Path,
    ) -> Result<(), S3nomiError> {
        self.sync_and_close()?;
        #[cfg(any(unix, windows))]
        self.verify_staging_identity_before_commit(resolved_candidate, resolved_candidate)?;
        match commit_part_file_to_target(
            &self.temp_path,
            resolved_candidate,
            resolved_candidate,
            false,
            false,
        ) {
            Ok(()) => {
                self.committed = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for AtomicPartFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.committed {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let (expected_pdev, expected_pino) = self.parent_dev_ino;
                if let Some(parent) = self.temp_path.parent() {
                    let same_parent = std::fs::symlink_metadata(parent).ok().is_some_and(|m| {
                        !m.file_type().is_symlink()
                            && m.file_type().is_dir()
                            && (m.dev(), m.ino()) == (expected_pdev, expected_pino)
                    });
                    if !same_parent {
                        return;
                    }
                }
                if let Ok(tmeta) = std::fs::symlink_metadata(&self.temp_path) {
                    if tmeta.file_type().is_symlink()
                        || !tmeta.file_type().is_file()
                        || (tmeta.dev(), tmeta.ino()) != self.temp_dev_ino
                    {
                        return;
                    }
                } else {
                    return;
                }
            }
            #[cfg(windows)]
            {
                let label = self.display_target.display().to_string();
                if let Some(parent) = self.temp_path.parent() {
                    let same_parent = win32_security::query_path_identity_and_verify_no_reparse(
                        parent,
                        Some(true),
                        &label,
                    )
                    .is_ok_and(|pid| pid.matches_identity(&self.parent_identity));
                    if !same_parent {
                        return;
                    }
                }
                let same_temp = win32_security::query_path_identity_and_verify_no_reparse(
                    &self.temp_path,
                    Some(false),
                    &label,
                )
                .is_ok_and(|tid| tid.matches_identity(&self.temp_identity));
                if !same_temp {
                    return;
                }
            }
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

/// Default maximum age (`24h`) before crash-orphaned `.s3nomi.part*` staging files are swept.
pub const STALE_PART_FILE_MAX_AGE: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);

/// Maximum nested-subdirectory depth the stale-part sweep descends into (`32.7`).
#[cfg(not(target_arch = "wasm32"))]
const MAX_SWEEP_SUBDIR_DEPTH: usize = 6;

/// Maximum number of directory entries the stale-part sweep inspects in total (`32.7`).
#[cfg(not(target_arch = "wasm32"))]
const MAX_SWEEP_DIR_ENTRIES: usize = 4_096;

#[cfg(not(target_arch = "wasm32"))]
fn is_s3nomi_part_filename(name: &str) -> bool {
    if !name.starts_with('.') {
        return false;
    }
    name.ends_with(".s3nomi.part")
        || name.starts_with(".s3nomi.part")
        || name.contains(".s3nomi.part.")
}

/// Sweeps crash-orphaned `.s3nomi.part*` files in `dir` (and up to `MAX_SWEEP_SUBDIR_DEPTH`
/// levels of non-symlink subdirectories, bounded by `MAX_SWEEP_DIR_ENTRIES` total entries) whose
/// modification time is at least `max_age` older than `SystemTime::now()`, validating `dir` and
/// each entry without following symlinks (`O_NOFOLLOW` / `(dev, ino)` verification).
/// Returns `Ok(0)` if `dir` does not exist.
#[cfg(not(target_arch = "wasm32"))]
pub fn sweep_stale_part_files(
    dir: &std::path::Path,
    max_age: std::time::Duration,
) -> Result<usize, S3nomiError> {
    sweep_stale_part_files_at(dir, max_age, std::time::SystemTime::now())
}

/// Clock-injectable implementation of [`sweep_stale_part_files`] for deterministic testing.
#[cfg(not(target_arch = "wasm32"))]
pub fn sweep_stale_part_files_at(
    dir: &std::path::Path,
    max_age: std::time::Duration,
    now: std::time::SystemTime,
) -> Result<usize, S3nomiError> {
    sweep_stale_part_files_at_with_system_root(dir, max_age, now, None)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sweep_stale_part_files_at_with_system_root(
    dir: &std::path::Path,
    max_age: std::time::Duration,
    now: std::time::SystemTime,
    system_fs_root: Option<&std::path::Path>,
) -> Result<usize, S3nomiError> {
    use std::path::{Component, PathBuf};

    if dir.as_os_str().is_empty() {
        return Ok(0);
    }
    if let Some(raw_s) = dir.to_str() {
        if raw_s.trim().is_empty() {
            return Ok(0);
        }
        if raw_s.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: sweep directory cannot contain null bytes",
            ));
        }
        if raw_s.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: sweep directory cannot contain '..' segments",
            ));
        }
    }

    let mode = match system_fs_root {
        Some(fs_root) => SystemRootMode::UnixSystem(fs_root),
        None => SystemRootMode::Platform,
    };
    let normalized = normalize_with_mode(dir, mode);
    let mut cur = PathBuf::new();
    for comp in normalized.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: sweep directory cannot contain '..' segments",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                validate_windows_os_component(part)?;
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_metadata(&meta) {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing symlink in sweep directory '{}'",
                                cur.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Sweep path '{}' is not a directory",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing symlink in sweep directory '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to inspect sweep directory '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        sweep_stale_part_files_unix(&normalized, now, max_age)
    }

    #[cfg(not(unix))]
    {
        let top_entries = match std::fs::read_dir(&normalized) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Failed to list sweep directory '{}': {e}",
                    normalized.display()
                )));
            }
        };

        let mut removed = 0usize;
        let mut visited_entries = 0usize;
        // Bounded DFS (`32.7`): crash-orphaned `.s3nomi.part.<pid>.*` files also live inside
        // nested folder-download subdirectories (`PosixDirectoryDownloadSink`). Traversal is
        // depth- and entry-bounded, never follows symlinks (`symlink_metadata` only), and each
        // deletion keeps the `O_NOFOLLOW` + `(dev, ino)` leaf verification.
        let mut stack: Vec<(PathBuf, usize)> = Vec::new();

        removed += sweep_visit_entries(
            top_entries,
            &normalized,
            0,
            now,
            max_age,
            &mut stack,
            &mut visited_entries,
        );
        while let Some((sub_dir, depth)) = stack.pop() {
            let entries = match std::fs::read_dir(&sub_dir) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            removed += sweep_visit_entries(
                entries,
                &sub_dir,
                depth,
                now,
                max_age,
                &mut stack,
                &mut visited_entries,
            );
        }

        Ok(removed)
    }
}

/// Opens `path` (or `name` relative to `parent_fd`) as an anchored directory descriptor with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (`32.15`). `Ok(None)` on `NotFound`.
#[cfg(unix)]
fn sweep_open_anchored_dir_fd(
    parent_fd: libc::c_int,
    path: &std::path::Path,
) -> Result<Option<std::fs::File>, std::io::Error> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = match CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
    };
    let raw = loop {
        let rc = unsafe {
            libc::openat(
                parent_fd,
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if rc >= 0 {
            break rc;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    };
    // SAFETY: `raw` is a freshly opened valid descriptor from `openat` above.
    Ok(Some(unsafe { std::fs::File::from_raw_fd(raw) }))
}

/// Extracts an mtime `SystemTime` from a `libc::stat` (`libc` normalizes `st_mtime` /
/// `st_mtime_nsec` across Linux and Darwin); `None` for negative timestamps (preserve file).
#[cfg(unix)]
fn sweep_stat_mtime(st: &libc::stat) -> Option<std::time::SystemTime> {
    if st.st_mtime < 0 || st.st_mtime_nsec < 0 {
        return None;
    }
    Some(
        std::time::UNIX_EPOCH
            + std::time::Duration::new(st.st_mtime as u64, st.st_mtime_nsec as u32),
    )
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
const STAT_IFLNK: u32 = libc::S_IFLNK as u32;
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
const STAT_IFDIR: u32 = libc::S_IFDIR as u32;
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
const STAT_IFREG: u32 = libc::S_IFREG as u32;

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
const fn stat_file_type_bits(st: &libc::stat) -> u32 {
    (st.st_mode as u32) & (libc::S_IFMT as u32)
}

/// Visits one anchored directory descriptor during the Unix stale-part sweep (`32.15`):
/// entries are inspected with `fstatat(AT_SYMLINK_NOFOLLOW)` relative to `dir_fd`, subdirectory
/// descent re-opens children with `openat(..., O_DIRECTORY | O_NOFOLLOW)` (an intermediate
/// directory swapped to a symlink mid-DFS fails `O_NOFOLLOW` instead of redirecting the sweep
/// outside `dir`), and stale `.s3nomi.part*` leaves are verified with `openat(O_NOFOLLOW)` +
/// `fstat` `(st_dev, st_ino)` equality against the pre-open `fstatat` before `unlinkat`.
///
/// SAFETY NOTE: `fdopendir` takes ownership of the descriptor, so `dir` is `mem::forget`-ed
/// after a successful `fdopendir` and the descriptor is closed exactly once via `closedir`.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn sweep_visit_dir_fd_unix(
    dir: std::fs::File,
    depth: usize,
    now: std::time::SystemTime,
    max_age: std::time::Duration,
    stack: &mut Vec<(std::fs::File, usize)>,
    visited_entries: &mut usize,
) -> usize {
    use std::ffi::{CString, OsString};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let dp = unsafe { libc::fdopendir(dir.as_raw_fd()) };
    if dp.is_null() {
        return 0; // `dir` Drop closes the descriptor.
    }
    std::mem::forget(dir);
    let dir_fd = unsafe { libc::dirfd(dp) };

    let mut removed = 0usize;
    loop {
        if *visited_entries >= MAX_SWEEP_DIR_ENTRIES {
            break;
        }
        let ent = unsafe { libc::readdir(dp) };
        if ent.is_null() {
            break;
        }
        *visited_entries += 1;
        // Copy `d_name` immediately: the `readdir` result is invalidated by the next call.
        let name_bytes = unsafe {
            let d_name = &(*ent).d_name as *const _ as *const libc::c_char;
            let len = libc::strlen(d_name);
            std::slice::from_raw_parts(d_name as *const u8, len).to_vec()
        };
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let Ok(c_name) = CString::new(name_bytes.clone()) else {
            continue;
        };
        let name_str = match OsString::from_vec(name_bytes).into_string() {
            Ok(s) => s,
            Err(_) => continue,
        };

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            continue;
        }
        if stat_file_type_bits(&st) == STAT_IFLNK {
            continue;
        }
        if !is_s3nomi_part_filename(&name_str) {
            if depth < MAX_SWEEP_SUBDIR_DEPTH && stat_file_type_bits(&st) == STAT_IFDIR {
                let child_path =
                    std::path::Path::new(std::ffi::OsStr::from_bytes(c_name.as_bytes()));
                match sweep_open_anchored_dir_fd(dir_fd, child_path) {
                    Ok(Some(child)) => stack.push((child, depth + 1)),
                    _ => continue,
                }
            }
            continue;
        }
        if stat_file_type_bits(&st) != STAT_IFREG {
            continue;
        }
        let Some(modified) = sweep_stat_mtime(&st) else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            // Future timestamp (`modified > now`): never wrap, preserve file.
            continue;
        };
        if age < max_age {
            continue;
        }

        // Anchored leaf verification: `openat(O_NOFOLLOW | O_NONBLOCK)` refuses a leaf swapped
        // to a symlink and never blocks if swapped to a FIFO (`mkfifo`), while `fstat`
        // `(st_dev, st_ino)` must match the pre-open `fstatat` before `unlinkat`.
        let leaf_raw = loop {
            let rc = unsafe {
                libc::openat(
                    dir_fd,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if rc >= 0 {
                break rc;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break -1;
        };
        if leaf_raw < 0 {
            continue;
        }
        let leaf = unsafe { std::fs::File::from_raw_fd(leaf_raw) };
        let mut post: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(leaf.as_raw_fd(), &mut post) } != 0 {
            continue;
        }
        if post.st_dev != st.st_dev
            || post.st_ino != st.st_ino
            || stat_file_type_bits(&post) != STAT_IFREG
        {
            continue;
        }
        drop(leaf);
        if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) } == 0 {
            removed += 1;
        }
    }

    unsafe { libc::closedir(dp) };
    removed
}

/// Unix anchored-directory implementation of the stale-part sweep (`32.15`): the sweep root is
/// opened once with `O_DIRECTORY | O_NOFOLLOW` and every descent/unlink is anchored to a live
/// directory descriptor, eliminating the intermediate-directory symlink-swap TOCTOU window of
/// the previous path-based DFS.
#[cfg(unix)]
fn sweep_stale_part_files_unix(
    normalized: &std::path::Path,
    now: std::time::SystemTime,
    max_age: std::time::Duration,
) -> Result<usize, S3nomiError> {
    let top_fd = match sweep_open_anchored_dir_fd(libc::AT_FDCWD, normalized) {
        Ok(Some(f)) => f,
        Ok(None) => return Ok(0),
        Err(e) if is_os_symlink_open_error(&e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing symlink in sweep directory '{}': {e}",
                normalized.display()
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed to open sweep directory '{}': {e}",
                normalized.display()
            )));
        }
    };

    let mut removed = 0usize;
    let mut visited_entries = 0usize;
    let mut stack: Vec<(std::fs::File, usize)> = Vec::new();
    removed += sweep_visit_dir_fd_unix(top_fd, 0, now, max_age, &mut stack, &mut visited_entries);
    while let Some((sub_fd, depth)) = stack.pop() {
        removed += sweep_visit_dir_fd_unix(
            sub_fd,
            depth,
            now,
            max_age,
            &mut stack,
            &mut visited_entries,
        );
    }
    Ok(removed)
}

/// Visits one directory listing during the bounded stale-part sweep (`32.7`, non-Unix path-based
/// fallback), removing stale `.s3nomi.part*` regular files and pushing non-symlink subdirectories
/// (up to `MAX_SWEEP_SUBDIR_DEPTH`) onto `stack`. Stops after `MAX_SWEEP_DIR_ENTRIES` total entries.
#[cfg(all(not(target_arch = "wasm32"), not(unix)))]
#[allow(clippy::too_many_arguments)]
fn sweep_visit_entries(
    entries: std::fs::ReadDir,
    dir: &std::path::Path,
    depth: usize,
    now: std::time::SystemTime,
    max_age: std::time::Duration,
    stack: &mut Vec<(std::path::PathBuf, usize)>,
    visited_entries: &mut usize,
) -> usize {
    let mut removed = 0usize;
    for entry_res in entries {
        if *visited_entries >= MAX_SWEEP_DIR_ENTRIES {
            return removed;
        }
        *visited_entries += 1;
        let Ok(entry) = entry_res else {
            continue;
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let entry_path = dir.join(&file_name);
        let meta = match std::fs::symlink_metadata(&entry_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        if is_symlink_or_reparse_metadata(&meta) {
            continue;
        }
        if !is_s3nomi_part_filename(name_str) {
            if depth < MAX_SWEEP_SUBDIR_DEPTH && meta.is_dir() {
                stack.push((entry_path, depth + 1));
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            // Future timestamp (`modified > now`): never wrap, preserve file.
            continue;
        };
        if age < max_age {
            continue;
        }

        let label = entry_path.display().to_string();
        match open_nofollow_read_fd(&entry_path, &meta, &label, false) {
            Ok((file, _fd_meta)) => {
                drop(file);
                if std::fs::remove_file(&entry_path).is_ok() {
                    removed += 1;
                }
            }
            Err(_) => continue,
        }
    }
    removed
}

/// Default sealed local profile filename inside the app-private config directory (`33.1`).
pub const SEALED_PROFILE_FILENAME: &str = ".s3nomi-profile.v3";

/// Maximum accepted byte size for a sealed `.s3nomi-profile.v3` file (`64 KiB`) (`33.1`).
pub const SEALED_PROFILE_MAX_BYTES: u64 = 64 * 1024;

/// App-private subdirectory name holding opaque helper Guardian shares (`40.2`).
pub const HELD_GUARDIAN_SHARES_DIR_NAME: &str = "guardian_shares_held";

/// File extension for `0600` `O_NOFOLLOW` held Guardian share records (`40.2`).
pub const HELD_GUARDIAN_SHARE_EXT: &str = ".s3nomi-held-guardian";

/// Required lowercase ASCII hex character length for deterministic held Guardian `share_id`s (`40.2`).
pub const HELD_GUARDIAN_SHARE_ID_HEX_LEN: usize = 16;

/// Maximum serialized held Guardian record size (`200 MiB`, matching `MAX_GUARDIAN_KIT_JSON_BYTES`
/// plus local nickname/timestamp metadata) (`40.2`).
pub const HELD_GUARDIAN_RECORD_MAX_BYTES: u64 = 200 * 1024 * 1024;

/// Bounded upper limit on entries read from `guardian_shares_held/` (`40.2`).
pub const MAX_HELD_GUARDIAN_SHARES: usize = 512;

/// Validates and trims a helper's held Guardian share nickname (`1..=64` chars, rejecting control,
/// null, Unicode bidirectional, and zero-width spoofing characters) (`40.2`).
pub fn validate_held_guardian_nickname(raw: &str) -> Result<String, S3nomiError> {
    if raw.contains('\0') || contains_unsafe_path_control_or_bidi(raw) {
        return Err(S3nomiError::filesystem_security(
            "Held guardian nickname cannot contain control, null, bidirectional, or zero-width characters",
        ));
    }
    let trimmed = raw.trim();
    let char_len = trimmed.chars().count();
    if char_len == 0 || char_len > 64 {
        return Err(S3nomiError::filesystem_security(
            "Held guardian nickname must be 1 to 64 characters after trimming whitespace",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates a held Guardian `share_id` (`16` lowercase ASCII hex chars `0-9a-f`) so record
/// filenames `<share_id>.s3nomi-held-guardian` can never traverse directories (`40.2`).
pub fn validate_held_guardian_share_id(share_id: &str) -> Result<&str, S3nomiError> {
    if share_id.len() != HELD_GUARDIAN_SHARE_ID_HEX_LEN
        || !share_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(S3nomiError::filesystem_security(
            "Invalid held guardian share_id: expected strictly 16 lowercase hexadecimal characters",
        ));
    }
    Ok(share_id)
}

#[cfg(not(target_arch = "wasm32"))]
fn validate_sealed_profile_path_syntax(path: &std::path::Path) -> Result<&str, S3nomiError> {
    let raw = path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Sealed profile path contains invalid UTF-8")
    })?;
    if raw.trim().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Sealed profile path cannot be empty",
        ));
    }
    if raw.contains('\0') || contains_unsafe_path_control_or_bidi(raw) {
        return Err(S3nomiError::filesystem_security(
            "Path security error: sealed profile path cannot contain control, null, bidi, or zero-width characters",
        ));
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(S3nomiError::filesystem_security(
            "Path traversal error: sealed profile path cannot contain '..' segments",
        ));
    }
    if raw.ends_with(['/', '\\']) {
        return Err(S3nomiError::filesystem_security(
            "Sealed profile target path cannot be a directory",
        ));
    }
    Ok(raw)
}

/// Resolves the app-private Apple (`iOS` / `macOS`) `Library/Application Support/s3nomi`
/// directory from injected OS base candidates, normalizing `/var -> /private/var` and rejecting
/// user-exposed `Documents/` roots (`42.1.6`).
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_apple_app_private_s3nomi_dir_from_dirs(
    data_local_dir: Option<std::path::PathBuf>,
    config_dir: Option<std::path::PathBuf>,
    home_dir: Option<std::path::PathBuf>,
    darwin_fs_root: &std::path::Path,
) -> Result<std::path::PathBuf, S3nomiError> {
    let base = data_local_dir
        .or(config_dir)
        .or_else(|| home_dir.map(|h| h.join("Library").join("Application Support")))
        .ok_or_else(|| {
            S3nomiError::filesystem_security(
                "Unable to resolve Apple Application Support app-private directory",
            )
        })?;
    if base
        .components()
        .any(|c| matches!(c, std::path::Component::Normal(n) if n == "Documents"))
    {
        return Err(S3nomiError::filesystem_security(
            "Security error: app-private Apple configuration directory must reside under Application Support, never Documents",
        ));
    }
    let joined = base.join("s3nomi");
    Ok(normalize_darwin_system_root_path(&joined, darwin_fs_root))
}

/// Resolves the app-private `s3nomi` configuration directory (`33.1`, `40.2`, `42.1.6`).
#[cfg(not(target_arch = "wasm32"))]
fn resolve_app_private_s3nomi_dir() -> Result<std::path::PathBuf, S3nomiError> {
    #[cfg(target_os = "android")]
    {
        if let Ok(cmdline) = std::fs::read("/proc/self/cmdline") {
            if downloads_dir::parse_android_package_from_cmdline(&cmdline).is_some() {
                let euid = unsafe { libc::geteuid() };
                let s3nomi_dir = downloads_dir::resolve_android_app_private_s3nomi_dir_from_proc(
                    &cmdline,
                    euid,
                    std::path::Path::new("/data/data"),
                    std::path::Path::new("/data/user"),
                )
                .ok_or_else(|| {
                    S3nomiError::filesystem_security(
                        "Refusing Android app-private configuration directory: failed ownership or symlink verification",
                    )
                })?;
                return Ok(normalize_platform_system_root_path(&s3nomi_dir));
            }
        }
        let base_dir: Option<std::path::PathBuf> = dirs::config_dir().or_else(dirs::data_local_dir);
        let base = base_dir.ok_or_else(|| {
            S3nomiError::filesystem_security(
                "Unable to resolve app-private configuration directory",
            )
        })?;
        return Ok(normalize_platform_system_root_path(&base.join("s3nomi")));
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        resolve_apple_app_private_s3nomi_dir_from_dirs(
            dirs::data_local_dir(),
            dirs::config_dir(),
            dirs::home_dir(),
            std::path::Path::new("/"),
        )
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
    {
        let base_dir: Option<std::path::PathBuf> = dirs::config_dir()
            .or_else(dirs::data_local_dir)
            .or_else(dirs::home_dir);

        let base = base_dir.ok_or_else(|| {
            S3nomiError::filesystem_security(
                "Unable to resolve app-private configuration directory",
            )
        })?;
        Ok(normalize_platform_system_root_path(&base.join("s3nomi")))
    }
}

/// Resolves the app-private `.s3nomi-profile.v3` path inside a dedicated `s3nomi` config directory (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_default_sealed_profile_path() -> Result<std::path::PathBuf, S3nomiError> {
    let raw = resolve_app_private_s3nomi_dir()?.join(SEALED_PROFILE_FILENAME);
    Ok(normalize_platform_system_root_path(&raw))
}

/// Resolves either an explicitly validated `custom_path` or [`resolve_default_sealed_profile_path`] (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_sealed_profile_target(
    custom_path: Option<&str>,
) -> Result<std::path::PathBuf, S3nomiError> {
    if let Some(raw) = custom_path {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Custom sealed profile path cannot be empty",
            ));
        }
        let candidate = std::path::Path::new(trimmed);
        let _ = validate_sealed_profile_path_syntax(candidate)?;
        return Ok(normalize_platform_system_root_path(candidate));
    }
    resolve_default_sealed_profile_path()
}

/// Validates every component of a directory path without creating directories, rejecting `..`,
/// symlinks, and non-directory existing components (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
fn validate_dir_path_components_no_symlinks(
    dir: &std::path::Path,
    label: &str,
) -> Result<std::path::PathBuf, S3nomiError> {
    use std::path::{Component, PathBuf};

    let normalized = normalize_platform_system_root_path(dir);
    let mut cur = PathBuf::new();
    for comp in normalized.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: {label} cannot contain '..' segments"
                )));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                validate_windows_os_component(part)?;
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_metadata(&meta) || !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing symlink or non-directory component '{}'",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing symlink at '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed inspecting directory '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(normalized)
}

/// Resolves the app-private `guardian_shares_held/` drawer directory (or validated `custom_dir`),
/// rejecting empty inputs, control/bidi characters, `..` traversal, symlinks, and non-directories (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_held_guardian_shares_dir(
    custom_dir: Option<&str>,
) -> Result<std::path::PathBuf, S3nomiError> {
    let candidate = if let Some(raw) = custom_dir {
        if raw.contains('\0') || contains_unsafe_path_control_or_bidi(raw) {
            return Err(S3nomiError::filesystem_security(
                "Path security error: held guardian shares directory cannot contain control, null, bidi, or zero-width characters",
            ));
        }
        if raw.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: held guardian shares directory cannot contain '..' segments",
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(S3nomiError::filesystem_security(
                "Custom held guardian shares directory cannot be empty",
            ));
        }
        std::path::PathBuf::from(trimmed)
    } else {
        resolve_app_private_s3nomi_dir()?.join(HELD_GUARDIAN_SHARES_DIR_NAME)
    };
    validate_dir_path_components_no_symlinks(&candidate, "held guardian shares directory")
}

/// Ensures `guardian_shares_held/` exists as a symlink-free directory (`0700` on Unix) (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn ensure_held_guardian_shares_dir(
    custom_dir: Option<&str>,
) -> Result<std::path::PathBuf, S3nomiError> {
    let dir = resolve_held_guardian_shares_dir(custom_dir)?;
    ensure_secure_private_parent_dir(&dir)?;
    Ok(dir)
}

/// Resolves `<drawer>/<share_id>.s3nomi-held-guardian` after validating `share_id` and `custom_dir` (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_held_guardian_share_file_path(
    share_id: &str,
    custom_dir: Option<&str>,
) -> Result<std::path::PathBuf, S3nomiError> {
    let valid_id = validate_held_guardian_share_id(share_id)?;
    let dir = resolve_held_guardian_shares_dir(custom_dir)?;
    Ok(normalize_platform_system_root_path(
        &dir.join(format!("{valid_id}{HELD_GUARDIAN_SHARE_EXT}")),
    ))
}

/// Ensures `parent` exists as a symlink-free directory, creating missing directories with `0700` on Unix (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
fn ensure_secure_private_parent_dir(parent: &std::path::Path) -> Result<(), S3nomiError> {
    use std::path::{Component, PathBuf};

    let normalized = normalize_platform_system_root_path(parent);
    let mut cur = PathBuf::new();
    for comp in normalized.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(S3nomiError::filesystem_security(
                    "Path traversal error: sealed profile parent directory cannot contain '..'",
                ));
            }
            Component::Normal(part) => {
                #[cfg(windows)]
                validate_windows_os_component(part)?;
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_metadata(&meta) || !meta.file_type().is_dir() {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: refusing symlink or non-directory component '{}'",
                                cur.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                            std::fs::DirBuilder::new()
                                .mode(0o700)
                                .create(&cur)
                                .map_err(|ce| {
                                    S3nomiError::internal(format!(
                                        "Failed creating app config directory '{}': {ce}",
                                        cur.display()
                                    ))
                                })?;
                            std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o700))
                                .map_err(|pe| {
                                    S3nomiError::internal(format!(
                                        "Failed setting 0700 permissions on '{}': {pe}",
                                        cur.display()
                                    ))
                                })?;
                        }
                        #[cfg(not(unix))]
                        {
                            std::fs::create_dir(&cur).map_err(|ce| {
                                S3nomiError::internal(format!(
                                    "Failed creating app config directory '{}': {ce}",
                                    cur.display()
                                ))
                            })?;
                        }
                        let created_meta = std::fs::symlink_metadata(&cur).map_err(|me| {
                            S3nomiError::filesystem_security(format!(
                                "Failed inspecting created directory '{}': {me}",
                                cur.display()
                            ))
                        })?;
                        if is_symlink_or_reparse_metadata(&created_meta)
                            || !created_meta.file_type().is_dir()
                        {
                            return Err(S3nomiError::filesystem_security(format!(
                                "Path traversal error: created component '{}' is not a real directory",
                                cur.display()
                            )));
                        }
                        #[cfg(windows)]
                        {
                            let disposition = win32_security::apply_win32_owner_only_dacl_to_path(
                                &cur,
                                true,
                                true,
                                &cur.display().to_string(),
                            )?;
                            if disposition == PrivateAclDisposition::NonPersistentAclVolume {
                                eprintln!(
                                    "WARNING [OpSec]: App-private directory '{}' resides on a non-ACL volume (FAT32/exFAT); OS user isolation is not enforced by hardware",
                                    cur.display()
                                );
                            }
                        }
                    }
                    Err(ref e) if is_os_symlink_open_error(e) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Path traversal error: refusing symlink at '{}': {e}",
                            cur.display()
                        )));
                    }
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed inspecting directory '{}': {e}",
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if normalized
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches!(n, "s3nomi" | HELD_GUARDIAN_SHARES_DIR_NAME))
        {
            let _ = win32_security::apply_win32_owner_only_dacl_to_path(
                &normalized,
                true,
                true,
                &normalized.display().to_string(),
            )?;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    apply_apple_backup_exclusion_xattr_to_path(&normalized);
    Ok(())
}

#[cfg(unix)]
const LINUX_MSDOS_SUPER_MAGIC: i64 = 0x4d44;
#[cfg(unix)]
const LINUX_EXFAT_SUPER_MAGIC: i64 = 0x2011_bab0;
#[cfg(unix)]
const LINUX_NTFS_SB_MAGIC: i64 = 0x5346_544e;
#[cfg(unix)]
const LINUX_NTFS3_SUPER_MAGIC: i64 = 0x7366_746e;
#[cfg(unix)]
const LINUX_FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

#[cfg(unix)]
fn is_unix_non_acl_chmod_errno(raw_errno: Option<i32>) -> bool {
    raw_errno == Some(libc::EPERM)
        || raw_errno == Some(libc::EOPNOTSUPP)
        || raw_errno == Some(libc::ENOTSUP)
        || raw_errno == Some(libc::ENOSYS)
}

#[cfg(unix)]
fn is_unix_non_acl_removable_fs_chmod_error(
    raw_errno: Option<i32>,
    file_uid: u32,
    effective_uid: u32,
    statfs_f_type: Option<i64>,
) -> bool {
    if file_uid != effective_uid || !is_unix_non_acl_chmod_errno(raw_errno) {
        return false;
    }
    matches!(
        statfs_f_type,
        Some(
            LINUX_MSDOS_SUPER_MAGIC
                | LINUX_EXFAT_SUPER_MAGIC
                | LINUX_NTFS_SB_MAGIC
                | LINUX_NTFS3_SUPER_MAGIC
                | LINUX_FUSE_SUPER_MAGIC
        )
    )
}

#[cfg(any(test, target_os = "macos", target_os = "ios"))]
fn is_macos_non_acl_fs_type_name(fstypename: &[u8]) -> bool {
    let trimmed = fstypename.split(|&b| b == 0).next().unwrap_or(fstypename);
    if trimmed.is_empty() {
        return false;
    }
    trimmed.eq_ignore_ascii_case(b"msdos")
        || trimmed.eq_ignore_ascii_case(b"exfat")
        || trimmed.eq_ignore_ascii_case(b"ntfs")
        || trimmed.eq_ignore_ascii_case(b"macfuse")
        || trimmed.eq_ignore_ascii_case(b"osxfuse")
        || trimmed.eq_ignore_ascii_case(b"fusefs")
        || trimmed.eq_ignore_ascii_case(b"fuse-t")
        || trimmed.eq_ignore_ascii_case(b"ntfs-3g")
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"macfuse_"))
        || trimmed
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"osxfuse_"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"fusefs_"))
}

#[cfg(unix)]
fn fd_is_non_acl_removable_volume_for_chmod_error(
    fd: &std::fs::File,
    fd_meta: &std::fs::Metadata,
    err: &std::io::Error,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    let raw_errno = err.raw_os_error();
    let file_uid = fd_meta.uid();
    // SAFETY: `geteuid()` takes no pointers and cannot fail.
    let effective_uid = unsafe { libc::geteuid() };

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `statfs` is plain-old-data and `fd` is a valid open descriptor.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        let statfs_f_type = if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } == 0 {
            #[allow(clippy::unnecessary_cast)]
            Some(st.f_type as i64)
        } else {
            None
        };
        is_unix_non_acl_removable_fs_chmod_error(raw_errno, file_uid, effective_uid, statfs_f_type)
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        if file_uid != effective_uid || !is_unix_non_acl_chmod_errno(raw_errno) {
            return false;
        }
        // SAFETY: `statfs` is plain-old-data and `fd` is a valid open descriptor.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
            return false;
        }
        // SAFETY: `f_fstypename` is a fixed-size C char array inside `st`.
        let name_bytes: &[u8] = unsafe {
            std::slice::from_raw_parts(st.f_fstypename.as_ptr().cast::<u8>(), st.f_fstypename.len())
        };
        is_macos_non_acl_fs_type_name(name_bytes)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        let _ = fd;
        is_unix_non_acl_removable_fs_chmod_error(raw_errno, file_uid, effective_uid, None)
    }
}

/// Tightens an existing/committed private secret file (`0600` on Unix, Protected Owner-Only NTFS
/// DACL + `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` on Windows, and Time Machine / iCloud backup
/// exclusion `xattr` on Apple), failing closed on symlinks/reparse points or NTFS ACL failures
/// while returning [`PrivateAclDisposition::NonPersistentAclVolume`] for FAT32/exFAT exports.
#[cfg(not(target_arch = "wasm32"))]
pub fn enforce_private_file_security_after_commit(
    path: &std::path::Path,
) -> Result<PrivateAclDisposition, S3nomiError> {
    let display_str = path.display().to_string();
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed inspecting committed private file '{display_str}': {e}"
        ))
    })?;
    if is_symlink_or_reparse_metadata(&meta) || !meta.is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: committed private file '{display_str}' is a symlink or non-regular file"
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (fd, fd_meta) = open_nofollow_read_fd(path, &meta, &display_str, false)?;
        let disposition = match fd.set_permissions(std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => PrivateAclDisposition::Enforced,
            Err(e) if fd_is_non_acl_removable_volume_for_chmod_error(&fd, &fd_meta, &e) => {
                PrivateAclDisposition::NonPersistentAclVolume
            }
            Err(e) => {
                return Err(S3nomiError::filesystem_security(format!(
                    "Failed enforcing 0600 permissions on private file '{display_str}': {e}"
                )));
            }
        };
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        apply_apple_backup_exclusion_xattr_to_fd(&fd);
        Ok(disposition)
    }

    #[cfg(windows)]
    {
        win32_security::apply_win32_owner_only_dacl_to_path(path, false, true, &display_str)
    }

    #[cfg(not(any(unix, windows)))]
    {
        Ok(PrivateAclDisposition::Enforced)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_private_file_atomic_with_disposition(
    normalized_target: &std::path::Path,
    raw_display_label: &str,
    bytes: &[u8],
    max_bytes: u64,
    kind_label: &str,
) -> Result<(String, PrivateAclDisposition), S3nomiError> {
    use std::io::Write;

    if (bytes.len() as u64) > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "{kind_label} ({} bytes) exceeds {max_bytes}-byte limit",
            bytes.len()
        )));
    }
    if let Some(parent) = normalized_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        ensure_secure_private_parent_dir(parent)?;
    }
    let resolved_target = validate_and_prepare_download_target(raw_display_label, true)?;
    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut part_file = AtomicPartFile::create_sibling(parent_dir, normalized_target)?;
    part_file.file_mut()?.write_all(bytes).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed writing {kind_label} {}: {e}",
            normalized_target.display()
        ))
    })?;
    part_file.sync_and_close()?;
    part_file.commit_to_target(&resolved_target, normalized_target, true)?;
    let disposition = enforce_private_file_security_after_commit(&resolved_target)?;
    if disposition == PrivateAclDisposition::NonPersistentAclVolume {
        eprintln!(
            "WARNING [OpSec]: {kind_label} '{}' was written to a non-ACL volume (FAT32/exFAT); OS user ACL isolation is unavailable on this drive",
            resolved_target.display()
        );
    }
    Ok((resolved_target.to_string_lossy().to_string(), disposition))
}

#[cfg(not(target_arch = "wasm32"))]
fn write_private_file_atomic(
    normalized_target: &std::path::Path,
    raw_display_label: &str,
    bytes: &[u8],
    max_bytes: u64,
    kind_label: &str,
) -> Result<String, S3nomiError> {
    write_private_file_atomic_with_disposition(
        normalized_target,
        raw_display_label,
        bytes,
        max_bytes,
        kind_label,
    )
    .map(|(saved, _)| saved)
}

#[cfg(not(target_arch = "wasm32"))]
fn read_verified_bounded_regular_file(
    normalized_target: &std::path::Path,
    raw_display_label: &str,
    max_bytes: u64,
    kind_label: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, S3nomiError> {
    use std::io::Read;

    let (file, file_len) = open_verified_regular_file_read(raw_display_label, max_bytes)?;
    let cap = usize::try_from(file_len.min(max_bytes)).map_err(|_| {
        S3nomiError::object_too_large_for_buffer(format!(
            "{kind_label} size exceeds addressable memory"
        ))
    })?;
    let mut raw_vec = Vec::new();
    if cap > 0 && raw_vec.try_reserve_exact(cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {cap} bytes for {kind_label}"
        )));
    }
    let mut out = zeroize::Zeroizing::new(raw_vec);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| {
            S3nomiError::internal(format!(
                "Failed reading {kind_label} {}: {e}",
                normalized_target.display()
            ))
        })?;
    if (out.len() as u64) > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "{kind_label} {} exceeds {max_bytes}-byte limit",
            normalized_target.display()
        )));
    }
    Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
fn secure_delete_verified_regular_file(
    normalized: &std::path::Path,
    display_label: &str,
    max_bytes: u64,
    kind_label: &str,
) -> Result<bool, S3nomiError> {
    use std::io::{Seek, SeekFrom, Write};

    verify_path_no_symlinks(normalized, true)?;

    let pre_meta = match std::fs::symlink_metadata(normalized) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(ref e) if is_os_symlink_open_error(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{display_label}': {e}"
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed inspecting {kind_label} '{display_label}': {e}"
            )));
        }
    };
    if is_symlink_or_reparse_metadata(&pre_meta) {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: refusing to delete symlink '{display_label}'"
        )));
    }
    if !pre_meta.is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Path is not a regular file: {display_label}"
        )));
    }

    #[cfg(windows)]
    let pre_ident = win32_security::query_path_identity_and_verify_no_reparse(
        normalized,
        Some(false),
        display_label,
    )?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = match opts.open(normalized) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(ref e) if is_os_symlink_open_error(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{display_label}': {e}"
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed opening {kind_label} '{display_label}' for zero-overwrite: {e}"
            )));
        }
    };

    let fd_meta = file.metadata().map_err(|e| {
        S3nomiError::internal(format!(
            "Failed reading metadata for '{display_label}': {e}"
        ))
    })?;
    if is_symlink_or_reparse_metadata(&fd_meta) || !fd_meta.is_file() {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: '{display_label}' is not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.dev() != pre_meta.dev() || fd_meta.ino() != pre_meta.ino() {
            return Err(S3nomiError::filesystem_security(format!(
                "File changed concurrently during secure deletion (TOCTOU detected): {display_label}"
            )));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let fd_ident = win32_security::query_handle_identity_and_verify_no_reparse(
            file.as_raw_handle(),
            display_label,
        )?;
        if !fd_ident.matches_identity(&pre_ident) {
            return Err(S3nomiError::filesystem_security(format!(
                "File changed concurrently during secure deletion (TOCTOU detected): {display_label}"
            )));
        }
    }

    let mut remaining = fd_meta.len().min(max_bytes);
    if remaining > 0 {
        static ZERO_BUF: [u8; 64 * 1024] = [0u8; 64 * 1024];
        let _ = file.seek(SeekFrom::Start(0));
        while remaining > 0 {
            let chunk_len = (remaining as usize).min(ZERO_BUF.len());
            file.write_all(&ZERO_BUF[..chunk_len]).map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed zero-overwriting {kind_label} '{display_label}': {e}"
                ))
            })?;
            remaining -= chunk_len as u64;
        }
        file.sync_all().map_err(|e| {
            S3nomiError::internal(format!(
                "Failed syncing zeroed {kind_label} '{display_label}': {e}"
            ))
        })?;
        let _ = file.set_len(0);
    }
    drop(file);

    match std::fs::remove_file(normalized) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(S3nomiError::internal(format!(
            "Failed removing {kind_label} '{display_label}': {e}"
        ))),
    }
}

/// Atomically writes sealed `.s3nomi-profile.v3` bytes via `AtomicPartFile` (`0600`, `O_NOFOLLOW`, `sync_all()`),
/// returning both the saved path and [`PrivateAclDisposition`] (`33.1`, `42.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn write_sealed_profile_atomic_with_disposition(
    target: &std::path::Path,
    bytes: &[u8],
) -> Result<(String, PrivateAclDisposition), S3nomiError> {
    let normalized = normalize_platform_system_root_path(target);
    let raw = validate_sealed_profile_path_syntax(&normalized)?;
    write_private_file_atomic_with_disposition(
        &normalized,
        raw,
        bytes,
        SEALED_PROFILE_MAX_BYTES,
        "sealed profile",
    )
}

/// Atomically writes sealed `.s3nomi-profile.v3` bytes via `AtomicPartFile` (`0600`, `O_NOFOLLOW`, `sync_all()`) (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn write_sealed_profile_atomic(
    target: &std::path::Path,
    bytes: &[u8],
) -> Result<String, S3nomiError> {
    write_sealed_profile_atomic_with_disposition(target, bytes).map(|(saved, _)| saved)
}

/// Reads sealed `.s3nomi-profile.v3` bytes via `open_verified_regular_file_read` (`O_NOFOLLOW`, max `64 KiB`) (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn read_sealed_profile_bytes(
    target: &std::path::Path,
) -> Result<zeroize::Zeroizing<Vec<u8>>, S3nomiError> {
    let normalized = normalize_platform_system_root_path(target);
    let raw = validate_sealed_profile_path_syntax(&normalized)?;
    read_verified_bounded_regular_file(&normalized, raw, SEALED_PROFILE_MAX_BYTES, "sealed profile")
}

/// Returns `true` when `target` exists as a symlink/reparse-free regular `.s3nomi-profile.v3` file (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn sealed_profile_exists(target: &std::path::Path) -> bool {
    let normalized = normalize_platform_system_root_path(target);
    if validate_sealed_profile_path_syntax(&normalized).is_err() {
        return false;
    }
    if verify_path_no_symlinks(&normalized, true).is_err() {
        return false;
    }
    std::fs::symlink_metadata(&normalized)
        .is_ok_and(|m| m.is_file() && !is_symlink_or_reparse_metadata(&m))
}

/// Securely zero-overwrites, syncs, and removes a `.s3nomi-profile.v3` file without following symlinks (`33.1`).
#[cfg(not(target_arch = "wasm32"))]
pub fn secure_delete_sealed_profile(target: &std::path::Path) -> Result<bool, S3nomiError> {
    let normalized = normalize_platform_system_root_path(target);
    let display_label = validate_sealed_profile_path_syntax(&normalized)?;
    secure_delete_verified_regular_file(
        &normalized,
        display_label,
        SEALED_PROFILE_MAX_BYTES,
        "sealed profile",
    )
}

/// Atomically writes a held Guardian share record (`0600`, `O_NOFOLLOW`, `sync_all()`) inside
/// `guardian_shares_held/` (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn write_held_guardian_share_record_atomic(
    share_id: &str,
    bytes: &[u8],
    custom_dir: Option<&str>,
) -> Result<String, S3nomiError> {
    let dir = ensure_held_guardian_shares_dir(custom_dir)?;
    let valid_id = validate_held_guardian_share_id(share_id)?;
    let target = normalize_platform_system_root_path(
        &dir.join(format!("{valid_id}{HELD_GUARDIAN_SHARE_EXT}")),
    );
    let target_str = target.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Held guardian share path contains invalid UTF-8")
    })?;
    write_private_file_atomic(
        &target,
        target_str,
        bytes,
        HELD_GUARDIAN_RECORD_MAX_BYTES,
        "held guardian share record",
    )
}

/// Reads a held Guardian share record via `open_verified_regular_file_read` (`O_NOFOLLOW`) (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn read_held_guardian_share_record(
    share_id: &str,
    custom_dir: Option<&str>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, S3nomiError> {
    let target = resolve_held_guardian_share_file_path(share_id, custom_dir)?;
    let target_str = target.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Held guardian share path contains invalid UTF-8")
    })?;
    read_verified_bounded_regular_file(
        &target,
        target_str,
        HELD_GUARDIAN_RECORD_MAX_BYTES,
        "held guardian share record",
    )
}

/// Enumerates verified `<16-hex>.s3nomi-held-guardian` share IDs in `guardian_shares_held/`,
/// rejecting any symlink directory or symlink record entry (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn list_held_guardian_share_ids(custom_dir: Option<&str>) -> Result<Vec<String>, S3nomiError> {
    let dir = resolve_held_guardian_shares_dir(custom_dir)?;
    let dir_meta = match std::fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(ref e) if is_os_symlink_open_error(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing symlink directory '{}': {e}",
                dir.display()
            )));
        }
        Err(e) => {
            return Err(S3nomiError::internal(format!(
                "Failed inspecting held guardian shares directory '{}': {e}",
                dir.display()
            )));
        }
    };
    if is_symlink_or_reparse_metadata(&dir_meta) || !dir_meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Path traversal error: '{}' is not a real directory",
            dir.display()
        )));
    }

    let entries = std::fs::read_dir(&dir).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed listing held guardian shares directory '{}': {e}",
            dir.display()
        ))
    })?;
    let mut ids = Vec::new();
    for entry_res in entries {
        if ids.len() >= MAX_HELD_GUARDIAN_SHARES {
            break;
        }
        let entry = entry_res.map_err(|e| {
            S3nomiError::internal(format!(
                "Failed reading held guardian share directory entry: {e}"
            ))
        })?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let Some(stem) = name_str.strip_suffix(HELD_GUARDIAN_SHARE_EXT) else {
            continue;
        };
        if validate_held_guardian_share_id(stem).is_err() {
            continue;
        }
        let entry_path = dir.join(name_str);
        let entry_meta = std::fs::symlink_metadata(&entry_path).map_err(|e| {
            if is_os_symlink_open_error(&e) {
                S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing symlink at '{}': {e}",
                    entry_path.display()
                ))
            } else {
                S3nomiError::internal(format!(
                    "Failed inspecting held guardian share '{}': {e}",
                    entry_path.display()
                ))
            }
        })?;
        if is_symlink_or_reparse_metadata(&entry_meta) || !entry_meta.is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing symlink or non-regular held guardian entry '{}'",
                entry_path.display()
            )));
        }
        ids.push(stem.to_string());
    }
    ids.sort();
    Ok(ids)
}

/// Securely zero-overwrites, syncs, and removes a held Guardian share record without following symlinks (`40.2`).
#[cfg(not(target_arch = "wasm32"))]
pub fn secure_delete_held_guardian_share(
    share_id: &str,
    custom_dir: Option<&str>,
) -> Result<bool, S3nomiError> {
    let target = resolve_held_guardian_share_file_path(share_id, custom_dir)?;
    let target_str = target.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Held guardian share path contains invalid UTF-8")
    })?;
    secure_delete_verified_regular_file(
        &target,
        target_str,
        HELD_GUARDIAN_RECORD_MAX_BYTES,
        "held guardian share record",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::S3nomiErrorCode;

    #[cfg(not(target_arch = "wasm32"))]
    fn unique_test_sandbox(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_fs_sec_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Recursively normalizes every directory under `root` to `0o755` (`32.7`): under
    /// `umask 0000` runners, `create_dir_all` produces `0777` non-sticky directories that
    /// `is_world_writable_non_sticky` rightly rejects, so synthetic `fs_root` trees must
    /// explicitly pin safe modes to pass deterministically.
    #[cfg(all(test, unix))]
    fn set_dir_tree_mode_0755(root: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let meta = entry.metadata()?; // lstat-based: does not follow symlinks
            if meta.is_dir() && !meta.file_type().is_symlink() {
                set_dir_tree_mode_0755(&entry.path())?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_validate_windows_normal_component_positive_and_negative() {
        for good in [
            "quarterly_report.pdf",
            "console.log",
            "RUNNER~1",
            "archive-2026_v1.tar.gz",
            "spaced name.txt",
        ] {
            assert!(
                validate_windows_normal_component(good).is_ok(),
                "expected '{good}' to pass"
            );
        }

        for bad in [
            "invoice:hidden_ads.pdf",
            "D:escape.exe",
            "bad*glob.txt",
            "query?.bin",
            "angle<tag>.txt",
            "pipe|cmd.txt",
            "quote\"name.txt",
            "ctrl\x07bell.txt",
            "invoice_\u{202e}fdp.exe",
            "report\u{2067}isolate.pdf",
            "hidden\u{200b}zw.txt",
            "bom\u{feff}name.txt",
            "trailing_dot.",
            "trailing_space ",
            "NUL",
            "NUL.txt",
            " NUL .txt",
            "con",
            "COM1.log",
            "lpt9.bin",
            "COM\u{00B9}.txt",
            "LPT\u{00B3}",
        ] {
            let err = validate_windows_normal_component(bad)
                .expect_err(&format!("expected '{bad}' to be rejected"));
            assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_download_target_and_downloads_dir_reject_bidi_ansi_and_control_paths() {
        let sandbox = unique_test_sandbox("bidi_target_guard");
        for poisoned in [
            sandbox.join("invoice_\u{202e}fdp.exe"),
            sandbox.join("report_\u{2067}rlm.pdf"),
            sandbox.join("ansi_\x1b[31mred.txt"),
            sandbox.join("c1_\u{009b}31m.txt"),
            sandbox.join("zw_\u{200b}split.txt"),
            sandbox.join("bell_\x07.txt"),
        ] {
            let p_str = poisoned.to_string_lossy();
            let target_err = validate_and_prepare_download_target(&p_str, false)
                .expect_err("poisoned download target path must be rejected");
            assert_eq!(target_err.code, S3nomiErrorCode::FilesystemSecurity);
            assert!(!target_err.message.contains('\x1b'));
            assert!(!target_err.message.contains('\u{202e}'));

            let dl_err = validate_downloads_dir_path(&p_str)
                .expect_err("poisoned downloads dir override must be rejected");
            assert_eq!(dl_err.code, S3nomiErrorCode::FilesystemSecurity);
        }

        // Valid interior whitespace and valid UTF-8 characters remain allowed cross-platform (§25.2)
        for clean in [
            sandbox.join("downloaded file.txt"),
            sandbox.join("résumé.pdf"),
        ] {
            let resolved = validate_and_prepare_download_target(&clean.to_string_lossy(), false)
                .expect("clean target path must succeed");
            assert!(resolved.ends_with(clean.file_name().unwrap()));
        }
        // Trailing space is valid POSIX whitespace on Unix, while Windows strictly rejects trailing dots/spaces.
        let trailing_space = sandbox.join("downloaded .txt ");
        #[cfg(not(windows))]
        {
            let resolved =
                validate_and_prepare_download_target(&trailing_space.to_string_lossy(), false)
                    .expect("POSIX trailing-space target path must succeed on Unix");
            assert!(resolved.ends_with(trailing_space.file_name().unwrap()));
        }
        #[cfg(windows)]
        {
            let err =
                validate_and_prepare_download_target(&trailing_space.to_string_lossy(), false)
                    .expect_err("Windows must reject trailing-space target path component");
            assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        }
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_atomic_part_file_commit_retry_and_raii_drop_cleanup() {
        use std::io::Write;

        let sandbox = unique_test_sandbox("atomic_part");
        let target_a = sandbox.join("alpha.bin");

        // 1. Uncommitted AtomicPartFile unlinks `.part` automatically on Drop
        let dropped_part_path = {
            let mut part = AtomicPartFile::create_sibling(&sandbox, &target_a).unwrap();
            part.file_mut().unwrap().write_all(b"ephemeral").unwrap();
            let p = part.path().to_path_buf();
            assert!(p.exists());
            p
        };
        assert!(
            !dropped_part_path.exists(),
            "RAII Drop must remove uncommitted .s3nomi.part file"
        );

        // 2. Commit succeeds and sets 0600 permissions on Unix
        let mut part1 = AtomicPartFile::create_sibling(&sandbox, &target_a).unwrap();
        let part1_path = part1.path().to_path_buf();
        part1
            .file_mut()
            .unwrap()
            .write_all(b"v1-authenticated-payload")
            .unwrap();
        part1
            .commit_to_target(&target_a, &target_a, false)
            .expect("initial non-overwriting commit must succeed");
        assert!(!part1_path.exists());
        assert_eq!(
            std::fs::read(&target_a).unwrap(),
            b"v1-authenticated-payload"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&target_a)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 3. `try_commit_non_overwriting` preserves `.part` on AlreadyExists and commits to `(1)` slot
        let target_a_1 = sandbox.join("alpha (1).bin");
        let mut part2 = AtomicPartFile::create_sibling(&sandbox, &target_a).unwrap();
        let part2_path = part2.path().to_path_buf();
        part2
            .file_mut()
            .unwrap()
            .write_all(b"v2-disambiguated-payload")
            .unwrap();
        let collision_err = part2
            .try_commit_non_overwriting(&target_a)
            .expect_err("must refuse to clobber alpha.bin");
        assert_eq!(collision_err.code, S3nomiErrorCode::AlreadyExists);
        assert!(
            part2_path.exists(),
            ".part must remain intact across (n+1) collision retry"
        );
        assert_eq!(
            std::fs::read(&target_a).unwrap(),
            b"v1-authenticated-payload"
        );

        part2
            .try_commit_non_overwriting(&target_a_1)
            .expect("second candidate slot must commit cleanly without re-downloading");
        assert!(!part2_path.exists());
        assert_eq!(
            std::fs::read(&target_a_1).unwrap(),
            b"v2-disambiguated-payload"
        );

        // 4. `overwrite == true` replaces contents while preserving existing Unix file permissions (e.g. 0644)
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            std::fs::set_permissions(&target_a, std::fs::Permissions::from_mode(0o644)).unwrap();

            let mut part3 = AtomicPartFile::create_sibling(&sandbox, &target_a).unwrap();
            part3
                .file_mut()
                .unwrap()
                .write_all(b"v3-overwritten-payload")
                .unwrap();
            part3
                .commit_to_target(&target_a, &target_a, true)
                .expect("overwrite == true commit on regular file must succeed");
            assert_eq!(std::fs::read(&target_a).unwrap(), b"v3-overwritten-payload");
            let preserved_mode = std::fs::symlink_metadata(&target_a)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                preserved_mode, 0o644,
                "overwrite == true must preserve existing file permissions"
            );

            // 5. `overwrite == true` still rejects symlink and directory targets and removes `.part`
            let sym_target = sandbox.join("sym_overwrite.bin");
            symlink(&target_a, &sym_target).unwrap();
            let mut part_sym = AtomicPartFile::create_sibling(&sandbox, &sym_target).unwrap();
            let part_sym_path = part_sym.path().to_path_buf();
            part_sym.file_mut().unwrap().write_all(b"blocked").unwrap();
            let sym_err = part_sym
                .commit_to_target(&sym_target, &sym_target, true)
                .expect_err("overwrite == true must still reject symlink target");
            assert_eq!(sym_err.code, S3nomiErrorCode::FilesystemSecurity);
            assert!(!part_sym_path.exists());
        }

        let dir_target = sandbox.join("existing_subdir");
        std::fs::create_dir_all(&dir_target).unwrap();
        let mut part_dir = AtomicPartFile::create_sibling(&sandbox, &dir_target).unwrap();
        let part_dir_path = part_dir.path().to_path_buf();
        part_dir.file_mut().unwrap().write_all(b"blocked").unwrap();
        let dir_err = part_dir
            .commit_to_target(&dir_target, &dir_target, true)
            .expect_err("overwrite == true must reject directory target");
        assert_eq!(dir_err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(!part_dir_path.exists());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn test_nofollow_fifo_symlink_and_daemon_file_guards() {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let sandbox = unique_test_sandbox("unix_guards");
        let real_file = sandbox.join("real.txt");
        std::fs::write(&real_file, b"hello").unwrap();

        let sym_file = sandbox.join("sym.txt");
        symlink(&real_file, &sym_file).unwrap();

        // Symlinks rejected across read, write, daemon write/read, and target preparation
        assert_eq!(
            open_verified_regular_file_read(&sym_file.to_string_lossy(), 1024)
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            open_secure_daemon_file_write(&sym_file).unwrap_err().code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            read_secure_daemon_file_to_string(&sym_file, 1024)
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            validate_and_prepare_download_target(&sym_file.to_string_lossy(), true)
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            validate_and_prepare_download_target(
                &format!("{}/", sandbox.join("dir_slash").display()),
                true
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        // Named pipe (FIFO) is rejected immediately without blocking thanks to O_NONBLOCK + is_file()
        let fifo_path = sandbox.join("trap.fifo");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let mk_rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        if mk_rc == 0 {
            let fifo_err =
                open_verified_regular_file_read(&fifo_path.to_string_lossy(), 1024).unwrap_err();
            assert_eq!(fifo_err.code, S3nomiErrorCode::FilesystemSecurity);
            assert_eq!(
                open_secure_daemon_file_write(&fifo_path).unwrap_err().code,
                S3nomiErrorCode::FilesystemSecurity
            );
            assert_eq!(
                read_secure_daemon_file_to_string(&fifo_path, 1024)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::FilesystemSecurity
            );
        }

        // Daemon file roundtrip succeeds with 0600 mode
        let cred_path = sandbox.join("credentials.env");
        {
            let mut f = open_secure_daemon_file_write(&cred_path).unwrap();
            f.write_all(b"AWS_ACCESS_KEY_ID=\"test\"\n").unwrap();
            f.sync_all().unwrap();
        }
        assert_eq!(
            read_secure_daemon_file_to_string(&cred_path, 4096).unwrap(),
            "AWS_ACCESS_KEY_ID=\"test\"\n"
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn test_sweep_stale_part_files_age_symlink_and_missing_dir_guards() {
        use std::time::{Duration, SystemTime};

        let sandbox = unique_test_sandbox("sweep_parts");
        let missing_dir = sandbox.join("does_not_exist");
        assert_eq!(
            sweep_stale_part_files(&missing_dir, STALE_PART_FILE_MAX_AGE).unwrap(),
            0,
            "missing directory must return Ok(0) gracefully"
        );

        let dl_dir = sandbox.join("mobile_downloads");
        std::fs::create_dir_all(&dl_dir).unwrap();

        let now = SystemTime::now();
        let old_mtime = now - Duration::from_secs(25 * 60 * 60);
        let young_mtime = now - Duration::from_secs(2 * 60 * 60);
        let future_mtime = now + Duration::from_secs(60 * 60);

        // 1. Stale .s3nomi.part* files (> 24h old) -> must be swept
        let stale_atomic_part = dl_dir.join(".report.pdf.4242.0123456789abcdef.s3nomi.part");
        {
            let f = std::fs::File::create(&stale_atomic_part).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        let stale_prefix_part = dl_dir.join(".s3nomi.part.orphan_tmp");
        {
            let f = std::fs::File::create(&stale_prefix_part).unwrap();
            f.set_modified(old_mtime).unwrap();
        }

        // 2. Young (< 24h) and future-timestamped .s3nomi.part* files -> must be preserved
        let young_part = dl_dir.join(".fresh.bin.4242.fedcba9876543210.s3nomi.part");
        {
            let f = std::fs::File::create(&young_part).unwrap();
            f.set_modified(young_mtime).unwrap();
        }
        let future_part = dl_dir.join(".clock_skew.bin.4242.1111222233334444.s3nomi.part");
        {
            let f = std::fs::File::create(&future_part).unwrap();
            f.set_modified(future_mtime).unwrap();
        }

        // 3. Normal non-.s3nomi.part* files (> 24h old) -> must be preserved regardless of age
        let old_normal = dl_dir.join("quarterly_report.pdf");
        {
            let f = std::fs::File::create(&old_normal).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        let old_dotfile = dl_dir.join(".hidden_notes.txt");
        {
            let f = std::fs::File::create(&old_dotfile).unwrap();
            f.set_modified(old_mtime).unwrap();
        }

        // 4. Directory named like a part file -> must be skipped
        let dir_named_part = dl_dir.join(".subdir.s3nomi.part");
        std::fs::create_dir_all(&dir_named_part).unwrap();

        // 5. Symlinked .s3nomi.part* entry -> must be skipped without deleting target
        let outside_dir = sandbox.join("outside_secret");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let protected_target = outside_dir.join("victim.txt");
        {
            let f = std::fs::File::create(&protected_target).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_part = dl_dir.join(".evil.4242.aaaaaaaaaaaaaaaa.s3nomi.part");
            symlink(&protected_target, &sym_part).unwrap();
        }

        let swept = sweep_stale_part_files_at(&dl_dir, STALE_PART_FILE_MAX_AGE, now).unwrap();
        assert_eq!(swept, 2);

        assert!(!stale_atomic_part.exists());
        assert!(!stale_prefix_part.exists());
        assert!(young_part.exists());
        assert!(future_part.exists());
        assert!(old_normal.exists());
        assert!(old_dotfile.exists());
        assert!(dir_named_part.exists());
        assert!(
            protected_target.exists(),
            "symlinked .s3nomi.part* must never delete symlink target"
        );
        #[cfg(unix)]
        assert!(
            dl_dir
                .join(".evil.4242.aaaaaaaaaaaaaaaa.s3nomi.part")
                .symlink_metadata()
                .is_ok(),
            "symlink entry itself must be skipped by sweep"
        );

        // Also exercise real-clock wrapper `sweep_stale_part_files` directly
        let swept_real = sweep_stale_part_files(&dl_dir, STALE_PART_FILE_MAX_AGE).unwrap();
        assert_eq!(swept_real, 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = sandbox.join("sym_downloads");
            symlink(&dl_dir, &sym_dir).unwrap();
            let err = sweep_stale_part_files(&sym_dir, STALE_PART_FILE_MAX_AGE).unwrap_err();
            assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        }

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn test_sweep_stale_part_files_bounded_nested_subdirectory_traversal() {
        use std::os::unix::fs::symlink;
        use std::time::{Duration, SystemTime};

        let sandbox = unique_test_sandbox("sweep_nested");
        let dl_dir = sandbox.join("downloads");
        std::fs::create_dir_all(&dl_dir).unwrap();

        let now = SystemTime::now();
        let old_mtime = now - Duration::from_secs(26 * 60 * 60);
        let make_stale = |p: &std::path::Path| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(p).unwrap();
            f.set_modified(old_mtime).unwrap();
        };

        // 1. Nested folder-download subdirectory orphans (`PosixDirectoryDownloadSink`) at
        //    depths 1..=MAX_SWEEP_SUBDIR_DEPTH must be swept.
        let mut nested = dl_dir.clone();
        for d in 1..=MAX_SWEEP_SUBDIR_DEPTH {
            nested = nested.join(format!("lvl{d}"));
            make_stale(&nested.join(format!(".deep{d}.bin.4242.deadbeefcafebabe.s3nomi.part")));
        }
        // 2. Beyond max depth -> must be preserved.
        let beyond = nested.join(format!("lvl{}", MAX_SWEEP_SUBDIR_DEPTH + 1));
        let beyond_part = beyond.join(".toodeep.bin.4242.deadbeefcafebabe.s3nomi.part");
        make_stale(&beyond_part);

        // 3. Symlinked subdirectory containing a stale part file -> never traversed.
        let outside_dir = sandbox.join("outside_secret");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_part = outside_dir.join(".outside.bin.4242.deadbeefcafebabe.s3nomi.part");
        make_stale(&outside_part);
        symlink(&outside_dir, dl_dir.join("linked_sub")).unwrap();

        // 4. Young nested part file -> preserved.
        let young_nested = dl_dir.join("lvl1/.fresh.bin.4242.0123456789abcdef.s3nomi.part");
        std::fs::create_dir_all(young_nested.parent().unwrap()).unwrap();
        {
            let f = std::fs::File::create(&young_nested).unwrap();
            f.set_modified(now - Duration::from_secs(60)).unwrap();
        }

        let swept = sweep_stale_part_files_at(&dl_dir, STALE_PART_FILE_MAX_AGE, now).unwrap();
        assert_eq!(swept, MAX_SWEEP_SUBDIR_DEPTH);
        for d in 1..=MAX_SWEEP_SUBDIR_DEPTH {
            let mut p = dl_dir.clone();
            for i in 1..=d {
                p = p.join(format!("lvl{i}"));
            }
            assert!(
                !p.join(format!(".deep{d}.bin.4242.deadbeefcafebabe.s3nomi.part"))
                    .exists(),
                "depth-{d} nested stale part must be swept"
            );
        }
        assert!(
            beyond_part.exists(),
            "stale part beyond MAX_SWEEP_SUBDIR_DEPTH must be preserved"
        );
        assert!(
            outside_part.exists(),
            "stale part behind a symlinked subdirectory must never be touched"
        );
        assert!(
            young_nested.exists(),
            "young nested part file must be preserved"
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    /// `32.15`: an intermediate subdirectory swapped to a symlink AFTER the parent directory
    /// descriptor is open must NOT redirect the anchored sweep outside `dir` — the old
    /// path-based DFS re-resolved `PathBuf`s and would have followed the swap. The anchored
    /// `openat(O_DIRECTORY | O_NOFOLLOW)` descent refuses it, and a leaf swapped to a symlink
    /// fails the anchored `openat(O_NOFOLLOW)` + `(st_dev, st_ino)` verification.
    #[cfg(unix)]
    #[test]
    fn test_sweep_anchored_dirfd_rejects_mid_traversal_symlink_swap() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{symlink, OpenOptionsExt};
        use std::time::{Duration, SystemTime};

        let sandbox = unique_test_sandbox("sweep_anchored_swap");
        let dl_dir = sandbox.join("downloads");
        std::fs::create_dir_all(dl_dir.join("sub")).unwrap();

        let outside_dir = sandbox.join("outside_secret");
        std::fs::create_dir_all(&outside_dir).unwrap();

        let now = SystemTime::now();
        let old_mtime = now - Duration::from_secs(26 * 60 * 60);
        let make_stale = |p: &std::path::Path| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let f = std::fs::File::create(p).unwrap();
            f.set_modified(old_mtime).unwrap();
        };

        // Legit stale part inside the real subdir (must be swept via the anchored fd).
        let inside_part = dl_dir.join("sub/.inside.bin.4242.cafebabecafebabe.s3nomi.part");
        make_stale(&inside_part);
        // Stale parts behind the swap (subdir -> outside, leaf -> victim) must survive.
        let outside_part = outside_dir.join(".outside.bin.4242.deadbeefdeadbeef.s3nomi.part");
        make_stale(&outside_part);
        let victim = outside_dir.join("victim.txt");
        make_stale(&victim);

        // Open the parent dir fd exactly like the anchored sweep root does.
        let parent_fd_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&dl_dir)
            .unwrap();
        assert!(sweep_open_anchored_dir_fd(
            parent_fd_file.as_raw_fd(),
            std::path::Path::new("sub")
        )
        .unwrap()
        .is_some());

        // Attacker swaps the subdir to a symlink and adds a symlinked part leaf.
        std::fs::remove_dir_all(dl_dir.join("sub")).unwrap();
        symlink(&outside_dir, dl_dir.join("sub")).unwrap();
        symlink(
            &victim,
            dl_dir.join(".evil.4242.1212121212121212.s3nomi.part"),
        )
        .unwrap();

        let mut stack: Vec<(std::fs::File, usize)> = Vec::new();
        let mut visited = 0usize;
        let removed = sweep_visit_dir_fd_unix(
            parent_fd_file,
            0,
            now,
            STALE_PART_FILE_MAX_AGE,
            &mut stack,
            &mut visited,
        );
        assert_eq!(
            removed, 0,
            "swapped subdir must not be traversed and symlinked leaf must not be unlinked"
        );
        assert!(
            stack.is_empty(),
            "symlinked subdir must never be pushed onto the fd stack"
        );
        assert!(
            outside_part.exists(),
            "anchored openat(O_NOFOLLOW) must prevent sweeps escaping via swapped subdir symlink"
        );
        assert!(
            victim.exists(),
            "symlinked .s3nomi.part leaf must never delete its target"
        );
        assert!(dl_dir
            .join(".evil.4242.1212121212121212.s3nomi.part")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());

        // Named pipe (`mkfifo`) matching `.s3nomi.part` must also be skipped non-blockingly
        // (`O_NONBLOCK` on `openat` guarantees even a post-`fstatat` FIFO swap never hangs).
        let fifo_part = dl_dir.join(".fifo.4242.3434343434343434.s3nomi.part");
        let fifo_c = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
            fifo_part.as_os_str(),
        ))
        .unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        assert_eq!(
            sweep_stale_part_files_at(&dl_dir, STALE_PART_FILE_MAX_AGE, now).unwrap(),
            0
        );
        assert!(fifo_part.symlink_metadata().is_ok());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_system_ostree_mount_point_normalization_and_safety_guards() {
        use std::io::{Read, Write};
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::path::Path;
        use std::time::{Duration, SystemTime};

        // Direct UID / mode helper checks for real-root (`trusted_root_uid == None`) enforcement.
        assert!(is_trusted_system_uid(0, None));
        #[cfg(not(target_os = "android"))]
        assert!(!is_trusted_system_uid(1000, None));
        #[cfg(target_os = "android")]
        assert!(is_trusted_system_uid(1000, None));
        assert!(!is_trusted_system_uid(1023, None));
        assert!(is_world_writable_non_sticky(0o40777));
        assert!(!is_world_writable_non_sticky(0o41777));
        assert!(!is_world_writable_non_sticky(0o40755));

        let sandbox = normalize_platform_system_root_path(&unique_test_sandbox("unix_sys_root"));

        // 1. Ostree relative `/home -> var/home` across full file/download/part/sweep lifecycle
        let rel_root = sandbox.join("ostree_rel");
        let rel_var_home_alice_dl = rel_root.join("var/home/alice/Downloads");
        std::fs::create_dir_all(&rel_var_home_alice_dl).unwrap();
        set_dir_tree_mode_0755(&rel_root).unwrap();
        symlink(Path::new("var/home"), rel_root.join("home")).unwrap();

        let alice_dl_via_home = rel_root.join("home/alice/Downloads");
        let validated_dl = validate_downloads_dir_path_with_system_root(
            &alice_dl_via_home.to_string_lossy(),
            Some(&rel_root),
        )
        .expect("ostree /home -> var/home Downloads dir must validate");
        assert_eq!(
            Path::new(&validated_dl),
            rel_var_home_alice_dl.as_path(),
            "Downloads dir should normalize to /var/home/alice/Downloads"
        );

        let target_via_home = alice_dl_via_home.join("nested/report.bin");
        verify_path_no_symlinks_with_system_root(&target_via_home, false, Some(&rel_root))
            .expect("verify_path_no_symlinks must accept ostree /home -> var/home");

        let resolved_target = validate_and_prepare_download_target_with_system_root(
            &target_via_home.to_string_lossy(),
            false,
            Some(&rel_root),
        )
        .expect("validate_and_prepare_download_target must create nested dir under /var/home");
        let canonical_dl_nested =
            std::fs::canonicalize(rel_var_home_alice_dl.join("nested")).unwrap();
        assert_eq!(resolved_target, canonical_dl_nested.join("report.bin"));

        let mut part = AtomicPartFile::create_sibling(&canonical_dl_nested, &target_via_home)
            .expect("AtomicPartFile::create_sibling in ostree parent");
        part.file_mut()
            .unwrap()
            .write_all(b"ostree-relative-ok")
            .unwrap();
        part.commit_to_target_with_system_root(
            &resolved_target,
            &target_via_home,
            false,
            Some(&rel_root),
        )
        .expect("commit_to_target must succeed under ostree /home -> var/home");
        assert_eq!(
            std::fs::read(&resolved_target).unwrap(),
            b"ostree-relative-ok"
        );

        let (mut read_f, read_len) = open_verified_regular_file_read_with_system_root(
            &target_via_home.to_string_lossy(),
            1024 * 1024,
            Some(&rel_root),
        )
        .expect("open_verified_regular_file_read must open file via ostree /home -> var/home");
        assert_eq!(read_len, b"ostree-relative-ok".len() as u64);
        let mut buf = Vec::new();
        read_f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"ostree-relative-ok");

        // Stale `.s3nomi.part` sweep through `/home/alice/Downloads/...`
        let now = SystemTime::now();
        let old_mtime = now - Duration::from_secs(26 * 60 * 60);
        let stale_part = alice_dl_via_home.join("nested/.stale.123.abcd.s3nomi.part");
        {
            let real_stale = rel_var_home_alice_dl.join("nested/.stale.123.abcd.s3nomi.part");
            let f = std::fs::File::create(&real_stale).unwrap();
            f.set_modified(old_mtime).unwrap();
        }
        let swept = sweep_stale_part_files_at_with_system_root(
            stale_part.parent().unwrap(),
            STALE_PART_FILE_MAX_AGE,
            now,
            Some(&rel_root),
        )
        .expect("sweep_stale_part_files_at must work through ostree /home -> var/home");
        assert_eq!(swept, 1);

        // 2. Ostree OS-style absolute `/home -> /var/home` under injected test root
        let abs_root = sandbox.join("ostree_abs");
        let abs_var_home_bob = abs_root.join("var/home/bob/Downloads");
        std::fs::create_dir_all(&abs_var_home_bob).unwrap();
        set_dir_tree_mode_0755(&abs_root).unwrap();
        symlink(Path::new("/var/home"), abs_root.join("home")).unwrap();

        let bob_dl = abs_root.join("home/bob/Downloads");
        assert_eq!(
            validate_downloads_dir_path_with_system_root(
                &bob_dl.to_string_lossy(),
                Some(&abs_root)
            )
            .unwrap(),
            abs_var_home_bob.to_string_lossy()
        );
        let bob_file_real = abs_var_home_bob.join("notes.txt");
        std::fs::write(&bob_file_real, b"ostree-absolute-ok").unwrap();
        let bob_file_via_home = bob_dl.join("notes.txt");
        let (_, bob_len) = open_verified_regular_file_read_with_system_root(
            &bob_file_via_home.to_string_lossy(),
            4096,
            Some(&abs_root),
        )
        .expect("absolute /var/home symlink target under system_root must open");
        assert_eq!(bob_len, b"ostree-absolute-ok".len() as u64);

        // 3. Reject non-system user symlink inside `/home/user/evil_link/file` and leaf symlink (`O_NOFOLLOW`)
        let outside_dir = sandbox.join("outside_secret");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let secret_file = outside_dir.join("secret.txt");
        std::fs::write(&secret_file, b"TOP_SECRET").unwrap();

        symlink(&outside_dir, rel_var_home_alice_dl.join("evil_link")).unwrap();
        let evil_ancestor_path = alice_dl_via_home.join("evil_link/secret.txt");
        assert_eq!(
            verify_path_no_symlinks_with_system_root(&evil_ancestor_path, false, Some(&rel_root))
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            open_verified_regular_file_read_with_system_root(
                &evil_ancestor_path.to_string_lossy(),
                4096,
                Some(&rel_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        let leaf_sym = alice_dl_via_home.join("leaf_sym.txt");
        symlink(&secret_file, rel_var_home_alice_dl.join("leaf_sym.txt")).unwrap();
        assert_eq!(
            open_verified_regular_file_read_with_system_root(
                &leaf_sym.to_string_lossy(),
                4096,
                Some(&rel_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        // 4. Mount-point prefixes: `/mnt`, `/media`, `/run/media`, `/var/roothome`, `/tmp`, `/etc`,
        //    and Android `/sdcard -> /storage/self/primary -> /storage/emulated/0`
        let mount_root = sandbox.join("mounts");
        std::fs::create_dir_all(mount_root.join("var/mnt/nas/bucket")).unwrap();
        std::fs::create_dir_all(mount_root.join("run")).unwrap();
        std::fs::create_dir_all(mount_root.join("var/run_media_real/bob/sd")).unwrap();
        std::fs::create_dir_all(mount_root.join("var/home/root/dl")).unwrap();
        std::fs::create_dir_all(mount_root.join("var/tmp_real/work")).unwrap();
        std::fs::create_dir_all(mount_root.join("var/etc_real/s3nomi")).unwrap();
        std::fs::create_dir_all(mount_root.join("storage/emulated/0/Download")).unwrap();
        std::fs::create_dir_all(mount_root.join("storage/self")).unwrap();
        set_dir_tree_mode_0755(&mount_root).unwrap();

        symlink(Path::new("var/mnt"), mount_root.join("mnt")).unwrap();
        symlink(Path::new("run/media"), mount_root.join("media")).unwrap();
        symlink(
            Path::new("/var/run_media_real"),
            mount_root.join("run/media"),
        )
        .unwrap();
        symlink(Path::new("home/root"), mount_root.join("var/roothome")).unwrap();
        symlink(Path::new("var/tmp_real"), mount_root.join("tmp")).unwrap();
        symlink(Path::new("var/etc_real"), mount_root.join("etc")).unwrap();
        symlink(
            Path::new("/storage/emulated/0"),
            mount_root.join("storage/self/primary"),
        )
        .unwrap();
        symlink(
            Path::new("/storage/self/primary"),
            mount_root.join("sdcard"),
        )
        .unwrap();

        std::fs::write(mount_root.join("var/mnt/nas/bucket/a.bin"), b"mnt").unwrap();
        std::fs::write(mount_root.join("var/run_media_real/bob/sd/b.bin"), b"media").unwrap();
        std::fs::write(mount_root.join("var/home/root/dl/c.bin"), b"roothome").unwrap();
        std::fs::write(mount_root.join("var/tmp_real/work/d.bin"), b"tmp").unwrap();
        std::fs::write(mount_root.join("var/etc_real/s3nomi/e.bin"), b"etc").unwrap();
        std::fs::write(
            mount_root.join("storage/emulated/0/Download/f.bin"),
            b"sdcard",
        )
        .unwrap();

        for (p, expected_len) in [
            (mount_root.join("mnt/nas/bucket/a.bin"), 3u64),
            (mount_root.join("media/bob/sd/b.bin"), 5u64),
            (mount_root.join("run/media/bob/sd/b.bin"), 5u64),
            (mount_root.join("var/roothome/dl/c.bin"), 8u64),
            (mount_root.join("tmp/work/d.bin"), 3u64),
            (mount_root.join("etc/s3nomi/e.bin"), 3u64),
            (mount_root.join("sdcard/Download/f.bin"), 6u64),
        ] {
            let (_, len) = open_verified_regular_file_read_with_system_root(
                &p.to_string_lossy(),
                4096,
                Some(&mount_root),
            )
            .unwrap_or_else(|e| panic!("expected {} to succeed, got: {e:?}", p.display()));
            assert_eq!(len, expected_len);
        }

        // Also verify direct 1-hop Android `/sdcard -> /storage/emulated/0`
        let android_direct_root = sandbox.join("android_direct");
        std::fs::create_dir_all(android_direct_root.join("storage/emulated/0/Download")).unwrap();
        set_dir_tree_mode_0755(&android_direct_root).unwrap();
        symlink(
            Path::new("/storage/emulated/0"),
            android_direct_root.join("sdcard"),
        )
        .unwrap();
        std::fs::write(
            android_direct_root.join("storage/emulated/0/Download/g.bin"),
            b"sdcard-direct",
        )
        .unwrap();
        let (_, sd_direct_len) = open_verified_regular_file_read_with_system_root(
            &android_direct_root
                .join("sdcard/Download/g.bin")
                .to_string_lossy(),
            4096,
            Some(&android_direct_root),
        )
        .expect("1-hop Android /sdcard -> /storage/emulated/0 must succeed");
        assert_eq!(sd_direct_len, b"sdcard-direct".len() as u64);

        // User-created symlink under `/mnt` must still be rejected
        symlink(&outside_dir, mount_root.join("var/mnt/evil_mount")).unwrap();
        assert_eq!(
            verify_path_no_symlinks_with_system_root(
                &mount_root.join("mnt/evil_mount/secret.txt"),
                false,
                Some(&mount_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        // 5. World-writable target directory WITHOUT sticky bit (`0o777`) MUST BE REJECTED,
        //    whereas sticky world-writable (`0o1777`, e.g. `/tmp`) MUST BE ACCEPTED.
        let perm_root = sandbox.join("perm_check");
        let perm_target = perm_root.join("var/tmp_target");
        std::fs::create_dir_all(perm_target.join("sub")).unwrap();
        set_dir_tree_mode_0755(&perm_root).unwrap();
        std::fs::write(perm_target.join("sub/file.bin"), b"sticky-ok").unwrap();
        symlink(Path::new("var/tmp_target"), perm_root.join("tmp")).unwrap();

        std::fs::set_permissions(&perm_target, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            open_verified_regular_file_read_with_system_root(
                &perm_root.join("tmp/sub/file.bin").to_string_lossy(),
                4096,
                Some(&perm_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity,
            "non-sticky world-writable 0o777 target directory must be rejected"
        );
        assert_eq!(
            validate_downloads_dir_path_with_system_root(
                &perm_root.join("tmp/sub").to_string_lossy(),
                Some(&perm_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        std::fs::set_permissions(&perm_target, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let (_, sticky_len) = open_verified_regular_file_read_with_system_root(
            &perm_root.join("tmp/sub/file.bin").to_string_lossy(),
            4096,
            Some(&perm_root),
        )
        .expect("sticky world-writable 0o1777 target directory (like /tmp) must be accepted");
        assert_eq!(sticky_len, b"sticky-ok".len() as u64);

        // Intermediate directory of a multi-component system symlink (`/var` for `/var/roothome`)
        // that is non-sticky world-writable (`0o777`) MUST also be rejected.
        let unsafe_parent_root = sandbox.join("unsafe_parent");
        let unsafe_var_dir = unsafe_parent_root.join("var");
        let safe_target_root = unsafe_parent_root.join("sysroot/roothome");
        std::fs::create_dir_all(&unsafe_var_dir).unwrap();
        std::fs::create_dir_all(&safe_target_root).unwrap();
        std::fs::write(safe_target_root.join("note.txt"), b"blocked").unwrap();
        symlink(&safe_target_root, unsafe_var_dir.join("roothome")).unwrap();
        std::fs::set_permissions(&unsafe_var_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            open_verified_regular_file_read_with_system_root(
                &unsafe_parent_root
                    .join("var/roothome/note.txt")
                    .to_string_lossy(),
                4096,
                Some(&unsafe_parent_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity,
            "non-sticky world-writable intermediate /var parent must reject /var/roothome symlink"
        );
        let _ = std::fs::set_permissions(&unsafe_var_dir, std::fs::Permissions::from_mode(0o755));

        // 6. Relative symlink escaping `system_root` (`../outside_secret`) and symlink cycle must be rejected
        let escape_root = sandbox.join("escape_check");
        std::fs::create_dir_all(&escape_root).unwrap();
        symlink(Path::new("../outside_secret"), escape_root.join("home")).unwrap();
        assert_eq!(
            verify_path_no_symlinks_with_system_root(
                &escape_root.join("home/secret.txt"),
                false,
                Some(&escape_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        let cycle_root = sandbox.join("cycle_check");
        std::fs::create_dir_all(cycle_root.join("var")).unwrap();
        symlink(Path::new("var/home"), cycle_root.join("home")).unwrap();
        symlink(Path::new("../home"), cycle_root.join("var/home")).unwrap();
        assert_eq!(
            verify_path_no_symlinks_with_system_root(
                &cycle_root.join("home/alice/file.txt"),
                false,
                Some(&cycle_root),
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        let _ = std::fs::set_permissions(&perm_target, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn test_contains_unsafe_path_control_bidi_zw_and_unicode_tags() {
        assert!(contains_unsafe_path_control_or_bidi(
            "invoice_\u{202e}fdp.exe"
        ));
        assert!(contains_unsafe_path_control_or_bidi("dir/\u{e0041}tag"));
        assert!(contains_unsafe_path_control_or_bidi("dir/\u{00ad}soft"));
        assert!(contains_unsafe_path_control_or_bidi("dir/\u{2061}fn"));
        assert!(contains_unsafe_path_control_or_bidi("dir/\u{fff9}inter"));
        assert!(!contains_unsafe_path_control_or_bidi(
            "safe/rapport_été 2026.pdf"
        ));
        assert_eq!(
            validate_downloads_dir_path("/tmp/downloads\u{e0041}")
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn apple_private_app_dir_resolves_application_support_and_rejects_documents() {
        let sandbox = unique_test_sandbox("apple_app_support_dir");
        let app_support = sandbox.join("Users/alice/Library/Application Support");
        std::fs::create_dir_all(&app_support).unwrap();
        let resolved = resolve_apple_app_private_s3nomi_dir_from_dirs(
            Some(app_support.clone()),
            None,
            None,
            &sandbox,
        )
        .unwrap();
        assert_eq!(resolved, app_support.join("s3nomi"));

        let fallback_home = sandbox.join("Users/bob");
        let fallback_resolved = resolve_apple_app_private_s3nomi_dir_from_dirs(
            None,
            None,
            Some(fallback_home.clone()),
            &sandbox,
        )
        .unwrap();
        assert_eq!(
            fallback_resolved,
            fallback_home
                .join("Library")
                .join("Application Support")
                .join("s3nomi")
        );

        let docs_err = resolve_apple_app_private_s3nomi_dir_from_dirs(
            Some(sandbox.join("Container/Documents")),
            None,
            None,
            &sandbox,
        )
        .expect_err("app-private config dir must never resolve inside user-exposed Documents/");
        assert_eq!(docs_err.code, S3nomiErrorCode::FilesystemSecurity);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm_file = sandbox.join("overly_open_secret.s3nomi-kit");
            std::fs::write(&perm_file, b"secret-kit").unwrap();
            std::fs::set_permissions(&perm_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                enforce_private_file_security_after_commit(&perm_file).unwrap(),
                PrivateAclDisposition::Enforced
            );
            let tight_mode = std::fs::symlink_metadata(&perm_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(tight_mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apple_backup_exclusion_xattr_applied_to_private_dir_and_sealed_profile() {
        let sandbox = unique_test_sandbox("macos_backup_xattr");
        let cfg_dir = sandbox.join("Application Support").join("s3nomi");
        let profile_path = cfg_dir.join(SEALED_PROFILE_FILENAME);
        let written_str =
            write_sealed_profile_atomic(&profile_path, b"sealed-profile-macos-test").unwrap();
        let written_path = std::path::Path::new(&written_str);

        assert!(
            has_apple_backup_exclusion_xattr(&cfg_dir),
            "app-private macOS directory must carry backup exclusion xattr"
        );
        assert!(
            has_apple_backup_exclusion_xattr(written_path),
            "sealed profile file on macOS must carry backup exclusion xattr"
        );
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(windows)]
    #[test]
    fn windows_ntfs_owner_only_dacl_exclusive_part_and_junction_rejection() {
        use std::io::Write;
        use std::os::windows::io::AsRawHandle;

        let sandbox = unique_test_sandbox("win32_ntfs_guards");
        let real_sub = sandbox.join("real_target_dir");
        std::fs::create_dir_all(&real_sub).unwrap();
        let outside_secret = real_sub.join("secret.s3nomi-profile.v3");
        std::fs::write(&outside_secret, b"secret-data").unwrap();

        let cfg_dir = sandbox.join("app_data").join("s3nomi");
        let profile_path = cfg_dir.join(SEALED_PROFILE_FILENAME);
        let written_str =
            write_sealed_profile_atomic(&profile_path, b"sealed-profile-win32-test").unwrap();
        let written_path = std::path::Path::new(&written_str);

        let dir_handle = win32_security::open_handle_reparse_safe(
            &cfg_dir,
            win32_security::READ_CONTROL | win32_security::FILE_READ_ATTRIBUTES,
            win32_security::FILE_SHARE_ALL,
        )
        .unwrap();
        assert!(
            win32_security::is_win32_dacl_protected_on_handle(
                dir_handle.as_raw_handle(),
                "cfg_dir"
            )
            .unwrap(),
            "private s3nomi directory must set SE_DACL_PROTECTED"
        );
        win32_security::verify_win32_owner_only_dacl_on_handle(
            dir_handle.as_raw_handle(),
            "cfg_dir",
        )
        .unwrap();

        let prof_handle = win32_security::open_handle_reparse_safe(
            written_path,
            win32_security::READ_CONTROL | win32_security::FILE_READ_ATTRIBUTES,
            win32_security::FILE_SHARE_ALL,
        )
        .unwrap();
        assert!(win32_security::is_win32_dacl_protected_on_handle(
            prof_handle.as_raw_handle(),
            "sealed_profile"
        )
        .unwrap());
        win32_security::verify_win32_owner_only_dacl_on_handle(
            prof_handle.as_raw_handle(),
            "sealed_profile",
        )
        .unwrap();
        assert!(win32_security::is_win32_not_content_indexed_on_handle(
            prof_handle.as_raw_handle()
        )
        .unwrap());

        let part_target = sandbox.join("secret_export.s3nomi-kit");
        let mut part = AtomicPartFile::create_sibling(&sandbox, &part_target).unwrap();
        part.file_mut()
            .unwrap()
            .write_all(b"half-decrypted")
            .unwrap();
        let open_err = std::fs::File::open(part.path())
            .expect_err("concurrent open of in-flight .s3nomi.part must fail under share_mode(0)");
        assert_eq!(open_err.raw_os_error(), Some(32));
        drop(part);

        let daemon_file = sandbox.join("credentials.env");
        let mut df = open_secure_daemon_file_write(&daemon_file).unwrap();
        df.write_all(b"AWS_ACCESS_KEY_ID=\"TEST\"\n").unwrap();
        df.sync_all().unwrap();
        drop(df);
        assert!(read_secure_daemon_file_to_string(&daemon_file, 4096)
            .unwrap()
            .contains("TEST"));

        let icacls_status = std::process::Command::new("icacls")
            .arg(&daemon_file)
            .args(["/grant", "*S-1-1-0:(R)"])
            .status()
            .expect("invoke icacls");
        assert!(icacls_status.success(), "icacls /grant Everyone failed");
        let unsafe_err = read_secure_daemon_file_to_string(&daemon_file, 4096)
            .expect_err("world-readable NTFS DACL must fail closed");
        assert_eq!(unsafe_err.code, S3nomiErrorCode::FilesystemSecurity);

        assert_eq!(
            enforce_private_file_security_after_commit(&daemon_file).unwrap(),
            PrivateAclDisposition::Enforced
        );
        assert!(read_secure_daemon_file_to_string(&daemon_file, 4096)
            .unwrap()
            .contains("TEST"));

        let junction_dir = sandbox.join("evil_junction");
        let mklink_status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction_dir)
            .arg(&real_sub)
            .status()
            .expect("invoke cmd /C mklink /J");
        assert!(mklink_status.success(), "mklink /J failed");

        let junction_file = junction_dir.join("secret.s3nomi-profile.v3");
        let read_err = open_verified_regular_file_read(&junction_file.to_string_lossy(), 4096)
            .expect_err("NTFS junction read must fail closed");
        assert_eq!(read_err.code, S3nomiErrorCode::FilesystemSecurity);

        let write_err = validate_and_prepare_download_target(
            &junction_dir.join("clobber.bin").to_string_lossy(),
            true,
        )
        .expect_err("NTFS junction download target must fail closed");
        assert_eq!(write_err.code, S3nomiErrorCode::FilesystemSecurity);

        let _ = std::fs::remove_dir(&junction_dir);
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn non_acl_removable_fs_chmod_classifier_tolerates_only_owned_removable_volumes() {
        for fs_magic in [
            0x4d44i64,   // MSDOS_SUPER_MAGIC (vfat / FAT32)
            0x2011_bab0, // EXFAT_SUPER_MAGIC
            0x5346_544e, // NTFS_SB_MAGIC
            0x7366_746e, // NTFS3_SUPER_MAGIC
            0x6573_5546, // FUSE_SUPER_MAGIC
        ] {
            for errno in [libc::EPERM, libc::EOPNOTSUPP, libc::ENOTSUP, libc::ENOSYS] {
                assert!(
                    is_unix_non_acl_removable_fs_chmod_error(
                        Some(errno),
                        1000,
                        1000,
                        Some(fs_magic)
                    ),
                    "expected removable fs 0x{fs_magic:x} with errno {errno} to be tolerated"
                );
            }
            // Foreign UID must always fail closed.
            assert!(!is_unix_non_acl_removable_fs_chmod_error(
                Some(libc::EPERM),
                0,
                1000,
                Some(fs_magic)
            ));
            // Non-ACL errno (e.g. EACCES, EROFS, EIO) must always fail closed.
            for bad_errno in [libc::EACCES, libc::EROFS, libc::EIO, libc::EBADF] {
                assert!(!is_unix_non_acl_removable_fs_chmod_error(
                    Some(bad_errno),
                    1000,
                    1000,
                    Some(fs_magic)
                ));
            }
            assert!(!is_unix_non_acl_removable_fs_chmod_error(
                None,
                1000,
                1000,
                Some(fs_magic)
            ));
        }

        // Real POSIX filesystems and FUSE_CTL / unknown statfs must always fail closed.
        for posix_or_ctl_magic in [
            0xef53i64,   // ext4
            0x0102_1994, // tmpfs
            0x5846_5342, // xfs
            0x9123_683e, // btrfs
            0x2fc1_2fc1, // zfs
            0x6573_5543, // FUSE_CTL (must NOT be treated as removable volume)
        ] {
            assert!(!is_unix_non_acl_removable_fs_chmod_error(
                Some(libc::EPERM),
                1000,
                1000,
                Some(posix_or_ctl_magic)
            ));
        }
        assert!(!is_unix_non_acl_removable_fs_chmod_error(
            Some(libc::EPERM),
            1000,
            1000,
            None
        ));

        // macOS fstypename matcher checks (including macFUSE / OSXFUSE / fusefs / fuse-t / ntfs-3g).
        for accepted in [
            b"msdos\0\0\0".as_slice(),
            b"exfat\0".as_slice(),
            b"NTFS\0".as_slice(),
            b"macfuse\0".as_slice(),
            b"osxfuse\0".as_slice(),
            b"fusefs\0".as_slice(),
            b"fuse-t\0".as_slice(),
            b"ntfs-3g\0".as_slice(),
            b"macfuse_exfat\0".as_slice(),
            b"OSXFUSE_ntfs\0".as_slice(),
            b"fusefs_ntfs\0".as_slice(),
        ] {
            assert!(
                is_macos_non_acl_fs_type_name(accepted),
                "expected macOS fs type {:?} to be accepted",
                String::from_utf8_lossy(accepted)
            );
        }
        for rejected in [
            b"".as_slice(),
            b"\0\0".as_slice(),
            b"apfs\0".as_slice(),
            b"hfs\0".as_slice(),
            b"tmpfs\0".as_slice(),
            b"devfs\0".as_slice(),
            b"autofs\0".as_slice(),
            b"macfuseevil\0".as_slice(),
        ] {
            assert!(
                !is_macos_non_acl_fs_type_name(rejected),
                "expected macOS fs type {:?} to be rejected",
                String::from_utf8_lossy(rejected)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn remove_dir_all_no_follow_unlinks_symlinks_without_deleting_external_targets() {
        let sandbox = unique_test_sandbox("rm_no_follow");
        let external = sandbox.join("external_target");
        std::fs::create_dir_all(&external).unwrap();
        let sentinel = external.join("keep_me.txt");
        std::fs::write(&sentinel, b"important").unwrap();

        // Refusing a symlinked root directory leaves both the link target and sentinel intact.
        let root_link = sandbox.join("root_link");
        std::os::unix::fs::symlink(&external, &root_link).unwrap();
        let err = remove_dir_all_no_follow(&root_link).unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(root_link.symlink_metadata().is_ok());
        assert!(sentinel.exists());

        // Non-existent root returns Ok(()).
        remove_dir_all_no_follow(&sandbox.join("does_not_exist")).unwrap();

        // Nested symlinks inside a real deeply nested tree are unlinked without traversing into
        // `external`.
        let tree = sandbox.join("srv_dir");
        let deep = tree.join("a/b/c/d/e/f");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("file.txt"), b"ok").unwrap();
        std::os::unix::fs::symlink(&external, deep.join("ext_link")).unwrap();
        std::os::unix::fs::symlink(&external, tree.join("a/ext_dir_link")).unwrap();
        std::os::unix::fs::symlink(&sentinel, tree.join("file_link")).unwrap();
        std::os::unix::fs::symlink(deep.join("nonexistent"), tree.join("dangling_link")).unwrap();

        remove_dir_all_no_follow(&tree).unwrap();
        assert!(!tree.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"important");

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn remove_dir_all_no_follow_rejects_regular_file_and_symlinked_parent() {
        let sandbox = unique_test_sandbox("rm_no_follow_guards");
        let real_parent = sandbox.join("real_parent");
        let target_dir = real_parent.join("target_dir");
        std::fs::create_dir_all(&target_dir).unwrap();
        let sentinel = target_dir.join("keep.txt");
        std::fs::write(&sentinel, b"stay").unwrap();

        // Regular file root must be refused without deleting it.
        let err = remove_dir_all_no_follow(&sentinel).unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"stay");

        // Symlinked immediate parent must be refused by O_NOFOLLOW parent open.
        let parent_link = sandbox.join("parent_link");
        std::os::unix::fs::symlink(&real_parent, &parent_link).unwrap();
        let err = remove_dir_all_no_follow(&parent_link.join("target_dir")).unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(target_dir.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"stay");

        // Missing root parent returns Ok(()).
        remove_dir_all_no_follow(&sandbox.join("missing_parent/child")).unwrap();

        // Invalid trailing dot / root components fail closed.
        assert_eq!(
            remove_dir_all_no_follow(std::path::Path::new("."))
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            remove_dir_all_no_follow(std::path::Path::new("/"))
                .unwrap_err()
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn prepare_canonical_download_target_omits_verbatim_prefix() {
        let sandbox = unique_test_sandbox("canon_no_verbatim");
        let target = sandbox.join("report.bin");
        let resolved =
            validate_and_prepare_download_target(target.to_str().unwrap(), false).unwrap();
        let resolved_str = resolved.to_string_lossy();
        assert!(
            !resolved_str.starts_with(r"\\?\"),
            "resolved download target must not retain Windows verbatim prefix: {resolved_str}"
        );
        assert_eq!(resolved.file_name().unwrap(), "report.bin");

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[cfg(unix)]
    #[test]
    fn open_secure_daemon_file_write_refuses_symlinks_and_writes_0600() {
        use std::os::unix::fs::PermissionsExt;
        let sandbox = unique_test_sandbox("daemon_file_write");
        let target = sandbox.join("external.txt");
        std::fs::write(&target, b"original").unwrap();
        let link = sandbox.join("credentials.env");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = open_secure_daemon_file_write(&link).unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert_eq!(std::fs::read(&target).unwrap(), b"original");

        let regular = sandbox.join("server.pid");
        let _f = open_secure_daemon_file_write(&regular).unwrap();
        let mode = std::fs::symlink_metadata(&regular)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}

#[cfg(test)]
mod adversarial_tests;
