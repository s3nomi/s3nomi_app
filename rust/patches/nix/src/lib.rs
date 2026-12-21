//! Minimal iOS-compatible `nix 0.31.3` shim for `saorsa-transport 0.38.2` and `zip 9.1.1`.
//!
//! Upstream `nix 0.31.3` gates macOS-only kernel-control constants (`libc::SYSPROTO_CONTROL`
//! and `libc::UTUN_OPT_IFNAME`) on `apple_targets` instead of `target_os = "macos"`, failing
//! compilation on `aarch64-apple-ios`. `saorsa-transport 0.38.2` only imports `nix::libc`,
//! and `zip 9.1.1` only uses `nix::fcntl::AT_FDCWD` and `nix::sys::stat::{FchmodatFlags, Mode,
//! fchmodat}` on macOS and BSD targets.

#[cfg(unix)]
pub extern crate libc;

#[cfg(all(unix, feature = "fs"))]
pub mod fcntl {
    use std::os::fd::BorrowedFd;

    // SAFETY: `AT_FDCWD` is a sentinel valid for the lifetime of the process in `*at(2)` calls.
    pub const AT_FDCWD: BorrowedFd<'static> = unsafe { BorrowedFd::borrow_raw(libc::AT_FDCWD) };
}

#[cfg(all(unix, feature = "fs"))]
pub mod sys {
    pub mod stat {
        use std::ffi::CString;
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::ffi::OsStrExt;
        use std::path::Path;

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct Mode(libc::mode_t);

        impl Mode {
            pub const fn from_bits_truncate(bits: libc::mode_t) -> Self {
                Self(bits & 0o7777)
            }

            pub const fn bits(self) -> libc::mode_t {
                self.0
            }
        }

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum FchmodatFlags {
            FollowSymlink,
            NoFollowSymlink,
        }

        pub fn fchmodat<Fd: AsFd>(
            dirfd: Fd,
            path: &Path,
            mode: Mode,
            flag: FchmodatFlags,
        ) -> std::io::Result<()> {
            let c_path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
            let atflag = match flag {
                FchmodatFlags::FollowSymlink => 0,
                FchmodatFlags::NoFollowSymlink => libc::AT_SYMLINK_NOFOLLOW,
            };
            // SAFETY: `c_path` is a valid NUL-terminated path and `dirfd` is a live `AsFd`
            // (or the `AT_FDCWD` sentinel).
            let rc = unsafe {
                libc::fchmodat(
                    dirfd.as_fd().as_raw_fd(),
                    c_path.as_ptr(),
                    mode.bits(),
                    atflag,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
    }
}
