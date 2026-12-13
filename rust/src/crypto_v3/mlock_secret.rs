//! Dedicated page-locked (`mlock` + `MADV_DONTDUMP` on Unix; `VirtualAlloc` + `VirtualLock` on
//! Windows) 256-bit secret memory container (`33.1`, `42.1.3`).
//!
//! On Unix native targets, allocates an anonymous private `mmap` page with best-effort
//! `libc::mlock` (ignoring `RLIMIT_MEMLOCK` failures gracefully) and `MADV_DONTDUMP` on Linux.
//! On Windows native targets, allocates a private committed `VirtualAlloc` page with best-effort
//! `VirtualLock` (falling back to unlocked `VirtualAlloc` page if working-set quota is exhausted),
//! and performs volatile byte-by-byte zeroization + a `SeqCst` compiler fence before `VirtualUnlock`
//! and `VirtualFree`. Falls back to `Box<Zeroizing<[u8; 32]>>` on `wasm32` or allocation failure.

use crate::crypto_v3::header::ct_eq_bytes;
use crate::errors::S3nomiError;
use std::fmt;
use std::sync::atomic::{compiler_fence, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(all(windows, not(target_arch = "wasm32")))]
mod win32_mem {
    use std::ffi::c_void;

    pub const MEM_COMMIT: u32 = 0x0000_1000;
    pub const MEM_RESERVE: u32 = 0x0000_2000;
    pub const MEM_RELEASE: u32 = 0x0000_8000;
    pub const PAGE_READWRITE: u32 = 0x04;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SystemInfo {
        pub dw_oem_id: u32,
        pub dw_page_size: u32,
        pub lp_minimum_application_address: *mut c_void,
        pub lp_maximum_application_address: *mut c_void,
        pub dw_active_processor_mask: usize,
        pub dw_number_of_processors: u32,
        pub dw_processor_type: u32,
        pub dw_allocation_granularity: u32,
        pub w_processor_level: u16,
        pub w_processor_revision: u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetSystemInfo(lp_system_info: *mut SystemInfo);
        pub fn VirtualAlloc(
            lp_address: *const c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut c_void;
        pub fn VirtualLock(lp_address: *const c_void, dw_size: usize) -> i32;
        pub fn VirtualUnlock(lp_address: *const c_void, dw_size: usize) -> i32;
        pub fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
    }
}

enum Secret32Backing {
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    Mmap {
        ptr: *mut u8,
        page_len: usize,
        mlocked: bool,
    },
    #[cfg(all(windows, not(target_arch = "wasm32")))]
    Virtual {
        ptr: *mut u8,
        page_len: usize,
        vlocked: bool,
    },
    Heap(Box<Zeroizing<[u8; 32]>>),
}

// SAFETY: `Secret32Backing::Mmap` and `Secret32Backing::Virtual` uniquely own private OS pages and
// are never aliased without `&self`/`&mut self`; `Secret32Backing::Heap` is `Box<Zeroizing<[u8; 32]>>`.
unsafe impl Send for Secret32Backing {}
unsafe impl Sync for Secret32Backing {}

/// Dedicated 256-bit secret buffer backed by an OS page (`mlock` on Unix, `VirtualAlloc` +
/// `VirtualLock` on Windows) or `Box<Zeroizing<[u8; 32]>>` fallback (`33.1`, `42.1.3`).
pub struct MlockedSecret32 {
    backing: Secret32Backing,
}

impl MlockedSecret32 {
    /// Installs `secret` into a dedicated page-locked OS page (or `Zeroizing<Box>` fallback)
    /// and zeroes the caller's stack copy.
    pub fn new(mut secret: [u8; 32]) -> Self {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        {
            if let Some(mmap_backing) = Self::try_alloc_mmap(&secret) {
                secret.zeroize();
                return Self {
                    backing: mmap_backing,
                };
            }
        }
        #[cfg(all(windows, not(target_arch = "wasm32")))]
        {
            if let Some(virtual_backing) = Self::try_alloc_virtual(&secret) {
                secret.zeroize();
                return Self {
                    backing: virtual_backing,
                };
            }
        }
        let mut boxed = Box::new(Zeroizing::new([0u8; 32]));
        boxed.copy_from_slice(&secret);
        secret.zeroize();
        Self {
            backing: Secret32Backing::Heap(boxed),
        }
    }

    /// Rejects all-zero `[0u8; 32]` inputs while zeroizing the caller's stack copy.
    pub fn try_new_nonzero(mut secret: [u8; 32]) -> Result<Self, S3nomiError> {
        let is_zero = ct_eq_bytes(&secret, &[0u8; 32]);
        if is_zero {
            secret.zeroize();
            return Err(S3nomiError::missing_vault_key(
                "All-zero 256-bit key material is rejected",
            ));
        }
        Ok(Self::new(secret))
    }

    #[cfg(all(unix, not(target_arch = "wasm32")))]
    fn try_alloc_mmap(secret: &[u8; 32]) -> Option<Secret32Backing> {
        let raw_page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_len = usize::try_from(raw_page_size).ok()?;
        if page_len < 32 {
            return None;
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr.is_null() || ptr == libc::MAP_FAILED {
            return None;
        }

        // Best-effort memory locking & core-dump exclusion: failure under tight
        // `RLIMIT_MEMLOCK` falls back gracefully while preserving volatile zeroize on drop.
        let mlocked = unsafe { libc::mlock(ptr, page_len) } == 0;
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = libc::madvise(ptr, page_len, libc::MADV_DONTDUMP);
        }

        unsafe {
            std::ptr::copy_nonoverlapping(secret.as_ptr(), ptr as *mut u8, 32);
        }
        Some(Secret32Backing::Mmap {
            ptr: ptr as *mut u8,
            page_len,
            mlocked,
        })
    }

    #[cfg(all(windows, not(target_arch = "wasm32")))]
    fn try_alloc_virtual(secret: &[u8; 32]) -> Option<Secret32Backing> {
        let mut sys_info: win32_mem::SystemInfo = unsafe { std::mem::zeroed() };
        unsafe {
            win32_mem::GetSystemInfo(&mut sys_info);
        }
        let page_len = (sys_info.dw_page_size as usize).max(4096);
        let ptr = unsafe {
            win32_mem::VirtualAlloc(
                std::ptr::null(),
                page_len,
                win32_mem::MEM_COMMIT | win32_mem::MEM_RESERVE,
                win32_mem::PAGE_READWRITE,
            )
        };
        if ptr.is_null() {
            return None;
        }

        // Best-effort `VirtualLock`: working-set quota exhaustion still keeps an isolated private
        // committed `VirtualAlloc` page that is deterministically scrubbed before `VirtualFree`.
        let vlocked = unsafe { win32_mem::VirtualLock(ptr, page_len) } != 0;
        unsafe {
            std::ptr::copy_nonoverlapping(secret.as_ptr(), ptr as *mut u8, 32);
        }
        Some(Secret32Backing::Virtual {
            ptr: ptr as *mut u8,
            page_len,
            vlocked,
        })
    }

    /// Returns an immutable reference to the underlying 32 secret bytes.
    #[inline]
    pub fn expose(&self) -> &[u8; 32] {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { ptr, page_len, .. } => {
                debug_assert!(!ptr.is_null() && *page_len >= 32);
                unsafe { &*(*ptr as *const [u8; 32]) }
            }
            #[cfg(all(windows, not(target_arch = "wasm32")))]
            Secret32Backing::Virtual { ptr, page_len, .. } => {
                debug_assert!(!ptr.is_null() && *page_len >= 32);
                unsafe { &*(*ptr as *const [u8; 32]) }
            }
            Secret32Backing::Heap(boxed) => boxed,
        }
    }

    /// Constant-time check that at least one byte is non-zero.
    #[inline]
    pub fn is_non_zero(&self) -> bool {
        !ct_eq_bytes(self.expose(), &[0u8; 32])
    }

    /// Returns `true` when backed by a dedicated anonymous `mmap` page (Unix).
    #[inline]
    pub fn is_mmap_backed(&self) -> bool {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { ptr, .. } => !ptr.is_null(),
            #[cfg(all(windows, not(target_arch = "wasm32")))]
            Secret32Backing::Virtual { .. } => false,
            Secret32Backing::Heap(_) => false,
        }
    }

    /// Returns `true` when backed by a dedicated OS virtual memory page (`mmap` on Unix or
    /// `VirtualAlloc` on Windows).
    #[inline]
    pub fn is_page_backed(&self) -> bool {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { ptr, .. } => !ptr.is_null(),
            #[cfg(all(windows, not(target_arch = "wasm32")))]
            Secret32Backing::Virtual { ptr, .. } => !ptr.is_null(),
            Secret32Backing::Heap(_) => false,
        }
    }

    /// Returns `true` when the backing page was successfully pinned in RAM via `libc::mlock`
    /// (Unix) or `VirtualLock` (Windows).
    #[inline]
    pub fn is_mlocked(&self) -> bool {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { mlocked, .. } => *mlocked,
            #[cfg(all(windows, not(target_arch = "wasm32")))]
            Secret32Backing::Virtual { vlocked, .. } => *vlocked,
            Secret32Backing::Heap(_) => false,
        }
    }
}

impl Zeroize for MlockedSecret32 {
    fn zeroize(&mut self) {
        match &mut self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { ptr, page_len, .. } => {
                if !ptr.is_null() && *page_len >= 32 {
                    unsafe {
                        std::slice::from_raw_parts_mut(*ptr, 32).zeroize();
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            #[cfg(all(windows, not(target_arch = "wasm32")))]
            Secret32Backing::Virtual { ptr, page_len, .. } => {
                if !ptr.is_null() && *page_len >= 32 {
                    for idx in 0..32 {
                        unsafe {
                            std::ptr::write_volatile((*ptr).add(idx), 0u8);
                        }
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            Secret32Backing::Heap(boxed) => {
                boxed.zeroize();
            }
        }
    }
}

impl Drop for MlockedSecret32 {
    fn drop(&mut self) {
        self.zeroize();
        compiler_fence(Ordering::SeqCst);
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let Secret32Backing::Mmap {
            ptr,
            page_len,
            mlocked,
        } = &mut self.backing
        {
            if !ptr.is_null() && *page_len > 0 {
                if *mlocked {
                    unsafe {
                        libc::munlock(*ptr as *const libc::c_void, *page_len);
                    }
                    *mlocked = false;
                }
                unsafe {
                    libc::munmap(*ptr as *mut libc::c_void, *page_len);
                }
                *ptr = std::ptr::null_mut();
                *page_len = 0;
            }
        }
        #[cfg(all(windows, not(target_arch = "wasm32")))]
        if let Secret32Backing::Virtual {
            ptr,
            page_len,
            vlocked,
        } = &mut self.backing
        {
            if !ptr.is_null() && *page_len > 0 {
                if *vlocked {
                    unsafe {
                        win32_mem::VirtualUnlock(*ptr as *const std::ffi::c_void, *page_len);
                    }
                    *vlocked = false;
                }
                unsafe {
                    win32_mem::VirtualFree(
                        *ptr as *mut std::ffi::c_void,
                        0,
                        win32_mem::MEM_RELEASE,
                    );
                }
                *ptr = std::ptr::null_mut();
                *page_len = 0;
            }
        }
    }
}

impl ZeroizeOnDrop for MlockedSecret32 {}

impl Clone for MlockedSecret32 {
    fn clone(&self) -> Self {
        Self::new(*self.expose())
    }
}

impl PartialEq for MlockedSecret32 {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.expose(), other.expose())
    }
}

impl Eq for MlockedSecret32 {}

impl fmt::Debug for MlockedSecret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlockedSecret32")
            .field("secret", &"***REDACTED***")
            .field("page_backed", &self.is_page_backed())
            .field("mmap_backed", &self.is_mmap_backed())
            .field("mlocked", &self.is_mlocked())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::S3nomiErrorCode;

    #[test]
    fn page_backed_secret_roundtrip_equality_redaction_and_zeroization() {
        let raw_a = [0xA7u8; 32];
        let raw_b = [0x5Cu8; 32];

        let mut secret = MlockedSecret32::try_new_nonzero(raw_a).expect("non-zero secret");
        assert_eq!(secret.expose(), &[0xA7u8; 32]);
        assert!(secret.is_non_zero());

        if cfg!(all(any(unix, windows), not(target_arch = "wasm32"))) {
            assert!(
                secret.is_page_backed(),
                "native Unix and Windows targets must back MlockedSecret32 with a private OS page"
            );
        }
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        assert!(secret.is_mmap_backed());
        #[cfg(all(windows, not(target_arch = "wasm32")))]
        assert!(!secret.is_mmap_backed());

        let cloned = secret.clone();
        assert_eq!(secret, cloned);
        let other = MlockedSecret32::new(raw_b);
        assert_ne!(secret, other);

        let dbg = format!("{secret:?}");
        assert!(dbg.contains("***REDACTED***"));
        assert!(!dbg.contains("167"));

        let zero_err = MlockedSecret32::try_new_nonzero([0u8; 32])
            .expect_err("all-zero 256-bit secret must be rejected");
        assert_eq!(zero_err.code, S3nomiErrorCode::MissingVaultKey);

        secret.zeroize();
        assert!(!secret.is_non_zero());
        assert_eq!(secret.expose(), &[0u8; 32]);
        assert_eq!(cloned.expose(), &[0xA7u8; 32]);
    }
}
