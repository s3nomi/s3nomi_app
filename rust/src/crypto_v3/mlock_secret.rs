//! Dedicated page-locked (`mlock` + `MADV_DONTDUMP`) 256-bit secret memory container (`33.1`).
//!
//! On Unix native targets, allocates an anonymous private `mmap` page with best-effort
//! `libc::mlock` (ignoring `RLIMIT_MEMLOCK` failures gracefully) and `MADV_DONTDUMP` on Linux,
//! falling back to `Zeroizing<Box<[u8; 32]>>` if `mmap` fails or on Windows/`wasm32`.
//! Always scrubs the secret bytes via volatile [`zeroize::Zeroize`] before `munlock`/`munmap`.

use crate::crypto_v3::header::ct_eq_bytes;
use crate::errors::S3nomiError;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

enum Secret32Backing {
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    Mmap {
        ptr: *mut u8,
        page_len: usize,
        mlocked: bool,
    },
    Heap(Box<Zeroizing<[u8; 32]>>),
}

// SAFETY: `Secret32Backing::Mmap` uniquely owns its anonymous private `mmap` page and is never
// aliased without `&self`/`&mut self`; `Secret32Backing::Heap` is `Zeroizing<Box<[u8; 32]>>`.
unsafe impl Send for Secret32Backing {}
unsafe impl Sync for Secret32Backing {}

/// Dedicated 256-bit secret buffer preferring an `mlock`ed anonymous page on Unix (`33.1`).
pub struct MlockedSecret32 {
    backing: Secret32Backing,
}

impl MlockedSecret32 {
    /// Installs `secret` into a dedicated `mlock`ed anonymous page (or `Zeroizing<Box>` fallback)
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

    /// Returns an immutable reference to the underlying 32 secret bytes.
    #[inline]
    pub fn expose(&self) -> &[u8; 32] {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { ptr, page_len, .. } => {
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

    /// Returns `true` when backed by a dedicated anonymous `mmap` page.
    #[inline]
    pub fn is_mmap_backed(&self) -> bool {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { ptr, .. } => !ptr.is_null(),
            Secret32Backing::Heap(_) => false,
        }
    }

    /// Returns `true` when the backing page was successfully pinned in RAM via `libc::mlock`.
    #[inline]
    pub fn is_mlocked(&self) -> bool {
        match &self.backing {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Secret32Backing::Mmap { mlocked, .. } => *mlocked,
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
            .field("mmap_backed", &self.is_mmap_backed())
            .field("mlocked", &self.is_mlocked())
            .finish()
    }
}
