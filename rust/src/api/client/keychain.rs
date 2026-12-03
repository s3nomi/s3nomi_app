use crate::errors::S3nomiError;
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(target_os = "linux", target_os = "windows"))]
const KEYCHAIN_SERVICE_LABEL: &str = "S3nomi Zero-Knowledge Vault";

pub(crate) fn validate_keychain_account(account: &str) -> Result<String, S3nomiError> {
    let trimmed = account.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::internal(
            "Keychain account identifier cannot be empty",
        ));
    }
    if trimmed.len() > 256 {
        return Err(S3nomiError::internal(
            "Keychain account identifier exceeds 256 bytes",
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(S3nomiError::internal(
            "Keychain account identifier cannot contain control characters",
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(target_os = "linux")]
mod linux_secret_service {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_uint, c_void};
    use std::sync::OnceLock;

    const SECRET_SCHEMA_NONE: c_int = 0;
    const SECRET_SCHEMA_ATTRIBUTE_STRING: c_int = 0;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct SecretSchemaAttribute {
        name: *const c_char,
        attr_type: c_int,
    }

    #[repr(C)]
    struct SecretSchema {
        name: *const c_char,
        flags: c_int,
        attributes: [SecretSchemaAttribute; 32],
        reserved: c_int,
        reserved1: *const c_void,
        reserved2: *const c_void,
        reserved3: *const c_void,
        reserved4: *const c_void,
        reserved5: *const c_void,
        reserved6: *const c_void,
        reserved7: *const c_void,
    }

    // SAFETY: All pointers inside `S3NOMI_SECRET_SCHEMA` reference static `'static` CStr literals
    // or null sentinels and are never mutated.
    unsafe impl Sync for SecretSchema {}

    const NULL_ATTR: SecretSchemaAttribute = SecretSchemaAttribute {
        name: std::ptr::null(),
        attr_type: SECRET_SCHEMA_ATTRIBUTE_STRING,
    };

    static S3NOMI_SECRET_SCHEMA: SecretSchema = {
        let mut attrs = [NULL_ATTR; 32];
        attrs[0] = SecretSchemaAttribute {
            name: c"account".as_ptr(),
            attr_type: SECRET_SCHEMA_ATTRIBUTE_STRING,
        };
        SecretSchema {
            name: c"com.s3nomi.app.Secret".as_ptr(),
            flags: SECRET_SCHEMA_NONE,
            attributes: attrs,
            reserved: 0,
            reserved1: std::ptr::null(),
            reserved2: std::ptr::null(),
            reserved3: std::ptr::null(),
            reserved4: std::ptr::null(),
            reserved5: std::ptr::null(),
            reserved6: std::ptr::null(),
            reserved7: std::ptr::null(),
        }
    };

    #[repr(C)]
    struct GError {
        domain: u32,
        code: c_int,
        message: *const c_char,
    }

    type GHashFunc = unsafe extern "C" fn(*const c_void) -> c_uint;
    type GEqualFunc = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;
    type GHashTableNewFn = unsafe extern "C" fn(GHashFunc, GEqualFunc) -> *mut c_void;
    type GHashTableInsertFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> c_int;
    type GHashTableUnrefFn = unsafe extern "C" fn(*mut c_void);
    type GErrorFreeFn = unsafe extern "C" fn(*mut GError);

    /// `glib` hash-table symbols grouped so a bounded worker thread (`32.16`) can own the
    /// function pointers by value (`Copy`) instead of borrowing `&LibSecretApi` from a caller
    /// that may have already timed out and returned.
    #[derive(Copy, Clone)]
    struct GHashTableApi {
        g_str_hash: GHashFunc,
        g_str_equal: GEqualFunc,
        g_hash_table_new: GHashTableNewFn,
        g_hash_table_insert: GHashTableInsertFn,
        g_hash_table_unref: GHashTableUnrefFn,
    }
    type GCancellableNewFn = unsafe extern "C" fn() -> *mut c_void;
    type GCancellableCancelFn = unsafe extern "C" fn(*mut c_void);
    type GObjectUnrefFn = unsafe extern "C" fn(*mut c_void);

    #[derive(Copy, Clone)]
    struct GioCancellableApi {
        g_cancellable_new: GCancellableNewFn,
        g_cancellable_cancel: GCancellableCancelFn,
        g_object_unref: GObjectUnrefFn,
    }

    type SecretPasswordStorevSyncFn = unsafe extern "C" fn(
        *const SecretSchema,
        *mut c_void,
        *const c_char,
        *const c_char,
        *const c_char,
        *mut c_void,
        *mut *mut GError,
    ) -> c_int;
    type SecretPasswordLookupvSyncFn = unsafe extern "C" fn(
        *const SecretSchema,
        *mut c_void,
        *mut c_void,
        *mut *mut GError,
    ) -> *mut c_char;
    type SecretPasswordClearvSyncFn = unsafe extern "C" fn(
        *const SecretSchema,
        *mut c_void,
        *mut c_void,
        *mut *mut GError,
    ) -> c_int;
    type SecretPasswordFreeFn = unsafe extern "C" fn(*mut c_char);

    pub(crate) struct LibSecretApi {
        hash_table: GHashTableApi,
        g_error_free: GErrorFreeFn,
        secret_password_storev_sync: SecretPasswordStorevSyncFn,
        secret_password_lookupv_sync: SecretPasswordLookupvSyncFn,
        secret_password_clearv_sync: SecretPasswordClearvSyncFn,
        secret_password_free: SecretPasswordFreeFn,
        gio_cancellable: Option<GioCancellableApi>,
    }

    unsafe fn resolve_sym<F: Copy>(handle: *mut c_void, symbol: &CStr) -> Result<F, S3nomiError> {
        let raw = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
        if raw.is_null() {
            return Err(S3nomiError::internal(format!(
                "Missing symbol '{}' in shared library",
                symbol.to_string_lossy()
            )));
        }
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, F>(&raw) })
    }

    pub(crate) fn load_libsecret_api() -> &'static Result<LibSecretApi, S3nomiError> {
        static API: OnceLock<Result<LibSecretApi, S3nomiError>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let flags = libc::RTLD_LAZY | libc::RTLD_LOCAL;
            let secret_handle = libc::dlopen(c"libsecret-1.so.0".as_ptr(), flags);
            if secret_handle.is_null() {
                return Err(S3nomiError::internal(
                    "libsecret-1.so.0 is not installed on this Linux system",
                ));
            }
            let glib_handle = libc::dlopen(c"libglib-2.0.so.0".as_ptr(), flags);
            if glib_handle.is_null() {
                return Err(S3nomiError::internal(
                    "libglib-2.0.so.0 is not installed on this Linux system",
                ));
            }
            Ok(LibSecretApi {
                hash_table: GHashTableApi {
                    g_str_hash: resolve_sym(glib_handle, c"g_str_hash")?,
                    g_str_equal: resolve_sym(glib_handle, c"g_str_equal")?,
                    g_hash_table_new: resolve_sym(glib_handle, c"g_hash_table_new")?,
                    g_hash_table_insert: resolve_sym(glib_handle, c"g_hash_table_insert")?,
                    g_hash_table_unref: resolve_sym(glib_handle, c"g_hash_table_unref")?,
                },
                g_error_free: resolve_sym(glib_handle, c"g_error_free")?,
                secret_password_storev_sync: resolve_sym(
                    secret_handle,
                    c"secret_password_storev_sync",
                )?,
                secret_password_lookupv_sync: resolve_sym(
                    secret_handle,
                    c"secret_password_lookupv_sync",
                )?,
                secret_password_clearv_sync: resolve_sym(
                    secret_handle,
                    c"secret_password_clearv_sync",
                )?,
                secret_password_free: resolve_sym(secret_handle, c"secret_password_free")?,
                gio_cancellable: {
                    let gio_handle = libc::dlopen(c"libgio-2.0.so.0".as_ptr(), flags);
                    let gobj_handle = libc::dlopen(c"libgobject-2.0.so.0".as_ptr(), flags);
                    if !gio_handle.is_null() && !gobj_handle.is_null() {
                        match (
                            resolve_sym::<GCancellableNewFn>(gio_handle, c"g_cancellable_new"),
                            resolve_sym::<GCancellableCancelFn>(
                                gio_handle,
                                c"g_cancellable_cancel",
                            ),
                            resolve_sym::<GObjectUnrefFn>(gobj_handle, c"g_object_unref"),
                        ) {
                            (Ok(new_fn), Ok(cancel_fn), Ok(unref_fn)) => Some(GioCancellableApi {
                                g_cancellable_new: new_fn,
                                g_cancellable_cancel: cancel_fn,
                                g_object_unref: unref_fn,
                            }),
                            _ => None,
                        }
                    } else {
                        None
                    }
                },
            })
        })
    }

    pub(crate) fn is_available() -> bool {
        let has_dbus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        has_dbus && load_libsecret_api().is_ok()
    }

    unsafe fn take_gerror_message(g_error_free: GErrorFreeFn, err: *mut GError) -> String {
        if err.is_null() {
            return "Unknown libsecret error".to_string();
        }
        let msg = unsafe {
            if (*err).message.is_null() {
                format!("libsecret error (code {})", (*err).code)
            } else {
                CStr::from_ptr((*err).message)
                    .to_string_lossy()
                    .into_owned()
            }
        };
        unsafe { g_error_free(err) };
        msg
    }

    unsafe fn with_account_attrs<T>(
        api: &GHashTableApi,
        account_cstr: &CStr,
        f: impl FnOnce(*mut c_void) -> T,
    ) -> T {
        let table = unsafe { (api.g_hash_table_new)(api.g_str_hash, api.g_str_equal) };
        unsafe {
            (api.g_hash_table_insert)(
                table,
                c"account".as_ptr() as *mut c_void,
                account_cstr.as_ptr() as *mut c_void,
            );
        }
        let out = f(table);
        unsafe { (api.g_hash_table_unref)(table) };
        out
    }

    const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
    /// Watchdog bound for `secret_password_storev_sync` / `secret_password_clearv_sync`
    /// D-Bus calls (`32.10`): slightly longer than the read timeout because store/clear
    /// may perform a keyring unlock + write round-trip.
    const WRITE_CLEAR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
    /// Extra time (`32.16`) to wait for a `*_sync` C call to unwind after `g_cancellable_cancel`
    /// fires before abandoning the bounded worker thread and returning a deterministic timeout.
    const CANCELLABLE_GRACE: std::time::Duration = std::time::Duration::from_millis(500);
    /// Hard ceiling (`32.16`) on concurrently live (possibly abandoned) `libsecret` worker
    /// threads so repeated clicks against a wedged `org.freedesktop.secrets` daemon cannot
    /// spawn unbounded OS threads.
    const MAX_CONCURRENT_LIBSECRET_WORKERS: usize = 4;

    static LIVE_LIBSECRET_WORKERS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// RAII slot (`32.16`) bounding concurrent `libsecret` worker threads. Acquired on the
    /// caller thread, moved into the worker, and released when the worker exits (including
    /// on panic unwind), so abandoned-but-still-blocked workers keep their slot and cap the
    /// total thread count.
    struct WorkerSlotGuard;
    impl Drop for WorkerSlotGuard {
        fn drop(&mut self) {
            LIVE_LIBSECRET_WORKERS.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
    }

    fn try_acquire_worker_slot() -> Option<WorkerSlotGuard> {
        use std::sync::atomic::Ordering;
        let mut current = LIVE_LIBSECRET_WORKERS.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_LIBSECRET_WORKERS {
                return None;
            }
            match LIVE_LIBSECRET_WORKERS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(WorkerSlotGuard),
                Err(actual) => current = actual,
            }
        }
    }

    /// Read-only view of the live worker count for tests (`32.16`).
    #[cfg(test)]
    pub(crate) fn live_libsecret_worker_count() -> usize {
        LIVE_LIBSECRET_WORKERS.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Owns a `GCancellable` inside an `Arc` shared between the caller and the bounded worker
    /// thread (`32.16`) so `g_object_unref` runs exactly once AFTER both:
    ///   (a) the caller finishes any `g_cancellable_cancel` call on timeout, AND
    ///   (b) the blocking `libsecret` C call returns (or unwinds) on the worker thread.
    /// This eliminates both early-unref while a wedged daemon still holds the pointer AND
    /// late-`g_cancellable_cancel` use-after-free if the worker finishes right at the timeout boundary.
    struct OwnedCancellable {
        ptr: *mut c_void,
        unref: GObjectUnrefFn,
    }
    // SAFETY: GLib `GCancellable` (`g_cancellable_cancel` and final `g_object_unref`) is
    // explicitly thread-safe across OS threads.
    unsafe impl Send for OwnedCancellable {}
    unsafe impl Sync for OwnedCancellable {}
    impl Drop for OwnedCancellable {
        fn drop(&mut self) {
            unsafe { (self.unref)(self.ptr) };
        }
    }

    /// Runs `work` on a dedicated bounded worker thread (`32.16`) with a `GCancellable`, and
    /// returns its result via an `mpsc::sync_channel`.
    ///
    /// `g_cancellable_cancel` fires at `timeout`; if the `libsecret` `*_sync` C call ignores
    /// cancellation (e.g. `on_prompt_cancelled` issued an async `Dismiss` on an unpumped
    /// `GMainContext` while `gnome-keyring-daemon`/`kwalletd` is SIGSTOPped), the caller waits
    /// an extra `CANCELLABLE_GRACE` and then returns a deterministic timeout `Err`, leaving the
    /// worker (and its `WorkerSlotGuard`) to finish and self-cleanup whenever the daemon wakes.
    ///
    /// SAFETY: `work` must be safe to run on another thread with a valid (possibly `NULL`)
    /// `GCancellable` pointer, and must not reference caller-stack data.
    unsafe fn run_libsecret_call_bounded<T, F>(
        gio: Option<GioCancellableApi>,
        timeout: std::time::Duration,
        work: F,
    ) -> Result<T, S3nomiError>
    where
        F: FnOnce(*mut c_void) -> T + Send + 'static,
        T: Send + 'static,
    {
        let slot = match try_acquire_worker_slot() {
            Some(guard) => guard,
            None => {
                return Err(S3nomiError::internal(format!(
                    "Too many concurrent Linux Secret Service calls in flight (limit {}); retry shortly",
                    MAX_CONCURRENT_LIBSECRET_WORKERS
                )));
            }
        };

        let shared_cancellable: Option<std::sync::Arc<OwnedCancellable>> = match gio {
            Some(gio) => {
                let ptr = (gio.g_cancellable_new)();
                if ptr.is_null() {
                    None
                } else {
                    Some(std::sync::Arc::new(OwnedCancellable {
                        ptr,
                        unref: gio.g_object_unref,
                    }))
                }
            }
            None => None,
        };

        let (tx, rx) = std::sync::mpsc::sync_channel::<T>(1);
        let worker_cancellable = shared_cancellable.clone();

        let worker = std::thread::Builder::new()
            .name("s3nomi-libsecret".to_string())
            .spawn(move || {
                let _slot = slot;
                let raw_ptr = worker_cancellable
                    .as_ref()
                    .map_or(std::ptr::null_mut(), |c| c.ptr);
                let out = work(raw_ptr);
                let _ = tx.send(out);
                drop(worker_cancellable);
            })
            .map_err(|e| {
                S3nomiError::internal(format!(
                    "Failed to spawn Linux Secret Service worker thread: {e}"
                ))
            })?;
        // `worker` handle is intentionally not joined: the caller must return on time even if
        // the C call never unwinds. The worker self-cleans (slot + cancellable Arc) on exit.
        let _ = worker;

        match rx.recv_timeout(timeout) {
            Ok(value) => Ok(value),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(S3nomiError::internal(
                "Linux Secret Service worker thread panicked before returning",
            )),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let (Some(gio), Some(c)) = (gio, shared_cancellable.as_ref()) {
                    (gio.g_cancellable_cancel)(c.ptr);
                }
                drop(shared_cancellable);
                match rx.recv_timeout(CANCELLABLE_GRACE) {
                    Ok(value) => Ok(value),
                    Err(_) => Err(S3nomiError::internal(format!(
                        "Linux Secret Service did not respond within {:?} (g_cancellable_cancel ignored; \
                         org.freedesktop.secrets may be wedged or waiting on an unlock prompt)",
                        timeout
                    ))),
                }
            }
        }
    }

    /// Injectable-`api` variant of [`write_secret_to_collection`] (`32.16`): takes owned,
    /// `Send` inputs so the blocking `secret_password_storev_sync` C call can run on a bounded
    /// worker thread that keeps its own copies of every pointer it touches even after the
    /// caller has timed out and returned.
    ///
    /// # Safety
    /// `api` function pointers must be valid `libsecret`/`glib`/`gio` entry points (or
    /// contract-compatible test fakes).
    unsafe fn write_secret_to_collection_with_api(
        api: &LibSecretApi,
        timeout: std::time::Duration,
        account: String,
        secret: Zeroizing<Vec<u8>>,
        collection: CString,
    ) -> Result<(), S3nomiError> {
        let label = CString::new(format!("{KEYCHAIN_SERVICE_LABEL} ({account})"))
            .map_err(|_| S3nomiError::internal("Invalid label CString"))?;
        let account_cstr =
            CString::new(account).map_err(|_| S3nomiError::internal("Invalid account CString"))?;

        let hash_table = api.hash_table;
        let g_error_free = api.g_error_free;
        let storev_sync = api.secret_password_storev_sync;

        let outcome: Result<(), S3nomiError> = unsafe {
            run_libsecret_call_bounded(api.gio_cancellable, timeout, move |cancellable| {
                let mut gerr: *mut GError = std::ptr::null_mut();
                let ok = with_account_attrs(&hash_table, &account_cstr, |attrs| {
                    storev_sync(
                        &S3NOMI_SECRET_SCHEMA,
                        attrs,
                        collection.as_ptr(),
                        label.as_ptr(),
                        secret.as_ptr() as *const c_char,
                        cancellable,
                        &mut gerr,
                    )
                });
                if !gerr.is_null() {
                    return Err(S3nomiError::internal(format!(
                        "Linux Secret Service store failed: {}",
                        take_gerror_message(g_error_free, gerr)
                    )));
                }
                if ok == 0 {
                    return Err(S3nomiError::internal(
                        "Linux Secret Service rejected credential storage",
                    ));
                }
                Ok(())
            })
        }
        .flatten();
        outcome
    }

    pub(crate) fn write_secret_to_collection(
        account: &str,
        secret: &str,
        collection: &CStr,
    ) -> Result<(), S3nomiError> {
        let api = load_libsecret_api().as_ref().map_err(Clone::clone)?;
        let clean_account = validate_keychain_account(account)?;
        if secret.as_bytes().contains(&0) {
            return Err(S3nomiError::internal(
                "Secret value cannot contain NUL bytes",
            ));
        }
        let mut secret_buf = Zeroizing::new(Vec::new());
        secret_buf
            .try_reserve_exact(secret.len().saturating_add(1))
            .map_err(|_| S3nomiError::internal("Out of memory allocating secret buffer"))?;
        secret_buf.extend_from_slice(secret.as_bytes());
        secret_buf.push(0);

        unsafe {
            write_secret_to_collection_with_api(
                api,
                WRITE_CLEAR_TIMEOUT,
                clean_account,
                secret_buf,
                collection.to_owned(),
            )
        }
    }

    pub(crate) fn write_secret(account: &str, secret: &str) -> Result<(), S3nomiError> {
        write_secret_to_collection(account, secret, c"default")
    }

    /// Injectable-`api` variant of [`read_secret`] (`32.16`). See
    /// [`write_secret_to_collection_with_api`] for the bounded-worker-thread rationale.
    ///
    /// # Safety
    /// `api` function pointers must be valid `libsecret`/`glib`/`gio` entry points (or
    /// contract-compatible test fakes).
    unsafe fn read_secret_with_api(
        api: &LibSecretApi,
        timeout: std::time::Duration,
        account: String,
    ) -> Result<Option<String>, S3nomiError> {
        let account_cstr =
            CString::new(account).map_err(|_| S3nomiError::internal("Invalid account CString"))?;

        let hash_table = api.hash_table;
        let g_error_free = api.g_error_free;
        let lookupv_sync = api.secret_password_lookupv_sync;
        let password_free = api.secret_password_free;

        unsafe {
            run_libsecret_call_bounded(api.gio_cancellable, timeout, move |cancellable| {
                let mut gerr: *mut GError = std::ptr::null_mut();
                let pw_ptr = with_account_attrs(&hash_table, &account_cstr, |attrs| {
                    lookupv_sync(&S3NOMI_SECRET_SCHEMA, attrs, cancellable, &mut gerr)
                });
                if !gerr.is_null() {
                    return Err(S3nomiError::internal(format!(
                        "Linux Secret Service lookup failed: {}",
                        take_gerror_message(g_error_free, gerr)
                    )));
                }
                if pw_ptr.is_null() {
                    return Ok(None);
                }
                // Wrap in `Zeroizing<String>` across the bounded channel (`32.16`) so if the
                // caller timed out and disconnected `rx`, a late secret returned by a waking
                // daemon is scrubbed when `tx.send(...)` drops the value on the worker thread.
                let val =
                    zeroize::Zeroizing::new(CStr::from_ptr(pw_ptr).to_string_lossy().into_owned());
                password_free(pw_ptr);
                Ok(Some(val))
            })
        }
        .flatten()
        .map(|opt| opt.map(|mut z| std::mem::take(&mut *z)))
    }

    pub(crate) fn read_secret(account: &str) -> Result<Option<String>, S3nomiError> {
        let api = load_libsecret_api().as_ref().map_err(Clone::clone)?;
        let clean_account = validate_keychain_account(account)?;
        unsafe { read_secret_with_api(api, READ_TIMEOUT, clean_account) }
    }

    /// Injectable-`api` variant of [`delete_secret`] (`32.16`). See
    /// [`write_secret_to_collection_with_api`] for the bounded-worker-thread rationale.
    ///
    /// # Safety
    /// `api` function pointers must be valid `libsecret`/`glib`/`gio` entry points (or
    /// contract-compatible test fakes).
    unsafe fn delete_secret_with_api(
        api: &LibSecretApi,
        timeout: std::time::Duration,
        account: String,
    ) -> Result<bool, S3nomiError> {
        let account_cstr =
            CString::new(account).map_err(|_| S3nomiError::internal("Invalid account CString"))?;

        let hash_table = api.hash_table;
        let g_error_free = api.g_error_free;
        let clearv_sync = api.secret_password_clearv_sync;

        unsafe {
            run_libsecret_call_bounded(api.gio_cancellable, timeout, move |cancellable| {
                let mut gerr: *mut GError = std::ptr::null_mut();
                let removed = with_account_attrs(&hash_table, &account_cstr, |attrs| {
                    clearv_sync(&S3NOMI_SECRET_SCHEMA, attrs, cancellable, &mut gerr)
                });
                if !gerr.is_null() {
                    return Err(S3nomiError::internal(format!(
                        "Linux Secret Service delete failed: {}",
                        take_gerror_message(g_error_free, gerr)
                    )));
                }
                Ok(removed != 0)
            })
        }
        .flatten()
    }

    pub(crate) fn delete_secret(account: &str) -> Result<bool, S3nomiError> {
        let api = load_libsecret_api().as_ref().map_err(Clone::clone)?;
        let clean_account = validate_keychain_account(account)?;
        unsafe { delete_secret_with_api(api, WRITE_CLEAR_TIMEOUT, clean_account) }
    }

    #[cfg(test)]
    mod watchdog_tests {
        use super::*;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
        use std::sync::{Mutex, OnceLock};
        use std::time::{Duration, Instant};

        /// Serializes tests that depend on the process-global `LIVE_LIBSECRET_WORKERS`
        /// semaphore so slot-cap assertions are deterministic (`32.16`).
        fn test_lock() -> std::sync::MutexGuard<'static, ()> {
            static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
            LOCK.get_or_init(|| Mutex::new(()))
                .lock()
                .unwrap_or_else(|p| p.into_inner())
        }

        fn drain_workers(timeout: Duration) {
            let start = Instant::now();
            while live_libsecret_worker_count() > 0 {
                assert!(
                    start.elapsed() < timeout,
                    "abandoned libsecret workers never released their slots"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        // Fake behaviour modes for storev/clearv/lookupv.
        const MODE_OK: u32 = 0;
        const MODE_GERROR: u32 = 1;
        const MODE_WEDGED: u32 = 2; // Ignores GCancellable entirely (SIGSTOPped daemon)
        const MODE_STALL_UNTIL_CANCEL: u32 = 3;
        const MODE_LOOKUP_PASSWORD: u32 = 4;
        const MODE_LOOKUP_NOT_FOUND: u32 = 5;

        const WEDGE_SLEEP: Duration = Duration::from_millis(1_500);

        fn storev_mode() -> &'static AtomicU32 {
            static M: AtomicU32 = AtomicU32::new(MODE_OK);
            &M
        }
        fn clearv_mode() -> &'static AtomicU32 {
            static M: AtomicU32 = AtomicU32::new(MODE_OK);
            &M
        }
        fn lookupv_mode() -> &'static AtomicU32 {
            static M: AtomicU32 = AtomicU32::new(MODE_LOOKUP_NOT_FOUND);
            &M
        }
        fn error_free_calls() -> &'static AtomicUsize {
            static C: AtomicUsize = AtomicUsize::new(0);
            &C
        }
        fn password_free_calls() -> &'static AtomicUsize {
            static C: AtomicUsize = AtomicUsize::new(0);
            &C
        }
        fn reset_fakes() {
            storev_mode().store(MODE_OK, Ordering::Release);
            clearv_mode().store(MODE_OK, Ordering::Release);
            lookupv_mode().store(MODE_LOOKUP_NOT_FOUND, Ordering::Release);
            error_free_calls().store(0, Ordering::Release);
            password_free_calls().store(0, Ordering::Release);
        }

        // SAFETY: test-only fakes — `new` leaks a boxed AtomicBool, `cancel` flips it,
        // `unref` reclaims it. Mirrors the thread-safe `GCancellable` contract.
        unsafe extern "C" fn fake_cancellable_new() -> *mut c_void {
            Box::into_raw(Box::new(AtomicBool::new(false))) as *mut c_void
        }
        unsafe extern "C" fn fake_cancellable_cancel(c: *mut c_void) {
            unsafe { (*(c as *const AtomicBool)).store(true, Ordering::Release) };
        }
        unsafe extern "C" fn fake_object_unref(c: *mut c_void) {
            unsafe { drop(Box::from_raw(c as *mut AtomicBool)) };
        }

        unsafe extern "C" fn fake_g_str_hash(p: *const c_void) -> c_uint {
            let _ = p;
            0
        }
        unsafe extern "C" fn fake_g_str_equal(a: *const c_void, b: *const c_void) -> c_int {
            (a == b) as c_int
        }
        unsafe extern "C" fn fake_hash_table_new(_h: GHashFunc, _e: GEqualFunc) -> *mut c_void {
            std::ptr::null_mut()
        }
        unsafe extern "C" fn fake_hash_table_insert(
            _t: *mut c_void,
            _k: *mut c_void,
            _v: *mut c_void,
        ) -> c_int {
            0
        }
        unsafe extern "C" fn fake_hash_table_unref(_t: *mut c_void) {}

        unsafe fn set_fake_gerror(err: *mut *mut GError, msg: &str) {
            if err.is_null() {
                return;
            }
            let message = CString::new(msg).unwrap().into_raw();
            unsafe {
                *err = Box::into_raw(Box::new(GError {
                    domain: 1,
                    code: 42,
                    message,
                }))
            };
        }

        unsafe extern "C" fn fake_error_free(e: *mut GError) {
            error_free_calls().fetch_add(1, Ordering::Release);
            if !e.is_null() {
                unsafe {
                    if !(*e).message.is_null() {
                        drop(CString::from_raw((*e).message as *mut _));
                    }
                    drop(Box::from_raw(e));
                }
            }
        }

        /// Polls the fake `GCancellable` flag like libsecret's `_sync` wrappers poll
        /// `g_cancellable_check_error`; `MODE_WEDGED` simulates a daemon that ignores
        /// cancellation (e.g. async `Dismiss` on an unpumped `GMainContext`).
        unsafe fn stall_or_wedge(cancellable: *mut c_void, mode: u32) {
            match mode {
                MODE_WEDGED => std::thread::sleep(WEDGE_SLEEP),
                MODE_STALL_UNTIL_CANCEL => {
                    let start = Instant::now();
                    while start.elapsed() < WEDGE_SLEEP {
                        if !cancellable.is_null()
                            && unsafe {
                                (*(cancellable as *const AtomicBool)).load(Ordering::Acquire)
                            }
                        {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                _ => {}
            }
        }

        unsafe extern "C" fn fake_storev(
            _s: *const SecretSchema,
            _a: *mut c_void,
            _c: *const c_char,
            _l: *const c_char,
            _p: *const c_char,
            cancellable: *mut c_void,
            err: *mut *mut GError,
        ) -> c_int {
            let mode = storev_mode().load(Ordering::Acquire);
            stall_or_wedge(cancellable, mode);
            match mode {
                MODE_OK => 1,
                MODE_GERROR => {
                    unsafe { set_fake_gerror(err, "fake store boom") };
                    0
                }
                _ => 0,
            }
        }
        unsafe extern "C" fn fake_lookupv(
            _s: *const SecretSchema,
            _a: *mut c_void,
            cancellable: *mut c_void,
            err: *mut *mut GError,
        ) -> *mut c_char {
            let mode = lookupv_mode().load(Ordering::Acquire);
            stall_or_wedge(cancellable, mode);
            match mode {
                MODE_LOOKUP_PASSWORD => CString::new("hunter2-fake-secret").unwrap().into_raw(),
                MODE_GERROR => {
                    unsafe { set_fake_gerror(err, "fake lookup boom") };
                    std::ptr::null_mut()
                }
                _ => std::ptr::null_mut(),
            }
        }
        unsafe extern "C" fn fake_clearv(
            _s: *const SecretSchema,
            _a: *mut c_void,
            cancellable: *mut c_void,
            err: *mut *mut GError,
        ) -> c_int {
            let mode = clearv_mode().load(Ordering::Acquire);
            stall_or_wedge(cancellable, mode);
            match mode {
                MODE_OK => 1,
                MODE_GERROR => {
                    unsafe { set_fake_gerror(err, "fake clear boom") };
                    0
                }
                _ => 0,
            }
        }
        unsafe extern "C" fn fake_password_free(p: *mut c_char) {
            password_free_calls().fetch_add(1, Ordering::Release);
            if !p.is_null() {
                unsafe { drop(CString::from_raw(p)) };
            }
        }

        fn fake_api(with_gio: bool) -> LibSecretApi {
            LibSecretApi {
                hash_table: GHashTableApi {
                    g_str_hash: fake_g_str_hash,
                    g_str_equal: fake_g_str_equal,
                    g_hash_table_new: fake_hash_table_new,
                    g_hash_table_insert: fake_hash_table_insert,
                    g_hash_table_unref: fake_hash_table_unref,
                },
                g_error_free: fake_error_free,
                secret_password_storev_sync: fake_storev,
                secret_password_lookupv_sync: fake_lookupv,
                secret_password_clearv_sync: fake_clearv,
                secret_password_free: fake_password_free,
                gio_cancellable: if with_gio {
                    Some(GioCancellableApi {
                        g_cancellable_new: fake_cancellable_new,
                        g_cancellable_cancel: fake_cancellable_cancel,
                        g_object_unref: fake_object_unref,
                    })
                } else {
                    None
                },
            }
        }

        fn secret_bytes(s: &str) -> Zeroizing<Vec<u8>> {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            Zeroizing::new(v)
        }

        /// Every `fake_*` symbol in `LibSecretApi` (storev / lookupv / clearv /
        /// password_free / error_free / hash table / cancellable) is exercised end-to-end
        /// through the production `*_with_api` wrappers (`32.16`).
        #[test]
        fn production_wrappers_exercise_every_fake_libsecret_symbol() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(true);
            let collection = CString::new("session").unwrap();

            let write = unsafe {
                write_secret_to_collection_with_api(
                    &api,
                    Duration::from_secs(2),
                    "acct-rt".to_string(),
                    secret_bytes("hunter2-fake-secret"),
                    collection.clone(),
                )
            };
            assert!(write.is_ok(), "storev success path: {write:?}");
            assert_eq!(error_free_calls().load(Ordering::Acquire), 0);

            lookupv_mode().store(MODE_LOOKUP_PASSWORD, Ordering::Release);
            let read = unsafe {
                read_secret_with_api(&api, Duration::from_secs(2), "acct-rt".to_string())
            };
            assert_eq!(read.unwrap().as_deref(), Some("hunter2-fake-secret"));
            assert_eq!(
                password_free_calls().load(Ordering::Acquire),
                1,
                "secret_password_free must be called on the returned pointer"
            );

            let delete = unsafe {
                delete_secret_with_api(&api, Duration::from_secs(2), "acct-rt".to_string())
            };
            assert!(delete.unwrap());

            // gerr paths surface localized-agnostic internal errors and free the GError.
            storev_mode().store(MODE_GERROR, Ordering::Release);
            let write_err = unsafe {
                write_secret_to_collection_with_api(
                    &api,
                    Duration::from_secs(2),
                    "acct-rt".to_string(),
                    secret_bytes("x"),
                    collection.clone(),
                )
                .unwrap_err()
            };
            assert!(
                write_err.message.contains("fake store boom"),
                "{write_err:?}"
            );

            lookupv_mode().store(MODE_GERROR, Ordering::Release);
            let read_err = unsafe {
                read_secret_with_api(&api, Duration::from_secs(2), "acct-rt".to_string())
                    .unwrap_err()
            };
            assert!(
                read_err.message.contains("fake lookup boom"),
                "{read_err:?}"
            );

            clearv_mode().store(MODE_GERROR, Ordering::Release);
            let delete_err = unsafe {
                delete_secret_with_api(&api, Duration::from_secs(2), "acct-rt".to_string())
                    .unwrap_err()
            };
            assert!(
                delete_err.message.contains("fake clear boom"),
                "{delete_err:?}"
            );
            assert_eq!(error_free_calls().load(Ordering::Acquire), 3);

            // clearv "nothing removed" path returns Ok(false).
            clearv_mode().store(MODE_STALL_UNTIL_CANCEL, Ordering::Release);
            let removed = unsafe {
                delete_secret_with_api(&api, Duration::from_millis(50), "acct-rt".to_string())
            };
            assert!(!removed.unwrap());
            drain_workers(Duration::from_secs(5));
        }

        /// Simulates a stalled `secret_password_storev_sync` D-Bus round-trip (keyring
        /// auto-locked, unlock prompt hidden): the fake call blocks until the `GCancellable`
        /// fires, exactly like libsecret's `_sync` wrappers polling
        /// `g_cancellable_check_error`. The bounded worker helper MUST cancel it within the
        /// bound instead of hanging the FRB worker thread forever (`32.10` / `32.16`).
        #[test]
        fn stalled_libsecret_call_is_cancelled_by_watchdog() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(true);
            let started = Instant::now();
            let result = unsafe {
                run_libsecret_call_bounded(api.gio_cancellable, Duration::from_millis(150), |c| {
                    assert!(!c.is_null(), "watchdog cancellable must be non-null");
                    let flag = c as *const AtomicBool;
                    let poll_start = Instant::now();
                    while !(*flag).load(Ordering::Acquire) {
                        if poll_start.elapsed() > Duration::from_secs(5) {
                            panic!("watchdog never cancelled the stalled D-Bus call");
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    -1 // libsecret surfaces G_IO_ERROR_CANCELLED as failure
                })
            };
            assert_eq!(result.unwrap(), -1);
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "watchdog must bound the stalled call near its timeout, took {:?}",
                started.elapsed()
            );
            drain_workers(Duration::from_secs(5));
        }

        /// A fast (non-stalled) call returns its value, is NOT cancelled, and the helper
        /// unrefs the cancellable on the worker before it exits (`32.10` / `32.16`).
        #[test]
        fn fast_libsecret_call_returns_uncancelled() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(true);
            let result = unsafe {
                run_libsecret_call_bounded(api.gio_cancellable, Duration::from_secs(4), |c| {
                    std::thread::sleep(Duration::from_millis(20));
                    let cancelled = (*(c as *const AtomicBool)).load(Ordering::Acquire);
                    (cancelled, 42i32)
                })
            };
            assert_eq!(result.unwrap(), (false, 42));
            drain_workers(Duration::from_secs(5));
        }

        /// When `libgio`/`libgobject` symbols are unavailable the helper degrades to the
        /// pre-`32.10` raw `NULL` cancellable path (`32.10` / `32.16`).
        #[test]
        fn missing_gio_symbols_fall_back_to_null_cancellable() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(false);
            let result = unsafe {
                run_libsecret_call_bounded(api.gio_cancellable, Duration::from_millis(50), |c| {
                    c.is_null()
                })
            };
            assert!(
                result.unwrap(),
                "NULL cancellable fallback expected without gio symbols"
            );
            drain_workers(Duration::from_secs(5));
        }

        /// A wedged `storev_sync` / `clearv_sync` / `lookupv_sync` fake that IGNORES
        /// `g_cancellable_cancel` (SIGSTOPped `gnome-keyring-daemon` with an async `Dismiss`
        /// on an unpumped `GMainContext`) must still yield a deterministic `Err` to the
        /// production `*_with_api` wrappers within `timeout + CANCELLABLE_GRACE` (`32.16`).
        #[test]
        fn wedged_daemon_returns_deterministic_timeout_err_through_wrappers() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(true);
            let collection = CString::new("session").unwrap();
            let timeout = Duration::from_millis(100);
            let bound = timeout + CANCELLABLE_GRACE + Duration::from_millis(700);

            storev_mode().store(MODE_WEDGED, Ordering::Release);
            let started = Instant::now();
            let write_err = unsafe {
                write_secret_to_collection_with_api(
                    &api,
                    timeout,
                    "acct-wedge".to_string(),
                    secret_bytes("x"),
                    collection.clone(),
                )
                .unwrap_err()
            };
            let write_elapsed = started.elapsed();
            assert!(
                write_err.message.contains("did not respond within"),
                "expected deterministic timeout error, got {write_err:?}"
            );
            assert!(
                write_elapsed < bound,
                "wedged storev must be bounded by timeout+grace, took {write_elapsed:?}"
            );

            clearv_mode().store(MODE_WEDGED, Ordering::Release);
            let started = Instant::now();
            let delete_err = unsafe {
                delete_secret_with_api(&api, timeout, "acct-wedge".to_string()).unwrap_err()
            };
            let delete_elapsed = started.elapsed();
            assert!(
                delete_err.message.contains("did not respond within"),
                "expected deterministic timeout error, got {delete_err:?}"
            );
            assert!(
                delete_elapsed < bound,
                "wedged clearv must be bounded by timeout+grace, took {delete_elapsed:?}"
            );

            lookupv_mode().store(MODE_WEDGED, Ordering::Release);
            let started = Instant::now();
            let read_err = unsafe {
                read_secret_with_api(&api, timeout, "acct-wedge".to_string()).unwrap_err()
            };
            let read_elapsed = started.elapsed();
            assert!(
                read_err.message.contains("did not respond within"),
                "expected deterministic timeout error, got {read_err:?}"
            );
            assert!(
                read_elapsed < bound,
                "wedged lookupv must be bounded by timeout+grace, took {read_elapsed:?}"
            );

            drain_workers(Duration::from_secs(10));
        }

        /// Repeated clicks against a wedged daemon cannot spawn unbounded OS threads: once
        /// `MAX_CONCURRENT_LIBSECRET_WORKERS` abandoned workers hold slots, further calls
        /// fail fast, and slots are released as the wedged fakes eventually unwind (`32.16`).
        #[test]
        fn worker_slot_cap_bounds_abandoned_worker_threads() {
            let _guard = test_lock();
            reset_fakes();
            drain_workers(Duration::from_secs(10));
            let api = fake_api(true);
            let collection = CString::new("session").unwrap();
            let timeout = Duration::from_millis(100);

            storev_mode().store(MODE_WEDGED, Ordering::Release);
            let mut handles = Vec::new();
            for i in 0..MAX_CONCURRENT_LIBSECRET_WORKERS {
                let collection = collection.clone();
                handles.push(std::thread::spawn(move || {
                    let api = fake_api(true);
                    unsafe {
                        write_secret_to_collection_with_api(
                            &api,
                            timeout,
                            format!("acct-cap-{i}"),
                            secret_bytes("x"),
                            collection,
                        )
                    }
                }));
            }

            let started = Instant::now();
            while live_libsecret_worker_count() < MAX_CONCURRENT_LIBSECRET_WORKERS {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "wedged workers never occupied all slots"
                );
                std::thread::sleep(Duration::from_millis(10));
            }

            // 5th concurrent call must fail fast without spawning another thread.
            let over_cap = unsafe {
                write_secret_to_collection_with_api(
                    &api,
                    timeout,
                    "acct-over-cap".to_string(),
                    secret_bytes("x"),
                    collection.clone(),
                )
                .unwrap_err()
            };
            assert!(
                over_cap.message.contains("Too many concurrent"),
                "expected slot-cap rejection, got {over_cap:?}"
            );
            assert!(
                live_libsecret_worker_count() <= MAX_CONCURRENT_LIBSECRET_WORKERS,
                "slot cap must bound live worker threads"
            );

            for handle in handles {
                let err = handle.join().unwrap().unwrap_err();
                assert!(
                    err.message.contains("did not respond within"),
                    "capped callers must still get deterministic timeout errors, got {err:?}"
                );
            }
            drain_workers(Duration::from_secs(10));
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_credential_locker {
    use super::*;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: u32 = 1168;

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut core::ffi::c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut core::ffi::c_void);
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    fn encode_target_utf16(account: &str) -> Result<Vec<u16>, S3nomiError> {
        let clean = validate_keychain_account(account)?;
        let mut wide: Vec<u16> = format!("com.s3nomi.app:{clean}").encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    pub(crate) fn write_secret(account: &str, secret: &str) -> Result<(), S3nomiError> {
        let mut target_w = encode_target_utf16(account)?;
        let mut comment_w: Vec<u16> = KEYCHAIN_SERVICE_LABEL.encode_utf16().collect();
        comment_w.push(0);
        let mut blob = Zeroizing::new(secret.as_bytes().to_vec());
        if blob.len() > 2560 {
            return Err(S3nomiError::internal(
                "Secret exceeds Windows Credential Locker 2560-byte limit",
            ));
        }

        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target_w.as_mut_ptr(),
            comment: comment_w.as_mut_ptr(),
            last_written: FileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            },
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: target_w.as_mut_ptr(),
        };

        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(S3nomiError::internal(format!(
                "Windows Credential Locker write failed (Win32 error {err})"
            )));
        }
        Ok(())
    }

    pub(crate) fn read_secret(account: &str) -> Result<Option<String>, S3nomiError> {
        let target_w = encode_target_utf16(account)?;
        let mut pcred: *mut CredentialW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(S3nomiError::internal(format!(
                "Windows Credential Locker read failed (Win32 error {err})"
            )));
        }
        if pcred.is_null() {
            return Ok(None);
        }
        unsafe {
            let len = (*pcred).credential_blob_size as usize;
            let ptr = (*pcred).credential_blob;
            let mut copied = Zeroizing::new(Vec::new());
            if !ptr.is_null() && len > 0 {
                copied.extend_from_slice(std::slice::from_raw_parts(ptr, len));
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0);
                }
            }
            CredFree(pcred as *mut core::ffi::c_void);
            let s = std::str::from_utf8(&copied)
                .map_err(|e| {
                    S3nomiError::internal(format!(
                        "Invalid UTF-8 in Windows Credential Locker entry: {e}"
                    ))
                })?
                .to_string();
            Ok(Some(s))
        }
    }

    pub(crate) fn delete_secret(account: &str) -> Result<bool, S3nomiError> {
        let target_w = encode_target_utf16(account)?;
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(false);
            }
            return Err(S3nomiError::internal(format!(
                "Windows Credential Locker delete failed (Win32 error {err})"
            )));
        }
        Ok(true)
    }
}

/// Returns whether the Rust desktop OS keychain backend (`libsecret` on Linux,
/// `Credential Locker` on Windows) is available on the current runtime target.
#[flutter_rust_bridge::frb(sync)]
pub fn is_desktop_os_keychain_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_secret_service::is_available()
    }
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

/// Stores `secret` under `account` in the desktop OS keychain (`libsecret` on Linux,
/// `Credential Locker` on Windows), zeroizing the input `secret` buffer before returning.
pub fn desktop_keychain_write(account: String, mut secret: String) -> Result<(), S3nomiError> {
    let clean_account = validate_keychain_account(&account)?;
    let guard = Zeroizing::new(std::mem::take(&mut secret));
    secret.zeroize();

    #[cfg(target_os = "linux")]
    {
        linux_secret_service::write_secret(&clean_account, &guard)
    }
    #[cfg(target_os = "windows")]
    {
        windows_credential_locker::write_secret(&clean_account, &guard)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (&clean_account, &guard);
        Err(S3nomiError::internal(
            "Desktop OS keychain backend is only active on Linux and Windows",
        ))
    }
}

/// Reads the secret stored under `account` from the desktop OS keychain (`None` if absent).
pub fn desktop_keychain_read(account: String) -> Result<Option<String>, S3nomiError> {
    let clean_account = validate_keychain_account(&account)?;

    #[cfg(target_os = "linux")]
    {
        linux_secret_service::read_secret(&clean_account)
    }
    #[cfg(target_os = "windows")]
    {
        windows_credential_locker::read_secret(&clean_account)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = &clean_account;
        Err(S3nomiError::internal(
            "Desktop OS keychain backend is only active on Linux and Windows",
        ))
    }
}

/// Deletes any secret stored under `account` from the desktop OS keychain.
pub fn desktop_keychain_delete(account: String) -> Result<bool, S3nomiError> {
    let clean_account = validate_keychain_account(&account)?;

    #[cfg(target_os = "linux")]
    {
        linux_secret_service::delete_secret(&clean_account)
    }
    #[cfg(target_os = "windows")]
    {
        windows_credential_locker::delete_secret(&clean_account)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = &clean_account;
        Err(S3nomiError::internal(
            "Desktop OS keychain backend is only active on Linux and Windows",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keychain_account_validation_and_libsecret_symbol_resolution() {
        assert!(validate_keychain_account("").is_err());
        assert!(validate_keychain_account("   ").is_err());
        assert!(validate_keychain_account("bad\0account").is_err());
        assert!(validate_keychain_account("bad\naccount").is_err());
        assert!(validate_keychain_account(&"a".repeat(257)).is_err());
        assert_eq!(
            validate_keychain_account("  s3_credentials_v1  ").unwrap(),
            "s3_credentials_v1"
        );

        #[cfg(target_os = "linux")]
        {
            if std::path::Path::new("/usr/lib/x86_64-linux-gnu/libsecret-1.so.0").exists()
                || std::path::Path::new("/usr/lib/aarch64-linux-gnu/libsecret-1.so.0").exists()
            {
                assert!(
                    linux_secret_service::load_libsecret_api().is_ok(),
                    "Expected libsecret-1.so.0 dynamic symbols to resolve cleanly"
                );
            }
            // Verify ephemeral "session" collection roundtrip when org.freedesktop.secrets is active
            let test_acct = format!("s3nomi_unit_test_{}", std::process::id());
            if linux_secret_service::write_secret_to_collection(
                &test_acct,
                "ephemeral-secret-val",
                c"session",
            )
            .is_ok()
            {
                let fetched = desktop_keychain_read(test_acct.clone()).unwrap();
                assert_eq!(fetched.as_deref(), Some("ephemeral-secret-val"));
                let deleted = desktop_keychain_delete(test_acct.clone()).unwrap();
                assert!(deleted);
                assert_eq!(desktop_keychain_read(test_acct).unwrap(), None);
            }
        }
    }
}
