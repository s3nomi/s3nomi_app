use crate::errors::S3nomiError;

/// Legacy desktop keychain accounts wiped by `desktop_keychain_scrub_legacy` (`33.1`).
pub const LEGACY_KEYCHAIN_ACCOUNTS: [&str; 2] = ["s3_credentials_v1", "vault_derived_key_v1"];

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

    type SecretPasswordClearvSyncFn = unsafe extern "C" fn(
        *const SecretSchema,
        *mut c_void,
        *mut c_void,
        *mut *mut GError,
    ) -> c_int;

    pub(crate) struct LibSecretApi {
        hash_table: GHashTableApi,
        g_error_free: GErrorFreeFn,
        secret_password_clearv_sync: SecretPasswordClearvSyncFn,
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
                secret_password_clearv_sync: resolve_sym(
                    secret_handle,
                    c"secret_password_clearv_sync",
                )?,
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

    pub(crate) fn is_dbus_session_available() -> bool {
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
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

    /// Watchdog bound for `secret_password_clearv_sync` D-Bus calls (`32.10` / `33.1`).
    const WRITE_CLEAR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
    /// Extra time (`32.16`) to wait for a `*_sync` C call to unwind after `g_cancellable_cancel`
    /// fires before abandoning the bounded worker thread and returning a deterministic timeout.
    const CANCELLABLE_GRACE: std::time::Duration = std::time::Duration::from_millis(500);
    /// Hard ceiling (`32.16`) on concurrently live (possibly abandoned) `libsecret` worker
    /// threads so repeated calls against a wedged `org.freedesktop.secrets` daemon cannot
    /// spawn unbounded OS threads.
    const MAX_CONCURRENT_LIBSECRET_WORKERS: usize = 4;

    static LIVE_LIBSECRET_WORKERS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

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

    #[cfg(test)]
    pub(crate) fn live_libsecret_worker_count() -> usize {
        LIVE_LIBSECRET_WORKERS.load(std::sync::atomic::Ordering::Acquire)
    }

    struct OwnedCancellable {
        ptr: *mut c_void,
        unref: GObjectUnrefFn,
    }
    unsafe impl Send for OwnedCancellable {}
    unsafe impl Sync for OwnedCancellable {}
    impl Drop for OwnedCancellable {
        fn drop(&mut self) {
            unsafe { (self.unref)(self.ptr) };
        }
    }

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

    /// Injectable-`api` wipe-only variant of [`delete_secret`] (`32.16`, `33.1`).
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
        if !is_dbus_session_available() {
            return Err(S3nomiError::internal(
                "Linux D-Bus session bus is unavailable for legacy keychain wipe",
            ));
        }
        let api = load_libsecret_api().as_ref().map_err(Clone::clone)?;
        let clean_account = validate_keychain_account(account)?;
        unsafe { delete_secret_with_api(api, WRITE_CLEAR_TIMEOUT, clean_account) }
    }

    unsafe fn scrub_legacy_with_api(
        api: &LibSecretApi,
        timeout: std::time::Duration,
    ) -> Result<u32, S3nomiError> {
        let mut removed_count: u32 = 0;
        for account in LEGACY_KEYCHAIN_ACCOUNTS {
            let clean = validate_keychain_account(account)?;
            if unsafe { delete_secret_with_api(api, timeout, clean)? } {
                removed_count = removed_count.saturating_add(1);
            }
        }
        Ok(removed_count)
    }

    pub(crate) fn scrub_legacy() -> Result<u32, S3nomiError> {
        if !is_dbus_session_available() {
            return Ok(0);
        }
        let Ok(api) = load_libsecret_api().as_ref() else {
            return Ok(0);
        };
        unsafe { scrub_legacy_with_api(api, WRITE_CLEAR_TIMEOUT) }
    }

    #[cfg(test)]
    mod watchdog_tests {
        use super::*;
        use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
        use std::sync::{Mutex, OnceLock};
        use std::time::{Duration, Instant};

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

        const MODE_OK: u32 = 0;
        const MODE_GERROR: u32 = 1;
        const MODE_WEDGED: u32 = 2;
        const MODE_STALL_UNTIL_CANCEL: u32 = 3;
        const MODE_FIRST_ONLY: u32 = 4;

        const WEDGE_SLEEP: Duration = Duration::from_millis(1_500);

        fn clearv_mode() -> &'static AtomicU32 {
            static M: AtomicU32 = AtomicU32::new(MODE_OK);
            &M
        }
        fn clearv_calls() -> &'static AtomicUsize {
            static C: AtomicUsize = AtomicUsize::new(0);
            &C
        }
        fn error_free_calls() -> &'static AtomicUsize {
            static C: AtomicUsize = AtomicUsize::new(0);
            &C
        }
        fn reset_fakes() {
            clearv_mode().store(MODE_OK, Ordering::Release);
            clearv_calls().store(0, Ordering::Release);
            error_free_calls().store(0, Ordering::Release);
        }

        unsafe extern "C" fn fake_cancellable_new() -> *mut c_void {
            Box::into_raw(Box::new(AtomicBool::new(false))) as *mut c_void
        }
        unsafe extern "C" fn fake_cancellable_cancel(c: *mut c_void) {
            unsafe { (*(c as *const AtomicBool)).store(true, Ordering::Release) };
        }
        unsafe extern "C" fn fake_object_unref(c: *mut c_void) {
            unsafe { drop(Box::from_raw(c as *mut AtomicBool)) };
        }

        unsafe extern "C" fn fake_g_str_hash(_p: *const c_void) -> c_uint {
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

        unsafe extern "C" fn fake_clearv(
            _s: *const SecretSchema,
            _a: *mut c_void,
            cancellable: *mut c_void,
            err: *mut *mut GError,
        ) -> c_int {
            let call_idx = clearv_calls().fetch_add(1, Ordering::AcqRel);
            let mode = clearv_mode().load(Ordering::Acquire);
            stall_or_wedge(cancellable, mode);
            match mode {
                MODE_OK => 1,
                MODE_FIRST_ONLY => {
                    if call_idx == 0 {
                        1
                    } else {
                        0
                    }
                }
                MODE_GERROR => {
                    unsafe { set_fake_gerror(err, "fake clear boom") };
                    0
                }
                _ => 0,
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
                secret_password_clearv_sync: fake_clearv,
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

        #[test]
        fn production_wipe_wrappers_exercise_fake_clearv_and_scrub_counts() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(true);

            let delete = unsafe {
                delete_secret_with_api(&api, Duration::from_secs(2), "acct-rt".to_string())
            };
            assert!(delete.unwrap());
            assert_eq!(error_free_calls().load(Ordering::Acquire), 0);

            reset_fakes();
            let count_two = unsafe { scrub_legacy_with_api(&api, Duration::from_secs(2)) };
            assert_eq!(count_two.unwrap(), 2);
            assert_eq!(clearv_calls().load(Ordering::Acquire), 2);

            reset_fakes();
            clearv_mode().store(MODE_FIRST_ONLY, Ordering::Release);
            let count_one = unsafe { scrub_legacy_with_api(&api, Duration::from_secs(2)) };
            assert_eq!(count_one.unwrap(), 1);
            assert_eq!(clearv_calls().load(Ordering::Acquire), 2);

            reset_fakes();
            clearv_mode().store(MODE_GERROR, Ordering::Release);
            let delete_err = unsafe {
                delete_secret_with_api(&api, Duration::from_secs(2), "acct-rt".to_string())
                    .unwrap_err()
            };
            assert!(
                delete_err.message.contains("fake clear boom"),
                "{delete_err:?}"
            );
            assert_eq!(error_free_calls().load(Ordering::Acquire), 1);

            reset_fakes();
            clearv_mode().store(MODE_STALL_UNTIL_CANCEL, Ordering::Release);
            let removed = unsafe {
                delete_secret_with_api(&api, Duration::from_millis(50), "acct-rt".to_string())
            };
            assert!(!removed.unwrap());
            drain_workers(Duration::from_secs(5));
        }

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
                    -1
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

        #[test]
        fn wedged_daemon_returns_deterministic_timeout_err_through_clearv() {
            let _guard = test_lock();
            reset_fakes();
            let api = fake_api(true);
            let timeout = Duration::from_millis(100);
            let bound = timeout + CANCELLABLE_GRACE + Duration::from_millis(700);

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

            drain_workers(Duration::from_secs(10));
        }

        #[test]
        fn worker_slot_cap_bounds_abandoned_worker_threads() {
            let _guard = test_lock();
            reset_fakes();
            drain_workers(Duration::from_secs(10));
            let api = fake_api(true);
            let timeout = Duration::from_millis(100);

            clearv_mode().store(MODE_WEDGED, Ordering::Release);
            let mut handles = Vec::new();
            for i in 0..MAX_CONCURRENT_LIBSECRET_WORKERS {
                handles.push(std::thread::spawn(move || {
                    let api = fake_api(true);
                    unsafe { delete_secret_with_api(&api, timeout, format!("acct-cap-{i}")) }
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

            let over_cap = unsafe {
                delete_secret_with_api(&api, timeout, "acct-over-cap".to_string()).unwrap_err()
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
    const ERROR_NOT_FOUND: u32 = 1168;

    #[link(name = "advapi32")]
    extern "system" {
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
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

    pub(crate) fn scrub_legacy() -> Result<u32, S3nomiError> {
        let mut removed_count: u32 = 0;
        for account in LEGACY_KEYCHAIN_ACCOUNTS {
            if delete_secret(account)? {
                removed_count = removed_count.saturating_add(1);
            }
        }
        Ok(removed_count)
    }
}

/// OS Keychain secret storage is permanently disabled (`33.1`); always returns `false`.
#[flutter_rust_bridge::frb(sync)]
pub fn is_desktop_os_keychain_supported() -> bool {
    false
}

/// Returns `true` when the desktop wipe-only legacy keychain scrubber (`libsecret` on Linux or
/// `CredDeleteW` on Windows) is available on the current runtime target (`33.1`).
#[flutter_rust_bridge::frb(sync)]
pub fn is_desktop_legacy_keychain_scrubber_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_secret_service::load_libsecret_api().is_ok()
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

/// Deletes any legacy secret stored under `account` from the desktop OS keychain (`33.1`).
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
            "Desktop OS keychain scrubber is only active on Linux and Windows",
        ))
    }
}

/// Scrubs all legacy `s3nomi` credentials (`s3_credentials_v1` and `vault_derived_key_v1`) from
/// the desktop OS keychain and returns the deleted entry count (`0..=2`) (`33.1`).
pub fn desktop_keychain_scrub_legacy() -> Result<u32, S3nomiError> {
    #[cfg(target_os = "linux")]
    {
        linux_secret_service::scrub_legacy()
    }
    #[cfg(target_os = "windows")]
    {
        windows_credential_locker::scrub_legacy()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keychain_account_validation_and_libsecret_symbol_resolution() {
        assert!(!is_desktop_os_keychain_supported());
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
                assert!(is_desktop_legacy_keychain_scrubber_supported());
            }
        }
    }
}
