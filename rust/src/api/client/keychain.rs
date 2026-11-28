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
        g_str_hash: GHashFunc,
        g_str_equal: GEqualFunc,
        g_hash_table_new: GHashTableNewFn,
        g_hash_table_insert: GHashTableInsertFn,
        g_hash_table_unref: GHashTableUnrefFn,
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
                g_str_hash: resolve_sym(glib_handle, c"g_str_hash")?,
                g_str_equal: resolve_sym(glib_handle, c"g_str_equal")?,
                g_hash_table_new: resolve_sym(glib_handle, c"g_hash_table_new")?,
                g_hash_table_insert: resolve_sym(glib_handle, c"g_hash_table_insert")?,
                g_hash_table_unref: resolve_sym(glib_handle, c"g_hash_table_unref")?,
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

    unsafe fn take_gerror_message(api: &LibSecretApi, err: *mut GError) -> String {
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
        unsafe { (api.g_error_free)(err) };
        msg
    }

    unsafe fn with_account_attrs<T>(
        api: &LibSecretApi,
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
        let account_cstr = CString::new(clean_account)
            .map_err(|_| S3nomiError::internal("Invalid account CString"))?;
        let label_cstr = CString::new(format!("{KEYCHAIN_SERVICE_LABEL} ({account})"))
            .map_err(|_| S3nomiError::internal("Invalid label CString"))?;
        let mut raw_secret_bytes = secret.as_bytes().to_vec();
        raw_secret_bytes.push(0);
        let secret_buf = Zeroizing::new(raw_secret_bytes);

        unsafe {
            let mut gerr: *mut GError = std::ptr::null_mut();
            let ok = with_account_attrs(api, &account_cstr, |attrs| {
                (api.secret_password_storev_sync)(
                    &S3NOMI_SECRET_SCHEMA,
                    attrs,
                    collection.as_ptr(),
                    label_cstr.as_ptr(),
                    secret_buf.as_ptr() as *const c_char,
                    std::ptr::null_mut(),
                    &mut gerr,
                )
            });
            if !gerr.is_null() {
                return Err(S3nomiError::internal(format!(
                    "Linux Secret Service store failed: {}",
                    take_gerror_message(api, gerr)
                )));
            }
            if ok == 0 {
                return Err(S3nomiError::internal(
                    "Linux Secret Service rejected credential storage",
                ));
            }
            Ok(())
        }
    }

    pub(crate) fn write_secret(account: &str, secret: &str) -> Result<(), S3nomiError> {
        write_secret_to_collection(account, secret, c"default")
    }

    const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

    struct SendCancellablePtr(*mut c_void);
    // SAFETY: GLib `GCancellable` (`g_cancellable_cancel`) is explicitly documented as
    // thread-safe, and we join the watchdog thread before calling `g_object_unref`.
    unsafe impl Send for SendCancellablePtr {}

    pub(crate) fn read_secret(account: &str) -> Result<Option<String>, S3nomiError> {
        let api = load_libsecret_api().as_ref().map_err(Clone::clone)?;
        let clean_account = validate_keychain_account(account)?;
        let account_cstr = CString::new(clean_account)
            .map_err(|_| S3nomiError::internal("Invalid account CString"))?;

        unsafe {
            let mut gerr: *mut GError = std::ptr::null_mut();
            let cancellable = api
                .gio_cancellable
                .map(|gio| (gio.g_cancellable_new)())
                .filter(|p| !p.is_null())
                .unwrap_or(std::ptr::null_mut());

            let watchdog = if !cancellable.is_null() {
                api.gio_cancellable.map(|gio| {
                    let cancel_fn = gio.g_cancellable_cancel;
                    let ptr = SendCancellablePtr(cancellable);
                    let state = std::sync::Arc::new((
                        std::sync::Mutex::new(false),
                        std::sync::Condvar::new(),
                    ));
                    let state_bg = std::sync::Arc::clone(&state);
                    let handle = std::thread::spawn(move || {
                        let raw_ptr = ptr;
                        let (lock, cvar) = &*state_bg;
                        let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                        let (guard, _timeout_res) = cvar
                            .wait_timeout_while(guard, READ_TIMEOUT, |done| !*done)
                            .unwrap_or_else(|p| p.into_inner());
                        if !*guard {
                            (cancel_fn)(raw_ptr.0);
                        }
                    });
                    (state, handle)
                })
            } else {
                None
            };

            let pw_ptr = with_account_attrs(api, &account_cstr, |attrs| {
                (api.secret_password_lookupv_sync)(
                    &S3NOMI_SECRET_SCHEMA,
                    attrs,
                    cancellable,
                    &mut gerr,
                )
            });

            if let Some((state, handle)) = watchdog {
                let (lock, cvar) = &*state;
                *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
                cvar.notify_all();
                let _ = handle.join();
            }
            if !cancellable.is_null() {
                if let Some(gio) = api.gio_cancellable {
                    (gio.g_object_unref)(cancellable);
                }
            }

            if !gerr.is_null() {
                return Err(S3nomiError::internal(format!(
                    "Linux Secret Service lookup failed: {}",
                    take_gerror_message(api, gerr)
                )));
            }
            if pw_ptr.is_null() {
                return Ok(None);
            }
            let val = CStr::from_ptr(pw_ptr).to_string_lossy().into_owned();
            (api.secret_password_free)(pw_ptr);
            Ok(Some(val))
        }
    }

    pub(crate) fn delete_secret(account: &str) -> Result<bool, S3nomiError> {
        let api = load_libsecret_api().as_ref().map_err(Clone::clone)?;
        let clean_account = validate_keychain_account(account)?;
        let account_cstr = CString::new(clean_account)
            .map_err(|_| S3nomiError::internal("Invalid account CString"))?;

        unsafe {
            let mut gerr: *mut GError = std::ptr::null_mut();
            let removed = with_account_attrs(api, &account_cstr, |attrs| {
                (api.secret_password_clearv_sync)(
                    &S3NOMI_SECRET_SCHEMA,
                    attrs,
                    std::ptr::null_mut(),
                    &mut gerr,
                )
            });
            if !gerr.is_null() {
                return Err(S3nomiError::internal(format!(
                    "Linux Secret Service delete failed: {}",
                    take_gerror_message(api, gerr)
                )));
            }
            Ok(removed != 0)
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
