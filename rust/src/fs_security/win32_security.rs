//! Windows NT ACL, exclusive sharing, indexing suppression, volume ACL-capability detection,
//! and handle-based `FileIdInfo` (128-bit) / reparse-point TOCTOU verification (`42.1.1`, `42.1.2`).

/// Disposition of owner-only OS ACL enforcement after committing or inspecting a private file/dir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateAclDisposition {
    /// Strict owner-only permissions (`0600`/`0700` on Unix, or Protected Owner-Only NTFS/ReFS
    /// DACL excluding `Everyone`, `Authenticated Users`, and `BUILTIN\Users` on Windows) are
    /// enforced by the OS and filesystem.
    Enforced,
    /// Target resides on a filesystem without persistent OS user ACLs (`FAT32` / `exFAT` removable
    /// media on Windows where `FILE_PERSISTENT_ACLS == 0`); callers exporting `.s3nomi-kit` /
    /// `.s3nomi-guardian` files should surface an explicit OpSec warning.
    NonPersistentAclVolume,
}

/// Win32 `FILE_ATTRIBUTE_DIRECTORY` flag set on directories, NTFS directory junctions, and
/// Windows directory symlinks (`mklink /D`).
pub const WIN32_FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Win32 `FILE_ATTRIBUTE_REPARSE_POINT` flag set on symlinks, NTFS directory junctions
/// (`IO_REPARSE_TAG_MOUNT_POINT`), and other reparse points.
pub const WIN32_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Win32 process creation flag suppressing console window flashes on GUI subprocess launches.
pub const WIN32_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Standard Windows ACE type constants from `<winnt.h>`.
pub const WIN32_ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;
pub const WIN32_ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
pub const WIN32_SYSTEM_AUDIT_ACE_TYPE: u8 = 0x02;
pub const WIN32_SYSTEM_ALARM_ACE_TYPE: u8 = 0x03;
pub const WIN32_ACCESS_ALLOWED_COMPOUND_ACE_TYPE: u8 = 0x04;
pub const WIN32_ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 0x05;
pub const WIN32_ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x06;
pub const WIN32_SYSTEM_AUDIT_OBJECT_ACE_TYPE: u8 = 0x07;
pub const WIN32_SYSTEM_ALARM_OBJECT_ACE_TYPE: u8 = 0x08;
pub const WIN32_ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 0x09;
pub const WIN32_ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 0x0A;
pub const WIN32_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0x0B;
pub const WIN32_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0x0C;
pub const WIN32_SYSTEM_AUDIT_CALLBACK_ACE_TYPE: u8 = 0x0D;
pub const WIN32_SYSTEM_ALARM_CALLBACK_ACE_TYPE: u8 = 0x0E;
pub const WIN32_SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE: u8 = 0x0F;
pub const WIN32_SYSTEM_ALARM_CALLBACK_OBJECT_ACE_TYPE: u8 = 0x10;
pub const WIN32_SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;
pub const WIN32_SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE: u8 = 0x12;
pub const WIN32_SYSTEM_SCOPED_POLICY_ID_ACE_TYPE: u8 = 0x13;
pub const WIN32_SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE: u8 = 0x14;
pub const WIN32_SYSTEM_ACCESS_FILTER_ACE_TYPE: u8 = 0x15;

/// Pure classifier returning `true` when Win32 `file_attributes` carries
/// `FILE_ATTRIBUTE_DIRECTORY` (`0x10`).
///
/// On Windows, `std::fs::Metadata::file_type().is_dir()` returns `false` for directory symlinks
/// (`FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY`), so callers removing reparse
/// entries must inspect the raw Win32 attributes to choose `RemoveDirectoryW` vs `DeleteFileW`.
#[inline]
pub const fn is_windows_directory_attr(file_attributes: u32) -> bool {
    (file_attributes & WIN32_FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Pure classifier returning `true` when Win32 `file_attributes` carries
/// `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`, covering NTFS directory junctions and mount points)
/// or `is_symlink` is `true`.
#[inline]
pub const fn is_windows_reparse_point_attr(file_attributes: u32, is_symlink: bool) -> bool {
    is_symlink || (file_attributes & WIN32_FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Pure policy decision for volumes lacking persistent OS ACLs (`FAT32` / `exFAT`).
pub fn resolve_non_persistent_acl_policy(
    allow_non_persistent_acl: bool,
) -> Result<PrivateAclDisposition, &'static str> {
    if allow_non_persistent_acl {
        Ok(PrivateAclDisposition::NonPersistentAclVolume)
    } else {
        Err("volume does not support persistent NTFS/ReFS ACLs (FAT32/exFAT)")
    }
}

/// Classification of a Win32 DACL `ACE_HEADER.AceType` for fail-closed owner-only verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Win32AceClassification {
    /// Standard `ACCESS_ALLOWED_ACE_TYPE` (`0x00`): caller must inspect the access mask and SID.
    StandardAccessAllowed,
    /// Known deny/audit/label ACE type that does not grant unauthorized object access.
    NonGrantingSafe,
    /// Callback, object, callback-object, compound, or unrecognized ACE type — fail closed.
    RejectUnsafeOrUnknownGrant { ace_type: u8 },
}

/// Pure fail-closed classifier for Win32 DACL ACE header types.
///
/// Only standard `ACCESS_ALLOWED_ACE_TYPE` (`0x00`) is parsed as an allow grant, and only known
/// non-granting deny/audit/label types are skipped. Conditional/object/compound allow ACEs
/// (`0x04`, `0x05`, `0x09`, `0x0B`) and any unknown ACE type are rejected unconditionally.
#[inline]
pub const fn classify_win32_ace_type(ace_type: u8) -> Win32AceClassification {
    match ace_type {
        WIN32_ACCESS_ALLOWED_ACE_TYPE => Win32AceClassification::StandardAccessAllowed,
        WIN32_ACCESS_DENIED_ACE_TYPE
        | WIN32_SYSTEM_AUDIT_ACE_TYPE
        | WIN32_SYSTEM_ALARM_ACE_TYPE
        | WIN32_ACCESS_DENIED_OBJECT_ACE_TYPE
        | WIN32_SYSTEM_AUDIT_OBJECT_ACE_TYPE
        | WIN32_SYSTEM_ALARM_OBJECT_ACE_TYPE
        | WIN32_ACCESS_DENIED_CALLBACK_ACE_TYPE
        | WIN32_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
        | WIN32_SYSTEM_AUDIT_CALLBACK_ACE_TYPE
        | WIN32_SYSTEM_ALARM_CALLBACK_ACE_TYPE
        | WIN32_SYSTEM_AUDIT_CALLBACK_OBJECT_ACE_TYPE
        | WIN32_SYSTEM_ALARM_CALLBACK_OBJECT_ACE_TYPE
        | WIN32_SYSTEM_MANDATORY_LABEL_ACE_TYPE
        | WIN32_SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE
        | WIN32_SYSTEM_SCOPED_POLICY_ID_ACE_TYPE
        | WIN32_SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE
        | WIN32_SYSTEM_ACCESS_FILTER_ACE_TYPE => Win32AceClassification::NonGrantingSafe,
        other => Win32AceClassification::RejectUnsafeOrUnknownGrant { ace_type: other },
    }
}

/// Pure evaluation helper for a parsed Win32 ACE entry under owner-only DACL enforcement.
pub fn evaluate_win32_ace_entry(
    ace_type: u8,
    ace_size: usize,
    min_standard_allow_size: usize,
    mask: u32,
    is_allowed_principal: bool,
    forbidden_mask: u32,
) -> Result<(), String> {
    match classify_win32_ace_type(ace_type) {
        Win32AceClassification::NonGrantingSafe => Ok(()),
        Win32AceClassification::RejectUnsafeOrUnknownGrant { ace_type } => Err(format!(
            "unsupported or unsafe NTFS allow ACE type 0x{ace_type:02x}"
        )),
        Win32AceClassification::StandardAccessAllowed => {
            if ace_size < min_standard_allow_size {
                return Err(format!(
                    "truncated standard NTFS allow ACE (size {ace_size} < {min_standard_allow_size})"
                ));
            }
            if !is_allowed_principal && (mask & forbidden_mask) != 0 {
                return Err(format!(
                    "unauthorized NTFS access mask 0x{mask:08x} granted to a non-owner principal"
                ));
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{
        classify_win32_ace_type, evaluate_win32_ace_entry, is_windows_directory_attr,
        is_windows_reparse_point_attr, resolve_non_persistent_acl_policy, PrivateAclDisposition,
        Win32AceClassification, WIN32_FILE_ATTRIBUTE_DIRECTORY, WIN32_FILE_ATTRIBUTE_REPARSE_POINT,
    };
    use crate::errors::S3nomiError;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;

    type Handle = *mut c_void;
    type PsId = *mut c_void;
    type Bool = i32;

    const INVALID_HANDLE_VALUE: isize = -1;
    const FALSE: Bool = 0;

    // Access rights & handle creation flags
    pub const FILE_READ_DATA: u32 = 0x0000_0001;
    pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    pub const DELETE_ACCESS: u32 = 0x0001_0000;
    pub const READ_CONTROL: u32 = 0x0002_0000;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const GENERIC_READ: u32 = 0x8000_0000;

    /// `FILE_SHARE_READ | FILE_SHARE_WRITE` (withholding `FILE_SHARE_DELETE` so NTFS refuses
    /// concurrent delete or rename swaps while the handle remains open).
    pub const FILE_SHARE_READ_WRITE: u32 = 0x0000_0003;
    pub const FILE_SHARE_ALL: u32 = 0x0000_0007;
    pub const OPEN_EXISTING: u32 = 3;
    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = WIN32_FILE_ATTRIBUTE_DIRECTORY;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = WIN32_FILE_ATTRIBUTE_REPARSE_POINT;
    pub const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x0000_2000;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// Desired access required when creating a new private regular file (`GENERIC_WRITE` +
    /// `WRITE_DAC | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES`) so
    /// `SetSecurityInfo`, `GetVolumeInformationByHandleW`, and `SetFileInformationByHandle`
    /// operate directly on the creation handle without reopening.
    pub const PRIVATE_FILE_CREATE_ACCESS: u32 =
        GENERIC_WRITE | READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;

    /// Desired access required to apply or tighten attributes & NTFS DACLs on an existing handle.
    pub const SECURITY_MODIFY_ACCESS: u32 =
        READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;

    // Volume, FileInformationByHandleEx, MoveFileExW constants
    const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
    const FILE_INFO_BASIC_INFO: i32 = 0;
    const FILE_INFO_ID_INFO: i32 = 18;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    // Win32 error codes
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    // Security / ACL / Token constants
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: i32 = 1;
    const SECURITY_MAX_SID_SIZE: usize = 68;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;

    const SE_FILE_OBJECT: i32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SE_DACL_PROTECTED: u16 = 0x1000;

    const SET_ACCESS: i32 = 2;
    const NO_MULTIPLE_TRUSTEE: i32 = 0;
    const TRUSTEE_IS_SID: i32 = 0;
    const TRUSTEE_IS_USER: i32 = 1;
    const TRUSTEE_IS_WELL_KNOWN_GROUP: i32 = 5;
    const NO_INHERITANCE: u32 = 0;
    const OBJECT_INHERIT_ACE: u32 = 0x1;
    const CONTAINER_INHERIT_ACE: u32 = 0x2;

    const ACL_SIZE_INFORMATION_CLASS: i32 = 2;

    const FORBIDDEN_NON_OWNER_ACCESS_MASK: u32 = FILE_READ_DATA
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | DELETE_ACCESS
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE
        | GENERIC_READ;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Filetime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: Filetime,
        ft_last_access_time: Filetime,
        ft_last_write_time: Filetime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileBasicInfo {
        creation_time: i64,
        last_access_time: i64,
        last_write_time: i64,
        change_time: i64,
        file_attributes: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileId128 {
        identifier: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: FileId128,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SidAndAttributes {
        sid: PsId,
        attributes: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Acl {
        acl_revision: u8,
        sbz1: u8,
        acl_size: u16,
        ace_count: u16,
        sbz2: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TrusteeW {
        p_multiple_trustee: *mut TrusteeW,
        multiple_trustee_operation: i32,
        trustee_form: i32,
        trustee_type: i32,
        ptstr_name: *mut u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ExplicitAccessW {
        grf_access_permissions: u32,
        grf_access_mode: i32,
        grf_inheritance: u32,
        trustee: TrusteeW,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn GetFileInformationByHandle(
            h_file: Handle,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> Bool;
        fn GetFileInformationByHandleEx(
            h_file: Handle,
            file_information_class: i32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> Bool;
        fn SetFileInformationByHandle(
            h_file: Handle,
            file_information_class: i32,
            lp_file_information: *const c_void,
            dw_buffer_size: u32,
        ) -> Bool;
        fn GetVolumeInformationByHandleW(
            h_file: Handle,
            lp_volume_name_buffer: *mut u16,
            n_volume_name_size: u32,
            lp_volume_serial_number: *mut u32,
            lp_maximum_component_length: *mut u32,
            lp_file_system_flags: *mut u32,
            lp_file_system_name_buffer: *mut u16,
            n_file_system_name_size: u32,
        ) -> Bool;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> Bool;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: Handle,
            desired_access: u32,
            token_handle: *mut Handle,
        ) -> Bool;
        fn GetTokenInformation(
            token_handle: Handle,
            token_information_class: i32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> Bool;
        fn CreateWellKnownSid(
            well_known_sid_type: i32,
            domain_sid: PsId,
            p_sid: PsId,
            cb_sid: *mut u32,
        ) -> Bool;
        fn EqualSid(p_sid1: PsId, p_sid2: PsId) -> Bool;
        fn IsValidSid(p_sid: PsId) -> Bool;
        fn GetLengthSid(p_sid: PsId) -> u32;
        fn SetEntriesInAclW(
            c_count_of_explicit_entries: u32,
            p_list_of_explicit_entries: *const ExplicitAccessW,
            old_acl: *const Acl,
            new_acl: *mut *mut Acl,
        ) -> u32;
        fn SetSecurityInfo(
            handle: Handle,
            object_type: i32,
            security_info: u32,
            psid_owner: PsId,
            psid_group: PsId,
            p_dacl: *const Acl,
            p_sacl: *const Acl,
        ) -> u32;
        fn GetSecurityInfo(
            handle: Handle,
            object_type: i32,
            security_info: u32,
            ppsid_owner: *mut PsId,
            ppsid_group: *mut PsId,
            pp_dacl: *mut *mut Acl,
            pp_sacl: *mut *mut Acl,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            p_security_descriptor: *const c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> Bool;
        fn GetAclInformation(
            p_acl: *const Acl,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: i32,
        ) -> Bool;
        fn GetAce(p_acl: *const Acl, dw_ace_index: u32, p_ace: *mut *mut c_void) -> Bool;
    }

    /// RAII guard for allocations returned by Win32 security APIs (`SetEntriesInAclW`, `GetSecurityInfo`).
    struct LocalAllocGuard(*mut c_void);

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// RAII wrapper for a raw Win32 kernel handle closed via `CloseHandle`.
    struct RawTokenHandle(Handle);

    impl Drop for RawTokenHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && (self.0 as isize) != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Aligned backing storage for a Win32 SID (`SECURITY_MAX_SID_SIZE` bytes).
    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct SidBuf([u8; SECURITY_MAX_SID_SIZE]);

    impl SidBuf {
        fn zeroed() -> Self {
            Self([0u8; SECURITY_MAX_SID_SIZE])
        }

        fn as_mut_psid(&mut self) -> PsId {
            self.0.as_mut_ptr().cast()
        }

        fn as_psid(&self) -> PsId {
            self.0.as_ptr().cast::<u8>() as PsId
        }
    }

    /// Handle-verified Windows NTFS/ReFS identity (`VolumeSerialNumber`, 128-bit `FileId`, attributes).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WinFileIdentity {
        pub volume_serial: u64,
        pub file_id_128: [u8; 16],
        pub attributes: u32,
    }

    impl WinFileIdentity {
        /// Compares immutable kernel volume + 128-bit file identifier (ignoring mutable attribute
        /// bits such as `FILE_ATTRIBUTE_ARCHIVE` or `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`).
        #[inline]
        pub fn matches_identity(&self, other: &Self) -> bool {
            self.volume_serial == other.volume_serial && self.file_id_128 == other.file_id_128
        }

        #[inline]
        pub fn is_directory(&self) -> bool {
            is_windows_directory_attr(self.attributes)
        }
    }

    fn to_wide_null(path: &Path) -> Result<Vec<u16>, S3nomiError> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: Windows path cannot contain null characters",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn create_well_known_sid(well_known_type: i32, name: &str) -> Result<SidBuf, S3nomiError> {
        let mut buf = SidBuf::zeroed();
        let mut cb = SECURITY_MAX_SID_SIZE as u32;
        let ok = unsafe {
            CreateWellKnownSid(
                well_known_type,
                std::ptr::null_mut(),
                buf.as_mut_psid(),
                &mut cb,
            )
        };
        if ok == FALSE || unsafe { IsValidSid(buf.as_psid()) } == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed constructing Win32 well-known SID ({name}): {err}"
            )));
        }
        Ok(buf)
    }

    fn current_process_user_sid() -> Result<SidBuf, S3nomiError> {
        let mut raw_token: Handle = std::ptr::null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
        if opened == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying process access token: {err}"
            )));
        }
        let token = RawTokenHandle(raw_token);

        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        let buf_len =
            (needed as usize).max(std::mem::size_of::<TokenUser>() + SECURITY_MAX_SID_SIZE);
        let mut raw_buf = vec![0u64; buf_len.div_ceil(8)];
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_USER_CLASS,
                raw_buf.as_mut_ptr().cast(),
                (raw_buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if ok == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying TokenUser SID: {err}"
            )));
        }
        let token_user = unsafe { &*(raw_buf.as_ptr().cast::<TokenUser>()) };
        let src_sid = token_user.user.sid;
        if src_sid.is_null() || unsafe { IsValidSid(src_sid) } == FALSE {
            return Err(S3nomiError::filesystem_security(
                "Current process TokenUser returned an invalid SID",
            ));
        }
        let sid_len = unsafe { GetLengthSid(src_sid) } as usize;
        if sid_len == 0 || sid_len > SECURITY_MAX_SID_SIZE {
            return Err(S3nomiError::filesystem_security(format!(
                "Current process TokenUser SID length {sid_len} exceeds SECURITY_MAX_SID_SIZE"
            )));
        }
        let mut out = SidBuf::zeroed();
        unsafe {
            std::ptr::copy_nonoverlapping(src_sid.cast::<u8>(), out.0.as_mut_ptr(), sid_len);
        }
        Ok(out)
    }

    #[inline]
    fn sids_equal(a: PsId, b: PsId) -> bool {
        !a.is_null() && !b.is_null() && unsafe { EqualSid(a, b) } != FALSE
    }

    /// Returns `true` if `std::fs::Metadata` carries `FILE_ATTRIBUTE_REPARSE_POINT` or `is_symlink()`.
    #[inline]
    pub fn is_windows_reparse_point_metadata(meta: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        is_windows_reparse_point_attr(meta.file_attributes(), meta.file_type().is_symlink())
    }

    /// Opens an existing file or directory handle safely without following reparse points
    /// (`FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`).
    pub fn open_handle_reparse_safe(
        path: &Path,
        desired_access: u32,
        share_mode: u32,
    ) -> std::io::Result<OwnedHandle> {
        let wide = to_wide_null(path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.message))?;
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                share_mode,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if raw.is_null() || (raw as isize) == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    /// Queries the handle's Win32 attributes and 128-bit `FileIdInfo` (falling back to 64-bit
    /// `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` only on filesystems returning
    /// `ERROR_INVALID_PARAMETER | ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED`), failing closed
    /// if `FILE_ATTRIBUTE_REPARSE_POINT` is present.
    pub fn query_handle_identity_and_verify_no_reparse(
        handle: RawHandle,
        label: &str,
    ) -> Result<WinFileIdentity, S3nomiError> {
        let win_handle = handle as Handle;
        if win_handle.is_null() || (win_handle as isize) == INVALID_HANDLE_VALUE {
            return Err(S3nomiError::filesystem_security(format!(
                "Invalid Windows handle for '{label}'"
            )));
        }

        let mut by_handle = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(win_handle, &mut by_handle) } == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying Win32 handle identity for '{label}': {err}"
            )));
        }
        if (by_handle.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing Windows NTFS reparse point / junction at '{label}'"
            )));
        }

        let mut id_info = FileIdInfo::default();
        let ex_ok = unsafe {
            GetFileInformationByHandleEx(
                win_handle,
                FILE_INFO_ID_INFO,
                (&mut id_info as *mut FileIdInfo).cast(),
                std::mem::size_of::<FileIdInfo>() as u32,
            )
        };
        if ex_ok != FALSE {
            return Ok(WinFileIdentity {
                volume_serial: id_info.volume_serial_number,
                file_id_128: id_info.file_id.identifier,
                attributes: by_handle.dw_file_attributes,
            });
        }

        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)
        ) {
            let mut file_id_128 = [0u8; 16];
            file_id_128[..4].copy_from_slice(&by_handle.n_file_index_high.to_le_bytes());
            file_id_128[4..8].copy_from_slice(&by_handle.n_file_index_low.to_le_bytes());
            return Ok(WinFileIdentity {
                volume_serial: by_handle.dw_volume_serial_number as u64,
                file_id_128,
                attributes: by_handle.dw_file_attributes,
            });
        }

        Err(S3nomiError::filesystem_security(format!(
            "Failed querying Win32 FileIdInfo for '{label}': {err}"
        )))
    }

    /// Opens `path` with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, fails closed
    /// on any reparse point or unexpected file/dir kind, and returns its [`WinFileIdentity`].
    pub fn query_path_identity_and_verify_no_reparse(
        path: &Path,
        expected_dir: Option<bool>,
        label: &str,
    ) -> Result<WinFileIdentity, S3nomiError> {
        let handle = open_handle_reparse_safe(path, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL)
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Path traversal error: failed inspecting '{label}' without following reparse points: {e}"
                ))
            })?;
        let ident = query_handle_identity_and_verify_no_reparse(handle.as_raw_handle(), label)?;
        if let Some(expect_dir) = expected_dir {
            if ident.is_directory() != expect_dir {
                return Err(S3nomiError::filesystem_security(if expect_dir {
                    format!("Path traversal error: '{label}' is not a directory")
                } else {
                    format!("Path traversal error: '{label}' is not a regular file")
                }));
            }
        }
        Ok(ident)
    }

    /// Queries `GetVolumeInformationByHandleW` (`FILE_PERSISTENT_ACLS = 0x8`) to distinguish
    /// ACL-capable NTFS/ReFS volumes from non-ACL removable `FAT32` / `exFAT` media.
    pub fn query_volume_acl_disposition(
        handle: RawHandle,
        label: &str,
    ) -> Result<PrivateAclDisposition, S3nomiError> {
        let win_handle = handle as Handle;
        if win_handle.is_null() || (win_handle as isize) == INVALID_HANDLE_VALUE {
            return Err(S3nomiError::filesystem_security(format!(
                "Invalid Windows handle querying volume ACL support for '{label}'"
            )));
        }
        let mut fs_flags: u32 = 0;
        let mut fs_name = [0u16; 64];
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                win_handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut fs_flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying volume ACL capabilities for '{label}': {err}"
            )));
        }
        if (fs_flags & FILE_PERSISTENT_ACLS) != 0 {
            Ok(PrivateAclDisposition::Enforced)
        } else {
            Ok(PrivateAclDisposition::NonPersistentAclVolume)
        }
    }

    /// Suppresses Windows Search / Recall content indexing on `handle` via
    /// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` after checking the handle is not a reparse point.
    pub fn suppress_content_indexing_on_handle(
        handle: RawHandle,
        label: &str,
    ) -> Result<(), S3nomiError> {
        let win_handle = handle as Handle;
        if win_handle.is_null() || (win_handle as isize) == INVALID_HANDLE_VALUE {
            return Err(S3nomiError::filesystem_security(format!(
                "Invalid Windows handle for '{label}'"
            )));
        }
        let mut basic = FileBasicInfo::default();
        if unsafe {
            GetFileInformationByHandleEx(
                win_handle,
                FILE_INFO_BASIC_INFO,
                (&mut basic as *mut FileBasicInfo).cast(),
                std::mem::size_of::<FileBasicInfo>() as u32,
            )
        } != FALSE
        {
            if (basic.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(S3nomiError::filesystem_security(format!(
                    "Path traversal error: refusing Windows reparse point at '{label}'"
                )));
            }
            if (basic.file_attributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) == 0 {
                let update = FileBasicInfo {
                    creation_time: 0,
                    last_access_time: 0,
                    last_write_time: 0,
                    change_time: 0,
                    file_attributes: basic.file_attributes | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
                };
                // Best-effort when filesystem flags differ (e.g. FAT32 may not support all NTFS attrs).
                let _ = unsafe {
                    SetFileInformationByHandle(
                        win_handle,
                        FILE_INFO_BASIC_INFO,
                        (&update as *const FileBasicInfo).cast(),
                        std::mem::size_of::<FileBasicInfo>() as u32,
                    )
                };
            }
        }
        Ok(())
    }

    /// Returns `true` if `handle` currently carries `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
    pub fn is_win32_not_content_indexed_on_handle(handle: RawHandle) -> Result<bool, S3nomiError> {
        let mut by_handle = ByHandleFileInformation::default();
        if unsafe { GetFileInformationByHandle(handle as Handle, &mut by_handle) } == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying Win32 file attributes: {err}"
            )));
        }
        Ok((by_handle.dw_file_attributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) != 0)
    }

    /// Builds and applies a **Protected Owner-Only NTFS DACL** (`SE_DACL_PROTECTED`, granting
    /// `GENERIC_ALL` strictly to the current process token User SID, `NT AUTHORITY\SYSTEM`, and
    /// `BUILTIN\Administrators`, stripping all inherited `Users` / `Authenticated Users` / `Everyone`
    /// ACEs), and marks `handle` `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
    pub fn apply_win32_owner_only_dacl_on_handle(
        handle: RawHandle,
        is_dir: bool,
        allow_non_persistent_acl: bool,
        label: &str,
    ) -> Result<PrivateAclDisposition, S3nomiError> {
        let _ident = query_handle_identity_and_verify_no_reparse(handle, label)?;
        let _ = suppress_content_indexing_on_handle(handle, label)?;

        let disposition = match query_volume_acl_disposition(handle, label) {
            Ok(PrivateAclDisposition::NonPersistentAclVolume) => {
                match resolve_non_persistent_acl_policy(allow_non_persistent_acl) {
                    Ok(PrivateAclDisposition::NonPersistentAclVolume) => {
                        return Ok(PrivateAclDisposition::NonPersistentAclVolume);
                    }
                    Ok(PrivateAclDisposition::Enforced) => PrivateAclDisposition::Enforced,
                    Err(reason) => {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Security error: '{label}' {reason}"
                        )));
                    }
                }
            }
            Ok(PrivateAclDisposition::Enforced) => PrivateAclDisposition::Enforced,
            Err(e) => {
                // Fail closed if volume capabilities could not be established safely.
                return Err(e);
            }
        };

        let mut user_sid = current_process_user_sid()?;
        let mut sys_sid = create_well_known_sid(WIN_LOCAL_SYSTEM_SID, "NT AUTHORITY\\SYSTEM")?;
        let mut admin_sid =
            create_well_known_sid(WIN_BUILTIN_ADMINISTRATORS_SID, "BUILTIN\\Administrators")?;

        let inheritance = if is_dir {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            NO_INHERITANCE
        };

        let mut entries = Vec::<ExplicitAccessW>::with_capacity(3);
        entries.push(ExplicitAccessW {
            grf_access_permissions: GENERIC_ALL,
            grf_access_mode: SET_ACCESS,
            grf_inheritance: inheritance,
            trustee: TrusteeW {
                p_multiple_trustee: std::ptr::null_mut(),
                multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                trustee_form: TRUSTEE_IS_SID,
                trustee_type: TRUSTEE_IS_USER,
                ptstr_name: user_sid.as_mut_psid().cast(),
            },
        });
        if !sids_equal(sys_sid.as_psid(), user_sid.as_psid()) {
            entries.push(ExplicitAccessW {
                grf_access_permissions: GENERIC_ALL,
                grf_access_mode: SET_ACCESS,
                grf_inheritance: inheritance,
                trustee: TrusteeW {
                    p_multiple_trustee: std::ptr::null_mut(),
                    multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
                    ptstr_name: sys_sid.as_mut_psid().cast(),
                },
            });
        }
        if !sids_equal(admin_sid.as_psid(), user_sid.as_psid())
            && !sids_equal(admin_sid.as_psid(), sys_sid.as_psid())
        {
            entries.push(ExplicitAccessW {
                grf_access_permissions: GENERIC_ALL,
                grf_access_mode: SET_ACCESS,
                grf_inheritance: inheritance,
                trustee: TrusteeW {
                    p_multiple_trustee: std::ptr::null_mut(),
                    multiple_trustee_operation: NO_MULTIPLE_TRUSTEE,
                    trustee_form: TRUSTEE_IS_SID,
                    trustee_type: TRUSTEE_IS_WELL_KNOWN_GROUP,
                    ptstr_name: admin_sid.as_mut_psid().cast(),
                },
            });
        }

        let mut new_dacl: *mut Acl = std::ptr::null_mut();
        let acl_rc = unsafe {
            SetEntriesInAclW(
                entries.len() as u32,
                entries.as_ptr(),
                std::ptr::null(),
                &mut new_dacl,
            )
        };
        if acl_rc != 0 || new_dacl.is_null() {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed constructing Protected Owner-Only NTFS DACL for '{label}' (Win32 error {acl_rc})"
            )));
        }
        let _dacl_guard = LocalAllocGuard(new_dacl.cast());

        let set_rc = unsafe {
            SetSecurityInfo(
                handle as Handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new_dacl,
                std::ptr::null(),
            )
        };
        if set_rc != 0 {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed applying Protected Owner-Only NTFS DACL to '{label}' (Win32 error {set_rc})"
            )));
        }

        Ok(disposition)
    }

    /// Applies [`apply_win32_owner_only_dacl_on_handle`] onto an existing regular file or directory path
    /// without following reparse points.
    pub fn apply_win32_owner_only_dacl_to_path(
        path: &Path,
        is_dir: bool,
        allow_non_persistent_acl: bool,
        label: &str,
    ) -> Result<PrivateAclDisposition, S3nomiError> {
        let handle = open_handle_reparse_safe(path, SECURITY_MODIFY_ACCESS, FILE_SHARE_ALL)
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed opening '{label}' to enforce NTFS owner-only DACL: {e}"
                ))
            })?;
        let ident = query_handle_identity_and_verify_no_reparse(handle.as_raw_handle(), label)?;
        if ident.is_directory() != is_dir {
            return Err(S3nomiError::filesystem_security(format!(
                "Path security error: '{label}' object kind mismatch while tightening DACL"
            )));
        }
        apply_win32_owner_only_dacl_on_handle(
            handle.as_raw_handle(),
            is_dir,
            allow_non_persistent_acl,
            label,
        )
    }

    /// Inspects `GetSecurityInfo` owner SID and DACL ACEs on `handle`, failing closed if the
    /// owner is neither the current process token user, `NT AUTHORITY\SYSTEM`, nor
    /// `BUILTIN\Administrators`, if the DACL is NULL (granting `Everyone` full access), or if any
    /// `ACCESS_ALLOWED_ACE` grants `WRITE_DAC`, `WRITE_OWNER`, `DELETE`, `GENERIC_WRITE`,
    /// `GENERIC_READ`, `GENERIC_ALL`, `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, or `FILE_READ_DATA` to
    /// `Everyone` (`WinWorldSid`), `Authenticated Users` (`WinAuthenticatedUserSid`), or
    /// `BUILTIN\Users` (`WinBuiltinUsersSid`).
    pub fn verify_win32_owner_only_dacl_on_handle(
        handle: RawHandle,
        label: &str,
    ) -> Result<(), S3nomiError> {
        let _ident = query_handle_identity_and_verify_no_reparse(handle, label)?;

        let mut owner_sid: PsId = std::ptr::null_mut();
        let mut dacl: *mut Acl = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle as Handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 || sd.is_null() {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: failed querying Win32 security descriptor for '{label}' (Win32 error {rc})"
            )));
        }
        let _sd_guard = LocalAllocGuard(sd);

        if owner_sid.is_null() || unsafe { IsValidSid(owner_sid) } == FALSE {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: '{label}' has an invalid or missing NTFS owner SID"
            )));
        }

        let current_user = current_process_user_sid()?;
        let local_system = create_well_known_sid(WIN_LOCAL_SYSTEM_SID, "NT AUTHORITY\\SYSTEM")?;
        let builtin_admins =
            create_well_known_sid(WIN_BUILTIN_ADMINISTRATORS_SID, "BUILTIN\\Administrators")?;

        let owner_ok = sids_equal(owner_sid, current_user.as_psid())
            || sids_equal(owner_sid, local_system.as_psid())
            || sids_equal(owner_sid, builtin_admins.as_psid());
        if !owner_ok {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: '{label}' is owned by another Windows user/principal"
            )));
        }

        if dacl.is_null() {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: '{label}' has a NULL NTFS DACL granting unrestricted access"
            )));
        }

        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) } == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: failed querying NTFS DACL control flags on '{label}': {err}"
            )));
        }
        if (control & SE_DACL_PROTECTED) == 0 {
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: '{label}' has an unprotected NTFS DACL (SE_DACL_PROTECTED not set; inherited parent ACEs permitted)"
            )));
        }

        let mut acl_size = AclSizeInformation::default();
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_size as *mut AclSizeInformation).cast(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        } == FALSE
        {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Security error: failed inspecting NTFS DACL entries on '{label}': {err}"
            )));
        }

        for idx in 0..acl_size.ace_count {
            let mut raw_ace: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, idx, &mut raw_ace) } == FALSE || raw_ace.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: failed reading NTFS ACE #{idx} on '{label}': {err}"
                )));
            }
            let header = unsafe { &*(raw_ace.cast::<AceHeader>()) };
            match classify_win32_ace_type(header.ace_type) {
                Win32AceClassification::NonGrantingSafe => continue,
                Win32AceClassification::RejectUnsafeOrUnknownGrant { ace_type } => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Security error: '{label}' contains unsupported or unsafe NTFS allow ACE type 0x{ace_type:02x} in ACE #{idx}"
                    )));
                }
                Win32AceClassification::StandardAccessAllowed => {}
            }
            let ace_struct_size = std::mem::size_of::<AccessAllowedAce>();
            // A Win32 SID header is 8 bytes (Revision, SubAuthorityCount, 6-byte IdentifierAuthority)
            // whereas `AccessAllowedAce::sid_start` only reserves 4 bytes, so require `+ 4` bytes
            // before calling `IsValidSid` and verify the full `GetLengthSid` fits inside `ace_size`.
            let min_size = ace_struct_size + 4;
            let sid_offset = ace_struct_size - std::mem::size_of::<u32>();
            let ace_size = header.ace_size as usize;
            if ace_size < min_size {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: '{label}' contains a truncated NTFS allow ACE #{idx}"
                )));
            }
            let ace = unsafe { &*(raw_ace.cast::<AccessAllowedAce>()) };
            if ace.mask == 0 {
                continue;
            }
            let ace_sid: PsId = (&ace.sid_start as *const u32) as PsId;
            if unsafe { IsValidSid(ace_sid) } == FALSE {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: '{label}' contains an invalid SID in NTFS ACE #{idx}"
                )));
            }
            let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
            if sid_len < 8 || sid_offset.saturating_add(sid_len) > ace_size {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: '{label}' contains a truncated or out-of-bounds SID in NTFS ACE #{idx}"
                )));
            }
            let allowed_principal = sids_equal(ace_sid, owner_sid)
                || sids_equal(ace_sid, current_user.as_psid())
                || sids_equal(ace_sid, local_system.as_psid())
                || sids_equal(ace_sid, builtin_admins.as_psid());
            if let Err(reason) = evaluate_win32_ace_entry(
                header.ace_type,
                header.ace_size as usize,
                min_size,
                ace.mask,
                allowed_principal,
                FORBIDDEN_NON_OWNER_ACCESS_MASK,
            ) {
                return Err(S3nomiError::filesystem_security(format!(
                    "Security error: '{label}' {reason} in ACE #{idx}"
                )));
            }
        }

        Ok(())
    }

    /// Returns `true` when `handle`'s security descriptor sets `SE_DACL_PROTECTED`.
    pub fn is_win32_dacl_protected_on_handle(
        handle: RawHandle,
        label: &str,
    ) -> Result<bool, S3nomiError> {
        let mut dacl: *mut Acl = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                handle as Handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 || sd.is_null() {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying Win32 DACL control flags on '{label}' (Win32 error {rc})"
            )));
        }
        let _sd_guard = LocalAllocGuard(sd);

        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) } == FALSE {
            let err = std::io::Error::last_os_error();
            return Err(S3nomiError::filesystem_security(format!(
                "Failed querying GetSecurityDescriptorControl on '{label}': {err}"
            )));
        }
        Ok((control & SE_DACL_PROTECTED) != 0 && !dacl.is_null())
    }

    /// Atomically moves/replaces `src` -> `dst` via `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`.
    pub fn move_file_win32_write_through(
        src: &Path,
        dst: &Path,
        replace_existing: bool,
    ) -> std::io::Result<()> {
        let src_w = to_wide_null(src)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.message))?;
        let dst_w = to_wide_null(dst)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.message))?;
        let flags = if replace_existing {
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
        } else {
            MOVEFILE_WRITE_THROUGH
        };
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) };
        if ok == FALSE {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reparse_point_attribute_classifier_flags_junctions_and_symlinks() {
        // NTFS directory junction sets FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT
        // while Rust's is_symlink() returns false.
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

        assert!(is_windows_reparse_point_attr(
            WIN32_FILE_ATTRIBUTE_DIRECTORY | WIN32_FILE_ATTRIBUTE_REPARSE_POINT,
            false
        ));
        assert!(is_windows_reparse_point_attr(
            WIN32_FILE_ATTRIBUTE_REPARSE_POINT,
            false
        ));
        assert!(is_windows_reparse_point_attr(FILE_ATTRIBUTE_NORMAL, true));
        assert!(!is_windows_reparse_point_attr(
            WIN32_FILE_ATTRIBUTE_DIRECTORY,
            false
        ));
        assert!(!is_windows_reparse_point_attr(FILE_ATTRIBUTE_NORMAL, false));
    }

    #[test]
    fn windows_directory_attribute_classifier_distinguishes_dir_reparse_from_file_reparse() {
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

        // Directory junctions and directory symlinks (`mklink /D`) carry 0x410.
        assert!(is_windows_directory_attr(
            WIN32_FILE_ATTRIBUTE_REPARSE_POINT | WIN32_FILE_ATTRIBUTE_DIRECTORY
        ));
        assert!(is_windows_directory_attr(0x0410));
        assert!(is_windows_directory_attr(WIN32_FILE_ATTRIBUTE_DIRECTORY));

        // File symlinks (`0x420` or `0x400`) and regular files must classify as file removal targets.
        assert!(!is_windows_directory_attr(
            WIN32_FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ARCHIVE
        ));
        assert!(!is_windows_directory_attr(0x0420));
        assert!(!is_windows_directory_attr(
            WIN32_FILE_ATTRIBUTE_REPARSE_POINT
        ));
        assert!(!is_windows_directory_attr(FILE_ATTRIBUTE_NORMAL));
        assert!(!is_windows_directory_attr(FILE_ATTRIBUTE_ARCHIVE));
    }

    #[test]
    fn ace_type_classifier_rejects_callback_object_compound_and_unknown_allow_aces() {
        assert_eq!(
            classify_win32_ace_type(WIN32_ACCESS_ALLOWED_ACE_TYPE),
            Win32AceClassification::StandardAccessAllowed
        );
        for safe_non_grant in [
            WIN32_ACCESS_DENIED_ACE_TYPE,
            WIN32_SYSTEM_AUDIT_ACE_TYPE,
            WIN32_SYSTEM_ALARM_ACE_TYPE,
            WIN32_ACCESS_DENIED_OBJECT_ACE_TYPE,
            WIN32_SYSTEM_AUDIT_OBJECT_ACE_TYPE,
            WIN32_SYSTEM_ALARM_OBJECT_ACE_TYPE,
            WIN32_ACCESS_DENIED_CALLBACK_ACE_TYPE,
            WIN32_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE,
            WIN32_SYSTEM_MANDATORY_LABEL_ACE_TYPE,
            WIN32_SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE,
            WIN32_SYSTEM_SCOPED_POLICY_ID_ACE_TYPE,
            WIN32_SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE,
            WIN32_SYSTEM_ACCESS_FILTER_ACE_TYPE,
        ] {
            assert_eq!(
                classify_win32_ace_type(safe_non_grant),
                Win32AceClassification::NonGrantingSafe,
                "expected ACE type 0x{safe_non_grant:02x} to classify as non-granting safe"
            );
        }

        for rejected in [
            WIN32_ACCESS_ALLOWED_COMPOUND_ACE_TYPE,
            WIN32_ACCESS_ALLOWED_OBJECT_ACE_TYPE,
            WIN32_ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            WIN32_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE,
            0x16,
            0xFE,
            0xFF,
        ] {
            assert_eq!(
                classify_win32_ace_type(rejected),
                Win32AceClassification::RejectUnsafeOrUnknownGrant { ace_type: rejected },
                "expected ACE type 0x{rejected:02x} to fail closed"
            );
        }
    }

    #[test]
    fn ace_entry_evaluator_rejects_non_owner_forbidden_grants_and_truncated_entries() {
        const MIN_STD_ACE_SIZE: usize = 12;
        const READ_DATA_MASK: u32 = 0x0000_0001;
        const FORBIDDEN_MASK: u32 = 0xD00D_0007;

        assert!(evaluate_win32_ace_entry(
            WIN32_ACCESS_ALLOWED_ACE_TYPE,
            MIN_STD_ACE_SIZE,
            MIN_STD_ACE_SIZE,
            FORBIDDEN_MASK,
            true,
            FORBIDDEN_MASK,
        )
        .is_ok());

        assert!(evaluate_win32_ace_entry(
            WIN32_ACCESS_ALLOWED_ACE_TYPE,
            MIN_STD_ACE_SIZE,
            MIN_STD_ACE_SIZE,
            READ_DATA_MASK,
            false,
            FORBIDDEN_MASK,
        )
        .is_err());

        // Non-forbidden metadata-only bit (e.g. READ_ATTRIBUTES 0x80) for non-owner is allowed.
        assert!(evaluate_win32_ace_entry(
            WIN32_ACCESS_ALLOWED_ACE_TYPE,
            MIN_STD_ACE_SIZE,
            MIN_STD_ACE_SIZE,
            0x0000_0080,
            false,
            FORBIDDEN_MASK,
        )
        .is_ok());

        // Truncated standard allow ACE fails closed.
        assert!(evaluate_win32_ace_entry(
            WIN32_ACCESS_ALLOWED_ACE_TYPE,
            MIN_STD_ACE_SIZE - 1,
            MIN_STD_ACE_SIZE,
            READ_DATA_MASK,
            true,
            FORBIDDEN_MASK,
        )
        .is_err());

        // Callback, object, and callback-object allow ACEs fail closed even for allowed principals.
        for ace_type in [
            WIN32_ACCESS_ALLOWED_OBJECT_ACE_TYPE,
            WIN32_ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            WIN32_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE,
            WIN32_ACCESS_ALLOWED_COMPOUND_ACE_TYPE,
        ] {
            assert!(evaluate_win32_ace_entry(
                ace_type,
                MIN_STD_ACE_SIZE + 16,
                MIN_STD_ACE_SIZE,
                READ_DATA_MASK,
                false,
                FORBIDDEN_MASK,
            )
            .is_err());
        }
    }

    #[test]
    fn non_persistent_acl_policy_fails_closed_when_disallowed_and_warns_when_allowed() {
        assert_eq!(
            resolve_non_persistent_acl_policy(true),
            Ok(PrivateAclDisposition::NonPersistentAclVolume)
        );
        assert!(resolve_non_persistent_acl_policy(false).is_err());
    }
}
