use crate::cli::{GlobalArgs, PathModeArg, VersioningArg, DEFAULT_ENDPOINT, DEFAULT_REGION};
use crate::output::{scrub, scrub_diagnostic_inline};
use rust_lib_s3nomi_app::api::client::{
    BucketVersioningMode, ConnectionConfig, ObjectPathEncryptionMode, S3nomiSession,
    VaultUnlockPosture,
};
use rust_lib_s3nomi_app::crypto_v3::derive_master_key_from_vault_key;
use rust_lib_s3nomi_app::errors::S3nomiError;
#[cfg(windows)]
use rust_lib_s3nomi_app::fs_security::win32_security;
use rust_lib_s3nomi_app::fs_security::{
    canonicalize_long_path_safe, enforce_private_file_security_after_commit,
    open_verified_regular_file_read, validate_and_prepare_download_target, AtomicPartFile,
    PrivateAclDisposition,
};
use rust_lib_s3nomi_app::local_profile::{
    unseal_profile_bytes, KitMode, ParsedRecoveryKitV1, ProfilePathMode, COMPILED_SECURITY_EPOCH,
    MAX_KIT_INPUT_BYTES, SEALED_PROFILE_MAX_BYTES,
};
use rust_lib_s3nomi_app::s3_client::{
    active_env_or_explicit_proxy_for_endpoint, set_active_endpoint_global,
    set_allow_enterprise_os_roots_global, set_explicit_proxy_url_global,
};
use rust_lib_s3nomi_app::s3_utils::{
    normalize_bucket_name, normalize_listing_prefix, normalize_object_key,
    set_allow_direct_udp_with_proxy_global, set_privacy_proxy_read_global, validate_bucket_name,
    validate_endpoint, validate_object_key, validate_tenant_name,
};
use rust_lib_s3nomi_app::updater::{
    export_persisted_updater_max_seq, prepare_private_staging_dir,
    restore_persisted_updater_max_seq,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_CREDENTIALS_FILE_BYTES: u64 = 256 * 1024;
const MAX_PASSPHRASE_FILE_BYTES: u64 = 64 * 1024;
const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TRACKED_PROFILE_TENANTS: usize = 64;
const VAULT_EPOCH_STATE_FILENAME: &str = "vault_epoch_state.v3.json";
const VAULT_DEVICE_ID_FILENAME: &str = "vault_device_id.v3";
const UPDATER_SEQ_STATE_FILENAME: &str = "updater_max_seq.json";
const PROFILE_EPOCH_STATE_FILENAME: &str = "profile_security_epoch.v3.json";

#[derive(Default, Zeroize, ZeroizeOnDrop)]
pub struct LoadedCredentialsFile {
    pub(crate) endpoint: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) tenant: Option<String>,
    pub(crate) bucket: Option<String>,
    pub(crate) access_key: Option<String>,
    pub(crate) secret_key: Option<String>,
    pub(crate) passphrase: Option<String>,
    pub(crate) vault_key: Option<[u8; 32]>,
    pub(crate) prederived_master_key: Option<[u8; 32]>,
    #[zeroize(skip)]
    pub(crate) path_mode: Option<ProfilePathMode>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct JsonCredentialsFile {
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    access_key: Option<String>,
    #[serde(default)]
    secret_key: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdaterSeqStateFile {
    max_seen_seq: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProfileEpochStateFile {
    min_allowed_security_epoch: u32,
    #[serde(default)]
    profile_tenants: BTreeMap<String, String>,
}

pub struct CliStateStore {
    state_dir: PathBuf,
    profile_epoch_floor: AtomicU32,
    profile_tenants: Mutex<BTreeMap<String, String>>,
}

fn resolve_default_state_dir() -> Result<PathBuf, S3nomiError> {
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("APPDATA").filter(|v| !v.is_empty()))
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        {
            return Ok(PathBuf::from(base).join("s3nomi").join("cli_state"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("s3nomi").join("cli_state"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("s3nomi")
                .join("cli_state"));
        }
    }
    Err(S3nomiError::filesystem_security(
        "Unable to resolve app-private state directory (pass --state-dir)",
    ))
}

impl CliStateStore {
    pub fn open(override_dir: Option<&Path>) -> Result<Self, S3nomiError> {
        let raw_dir = if let Some(d) = override_dir {
            d.to_path_buf()
        } else if let Some(env_dir) = std::env::var_os("S3NOMI_CLI_STATE_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            env_dir
        } else {
            resolve_default_state_dir()?
        };

        let verified_dir = prepare_private_staging_dir(&raw_dir)?;
        let store = Self {
            state_dir: verified_dir,
            profile_epoch_floor: AtomicU32::new(COMPILED_SECURITY_EPOCH),
            profile_tenants: Mutex::new(BTreeMap::new()),
        };
        store.load_into_globals()?;
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn profile_min_security_epoch(&self) -> u32 {
        self.profile_epoch_floor
            .load(Ordering::Acquire)
            .max(COMPILED_SECURITY_EPOCH)
    }

    fn canonical_profile_key(path: &Path) -> String {
        canonicalize_long_path_safe(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_string()
    }

    pub fn lookup_profile_tenant(&self, profile_path: &Path) -> Option<String> {
        let key = Self::canonical_profile_key(profile_path);
        let guard = self
            .profile_tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(&key).cloned().or_else(|| {
            guard
                .get(&profile_path.to_string_lossy().to_string())
                .cloned()
        })
    }

    pub fn record_profile_state(
        &self,
        profile_path: &Path,
        tenant: &str,
        observed_epoch: u32,
    ) -> Result<(), S3nomiError> {
        let next_floor = self
            .profile_min_security_epoch()
            .max(COMPILED_SECURITY_EPOCH)
            .max(observed_epoch);
        self.profile_epoch_floor
            .store(next_floor, Ordering::Release);

        let clean_tid = tenant.trim().to_string();
        let canonical = Self::canonical_profile_key(profile_path);
        let snapshot_map = {
            let mut guard = self
                .profile_tenants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !clean_tid.is_empty() {
                if guard.len() >= MAX_TRACKED_PROFILE_TENANTS && !guard.contains_key(&canonical) {
                    if let Some(first_key) = guard.keys().next().cloned() {
                        guard.remove(&first_key);
                    }
                }
                guard.insert(canonical, clean_tid);
            }
            guard.clone()
        };

        let target = self.state_dir.join(PROFILE_EPOCH_STATE_FILENAME);
        let payload = serde_json::to_vec_pretty(&ProfileEpochStateFile {
            min_allowed_security_epoch: next_floor,
            profile_tenants: snapshot_map,
        })
        .map_err(|e| {
            S3nomiError::internal(format!("Failed serializing profile epoch state: {e}"))
        })?;
        write_atomic_private_file(&self.state_dir, &target, &payload)
    }

    fn load_into_globals(&self) -> Result<(), S3nomiError> {
        let epoch_path = self.state_dir.join(VAULT_EPOCH_STATE_FILENAME);
        if let Some(epoch_str) = read_optional_state_utf8(&epoch_path, MAX_STATE_FILE_BYTES)? {
            if !epoch_str.trim().is_empty() {
                S3nomiSession::restore_persisted_vault_epoch_state_json(epoch_str)?;
            }
        }
        self.ensure_stable_device_id()?;

        let seq_path = self.state_dir.join(UPDATER_SEQ_STATE_FILENAME);
        if let Some(seq_str) = read_optional_state_utf8(&seq_path, 64 * 1024)? {
            if !seq_str.trim().is_empty() {
                let parsed: UpdaterSeqStateFile = serde_json::from_str(&seq_str).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Malformed updater anti-rollback state '{}': {e}",
                        seq_path.display()
                    ))
                })?;
                restore_persisted_updater_max_seq(parsed.max_seen_seq);
            }
        }

        let prof_path = self.state_dir.join(PROFILE_EPOCH_STATE_FILENAME);
        if let Some(prof_str) = read_optional_state_utf8(&prof_path, 256 * 1024)? {
            if !prof_str.trim().is_empty() {
                let parsed: ProfileEpochStateFile =
                    serde_json::from_str(&prof_str).map_err(|e| {
                        S3nomiError::internal(format!(
                            "Malformed profile epoch anti-rollback state '{}': {e}",
                            prof_path.display()
                        ))
                    })?;
                let eff = parsed
                    .min_allowed_security_epoch
                    .max(COMPILED_SECURITY_EPOCH);
                self.profile_epoch_floor.store(eff, Ordering::Release);
                let mut guard = self
                    .profile_tenants
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = parsed.profile_tenants;
            }
        }
        Ok(())
    }

    fn ensure_stable_device_id(&self) -> Result<(), S3nomiError> {
        let dev_path = self.state_dir.join(VAULT_DEVICE_ID_FILENAME);
        if let Some(raw) = read_optional_state_utf8(&dev_path, 256)? {
            let trimmed = raw.trim().to_ascii_lowercase();
            if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                rust_lib_s3nomi_app::transfer_engine::set_vault_epoch_client_instance_id(&trimmed)?;
                return Ok(());
            }
        }
        // Adopt the already-restored client_instance_id if it is a valid 32-hex 128-bit ID
        // (for example, from an existing vault_epoch_state.v3.json), otherwise generate one.
        let existing =
            rust_lib_s3nomi_app::transfer_engine::current_vault_epoch_client_instance_id();
        let dev_id = if existing.len() == 32 && existing.bytes().all(|b| b.is_ascii_hexdigit()) {
            existing.to_ascii_lowercase()
        } else {
            let mut entropy = [0u8; 16];
            aws_lc_rs::rand::fill(&mut entropy).map_err(|_| {
                S3nomiError::internal("CSPRNG failure generating stable vault device ID")
            })?;
            hex::encode(entropy)
        };
        rust_lib_s3nomi_app::transfer_engine::set_vault_epoch_client_instance_id(&dev_id)?;
        write_atomic_private_file(&self.state_dir, &dev_path, dev_id.as_bytes())?;
        Ok(())
    }

    pub fn save_vault_epoch(&self) -> Result<(), S3nomiError> {
        let json = S3nomiSession::export_persisted_vault_epoch_state_json();
        if json.trim().is_empty() {
            return Ok(());
        }
        let target = self.state_dir.join(VAULT_EPOCH_STATE_FILENAME);
        write_atomic_private_file(&self.state_dir, &target, json.as_bytes())
    }

    pub fn save_updater_max_seq(&self) -> Result<(), S3nomiError> {
        let max_seen_seq = export_persisted_updater_max_seq();
        let target = self.state_dir.join(UPDATER_SEQ_STATE_FILENAME);
        let payload = serde_json::to_vec_pretty(&UpdaterSeqStateFile { max_seen_seq })
            .map_err(|e| S3nomiError::internal(format!("Failed serializing updater seq: {e}")))?;
        write_atomic_private_file(&self.state_dir, &target, &payload)
    }

    pub fn verify_state_files_integrity(&self) -> Result<(bool, bool), S3nomiError> {
        let epoch_path = self.state_dir.join(VAULT_EPOCH_STATE_FILENAME);
        let has_epoch =
            if let Some(raw) = read_optional_state_utf8(&epoch_path, MAX_STATE_FILE_BYTES)? {
                if !raw.trim().is_empty() {
                    S3nomiSession::restore_persisted_vault_epoch_state_json(raw)?;
                    true
                } else {
                    false
                }
            } else {
                false
            };

        let seq_path = self.state_dir.join(UPDATER_SEQ_STATE_FILENAME);
        let has_seq = if let Some(raw) = read_optional_state_utf8(&seq_path, 64 * 1024)? {
            if !raw.trim().is_empty() {
                let parsed: UpdaterSeqStateFile = serde_json::from_str(&raw).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Corrupt updater anti-rollback state '{}': {e}",
                        seq_path.display()
                    ))
                })?;
                restore_persisted_updater_max_seq(parsed.max_seen_seq);
                true
            } else {
                false
            }
        } else {
            false
        };

        let prof_path = self.state_dir.join(PROFILE_EPOCH_STATE_FILENAME);
        if let Some(raw) = read_optional_state_utf8(&prof_path, 256 * 1024)? {
            if !raw.trim().is_empty() {
                let parsed: ProfileEpochStateFile = serde_json::from_str(&raw).map_err(|e| {
                    S3nomiError::internal(format!(
                        "Corrupt profile epoch anti-rollback state '{}': {e}",
                        prof_path.display()
                    ))
                })?;
                let eff = parsed
                    .min_allowed_security_epoch
                    .max(COMPILED_SECURITY_EPOCH);
                self.profile_epoch_floor.store(eff, Ordering::Release);
            }
        }
        Ok((has_epoch, has_seq))
    }
}

fn read_optional_state_utf8(path: &Path, max_bytes: u64) -> Result<Option<String>, S3nomiError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(S3nomiError::filesystem_security(format!(
                "Failed inspecting state file '{}': {e}",
                path.display()
            )));
        }
    }
    let path_str = path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("State file path contains invalid UTF-8")
    })?;
    let (mut file, _) = open_verified_regular_file_read(path_str, max_bytes)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed reading state file '{}': {e}",
            path.display()
        ))
    })?;
    let s = String::from_utf8(buf).map_err(|_| {
        S3nomiError::filesystem_security(format!(
            "State file '{}' is not valid UTF-8",
            path.display()
        ))
    })?;
    Ok(Some(s))
}

pub fn ensure_safe_non_symlink_dir(dir: &Path) -> Result<PathBuf, S3nomiError> {
    let dir_str = dir
        .to_str()
        .ok_or_else(|| S3nomiError::filesystem_security("Directory path contains invalid UTF-8"))?;
    if dir_str.trim().is_empty() {
        return Err(S3nomiError::filesystem_security(
            "Directory path cannot be empty",
        ));
    }
    let pre_probe = dir.join(".__s3nomi_dir_probe");
    rust_lib_s3nomi_app::fs_security::verify_path_no_symlinks(&pre_probe, true)?;
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed creating directory '{}': {e}",
                dir.display()
            ))
        })?;
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed inspecting directory '{}': {e}",
            dir.display()
        ))
    })?;
    let is_reparse = {
        #[cfg(windows)]
        {
            win32_security::is_windows_reparse_point_metadata(&meta)
        }
        #[cfg(not(windows))]
        {
            meta.file_type().is_symlink()
        }
    };
    if is_reparse || !meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Refusing symlink or non-directory '{}'",
            dir.display()
        )));
    }
    let canonical = canonicalize_long_path_safe(dir).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed canonicalizing directory '{}': {e}",
            dir.display()
        ))
    })?;
    let post_probe = canonical.join(".__s3nomi_dir_probe");
    rust_lib_s3nomi_app::fs_security::verify_path_no_symlinks(&post_probe, true)?;
    Ok(canonical)
}

pub fn write_atomic_file_with_mode_and_overwrite(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    unix_mode: u32,
    overwrite: bool,
) -> Result<(), S3nomiError> {
    let target_str = target_path
        .to_str()
        .ok_or_else(|| S3nomiError::filesystem_security("Target path contains invalid UTF-8"))?;
    let resolved = validate_and_prepare_download_target(target_str, overwrite)?;
    let mut part = AtomicPartFile::create_sibling(parent_dir, target_path)?;
    part.file_mut()?
        .write_all(bytes)
        .map_err(|e| S3nomiError::internal(format!("Failed writing '{}': {e}", target_str)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        part.file_mut()?
            .set_permissions(std::fs::Permissions::from_mode(unix_mode))
            .map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed enforcing {:04o} permissions on '{}': {e}",
                    unix_mode, target_str
                ))
            })?;
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    part.sync_and_close()?;
    part.commit_to_target(&resolved, target_path, overwrite)?;
    if unix_mode == 0o600 {
        let disposition = enforce_private_file_security_after_commit(&resolved)?;
        if disposition == PrivateAclDisposition::NonPersistentAclVolume {
            eprintln!(
                "WARNING [OpSec]: Private file '{}' resides on a non-ACL volume (FAT32/exFAT); OS user isolation is unavailable on this drive",
                scrub(target_str)
            );
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let (committed_f, _) = open_verified_regular_file_read(target_str, u64::MAX)?;
            committed_f
                .set_permissions(std::fs::Permissions::from_mode(unix_mode))
                .map_err(|e| {
                    S3nomiError::filesystem_security(format!(
                        "Failed enforcing {:04o} permissions on committed '{}': {e}",
                        unix_mode, target_str
                    ))
                })?;
        }
    }
    Ok(())
}

pub fn write_atomic_file_with_mode(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    unix_mode: u32,
) -> Result<(), S3nomiError> {
    write_atomic_file_with_mode_and_overwrite(parent_dir, target_path, bytes, unix_mode, true)
}

pub fn write_atomic_private_file_with_overwrite(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    overwrite: bool,
) -> Result<(), S3nomiError> {
    write_atomic_file_with_mode_and_overwrite(parent_dir, target_path, bytes, 0o600, overwrite)
}

pub fn write_atomic_private_file(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
) -> Result<(), S3nomiError> {
    write_atomic_private_file_with_overwrite(parent_dir, target_path, bytes, true)
}

/// Strips at most a single trailing `\n` or `\r\n` without ever trimming leading/trailing spaces
/// from a passphrase (`HUMAN.md` & `AGENT.md` verbatim passphrase invariant).
pub fn strip_single_trailing_newline(raw: &mut String) {
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    } else if raw.ends_with('\r') {
        raw.pop();
    }
}

pub fn read_verified_secret_file(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, S3nomiError> {
    let path_str = path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Secret file path contains invalid UTF-8")
    })?;
    let (mut file, _) = open_verified_regular_file_read(path_str, max_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = file.metadata() {
            if (meta.mode() & 0o077) != 0 {
                eprintln!(
                    "WARNING [OpSec]: Secret file '{}' has group/world permissions ({:04o}); recommend chmod 0600",
                    scrub(&path.display().to_string()),
                    meta.mode() & 0o777
                );
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let raw_handle = file.as_raw_handle();
        let safe_label = scrub(&path.display().to_string());
        match win32_security::query_volume_acl_disposition(raw_handle, &safe_label)? {
            PrivateAclDisposition::NonPersistentAclVolume => {
                eprintln!(
                    "WARNING [OpSec]: Secret file '{safe_label}' resides on a non-ACL volume (FAT32/exFAT); OS user ACL verification is unavailable"
                );
            }
            PrivateAclDisposition::Enforced => {
                win32_security::verify_win32_owner_only_dacl_on_handle(raw_handle, &safe_label)?;
            }
        }
    }
    let mut raw_bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw_bytes).map_err(|e| {
        S3nomiError::filesystem_security(format!("Failed reading '{}': {e}", path.display()))
    })?;
    let text = String::from_utf8(std::mem::take(&mut *raw_bytes)).map_err(|_| {
        S3nomiError::vault_passphrase_mismatch(format!(
            "File '{}' is not valid UTF-8",
            path.display()
        ))
    })?;
    Ok(Zeroizing::new(text))
}

pub fn load_recovery_kit_file(path: &Path) -> Result<ParsedRecoveryKitV1, S3nomiError> {
    let raw = read_verified_secret_file(path, MAX_KIT_INPUT_BYTES as u64)?;
    ParsedRecoveryKitV1::parse_str(&raw)
}

pub fn load_guardian_claim_file(path: &Path) -> Result<LoadedCredentialsFile, S3nomiError> {
    let raw = read_verified_secret_file(path, MAX_KIT_INPUT_BYTES as u64)?;
    let trimmed = raw.trim().trim_start_matches('\u{FEFF}').trim();
    let mut claim =
        rust_lib_s3nomi_app::guardian_recovery::GuardianClaimPayloadV1::from_guardian_claim_json_strict(
            trimmed.as_bytes(),
        )?;
    let path_mode = match claim.path_mode {
        rust_lib_s3nomi_app::guardian_recovery::GuardianPathMode::Siv => ProfilePathMode::Siv,
        rust_lib_s3nomi_app::guardian_recovery::GuardianPathMode::Cleartext => {
            ProfilePathMode::Cleartext
        }
    };
    Ok(LoadedCredentialsFile {
        endpoint: Some(std::mem::take(&mut claim.endpoint)),
        region: None,
        tenant: Some(std::mem::take(&mut claim.tenant)),
        bucket: (!claim.bucket.trim().is_empty()).then(|| std::mem::take(&mut claim.bucket)),
        access_key: Some(std::mem::take(&mut claim.access_key)),
        secret_key: Some(std::mem::take(&mut claim.secret_key)),
        passphrase: None,
        vault_key: claim.keyless_vault_key.take(),
        prederived_master_key: Some(claim.vault_key),
        path_mode: Some(path_mode),
    })
}

fn loaded_from_parsed_kit(
    mut kit: ParsedRecoveryKitV1,
) -> Result<LoadedCredentialsFile, S3nomiError> {
    match kit.mode {
        KitMode::Claim => {
            let vk = Zeroizing::new(kit.vault_key.take().ok_or_else(|| {
                S3nomiError::missing_vault_key(
                    "Claim kit must include a 256-bit vault key (vk)",
                )
            })?);
            let mk = Zeroizing::new(derive_master_key_from_vault_key(&vk, &kit.tenant)?);
            Ok(LoadedCredentialsFile {
                endpoint: Some(std::mem::take(&mut kit.endpoint)),
                region: None,
                tenant: Some(std::mem::take(&mut kit.tenant)),
                bucket: (!kit.bucket.trim().is_empty())
                    .then(|| std::mem::take(&mut kit.bucket)),
                access_key: Some(std::mem::take(&mut kit.access_key)),
                secret_key: Some(std::mem::take(&mut kit.secret_key)),
                passphrase: None,
                vault_key: Some(*vk),
                prederived_master_key: Some(*mk),
                path_mode: Some(kit.path_mode),
            })
        }
        KitMode::Conn => Err(S3nomiError::missing_vault_key(
            "Setup kit (\"m\": \"conn\") must be claimed first via `s3nomi-cli claim --input <path> --export-complete-kit <out>`",
        )),
        KitMode::Rotate => Err(S3nomiError::auth_failed(
            "Credential rotation kit (\"m\": \"rotate\") cannot bootstrap an empty session directly; apply it with `s3nomi-cli rotate`",
        )),
    }
}

fn load_credentials_file(path: &Path) -> Result<LoadedCredentialsFile, S3nomiError> {
    let raw = read_verified_secret_file(path, MAX_CREDENTIALS_FILE_BYTES)?;
    let trimmed = raw.trim_start();
    if trimmed
        .as_bytes()
        .get(..14)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"s3nomi-kit-v1:"))
        || trimmed
            .as_bytes()
            .get(..18)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"s3nomi://claim/v1#"))
        || rust_lib_s3nomi_app::local_profile::is_opaque_qr_base32_token_shape(trimmed.trim_end())
    {
        let kit = ParsedRecoveryKitV1::parse_str(trimmed)?;
        return loaded_from_parsed_kit(kit);
    }
    if trimmed.starts_with('{') {
        if let Ok(mut parsed) = serde_json::from_str::<JsonCredentialsFile>(trimmed) {
            return Ok(LoadedCredentialsFile {
                endpoint: parsed.endpoint.take(),
                region: parsed.region.take(),
                tenant: parsed.tenant.take(),
                bucket: parsed.bucket.take(),
                access_key: parsed.access_key.take(),
                secret_key: parsed.secret_key.take(),
                passphrase: parsed.passphrase.take(),
                vault_key: None,
                prederived_master_key: None,
                path_mode: None,
            });
        }
        match ParsedRecoveryKitV1::from_canonical_json_bytes(trimmed.as_bytes()) {
            Ok(kit) => return loaded_from_parsed_kit(kit),
            Err(kit_err) if kit_err.message.contains("--guardian-claim") => return Err(kit_err),
            Err(_) => {}
        }
        let err = serde_json::from_str::<JsonCredentialsFile>(trimmed)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "invalid JSON".to_string());
        return Err(S3nomiError::internal(format!(
            "Invalid JSON credentials or recovery kit file '{}': {err}",
            path.display()
        )));
    }

    let mut out = LoadedCredentialsFile::default();
    for line in raw.lines() {
        let line_clean = line.trim_end_matches('\r');
        let line_trimmed = line_clean.trim_start();
        if line_trimmed.is_empty() || line_trimmed.starts_with('#') {
            continue;
        }
        let body = line_trimmed.strip_prefix("export ").unwrap_or(line_trimmed);
        let Some((k, v)) = body.split_once('=') else {
            return Err(S3nomiError::internal(format!(
                "Malformed KEY=VALUE line in credentials file '{}'",
                path.display()
            )));
        };
        let key_norm = k.trim().to_ascii_uppercase();
        let mut val_unquoted = Zeroizing::new(
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                inner.to_string()
            } else if let Some(inner) = v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
                inner.to_string()
            } else {
                v.to_string()
            },
        );
        match key_norm.as_str() {
            "S3NOMI_ENDPOINT" | "ENDPOINT" => out.endpoint = Some(val_unquoted.trim().to_string()),
            "S3NOMI_REGION" | "REGION" => out.region = Some(val_unquoted.trim().to_string()),
            "S3NOMI_TENANT" | "TENANT" => out.tenant = Some(val_unquoted.trim().to_string()),
            "S3NOMI_BUCKET" | "BUCKET" => out.bucket = Some(val_unquoted.trim().to_string()),
            "S3NOMI_ACCESS_KEY" | "AWS_ACCESS_KEY_ID" | "ACCESS_KEY" => {
                out.access_key = Some(val_unquoted.trim().to_string())
            }
            "S3NOMI_SECRET_KEY" | "AWS_SECRET_ACCESS_KEY" | "SECRET_KEY" => {
                out.secret_key = Some(std::mem::take(&mut *val_unquoted))
            }
            "S3NOMI_PASSPHRASE" | "PASSPHRASE" => {
                // Preserve non-empty passphrase verbatim (never trim leading/trailing spaces).
                out.passphrase = Some(std::mem::take(&mut *val_unquoted));
            }
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(unix)]
struct UnixEchoGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

#[cfg(unix)]
impl UnixEchoGuard {
    fn disable_echo() -> Result<Self, S3nomiError> {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Err(S3nomiError::internal(format!(
                "Failed reading terminal attributes for secure prompt: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &no_echo) } != 0 {
            return Err(S3nomiError::internal(format!(
                "Failed disabling terminal echo for secure prompt: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { fd, orig })
    }
}

#[cfg(unix)]
impl Drop for UnixEchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.orig);
        }
    }
}

#[cfg(windows)]
mod win_console {
    use rust_lib_s3nomi_app::errors::S3nomiError;

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // (DWORD)-10
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> isize;
        fn GetConsoleMode(hConsoleHandle: isize, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: isize, dwMode: u32) -> i32;
    }

    pub struct WindowsEchoGuard {
        handle: isize,
        orig_mode: u32,
    }

    impl WindowsEchoGuard {
        pub fn disable_echo() -> Result<Self, S3nomiError> {
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if handle == 0 || handle == -1 {
                return Err(S3nomiError::internal(
                    "Failed obtaining Windows console handle for secure prompt",
                ));
            }
            let mut orig_mode: u32 = 0;
            if unsafe { GetConsoleMode(handle, &mut orig_mode) } == 0 {
                return Err(S3nomiError::internal(
                    "Failed reading Windows console mode for secure prompt",
                ));
            }
            let no_echo = orig_mode & !ENABLE_ECHO_INPUT;
            if unsafe { SetConsoleMode(handle, no_echo) } == 0 {
                return Err(S3nomiError::internal(
                    "Failed disabling Windows console echo for secure prompt",
                ));
            }
            Ok(Self { handle, orig_mode })
        }
    }

    impl Drop for WindowsEchoGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = SetConsoleMode(self.handle, self.orig_mode);
            }
        }
    }
}

/// Prompts interactively on a TTY with terminal echo disabled (`~ECHO` / `~ENABLE_ECHO_INPUT`),
/// restoring terminal state unconditionally on drop and preserving leading/trailing whitespace.
pub fn prompt_secret_tty(prompt: &str) -> Result<Zeroizing<String>, S3nomiError> {
    if !std::io::stdin().is_terminal() {
        return Err(S3nomiError::missing_vault_key(format!(
            "Cannot prompt for secret on non-interactive stdin ({prompt}); pass env/file/stdin flags"
        )));
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();

    #[cfg(unix)]
    let _guard = UnixEchoGuard::disable_echo()?;
    #[cfg(windows)]
    let _guard = win_console::WindowsEchoGuard::disable_echo()?;

    let mut line = Zeroizing::new(String::new());
    let res = std::io::stdin().lock().read_line(&mut line);
    eprintln!();
    res.map_err(|e| S3nomiError::internal(format!("Failed reading secret from TTY: {e}")))?;
    strip_single_trailing_newline(&mut line);
    Ok(line)
}

/// Prompts for explicit yes/no confirmation on interactive TTY (`update` confirmation gate).
pub fn prompt_confirm_tty(prompt: &str) -> Result<bool, S3nomiError> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| S3nomiError::internal(format!("Failed reading confirmation: {e}")))?;
    let ans = line.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

/// Reads stdin line-by-line cleanly when `--secret-key-stdin`, `--passphrase-stdin`, and/or
/// `--local-passphrase-stdin` are set.
struct StdinSecrets {
    secret_key: Option<Zeroizing<String>>,
    passphrase: Option<Zeroizing<String>>,
    local_passphrase: Option<Zeroizing<String>>,
}

fn read_stdin_secrets(
    want_secret_key: bool,
    want_passphrase: bool,
    want_local_passphrase: bool,
) -> Result<StdinSecrets, S3nomiError> {
    if !want_secret_key && !want_passphrase && !want_local_passphrase {
        return Ok(StdinSecrets {
            secret_key: None,
            passphrase: None,
            local_passphrase: None,
        });
    }
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let secret_key = if want_secret_key {
        let mut s = Zeroizing::new(String::new());
        let n = lock.read_line(&mut s).map_err(|e| {
            S3nomiError::internal(format!("Failed reading secret key from stdin: {e}"))
        })?;
        if n == 0 {
            return Err(S3nomiError::auth_failed(
                "EOF reached while reading secret key from --secret-key-stdin",
            ));
        }
        strip_single_trailing_newline(&mut s);
        Some(Zeroizing::new(s.trim().to_string()))
    } else {
        None
    };

    let passphrase = if want_passphrase {
        let mut p = Zeroizing::new(String::new());
        let n = lock.read_line(&mut p).map_err(|e| {
            S3nomiError::internal(format!("Failed reading passphrase from stdin: {e}"))
        })?;
        if n == 0 {
            return Err(S3nomiError::missing_vault_key(
                "EOF reached while reading passphrase from --passphrase-stdin",
            ));
        }
        strip_single_trailing_newline(&mut p);
        Some(p)
    } else {
        None
    };

    let local_passphrase = if want_local_passphrase {
        let mut lp = Zeroizing::new(String::new());
        let n = lock.read_line(&mut lp).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed reading local unlock passphrase from stdin: {e}"
            ))
        })?;
        if n == 0 {
            return Err(S3nomiError::missing_vault_key(
                "EOF reached while reading local unlock passphrase from --local-passphrase-stdin",
            ));
        }
        strip_single_trailing_newline(&mut lp);
        Some(lp)
    } else {
        None
    };

    Ok(StdinSecrets {
        secret_key,
        passphrase,
        local_passphrase,
    })
}

pub fn resolve_local_profile_passphrase(
    args: &GlobalArgs,
    stdin_local_pass: Option<Zeroizing<String>>,
    prompt: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    let mut pass = Zeroizing::new(String::new());
    if let Some(p) = stdin_local_pass {
        pass = p;
    } else if args.local_passphrase_stdin {
        let mut lp = Zeroizing::new(String::new());
        let n = std::io::stdin().lock().read_line(&mut lp).map_err(|e| {
            S3nomiError::internal(format!(
                "Failed reading local unlock passphrase from stdin: {e}"
            ))
        })?;
        if n == 0 {
            return Err(S3nomiError::missing_vault_key(
                "EOF reached while reading local unlock passphrase from --local-passphrase-stdin",
            ));
        }
        strip_single_trailing_newline(&mut lp);
        pass = lp;
    } else if let Some(ref lfile) = args.local_passphrase_file {
        let mut loaded = read_verified_secret_file(lfile, MAX_PASSPHRASE_FILE_BYTES)?;
        strip_single_trailing_newline(&mut loaded);
        pass = loaded;
    } else if let Some(ref var_name) = args.local_passphrase_env {
        let trimmed_var = var_name.trim();
        if trimmed_var.is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "--local-passphrase-env variable name cannot be empty",
            ));
        }
        pass = env_var_zeroizing(trimmed_var).ok_or_else(|| {
            S3nomiError::missing_vault_key(format!(
                "Environment variable '{trimmed_var}' specified by --local-passphrase-env is unset or empty"
            ))
        })?;
    } else if let Some(p) = env_var_zeroizing("S3NOMI_LOCAL_PASSPHRASE") {
        pass = p;
    } else if std::io::stdin().is_terminal() {
        pass = prompt_secret_tty(prompt)?;
    }

    if pass.trim().is_empty() {
        return Err(S3nomiError::missing_vault_key(
            "Local unlock passphrase is required for .s3nomi-profile.v3 (pass --local-passphrase-env, S3NOMI_LOCAL_PASSPHRASE, --local-passphrase-file, or --local-passphrase-stdin)",
        ));
    }
    Ok(pass)
}

pub fn has_explicit_local_profile_passphrase(args: &GlobalArgs) -> bool {
    args.local_passphrase_stdin
        || args.local_passphrase_file.is_some()
        || args.local_passphrase_env.is_some()
        || env_var_zeroizing("S3NOMI_LOCAL_PASSPHRASE").is_some()
}

pub fn resolve_vault_passphrase(
    args: &GlobalArgs,
    prompt: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    let mut pass = Zeroizing::new(String::new());
    if args.passphrase_stdin {
        let mut vp = Zeroizing::new(String::new());
        let n = std::io::stdin().lock().read_line(&mut vp).map_err(|e| {
            S3nomiError::internal(format!("Failed reading vault passphrase from stdin: {e}"))
        })?;
        if n == 0 {
            return Err(S3nomiError::missing_vault_key(
                "EOF reached while reading vault passphrase from --passphrase-stdin",
            ));
        }
        strip_single_trailing_newline(&mut vp);
        pass = vp;
    } else if let Some(ref pfile) = args.passphrase_file {
        let mut loaded = read_verified_secret_file(pfile, MAX_PASSPHRASE_FILE_BYTES)?;
        strip_single_trailing_newline(&mut loaded);
        pass = loaded;
    } else if let Some(ref var_name) = args.passphrase_env {
        let trimmed_var = var_name.trim();
        if trimmed_var.is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "--passphrase-env variable name cannot be empty",
            ));
        }
        pass = env_var_zeroizing(trimmed_var).ok_or_else(|| {
            S3nomiError::missing_vault_key(format!(
                "Environment variable '{trimmed_var}' specified by --passphrase-env is unset or empty"
            ))
        })?;
    } else if let Some(p) = env_var_zeroizing("S3NOMI_PASSPHRASE") {
        pass = p;
    } else if std::io::stdin().is_terminal() {
        pass = prompt_secret_tty(prompt)?;
    }

    if pass.trim().is_empty() {
        return Err(S3nomiError::missing_vault_key(
            "Vault passphrase is required for setup kits/tokens (\"m\": \"conn\") (pass S3NOMI_PASSPHRASE, --passphrase-env, --passphrase-file, or --passphrase-stdin)",
        ));
    }
    Ok(pass)
}

fn env_var_zeroizing(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name)
        .ok()
        .map(Zeroizing::new)
        .filter(|v| !v.is_empty())
}

/// Formats a credential-redacted `[OpSec]` warning for an explicit or environment proxy.
pub(crate) fn format_proxy_opsec_warning(
    source_label: &str,
    proxy_url: &str,
    allow_direct_udp_with_proxy: bool,
) -> String {
    let has_url_scheme = proxy_url.split_once("://").is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    });
    let redacted_proxy = if !has_url_scheme {
        proxy_url
            .rsplit_once('@')
            .map(|(_, host)| format!("[REDACTED]@{host}"))
            .unwrap_or_else(|| proxy_url.to_string())
    } else {
        proxy_url.to_string()
    };
    let clean_proxy = scrub_diagnostic_inline(&redacted_proxy);
    if allow_direct_udp_with_proxy {
        format!(
            "WARNING [OpSec]: --allow-direct-udp-with-proxy is active alongside {source_label} '{clean_proxy}'. Direct Autonomi QUIC UDP packets bypass TCP-only SOCKS5/Tor proxies and can leak your host IP!"
        )
    } else {
        format!(
            "WARNING [OpSec]: {source_label} '{clean_proxy}' is active — TCP-only SOCKS5/Tor/HTTP proxies cannot tunnel Autonomi QUIC UDP. Direct P2P UDP is suppressed (privacy_proxy_read=true) unless --allow-direct-udp-with-proxy is explicitly passed."
        )
    }
}

/// Emits a credential-redacted `[OpSec]` warning for an active environment proxy matching
/// `target_url` when no explicit proxy (`--proxy`/`S3NOMI_PROXY`) is configured and no earlier
/// endpoint hint already emitted the warning in `configure_global_transport`.
/// Returns `true` if a warning was emitted.
pub(crate) fn maybe_warn_env_proxy_for_target(args: &GlobalArgs, target_url: &str) -> bool {
    let explicit_proxy_active = args.proxy.as_deref().is_some_and(|s| !s.trim().is_empty())
        || std::env::var("S3NOMI_PROXY").is_ok_and(|s| !s.trim().is_empty());
    if explicit_proxy_active {
        return false;
    }
    let prior_endpoint_hint = effective_cli_endpoint_hint(args);
    let prior_warned = prior_endpoint_hint
        .as_deref()
        .is_some_and(|ep| active_env_or_explicit_proxy_for_endpoint(Some(ep)).is_some());
    if prior_warned {
        return false;
    }
    if let Some(env_proxy_url) = active_env_or_explicit_proxy_for_endpoint(Some(target_url)) {
        let warning = format_proxy_opsec_warning(
            "environment proxy (ALL_PROXY/HTTPS_PROXY/HTTP_PROXY)",
            &env_proxy_url,
            args.allow_direct_udp_with_proxy,
        );
        eprintln!("{warning}");
        return true;
    }
    false
}

fn effective_cli_endpoint_hint(args: &GlobalArgs) -> Option<String> {
    args.endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("S3NOMI_ENDPOINT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// Applies global transport/proxy/TLS/OOB flags before any network call.
pub fn configure_global_transport(args: &GlobalArgs) -> Result<(), S3nomiError> {
    set_allow_enterprise_os_roots_global(args.allow_enterprise_os_roots);
    if args.allow_enterprise_os_roots {
        eprintln!(
            "WARNING [OpSec]: --allow-enterprise-os-roots enabled; trusting OS root CAs instead of strict WebPKI-only TLS 1.3 X25519MLKEM768"
        );
    }

    let endpoint_hint = effective_cli_endpoint_hint(args);
    set_active_endpoint_global(endpoint_hint.as_deref());

    let cli_proxy = args
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let env_s3nomi_proxy = if cli_proxy.is_none() {
        std::env::var("S3NOMI_PROXY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let proxy_with_source = cli_proxy
        .map(|p| ("--proxy", p))
        .or_else(|| env_s3nomi_proxy.map(|p| ("S3NOMI_PROXY", p)));

    if let Some((source_label, proxy_url)) = proxy_with_source {
        set_explicit_proxy_url_global(Some(&proxy_url))?;
        let warning =
            format_proxy_opsec_warning(source_label, &proxy_url, args.allow_direct_udp_with_proxy);
        if args.allow_direct_udp_with_proxy {
            set_allow_direct_udp_with_proxy_global(true);
            set_privacy_proxy_read_global(false);
        } else {
            set_allow_direct_udp_with_proxy_global(false);
            set_privacy_proxy_read_global(true);
        }
        eprintln!("{warning}");
    } else {
        set_explicit_proxy_url_global(None)?;
        set_allow_direct_udp_with_proxy_global(args.allow_direct_udp_with_proxy);
        set_privacy_proxy_read_global(false);
        if let Some(ref ep_hint) = endpoint_hint {
            if let Some(env_proxy_url) =
                active_env_or_explicit_proxy_for_endpoint(Some(ep_hint.as_str()))
            {
                let warning = format_proxy_opsec_warning(
                    "environment proxy (ALL_PROXY/HTTPS_PROXY/HTTP_PROXY)",
                    &env_proxy_url,
                    args.allow_direct_udp_with_proxy,
                );
                eprintln!("{warning}");
            }
        }
    }

    Ok(())
}

/// Resolved CLI configuration + secrets before opening a `S3nomiSession`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ResolvedCliConfig {
    pub endpoint: String,
    pub region: String,
    pub tenant: String,
    pub default_bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub passphrase: String,
    pub prederived_master_key: Option<[u8; 32]>,
    pub keyless_vault_key: Option<[u8; 32]>,
    #[zeroize(skip)]
    pub path_mode: ProfilePathMode,
    pub path_mode_explicit: bool,
    #[zeroize(skip)]
    pub unlock_posture: VaultUnlockPosture,
    pub proxy_active: bool,
    pub force_privacy_proxy_read: bool,
    pub allow_enterprise_os_roots: bool,
    #[zeroize(skip)]
    pub oob_seeds: Vec<String>,
}

impl ResolvedCliConfig {
    pub fn resolve(
        args: &GlobalArgs,
        require_gateway_creds: bool,
        require_passphrase: bool,
    ) -> Result<Self, S3nomiError> {
        let (cfg, _) = Self::resolve_with_options(
            args,
            None,
            require_gateway_creds,
            require_passphrase,
            true,
        )?;
        Ok(cfg)
    }

    pub fn resolve_with_state(
        args: &GlobalArgs,
        state: Option<&CliStateStore>,
        require_gateway_creds: bool,
        require_passphrase: bool,
    ) -> Result<Self, S3nomiError> {
        let (cfg, _) = Self::resolve_with_options(
            args,
            state,
            require_gateway_creds,
            require_passphrase,
            true,
        )?;
        Ok(cfg)
    }

    pub fn resolve_with_options(
        args: &GlobalArgs,
        state: Option<&CliStateStore>,
        require_gateway_creds: bool,
        require_passphrase: bool,
        load_kit_flag: bool,
    ) -> Result<(Self, Option<Zeroizing<String>>), S3nomiError> {
        let cred_file = match args.credentials_file.as_deref() {
            Some(path) => load_credentials_file(path)?,
            None => LoadedCredentialsFile::default(),
        };

        let active_kit_loaded = if load_kit_flag {
            if args.guardian_claim.is_some() && (args.profile.is_some() || args.kit.is_some()) {
                return Err(S3nomiError::auth_failed(
                    "--guardian-claim cannot be combined with --profile or --kit",
                ));
            }
            if let Some(claim_path) = args.guardian_claim.as_deref() {
                Some(load_guardian_claim_file(claim_path)?)
            } else if let Some(kit_path) = args.kit.as_deref() {
                if args.profile.is_some() {
                    return Err(S3nomiError::auth_failed(
                        "--profile and --kit cannot both be passed as primary credentials",
                    ));
                }
                let kit = load_recovery_kit_file(kit_path)?;
                Some(loaded_from_parsed_kit(kit)?)
            } else {
                None
            }
        } else {
            None
        };

        let explicit_tenant = args
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_TENANT")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                active_kit_loaded
                    .as_ref()
                    .and_then(|k| k.tenant.clone())
                    .or_else(|| cred_file.tenant.clone())
            });

        let stdin_secrets = read_stdin_secrets(
            args.secret_key_stdin,
            args.passphrase_stdin,
            args.local_passphrase_stdin,
        )?;

        let mut profile_loaded = LoadedCredentialsFile::default();
        let mut local_profile_passphrase: Option<Zeroizing<String>> = None;
        let mut unlock_posture =
            if active_kit_loaded.is_some() || cred_file.prederived_master_key.is_some() {
                VaultUnlockPosture::ColdKitOrGuardian
            } else {
                VaultUnlockPosture::EphemeralRamOnly
            };

        if let Some(profile_path) = args.profile.as_deref() {
            let p_str = profile_path.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security("Sealed profile path contains invalid UTF-8")
            })?;
            let (mut file, _) =
                open_verified_regular_file_read(p_str, SEALED_PROFILE_MAX_BYTES as u64)?;
            let mut prof_bytes = Zeroizing::new(Vec::new());
            file.read_to_end(&mut prof_bytes).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed reading sealed profile '{}': {e}",
                    profile_path.display()
                ))
            })?;
            let min_epoch = state
                .map(CliStateStore::profile_min_security_epoch)
                .unwrap_or(COMPILED_SECURITY_EPOCH);
            let tenant_hint = explicit_tenant
                .clone()
                .or_else(|| state.and_then(|s| s.lookup_profile_tenant(profile_path)))
                .unwrap_or_default();
            let lp = resolve_local_profile_passphrase(
                args,
                stdin_secrets.local_passphrase,
                "Local Profile Unlock Passphrase: ",
            )?;
            let mut unsealed =
                unseal_profile_bytes(&prof_bytes, &lp, &tenant_hint, None, Some(min_epoch))?;
            if let Some(st) = state {
                st.record_profile_state(
                    profile_path,
                    &unsealed.payload.tenant,
                    unsealed.sealed_epoch,
                )?;
            }
            let payload = &mut unsealed.payload;
            profile_loaded = LoadedCredentialsFile {
                endpoint: Some(std::mem::take(&mut payload.endpoint)),
                region: None,
                tenant: Some(std::mem::take(&mut payload.tenant)),
                bucket: (!payload.bucket.trim().is_empty())
                    .then(|| std::mem::take(&mut payload.bucket)),
                access_key: Some(std::mem::take(&mut payload.access_key)),
                secret_key: Some(std::mem::take(&mut payload.secret_key)),
                passphrase: None,
                vault_key: payload.vault_key.take(),
                prederived_master_key: Some(payload.master_key),
                path_mode: Some(payload.path_mode),
            };
            local_profile_passphrase = Some(lp);
            unlock_posture = VaultUnlockPosture::SealedLocalProfile;
        } else if let Some(kit_loaded) = active_kit_loaded {
            profile_loaded = kit_loaded;
        } else if cred_file.prederived_master_key.is_some() {
            // `--credentials-file` auto-detected a `.s3nomi-kit` or setup token.
            profile_loaded = LoadedCredentialsFile {
                endpoint: None,
                region: None,
                tenant: None,
                bucket: None,
                access_key: None,
                secret_key: None,
                passphrase: None,
                vault_key: cred_file.vault_key,
                prederived_master_key: cred_file.prederived_master_key,
                path_mode: cred_file.path_mode,
            };
        }

        let endpoint = args
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_ENDPOINT")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| profile_loaded.endpoint.clone())
            .or_else(|| cred_file.endpoint.clone())
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());

        if require_gateway_creds {
            validate_endpoint(&endpoint)?;
        }

        let region = args
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_REGION")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| profile_loaded.region.clone())
            .or_else(|| cred_file.region.clone())
            .unwrap_or_else(|| DEFAULT_REGION.to_string());

        let tenant = args
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_TENANT")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| profile_loaded.tenant.clone())
            .or_else(|| cred_file.tenant.clone())
            .unwrap_or_default();
        if !tenant.is_empty() {
            validate_tenant_name(&tenant)?;
        }

        let default_bucket = args
            .bucket
            .as_deref()
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_BUCKET")
                    .ok()
                    .map(|s| normalize_bucket_name(&s).to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                profile_loaded
                    .bucket
                    .as_deref()
                    .map(|s| normalize_bucket_name(s).to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                cred_file
                    .bucket
                    .as_deref()
                    .map(|s| normalize_bucket_name(s).to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        if !default_bucket.is_empty() {
            validate_bucket_name(&default_bucket)?;
        }

        let access_key = args
            .access_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("S3NOMI_ACCESS_KEY")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| profile_loaded.access_key.clone())
            .or_else(|| cred_file.access_key.clone())
            .unwrap_or_default();

        let mut secret_key = Zeroizing::new(String::new());
        if let Some(sk) = stdin_secrets.secret_key {
            secret_key = sk;
        } else if let Some(ref var_name) = args.secret_key_env {
            let trimmed_var = var_name.trim();
            if trimmed_var.is_empty() {
                return Err(S3nomiError::auth_failed(
                    "--secret-key-env variable name cannot be empty",
                ));
            }
            secret_key = env_var_zeroizing(trimmed_var).ok_or_else(|| {
                S3nomiError::auth_failed(format!(
                    "Environment variable '{trimmed_var}' specified by --secret-key-env is unset or empty"
                ))
            })?;
        } else if let Some(sk) = env_var_zeroizing("S3NOMI_SECRET_KEY") {
            secret_key = sk;
        } else if let Some(ref sk) = profile_loaded.secret_key {
            secret_key = Zeroizing::new(sk.clone());
        } else if let Some(ref sk) = cred_file.secret_key {
            secret_key = Zeroizing::new(sk.clone());
        } else if require_gateway_creds && std::io::stdin().is_terminal() {
            secret_key = prompt_secret_tty("S3 Secret Key: ")?;
        }

        if require_gateway_creds && (access_key.trim().is_empty() || secret_key.trim().is_empty()) {
            return Err(S3nomiError::auth_failed(
                "S3 access key and secret key are required (pass --profile, --kit, --access-key / S3NOMI_ACCESS_KEY and --secret-key-env / S3NOMI_SECRET_KEY / --secret-key-stdin / --credentials-file)",
            ));
        }

        let mut passphrase = Zeroizing::new(String::new());
        if let Some(p) = stdin_secrets.passphrase {
            passphrase = p;
        } else if let Some(ref pfile) = args.passphrase_file {
            let mut loaded = read_verified_secret_file(pfile, MAX_PASSPHRASE_FILE_BYTES)?;
            strip_single_trailing_newline(&mut loaded);
            passphrase = loaded;
        } else if let Some(ref var_name) = args.passphrase_env {
            let trimmed_var = var_name.trim();
            if trimmed_var.is_empty() {
                return Err(S3nomiError::missing_vault_key(
                    "--passphrase-env variable name cannot be empty",
                ));
            }
            passphrase = env_var_zeroizing(trimmed_var).ok_or_else(|| {
                S3nomiError::missing_vault_key(format!(
                    "Environment variable '{trimmed_var}' specified by --passphrase-env is unset or empty"
                ))
            })?;
        } else if let Some(p) = env_var_zeroizing("S3NOMI_PASSPHRASE") {
            passphrase = p;
        } else if let Some(ref p) = cred_file.passphrase {
            passphrase = Zeroizing::new(p.clone());
        } else if require_passphrase
            && profile_loaded.prederived_master_key.is_none()
            && std::io::stdin().is_terminal()
        {
            passphrase = prompt_secret_tty("Vault Passphrase: ")?;
        }

        if require_passphrase
            && profile_loaded.prederived_master_key.is_none()
            && passphrase.trim().is_empty()
        {
            return Err(S3nomiError::missing_vault_key(
                "Vault key or passphrase is required (pass --profile, --kit, S3NOMI_PASSPHRASE, --passphrase-env, --passphrase-file, --passphrase-stdin, or --credentials-file)",
            ));
        }

        let has_vault_material = profile_loaded.prederived_master_key.is_some()
            || profile_loaded.vault_key.is_some()
            || !passphrase.trim().is_empty();
        let path_mode_explicit = args.path_mode.is_some() || profile_loaded.path_mode.is_some();
        let default_path_mode = if has_vault_material {
            ProfilePathMode::Siv
        } else {
            ProfilePathMode::Cleartext
        };
        let resolved_path_mode = args
            .path_mode
            .map(|pm| match pm {
                PathModeArg::Siv => ProfilePathMode::Siv,
                PathModeArg::Cleartext => ProfilePathMode::Cleartext,
            })
            .unwrap_or_else(|| profile_loaded.path_mode.unwrap_or(default_path_mode));

        let explicit_proxy_active = args.proxy.as_deref().is_some_and(|s| !s.trim().is_empty())
            || std::env::var("S3NOMI_PROXY").is_ok_and(|s| !s.trim().is_empty());
        let env_proxy_url = if !explicit_proxy_active {
            active_env_or_explicit_proxy_for_endpoint(Some(&endpoint))
        } else {
            None
        };
        let env_proxy_active = env_proxy_url.is_some();
        let proxy_active = explicit_proxy_active || env_proxy_active;
        if !explicit_proxy_active {
            set_active_endpoint_global(Some(&endpoint));
            maybe_warn_env_proxy_for_target(args, &endpoint);
        }

        Ok((
            Self {
                endpoint,
                region,
                tenant,
                default_bucket,
                access_key,
                secret_key: std::mem::take(&mut *secret_key),
                passphrase: std::mem::take(&mut *passphrase),
                prederived_master_key: profile_loaded.prederived_master_key,
                keyless_vault_key: profile_loaded.vault_key,
                path_mode: resolved_path_mode,
                path_mode_explicit,
                unlock_posture,
                proxy_active,
                force_privacy_proxy_read: explicit_proxy_active
                    && !args.allow_direct_udp_with_proxy,
                allow_enterprise_os_roots: args.allow_enterprise_os_roots,
                oob_seeds: args.oob_seed.clone(),
            },
            local_profile_passphrase,
        ))
    }

    pub fn build_session(
        &mut self,
        bucket_override: Option<&str>,
    ) -> Result<S3nomiSession, S3nomiError> {
        let bucket = bucket_override
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.default_bucket.clone());
        if !bucket.is_empty() {
            validate_bucket_name(&bucket)?;
        }

        let cfg = ConnectionConfig {
            endpoint: self.endpoint.clone(),
            tenant: self.tenant.clone(),
            bucket,
            access_key: self.access_key.clone(),
            secret_key: std::mem::take(&mut self.secret_key),
            passphrase: std::mem::take(&mut self.passphrase),
        };
        let session = S3nomiSession::new(cfg);
        session.set_allow_enterprise_os_roots(self.allow_enterprise_os_roots);
        if self.force_privacy_proxy_read {
            session.set_privacy_proxy_read(true);
        }
        if !self.oob_seeds.is_empty() {
            session.set_custom_oob_bootstrap_seeds(self.oob_seeds.clone())?;
        }
        let mode_api: ObjectPathEncryptionMode = self.path_mode.into();
        if let Some(mk) = self.prederived_master_key.take() {
            let vk = self.keyless_vault_key.take();
            session.install_cli_unlocked_material(mk, vk, mode_api, self.unlock_posture);
        } else if self.path_mode_explicit || self.path_mode == ProfilePathMode::Cleartext {
            session.set_object_path_encryption_mode(mode_api);
        }
        Ok(session)
    }

    pub fn build_http_client(
        &self,
    ) -> Result<rust_lib_s3nomi_app::s3_client::S3HttpClient, S3nomiError> {
        validate_endpoint(&self.endpoint)?;
        let mut client = rust_lib_s3nomi_app::s3_client::S3HttpClient::new(
            self.endpoint.clone(),
            self.access_key.clone(),
            self.secret_key.clone(),
        );
        if !self.region.trim().is_empty() {
            client.region = self.region.clone();
        }
        Ok(client)
    }
}

/// Parses `<s3://bucket/key>` or `<key>` (using `default_bucket`), validating both bucket and key.
pub fn parse_s3_target(
    raw: &str,
    default_bucket: Option<&str>,
) -> Result<(String, String), S3nomiError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("s3://") {
        let Some((raw_bucket, raw_key)) = rest.split_once('/') else {
            return Err(S3nomiError::invalid_object_key(format!(
                "S3 object URI '{raw}' must include '/<key>' (s3://bucket/key)"
            )));
        };
        let bucket = normalize_bucket_name(raw_bucket);
        validate_bucket_name(bucket)?;
        if bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "S3 bucket name in s3:// URI cannot be empty",
            ));
        }
        let key = normalize_object_key(raw_key);
        validate_object_key(key)?;
        if key.is_empty() {
            return Err(S3nomiError::invalid_object_key(
                "Object key cannot be empty",
            ));
        }
        return Ok((bucket.to_string(), key.to_string()));
    }

    let bucket = default_bucket
        .map(normalize_bucket_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S3nomiError::invalid_bucket_name(
                "Target bucket is required (pass s3://bucket/key or --bucket <name>)",
            )
        })?;
    validate_bucket_name(bucket)?;
    let key = normalize_object_key(trimmed);
    validate_object_key(key)?;
    if key.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    Ok((bucket.to_string(), key.to_string()))
}

/// Parses an optional `s3://bucket[/prefix]` or `<prefix>` (for `ls`, `sync`).
pub fn parse_s3_bucket_or_prefix(
    raw: Option<&str>,
    default_bucket: Option<&str>,
) -> Result<(String, String), S3nomiError> {
    let Some(raw_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        let bucket = default_bucket
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::invalid_bucket_name(
                    "Bucket name is required (pass s3://bucket[/prefix] or --bucket <name>)",
                )
            })?;
        validate_bucket_name(bucket)?;
        return Ok((bucket.to_string(), String::new()));
    };

    if let Some(rest) = raw_str.strip_prefix("s3://") {
        let (raw_bucket, raw_prefix) = match rest.split_once('/') {
            Some((b, p)) => (b, p),
            None => (rest, ""),
        };
        let bucket = normalize_bucket_name(raw_bucket);
        if bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name in s3:// URI cannot be empty",
            ));
        }
        validate_bucket_name(bucket)?;
        let prefix = normalize_listing_prefix(raw_prefix);
        if !prefix.is_empty() {
            validate_object_key(&prefix)?;
        }
        return Ok((bucket.to_string(), prefix));
    }

    let bucket = default_bucket
        .map(normalize_bucket_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S3nomiError::invalid_bucket_name(
                "Bucket name is required (pass s3://bucket[/prefix] or --bucket <name>)",
            )
        })?;
    validate_bucket_name(bucket)?;
    let prefix = normalize_listing_prefix(raw_str);
    if !prefix.is_empty() {
        validate_object_key(&prefix)?;
    }
    Ok((bucket.to_string(), prefix))
}

/// Parses an optional `s3://bucket[/]` or bucket name (for `versioning`, `manifest export`, `status`).
pub fn parse_s3_bucket_only(
    raw: Option<&str>,
    default_bucket: Option<&str>,
) -> Result<String, S3nomiError> {
    let Some(raw_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        let bucket = default_bucket
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::invalid_bucket_name(
                    "Bucket name is required (pass s3://bucket or --bucket <name>)",
                )
            })?;
        validate_bucket_name(bucket)?;
        return Ok(bucket.to_string());
    };

    let candidate = if let Some(rest) = raw_str.strip_prefix("s3://") {
        let (b, tail) = rest.split_once('/').unwrap_or((rest, ""));
        if !tail.trim_matches('/').is_empty() {
            return Err(S3nomiError::invalid_bucket_name(format!(
                "Expected bucket URI without object key, got '{raw_str}'"
            )));
        }
        b
    } else {
        raw_str
    };
    let clean = normalize_bucket_name(candidate);
    if clean.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    validate_bucket_name(clean)?;
    Ok(clean.to_string())
}

/// Parses a human-friendly TTL string (`3600`, `3600s`, `30m`, `24h`, `7d`, `2w`) into seconds.
pub fn parse_ttl_secs(raw: &str) -> Result<u64, S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::internal("TTL duration cannot be empty"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = lower.strip_suffix('s') {
        (n, 1)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = lower.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = lower.strip_suffix('d') {
        (n, 86_400)
    } else if let Some(n) = lower.strip_suffix('w') {
        (n, 7 * 86_400)
    } else {
        (lower.as_str(), 1)
    };
    let count = num_str.trim().parse::<u64>().map_err(|_| {
        S3nomiError::internal(format!(
            "Invalid TTL duration '{trimmed}' (expected e.g. 24h, 7d, 3600s)"
        ))
    })?;
    let secs = count
        .checked_mul(mult)
        .ok_or_else(|| S3nomiError::internal(format!("TTL duration '{trimmed}' overflows u64")))?;
    if secs == 0 {
        return Err(S3nomiError::internal("TTL duration must be > 0 seconds"));
    }
    Ok(secs)
}

impl From<VersioningArg> for BucketVersioningMode {
    fn from(arg: VersioningArg) -> Self {
        match arg {
            VersioningArg::Unversioned => BucketVersioningMode::Unversioned,
            VersioningArg::EconomicCoalesced => BucketVersioningMode::EconomicCoalesced,
            VersioningArg::StrictS3 => BucketVersioningMode::StrictS3,
        }
    }
}

pub fn format_versioning_mode(mode: BucketVersioningMode) -> &'static str {
    match mode {
        BucketVersioningMode::Unversioned => "unversioned",
        BucketVersioningMode::EconomicCoalesced => "economic-coalesced",
        BucketVersioningMode::StrictS3 => "strict-s3",
    }
}
