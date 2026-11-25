use crate::errors::S3nomiError;
use sha2::{Digest, Sha256};

/// Canonical datamap sentinel for objects spooled on the S3nomi gateway awaiting
/// decentralized Autonomi P2P commit.
pub const SPOOLED_DATAMAP: &str = "spooled";

/// Canonical URI scheme prefix for committed Autonomi DataMap coordinates.
pub const AUTONOMI_URI_PREFIX: &str = "autonomi://";

/// Reserved per-bucket v3 zero-knowledge vault canary object key (`29.5`, `29.35`).
pub const VAULT_CANARY_OBJECT_KEY: &str = ".s3nomi-vault-canary.v3";

/// Canonical default tenant identifier for local S3nomi daemon provisioning (`29.6`).
pub const DEFAULT_LOCAL_SERVER_TENANT: &str = "dev-tenant";

/// Canonical default bucket name for local S3nomi daemon provisioning (`29.6`).
pub const DEFAULT_LOCAL_SERVER_BUCKET: &str = "dev-bucket";

/// Returns `true` if `key` matches the reserved per-bucket vault canary sentinel (`29.5`, `29.35`).
pub fn is_vault_canary_key(key: &str) -> bool {
    normalize_object_key(key) == VAULT_CANARY_OBJECT_KEY
}

/// Rejects direct user upload, download, or deletion of the reserved `.s3nomi-vault-canary.v3` sentinel.
pub fn reject_reserved_canary_key(key: &str) -> Result<(), S3nomiError> {
    if is_vault_canary_key(key) {
        return Err(S3nomiError::invalid_object_key(format!(
            "Object key '{VAULT_CANARY_OBJECT_KEY}' is reserved for S3nomi vault key verification"
        )));
    }
    Ok(())
}

/// Encodes arbitrary bytes as a lowercase hexadecimal string.
pub fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes.as_ref())
}

/// Computes the SHA-256 digest of `data` and returns it as a lowercase hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(hasher.finalize())
}

/// Formats an RGB color triple as a `#rrggbb` lowercase hex string.
pub fn format_rgb_hex(r: u8, g: u8, b: u8) -> String {
    format!("#{}", hex_encode([r, g, b]))
}

/// RFC 3986 percent-encoding as required by AWS SigV4 (unreserved characters kept;
/// `'/'` preserved when `keep_slash` is `true`).
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Normalizes a bucket name segment by trimming surrounding whitespace and slashes.
pub fn normalize_bucket_name(name: &str) -> &str {
    name.trim().trim_matches('/')
}

#[inline]
fn is_ws_or_bom(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

/// Normalizes an S3 object key by stripping leading `'/'` (and leading UTF-8 BOM `U+FEFF`)
/// characters while preserving valid leading and trailing spaces in S3 object keys.
pub fn normalize_object_key(key: &str) -> &str {
    key.trim_start_matches(['/', '\u{FEFF}'])
}

/// Returns `true` if `key` is empty or consists solely of whitespace, `U+FEFF`, and `'/'` characters.
pub fn is_empty_or_slash_only_key(key: &str) -> bool {
    key.trim_matches(|c: char| is_ws_or_bom(c) || c == '/')
        .is_empty()
}

/// Normalizes an S3 folder prefix: strips leading `'/'`, returns `None` if empty or
/// whitespace/slash-only, and ensures a trailing `'/'` while preserving valid spaces.
pub fn normalize_folder_prefix(folder_prefix: &str) -> Option<String> {
    let clean_slice = normalize_object_key(folder_prefix);
    if is_empty_or_slash_only_key(clean_slice) {
        return None;
    }
    let mut clean = clean_slice.to_string();
    if !clean.ends_with('/') {
        clean.push('/');
    }
    Some(clean)
}

/// Normalizes an explorer listing prefix (`"/"` becomes `""`, otherwise strips leading `'/'`).
pub fn normalize_listing_prefix(prefix: &str) -> String {
    if prefix == "/" {
        String::new()
    } else {
        prefix.trim_start_matches('/').to_string()
    }
}

/// Strips surrounding whitespace and double quotes from an S3 ETag header or XML value.
pub fn normalize_etag(etag: &str) -> String {
    etag.trim().trim_matches('"').to_string()
}

/// Returns `true` if `stem` (case-insensitively) matches a reserved Windows DOS/Win32
/// device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, and superscript
/// variants `COM¹`/`COM²`/`COM³`/`LPT¹`/`LPT²`/`LPT³`).
pub fn is_windows_reserved_device_stem(stem: &str) -> bool {
    let trimmed = stem.trim_matches(is_ws_or_bom);
    if trimmed.is_empty() {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

/// Sanitizes a single local filesystem path segment so it is safe across POSIX and
/// Windows/NTFS/FAT32/exFAT filesystems (replacing `< > : " / \ | ? *` and control
/// characters, stripping trailing dots/spaces, and prefixing `_` onto Windows DOS device names).
pub fn sanitize_local_path_segment(segment: &str, fallback: &str) -> String {
    let eff_fallback = fallback.trim_start_matches('\u{FEFF}');
    let trimmed = segment.trim_matches(is_ws_or_bom);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return eff_fallback.to_string();
    }
    let replaced: String = trimmed
        .chars()
        .map(|c| {
            if c.is_control()
                || c == '\u{FEFF}'
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = replaced
        .trim_end_matches(['.', ' '])
        .trim_start_matches(is_ws_or_bom);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return eff_fallback.to_string();
    }
    let stem = cleaned.split('.').next().unwrap_or("");
    if is_windows_reserved_device_stem(stem) {
        format!("_{cleaned}")
    } else {
        cleaned.to_string()
    }
}

/// Sanitizes a relative download path for `os_name` (normalizing `\` to `/`, stripping `.`/`..`
/// segments, and applying Win32 filename sanitization on `"windows"` while preserving valid
/// POSIX segments on Linux/macOS/iOS/Android).
pub fn sanitize_download_relative_path(rel_path: &str, os_name: &str) -> String {
    let is_win = os_name.trim().eq_ignore_ascii_case("windows");
    let normalized = rel_path.replace('\\', "/");
    let mut out_segments = Vec::new();
    for raw_seg in normalized.split('/') {
        if raw_seg.is_empty() || raw_seg == "." || raw_seg == ".." {
            continue;
        }
        if is_win {
            out_segments.push(sanitize_local_path_segment(raw_seg, "unnamed"));
        } else {
            let safe_posix: String = raw_seg
                .chars()
                .map(|c| if c.is_control() { '_' } else { c })
                .collect();
            if !safe_posix.is_empty() && safe_posix != "." && safe_posix != ".." {
                out_segments.push(safe_posix);
            }
        }
    }
    out_segments.join("/")
}

/// Extracts and sanitizes a safe local download filename from an S3 object key across
/// Linux, Windows (`Path::join("D:...")` drive prefixes, NTFS `:` Alternate Data Streams,
/// `< > " | ? *`, trailing dots/spaces, and DOS device names), macOS, mobile, and Web.
pub fn sanitize_download_filename(key: &str) -> String {
    let trimmed_key = normalize_object_key(key.trim());
    let leaf = trimmed_key
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    sanitize_local_path_segment(leaf, "downloaded_object")
}

/// Sanitizes a suggested local download filename or host path (`/` or `\`) for native
/// mobile/browser export bridges (`AndroidSafBridge`, `AppleStorageBridge`, `platform_io_web`),
/// stripping `.` and `..` segments, neutralizing Win32/POSIX hazardous characters and DOS
/// device stems, and returning `fallback` (defaulting to `"download.bin"`) when empty.
pub fn sanitize_bridge_download_filename(path_or_name: &str, fallback: &str) -> String {
    let eff_fallback = if fallback.trim_matches(is_ws_or_bom).is_empty() {
        "download.bin"
    } else {
        fallback.trim_start_matches('\u{FEFF}')
    };
    let leaf = path_or_name
        .split(['/', '\\'])
        .rfind(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("");
    sanitize_local_path_segment(leaf, eff_fallback)
}

/// Builds the canonical S3 object request path `/{bucket}/{key}` with RFC 3986 encoding.
pub fn object_path(bucket: &str, key: &str) -> String {
    format!(
        "/{}/{}",
        uri_encode(normalize_bucket_name(bucket), false),
        uri_encode(normalize_object_key(key), true)
    )
}

/// Builds the canonical S3 bucket listing path `/{bucket}` with RFC 3986 encoding.
pub fn bucket_list_path(bucket: &str) -> String {
    format!("/{}", uri_encode(normalize_bucket_name(bucket), false))
}

/// Builds the canonical S3nomi bucket manifest path `/_s3nomi/manifest/{bucket}`.
pub fn bucket_manifest_path(bucket: &str) -> String {
    format!(
        "/_s3nomi/manifest/{}",
        uri_encode(normalize_bucket_name(bucket), false)
    )
}

/// Validates a bucket name against `s3nomi::gateway::S3Gateway::validate_s3_bucket_name`.
pub fn validate_bucket_name(name: &str) -> Result<(), S3nomiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name must be between 1 and 63 bytes long",
        ));
    }
    if trimmed == "__batch__" || trimmed == "__system__" {
        return Err(S3nomiError::invalid_bucket_name(format!(
            "Bucket name '{trimmed}' is reserved by S3nomi"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be '.' or contain '..'",
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot contain path separators or null bytes",
        ));
    }
    if name.chars().any(|c| c.is_control())
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Validates a tenant identifier against `s3nomi-onboard` / `QuotaActor::onboard_subscriber_sync` rules
/// and safe CLI/shell identifier constraints.
pub fn validate_tenant_name(name: &str) -> Result<(), S3nomiError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name must be between 1 and 63 bytes long",
        ));
    }
    if trimmed == "__batch__" || trimmed == "__system__" || trimmed == "__autonomi_batch__" {
        return Err(S3nomiError::invalid_tenant_name(format!(
            "Tenant name '{trimmed}' is reserved by S3nomi"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name cannot be '.' or contain '..'",
        ));
    }
    if trimmed.starts_with('-') {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name cannot start with a hyphen",
        ));
    }
    if name.chars().any(|c| c.is_control())
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(S3nomiError::invalid_tenant_name(
            "Tenant name may only contain ASCII alphanumeric characters, hyphens, underscores, or dots",
        ));
    }
    Ok(())
}

/// Escapes special characters (`\`, `"`, `$`, `` ` ``) for safe interpolation inside double-quoted POSIX shell `export` statements.
pub fn escape_shell_double_quoted(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for c in val.chars() {
        match c {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// Unescapes a double-quoted POSIX shell value produced by `escape_shell_double_quoted`.
pub fn unescape_shell_double_quoted(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Validates an S3 object key against `s3nomi::gateway::validate_and_sanitize_s3_key`.
pub fn validate_object_key(key: &str) -> Result<(), S3nomiError> {
    if key.contains('\0') {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot contain null bytes",
        ));
    }
    if key.chars().any(|c| c.is_ascii_control() || c == '\u{FEFF}') {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot contain control characters",
        ));
    }
    let trimmed = normalize_object_key(key);
    if is_empty_or_slash_only_key(trimmed) {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    if trimmed.len() > 1024 {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot exceed 1024 bytes",
        ));
    }
    if trimmed.trim_matches('.').is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot consist solely of dots",
        ));
    }
    if trimmed
        .split(['/', '\\'])
        .any(|seg| seg == "." || seg == "..")
        || trimmed.contains("..")
    {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot contain '.' or '..' path traversal sequences",
        ));
    }
    Ok(())
}

/// Validates `key` and returns the normalized key (trimmed, leading `'/'` removed).
pub fn validate_and_normalize_object_key(key: &str) -> Result<String, S3nomiError> {
    validate_object_key(key)?;
    Ok(normalize_object_key(key).to_string())
}

/// Validates and normalizes an S3 file object key for payload upload, rejecting folder-marker
/// trailing `'/'` keys and the reserved `.s3nomi-vault-canary.v3` sentinel (`29.43`, `30.8`).
pub fn validate_upload_file_key(key: &str) -> Result<String, S3nomiError> {
    let clean = validate_and_normalize_object_key(key)?;
    if clean.ends_with('/') {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot end with \"/\" when uploading a file payload",
        ));
    }
    reject_reserved_canary_key(&clean)?;
    Ok(clean)
}

/// Normalizes `folder_path` to a trailing-slash folder marker key and validates it.
pub fn validate_and_normalize_folder_key(folder_path: &str) -> Result<String, S3nomiError> {
    let clean = normalize_folder_prefix(folder_path)
        .ok_or_else(|| S3nomiError::invalid_object_key("Folder path cannot be empty"))?;
    validate_object_key(&clean)?;
    Ok(clean)
}

/// Returns `true` if and only if `data_map` is a committed `autonomi://` DataMap URI
/// (excluding empty strings, `"spooled"`, and legacy synthetic prefixes).
pub fn is_committed_datamap(data_map: &str) -> bool {
    let trimmed = data_map.trim_matches(is_ws_or_bom);
    !trimmed.is_empty()
        && trimmed != SPOOLED_DATAMAP
        && !trimmed.contains('\u{FEFF}')
        && trimmed.starts_with(AUTONOMI_URI_PREFIX)
        && trimmed.len() > AUTONOMI_URI_PREFIX.len()
        && !trimmed.starts_with("autonomi://datamap/")
        && !trimmed.starts_with("autonomi://folder-marker/")
}

/// Normalizes a raw `datamap` field from `GET /_s3nomi/manifest/{bucket}` into either
/// a canonical `autonomi://` URI or `"spooled"`.
pub fn normalize_manifest_datamap(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == SPOOLED_DATAMAP
        || trimmed.starts_with("enc:")
        || trimmed.starts_with("raw:")
        || trimmed.starts_with("autonomi://datamap/")
        || trimmed.starts_with("autonomi://folder-marker/")
    {
        SPOOLED_DATAMAP.to_string()
    } else if trimmed.starts_with(AUTONOMI_URI_PREFIX) {
        if is_committed_datamap(trimmed) {
            trimmed.to_string()
        } else {
            SPOOLED_DATAMAP.to_string()
        }
    } else {
        let candidate = format!("{AUTONOMI_URI_PREFIX}{trimmed}");
        if is_committed_datamap(&candidate) {
            candidate
        } else {
            SPOOLED_DATAMAP.to_string()
        }
    }
}

/// Returns the trimmed `data_map` if it is a committed `autonomi://` URI, or `"spooled"` otherwise.
pub fn committed_or_spooled_datamap(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_committed_datamap(trimmed) {
        trimmed.to_string()
    } else {
        SPOOLED_DATAMAP.to_string()
    }
}

/// Resolves the `PutObjectResult.data_map` from an optional `x-amz-meta-datamap` header,
/// defaulting to `"spooled"` for folder markers or fast-mode (`!is_sync`) uploads.
pub fn resolve_put_response_datamap(
    header_datamap: Option<&str>,
    key: &str,
    is_sync: bool,
) -> String {
    match header_datamap {
        Some(dm) => dm.to_string(),
        None if normalize_object_key(key).ends_with('/') || !is_sync => SPOOLED_DATAMAP.to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_and_sha256_and_rgb_encoding() {
        assert_eq!(hex_encode(b""), "");
        assert_eq!(hex_encode([0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(format_rgb_hex(0x0f, 0x17, 0x2a), "#0f172a");
        assert_eq!(format_rgb_hex(0xff, 0x00, 0x80), "#ff0080");
    }

    #[test]
    fn test_uri_encoding_and_s3_paths() {
        assert_eq!(uri_encode("a b/c&d~.txt", true), "a%20b/c%26d~.txt");
        assert_eq!(uri_encode("a b/c&d~.txt", false), "a%20b%2Fc%26d~.txt");
        assert_eq!(object_path("b", "a b/c&d~.txt"), "/b/a%20b/c%26d~.txt");
        assert_eq!(
            object_path(" /my_bucket/ ", "///nested/file name.bin "),
            "/my_bucket/nested/file%20name.bin%20"
        );
        assert_eq!(
            object_path(" /my_bucket/ ", " leading and trailing.txt "),
            "/my_bucket/%20leading%20and%20trailing.txt%20"
        );
        assert_eq!(bucket_list_path(" /vault_1/ "), "/vault_1");
        assert_eq!(
            bucket_manifest_path(" /vault_1/ "),
            "/_s3nomi/manifest/vault_1"
        );
    }

    #[test]
    fn test_key_folder_etag_and_filename_normalization() {
        assert_eq!(normalize_bucket_name("  /my-bucket/  "), "my-bucket");
        assert_eq!(
            normalize_object_key("///folder/item.txt"),
            "folder/item.txt"
        );
        assert_eq!(
            normalize_object_key("/// folder/item.txt  "),
            " folder/item.txt  "
        );
        assert_eq!(normalize_object_key("  spaced.txt "), "  spaced.txt ");
        assert_eq!(normalize_object_key("///"), "");

        assert_eq!(normalize_folder_prefix(""), None);
        assert_eq!(normalize_folder_prefix("   "), None);
        assert_eq!(normalize_folder_prefix("   ///   "), None);
        assert_eq!(
            normalize_folder_prefix("/docs/reports"),
            Some("docs/reports/".to_string())
        );
        assert_eq!(
            normalize_folder_prefix("  docs/reports  "),
            Some("  docs/reports  /".to_string())
        );
        assert_eq!(
            normalize_folder_prefix("docs/reports/"),
            Some("docs/reports/".to_string())
        );

        assert_eq!(normalize_listing_prefix("/"), "");
        assert_eq!(normalize_listing_prefix("///photos/2026/"), "photos/2026/");
        assert_eq!(normalize_listing_prefix(""), "");

        assert_eq!(normalize_etag("  \"abc123etag\" "), "abc123etag");
        assert_eq!(normalize_etag("plain-etag"), "plain-etag");

        assert_eq!(
            sanitize_download_filename("  /folder/sub/report.pdf "),
            "report.pdf"
        );
        assert_eq!(
            sanitize_download_filename("folder/sub/ spaced report.pdf "),
            "spaced report.pdf"
        );
        assert_eq!(sanitize_download_filename(""), "downloaded_object");
        assert_eq!(sanitize_download_filename("///"), "downloaded_object");
        assert_eq!(sanitize_download_filename("."), "downloaded_object");
        assert_eq!(sanitize_download_filename(".."), "downloaded_object");
        // Windows drive-prefix traversal, NTFS ADS `:`, Win32 wildcards, trailing dots/spaces, and DOS devices (29.63)
        assert_eq!(sanitize_download_filename("D:evil.exe"), "D_evil.exe");
        assert_eq!(
            sanitize_download_filename("logs/2026-11-22T10:00:00Z.json"),
            "2026-11-22T10_00_00Z.json"
        );
        assert_eq!(
            sanitize_download_filename("docs/what?<*>|\"file.txt"),
            "what______file.txt"
        );
        assert_eq!(sanitize_download_filename("docs/NUL.txt"), "_NUL.txt");
        assert_eq!(sanitize_download_filename("docs/con"), "_con");
        assert_eq!(sanitize_download_filename("docs/aux.tar.gz"), "_aux.tar.gz");
        assert_eq!(sanitize_download_filename("docs/lpt9.log"), "_lpt9.log");
        assert_eq!(
            sanitize_download_filename("docs/console.txt"),
            "console.txt"
        );
        assert_eq!(sanitize_download_filename("docs/report. ."), "report");
        assert_eq!(sanitize_download_filename("docs/..."), "downloaded_object");
        assert_eq!(
            sanitize_download_relative_path("logs:2026/NUL.txt", "windows"),
            "logs_2026/_NUL.txt"
        );
        assert_eq!(
            sanitize_download_relative_path("logs:2026/NUL.txt", "linux"),
            "logs:2026/NUL.txt"
        );

        assert_eq!(
            sanitize_bridge_download_filename(
                r"C:\Users\Alice\Downloads\report.pdf",
                "download.bin"
            ),
            "report.pdf"
        );
        assert_eq!(
            sanitize_bridge_download_filename(r"sub\NUL.txt", "download.bin"),
            "_NUL.txt"
        );
        assert_eq!(
            sanitize_bridge_download_filename("secret_parent/   ", "download.bin"),
            "download.bin"
        );
        for empty_like in ["", "///", r"\\", ".", "..", "..."] {
            assert_eq!(
                sanitize_bridge_download_filename(empty_like, "download.bin"),
                "download.bin"
            );
        }
        assert_eq!(sanitize_local_path_segment("unnamed.", "folder"), "unnamed");
        assert_eq!(sanitize_local_path_segment("...", "folder"), "folder");
    }

    #[test]
    fn test_validate_and_normalize_key_and_folder_helpers() {
        assert_eq!(
            validate_and_normalize_object_key("///docs/notes.txt"),
            Ok("docs/notes.txt".to_string())
        );
        assert_eq!(
            validate_and_normalize_object_key("/// docs/notes.txt "),
            Ok(" docs/notes.txt ".to_string())
        );
        assert_eq!(
            validate_and_normalize_object_key("  leading and trailing.txt  "),
            Ok("  leading and trailing.txt  ".to_string())
        );
        assert!(validate_and_normalize_object_key("   ").is_err());
        assert!(validate_and_normalize_object_key("   ///  ").is_err());
        assert!(validate_and_normalize_object_key("docs/../secret.txt").is_err());

        assert_eq!(
            validate_and_normalize_folder_key("/team/archive"),
            Ok("team/archive/".to_string())
        );
        assert_eq!(
            validate_and_normalize_folder_key("  team/archive  "),
            Ok("  team/archive  /".to_string())
        );
        assert_eq!(
            validate_and_normalize_folder_key("team/archive/"),
            Ok("team/archive/".to_string())
        );
        assert_eq!(
            validate_and_normalize_folder_key("   ///   "),
            Err(S3nomiError::invalid_object_key(
                "Folder path cannot be empty"
            ))
        );
        assert!(validate_and_normalize_folder_key("team/../escape").is_err());

        // validate_bucket_name validates trimmed consistently
        assert!(validate_bucket_name("  valid-bucket  ").is_ok());
        assert!(validate_bucket_name(&format!("  {}  ", "a".repeat(63))).is_ok());
        assert!(validate_bucket_name(&format!("  {}  ", "a".repeat(64))).is_err());
        assert!(validate_bucket_name("  bad bucket  ").is_err());
        assert!(validate_bucket_name("\nbucket").is_err());
    }

    #[test]
    fn test_datamap_helpers() {
        assert!(is_committed_datamap("autonomi://{\"chunks\":[\"c1\"]}"));
        assert!(!is_committed_datamap(""));
        assert!(!is_committed_datamap("spooled"));
        assert!(!is_committed_datamap("autonomi://"));
        assert!(!is_committed_datamap("enc:deadbeef"));
        assert!(!is_committed_datamap("raw:cafebabe"));
        assert!(!is_committed_datamap("autonomi://datamap/legacy"));
        assert!(!is_committed_datamap("autonomi://folder-marker/legacy"));

        assert_eq!(
            normalize_manifest_datamap("{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(
            normalize_manifest_datamap("autonomi://{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(normalize_manifest_datamap(""), "spooled");
        assert_eq!(normalize_manifest_datamap("spooled"), "spooled");
        assert_eq!(normalize_manifest_datamap("autonomi://"), "spooled");
        assert_eq!(normalize_manifest_datamap("enc:deadbeef"), "spooled");

        assert_eq!(
            committed_or_spooled_datamap("  autonomi://{\"chunks\":[\"c1\"]} "),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(committed_or_spooled_datamap(""), "spooled");
        assert_eq!(committed_or_spooled_datamap("spooled"), "spooled");

        assert_eq!(
            resolve_put_response_datamap(Some("autonomi://{\"c\":1}"), "file.bin", true),
            "autonomi://{\"c\":1}"
        );
        assert_eq!(
            resolve_put_response_datamap(None, "folder/", true),
            "spooled"
        );
        assert_eq!(
            resolve_put_response_datamap(None, "file.bin", false),
            "spooled"
        );
        assert_eq!(resolve_put_response_datamap(None, "file.bin", true), "");
    }

    #[test]
    fn test_validate_tenant_name_and_shell_double_quoted_escaping() {
        assert!(validate_tenant_name("dev-tenant").is_ok());
        assert!(validate_tenant_name("tenant_01.prod").is_ok());
        assert!(validate_tenant_name(&"a".repeat(63)).is_ok());

        assert!(validate_tenant_name("").is_err());
        assert!(validate_tenant_name("   ").is_err());
        assert!(validate_tenant_name(&"a".repeat(64)).is_err());
        assert!(validate_tenant_name("__system__").is_err());
        assert!(validate_tenant_name("-leading-hyphen").is_err());
        assert!(validate_tenant_name("bad\"$(id)\"").is_err());
        assert!(validate_tenant_name("bad;rm -rf").is_err());
        assert!(validate_tenant_name("bad/slash").is_err());

        let raw = "secret\"with\\special$chars`and`quotes";
        let escaped = escape_shell_double_quoted(raw);
        assert_eq!(escaped, "secret\\\"with\\\\special\\$chars\\`and\\`quotes");
        assert_eq!(unescape_shell_double_quoted(&escaped), raw);

        assert!(validate_object_key(VAULT_CANARY_OBJECT_KEY).is_ok());
        assert!(is_vault_canary_key(VAULT_CANARY_OBJECT_KEY));
        assert!(is_vault_canary_key("///.s3nomi-vault-canary.v3"));
        assert!(!is_vault_canary_key("nested/.s3nomi-vault-canary.v3"));
        assert!(!is_vault_canary_key("doc.bin"));

        // 30.8: validate_upload_file_key positive & negative invariants
        assert_eq!(
            validate_upload_file_key("///vault/docs/report.pdf"),
            Ok("vault/docs/report.pdf".to_string())
        );
        assert_eq!(
            validate_upload_file_key("  spaced file.bin "),
            Ok("  spaced file.bin ".to_string())
        );
        assert_eq!(
            validate_upload_file_key("nested/.s3nomi-vault-canary.v3"),
            Ok("nested/.s3nomi-vault-canary.v3".to_string())
        );
        for bad in [
            "",
            "///",
            "vault/bin/",
            ".s3nomi-vault-canary.v3",
            "///.s3nomi-vault-canary.v3",
            "vault/../escape.bin",
            "bad\0null.bin",
        ] {
            let err = validate_upload_file_key(bad).expect_err(bad);
            assert_eq!(err.code, crate::errors::S3nomiErrorCode::InvalidObjectKey);
        }
    }
}
