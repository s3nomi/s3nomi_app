use crate::s3_utils::{escape_shell_double_quoted, unescape_shell_double_quoted};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Parsed AWS HMAC credentials and optional tenant/bucket metadata (`30.12`).
///
/// Scrubs `access_key` and `secret_key` deterministically on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ParsedAwsCredentials {
    pub access_key: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub tenant: String,
    pub bucket: String,
}

impl std::fmt::Debug for ParsedAwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedAwsCredentials")
            .field("access_key", &self.access_key.as_str())
            .field("secret_key", &"***REDACTED***")
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .finish()
    }
}

/// Unified credential parser (`30.12`) handling `credentials.env` shell exports
/// (`export AWS_ACCESS_KEY_ID="..."`, `export AWS_SECRET_ACCESS_KEY="..."`,
/// `export S3NOMI_TEST_TENANT="..."`, `export S3NOMI_TEST_BUCKET="..."`) and, when
/// `allow_colon_key_value == true`, human-readable `onboard` CLI lines
/// (`Access Key ID: ...`, `Secret Key: ...`).
pub fn parse_aws_credentials(
    raw_text: &str,
    allow_colon_key_value: bool,
) -> Option<ParsedAwsCredentials> {
    let mut access_key = Zeroizing::new(String::new());
    let mut secret_key = Zeroizing::new(String::new());
    let mut tenant = String::new();
    let mut bucket = String::new();

    for line in raw_text.lines() {
        let trimmed = line.trim();
        if let Some(ak) = trimmed.strip_prefix("export AWS_ACCESS_KEY_ID=\"") {
            let ak = ak.strip_suffix('"').unwrap_or(ak).trim();
            access_key.zeroize();
            *access_key = unescape_shell_double_quoted(ak);
        } else if let Some(sk) = trimmed.strip_prefix("export AWS_SECRET_ACCESS_KEY=\"") {
            let sk = sk.strip_suffix('"').unwrap_or(sk).trim();
            secret_key.zeroize();
            *secret_key = unescape_shell_double_quoted(sk);
        } else if let Some(tn) = trimmed.strip_prefix("export S3NOMI_TEST_TENANT=\"") {
            let tn = tn.strip_suffix('"').unwrap_or(tn).trim();
            tenant = unescape_shell_double_quoted(tn);
        } else if let Some(bk) = trimmed.strip_prefix("export S3NOMI_TEST_BUCKET=\"") {
            let bk = bk.strip_suffix('"').unwrap_or(bk).trim();
            bucket = unescape_shell_double_quoted(bk);
        } else if allow_colon_key_value {
            if let Some((k, v)) = trimmed.split_once(':') {
                let k_trimmed = k.trim();
                if k_trimmed == "Access Key ID" {
                    access_key.zeroize();
                    *access_key = v.trim().to_string();
                } else if k_trimmed == "Secret Key" {
                    secret_key.zeroize();
                    *secret_key = v.trim().to_string();
                }
            }
        }
    }

    if !access_key.is_empty() && !secret_key.is_empty() {
        Some(ParsedAwsCredentials {
            access_key,
            secret_key,
            tenant,
            bucket,
        })
    } else {
        None
    }
}

/// Reads and parses a `credentials.env` file with `O_NOFOLLOW` + UID verification,
/// returning `Zeroizing`-guarded credentials.
#[cfg(not(target_arch = "wasm32"))]
pub fn parse_credentials_env_file_zeroizing(
    path: &std::path::Path,
) -> Option<ParsedAwsCredentials> {
    let content =
        Zeroizing::new(super::process_tree::read_secure_server_file_to_string(path).ok()?);
    parse_aws_credentials(&content, false)
}

/// Reads and parses a `credentials.env` file into `(access_key, secret_key, tenant, bucket)`.
#[cfg(not(target_arch = "wasm32"))]
pub fn parse_credentials_env_file(
    path: &std::path::Path,
) -> Option<(String, String, String, String)> {
    let mut parsed = parse_credentials_env_file_zeroizing(path)?;
    Some((
        std::mem::take(&mut *parsed.access_key),
        std::mem::take(&mut *parsed.secret_key),
        std::mem::take(&mut parsed.tenant),
        std::mem::take(&mut parsed.bucket),
    ))
}

/// Formats shell-escaped `credentials.env` contents inside a `Zeroizing<String>`.
pub fn format_credentials_env(
    access_key: &str,
    secret_key: &str,
    endpoint: &str,
    bucket: &str,
    tenant: &str,
) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "export AWS_ACCESS_KEY_ID=\"{}\"\nexport AWS_SECRET_ACCESS_KEY=\"{}\"\nexport AWS_ENDPOINT_URL=\"{}\"\nexport S3NOMI_TEST_BUCKET=\"{}\"\nexport S3NOMI_TEST_TENANT=\"{}\"\n",
        escape_shell_double_quoted(access_key),
        escape_shell_double_quoted(secret_key),
        escape_shell_double_quoted(endpoint),
        escape_shell_double_quoted(bucket),
        escape_shell_double_quoted(tenant),
    ))
}
