use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

pub const DEFAULT_ENDPOINT: &str = "https://s3.s3nomi.net";
pub const DEFAULT_REGION: &str = "eu-north-1";
pub const DEFAULT_WEB_ORIGIN: &str = "https://app.s3nomi.net";
pub const DEFAULT_SHARE_ORIGIN: &str = "https://s3nomi.link";

#[derive(Parser, Debug)]
#[command(
    name = "s3nomi-cli",
    version,
    about = "Zero-knowledge pure-Rust CLI sharing s3nomi_app's S3N\\x03, OOB QUIC, S3S\\x01, and 2-of-2 PQ updater core"
)]
pub struct Cli {
    /// Force IPv4-only Out-of-Band Autonomi QUIC transport (0.0.0.0:0; env: S3NOMI_IPV4_ONLY)
    #[arg(long, global = true)]
    pub ipv4_only: bool,

    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathModeArg {
    Siv,
    Cleartext,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataMapModeArg {
    TenantSealed,
    GatewayInterop,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditSurfaceArg {
    Auto,
    Vault,
    Share,
}

#[derive(Args, Debug, Clone)]
pub struct GlobalArgs {
    /// s3nomi gateway endpoint URL (env: S3NOMI_ENDPOINT)
    #[arg(long, global = true, value_name = "URL")]
    pub endpoint: Option<String>,

    /// S3 region for SigV4 signing (env: S3NOMI_REGION, default: eu-north-1)
    #[arg(long, global = true, value_name = "REGION")]
    pub region: Option<String>,

    /// Tenant ID for Argon2id per-tenant salt derivation (env: S3NOMI_TENANT)
    #[arg(long, global = true, value_name = "TENANT")]
    pub tenant: Option<String>,

    /// Default S3 bucket when keys omit s3://bucket/ (env: S3NOMI_BUCKET)
    #[arg(long, global = true, value_name = "BUCKET")]
    pub bucket: Option<String>,

    /// S3 access key ID (env: S3NOMI_ACCESS_KEY)
    #[arg(long, global = true, value_name = "ACCESS_KEY")]
    pub access_key: Option<String>,

    /// Environment variable name holding the S3 secret key (default fallback: S3NOMI_SECRET_KEY)
    #[arg(long, global = true, value_name = "VAR_NAME")]
    pub secret_key_env: Option<String>,

    /// Read S3 secret key from stdin (first line)
    #[arg(long, global = true)]
    pub secret_key_stdin: bool,

    /// Path to JSON, KEY=VALUE, or recovery kit credentials file (opened with O_NOFOLLOW)
    #[arg(long, global = true, value_name = "PATH")]
    pub credentials_file: Option<PathBuf>,

    /// Path to sealed .s3nomi-profile.v3 file (unlocked via --local-passphrase-* / S3NOMI_LOCAL_PASSPHRASE)
    #[arg(long, global = true, value_name = "PATH")]
    pub profile: Option<PathBuf>,

    /// Environment variable name holding Local Unlock Passphrase for --profile (default fallback: S3NOMI_LOCAL_PASSPHRASE)
    #[arg(long, global = true, value_name = "VAR_NAME")]
    pub local_passphrase_env: Option<String>,

    /// Path to file containing Local Unlock Passphrase for --profile (opened with O_NOFOLLOW; trailing newline stripped only)
    #[arg(long, global = true, value_name = "PATH")]
    pub local_passphrase_file: Option<PathBuf>,

    /// Read Local Unlock Passphrase for --profile from stdin (verbatim except trailing newline)
    #[arg(long, global = true)]
    pub local_passphrase_stdin: bool,

    /// Path to .s3nomi-kit JSON, s3nomi-kit-v1: token, or s3nomi://claim/v1# URI file (opened with O_NOFOLLOW)
    #[arg(long, global = true, value_name = "PATH")]
    pub kit: Option<PathBuf>,

    /// Path to post-KDF Guardian claim JSON emitted by `guardian combine -o` (opened with O_NOFOLLOW)
    #[arg(long, global = true, value_name = "PATH")]
    pub guardian_claim: Option<PathBuf>,

    /// Object path obfuscation mode (siv | cleartext; defaults to siv unless overridden by profile/kit)
    #[arg(long, global = true, value_enum, value_name = "MODE")]
    pub path_mode: Option<PathModeArg>,

    /// Environment variable name holding the vault passphrase (default fallback: S3NOMI_PASSPHRASE)
    #[arg(long, global = true, value_name = "VAR_NAME")]
    pub passphrase_env: Option<String>,

    /// Path to file containing the vault passphrase (opened with O_NOFOLLOW; trailing newline stripped only)
    #[arg(long, global = true, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,

    /// Read vault passphrase from stdin (verbatim except trailing newline)
    #[arg(long, global = true)]
    pub passphrase_stdin: bool,

    /// HTTP/HTTPS/SOCKS5/SOCKS5H proxy URL (e.g. socks5h://127.0.0.1:9050; env: S3NOMI_PROXY)
    #[arg(long, global = true, value_name = "URL")]
    pub proxy: Option<String>,

    /// Explicitly allow direct Autonomi QUIC UDP P2P alongside --proxy (OpSec risk: bypasses TCP proxy)
    #[arg(long, global = true)]
    pub allow_direct_udp_with_proxy: bool,

    /// Trust OS enterprise/MDM root CAs instead of strict WebPKI-only TLS 1.3 X25519MLKEM768 on *.s3nomi.net
    #[arg(long, global = true)]
    pub allow_enterprise_os_roots: bool,

    /// Custom Autonomi QUIC bootstrap multiaddr seed (repeatable)
    #[arg(long, global = true, value_name = "MULTIADDR")]
    pub oob_seed: Vec<String>,

    /// Directory for persisted anti-rollback vault epoch and updater sequence state (env: S3NOMI_CLI_STATE_DIR)
    #[arg(long, global = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output on stdout
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Encrypt and upload a local file with S3N\x03 STREAM AEAD and 38.1 x-amz-meta-s3n-bind
    Put {
        local_path: PathBuf,
        target: String,
        /// Commit as standalone < 18 MiB object (x-s3nomi-standalone: true + x-s3nomi-sync: true)
        #[arg(long)]
        standalone: bool,
        /// Wait for synchronous Autonomi commit (?sync=true / x-s3nomi-sync: true)
        #[arg(long)]
        sync: bool,
        /// Require successful Verify-on-Commit spot check (fails if P2P verification cannot complete)
        #[arg(long)]
        verify_on_commit: bool,
        /// Overwrite existing object without prompting
        #[arg(long)]
        overwrite: bool,
        /// Bucket DataMap encryption policy (tenant-sealed | gateway-interop)
        #[arg(long, value_enum, value_name = "MODE")]
        datamap_mode: Option<DataMapModeArg>,
    },

    /// Provision or configure a bucket's DataMap encryption policy (alias: create-bucket)
    #[command(alias = "create-bucket")]
    Mb {
        /// Target bucket name or s3://bucket URI
        bucket: String,
        /// Bucket DataMap encryption policy (tenant-sealed | gateway-interop)
        #[arg(long, value_enum, value_name = "MODE")]
        datamap_mode: Option<DataMapModeArg>,
    },

    /// Inspect or configure per-bucket hybrid-PQ client-sealed DataMap encryption (s3dm1:)
    DatamapEncryption {
        #[command(subcommand)]
        action: DatamapEncryptionCommands,
    },

    /// Download and verify an object (Out-of-Band Autonomi QUIC P2P by default via AtomicPartFile)
    Get {
        target: String,
        #[arg(short = 'o', long = "output", value_name = "DEST_PATH")]
        output: PathBuf,
        /// Download raw S3 ciphertext without S3N\x03 decryption (verifies 64-hex BLAKE3 ETag when present)
        #[arg(long)]
        raw_ciphertext: bool,
        /// Force HTTPS gateway Range reads instead of direct Autonomi QUIC UDP P2P
        #[arg(long)]
        force_gateway_https: bool,
        /// Overwrite destination file atomically if it already exists
        #[arg(long)]
        overwrite: bool,
    },

    /// List objects (or object versions via /_s3nomi/manifest)
    Ls {
        target: Option<String>,
        /// Query GET /_s3nomi/manifest/{bucket}?versions=true to show all object versions
        #[arg(long)]
        versions: bool,
    },

    /// Zero-copy server-side CopyObject recomputing 38.1 x-amz-meta-s3n-bind from leading 32B header
    Cp { src: String, dst: String },

    /// Delete an object, recursive prefix, or specific version ID
    Rm {
        target: String,
        /// Recursively delete all objects matching the prefix
        #[arg(long, short = 'r')]
        recursive: bool,
        /// Delete a specific object version via ?versionId=...
        #[arg(long, value_name = "VERSION_ID")]
        version_id: Option<String>,
    },

    /// Synchronize a local directory and an S3 prefix while verifying 38.1 s3n-bind tags
    Sync {
        src: String,
        dst: String,
        /// Delete extraneous destination files/objects not present in source
        #[arg(long)]
        delete: bool,
        /// Upload synced objects with standalone link-sharing commit (< 18 MiB)
        #[arg(long)]
        standalone: bool,
        /// Overwrite changed local files when downloading
        #[arg(long)]
        overwrite: bool,
    },

    /// Query or update bucket versioning policy (unversioned | economic-coalesced | strict-s3)
    Versioning {
        #[command(subcommand)]
        action: VersioningCommands,
    },

    /// Export live sovereign coordinate manifest or recover objects offline via Autonomi P2P
    Manifest {
        #[command(subcommand)]
        action: ManifestCommands,
    },

    /// Show storage quota, egress usage, 64 MiB rescue reserve, deactivation advisories, and 3-word fingerprint
    Status { target: Option<String> },

    /// List and acknowledge zero-email statutory/account notices (/_s3nomi/notices)
    Notices {
        /// Acknowledge a specific notice ID via POST /_s3nomi/notices/{id}/ack
        #[arg(long, value_name = "NOTICE_ID")]
        ack: Option<String>,
    },

    /// Run cryptographic, anti-rollback, TLS 1.3 X25519MLKEM768, and Autonomi QUIC diagnostics
    Doctor {
        /// Run strictly offline self-checks with zero network I/O or credentials
        #[arg(long)]
        offline: bool,
        /// Optional .s3nomi-profile.v3 path to verify COMPILED_SECURITY_EPOCH integrity
        #[arg(long, value_name = "PATH")]
        profile: Option<PathBuf>,
    },

    /// Mint, list, or revoke zero-knowledge S3S\x01 share links
    Share {
        #[command(subcommand)]
        action: ShareCommands,
    },

    /// Zero-browser native QUIC P2P download of a sealed https://.../s/<id>#<key> share link
    OpenShare {
        share_url: String,
        #[arg(short = 'o', long = "output", value_name = "DEST_PATH")]
        output: PathBuf,
        /// Override gateway origin used to fetch the sealed S3S\x01 capsule
        #[arg(long, value_name = "URL")]
        gateway_endpoint: Option<String>,
        /// Overwrite destination file atomically if it already exists
        #[arg(long)]
        overwrite: bool,
    },

    /// Audit live web assets (app.s3nomi.net and s3nomi.link) against 2-of-2 signed release manifest and Autonomi P2P witness
    AuditWeb {
        /// Web origin to audit (when omitted with --surface auto, audits both https://app.s3nomi.net and https://s3nomi.link)
        web_origin: Option<String>,
        /// Signed release-manifest.v1.json URL or local file path (default: https://releases.s3nomi.net/latest.json)
        #[arg(long = "manifest", alias = "manifest-url", value_name = "URL_OR_PATH")]
        manifest: Option<String>,
        /// Origin surface mode (auto: both default origins when omitted, share for s3nomi.link / *.s3nomi.link, vault otherwise)
        #[arg(long, value_enum, default_value_t = AuditSurfaceArg::Auto, value_name = "SURFACE")]
        surface: AuditSurfaceArg,
        /// Fail if the Autonomi P2P ML-DSA-65 Pointer witness cannot be reached over QUIC UDP
        #[arg(long, conflicts_with = "skip_p2p_witness")]
        require_p2p_witness: bool,
        /// Skip the Autonomi P2P Pointer witness check (offline/HTTP-only audit)
        #[arg(long)]
        skip_p2p_witness: bool,
    },

    /// Offline 2-of-2 (Ed25519 + ML-DSA-65) keygen, root verification, and release manifest/witness/lib.sig signing
    SignRelease {
        /// Generate a fresh offline 2-of-2 Ed25519 + ML-DSA-65 keypair JSON (0600) and exit
        #[arg(long, value_name = "OUT_KEY_JSON")]
        keygen: Option<PathBuf>,
        /// Verify signing key pubkey matches compiled s3nomi_loader_verify::RELEASE_ROOT_PUBKEY byte-for-byte
        #[arg(long)]
        verify_embedded_root: bool,
        /// Print Rust RELEASE_ROOT_PUBKEY const literal for the signing key's public key
        #[arg(long)]
        print_rust_pubkey: bool,
        /// Release semantic version string
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Strictly increasing TUF anti-rollback sequence number
        #[arg(long, value_name = "SEQ")]
        monotonic_seq: Option<u64>,
        /// Minimum allowed compiled monotonic_seq (epoch revocation floor)
        #[arg(long, value_name = "SEQ")]
        min_allowed_seq: Option<u64>,
        /// Manifest issuance UNIX timestamp (seconds; defaults to now)
        #[arg(long, value_name = "UNIX_SECS")]
        issued_at: Option<u64>,
        /// Manifest expiry UNIX timestamp (seconds)
        #[arg(long, value_name = "UNIX_SECS")]
        expires_at: Option<u64>,
        /// Manifest validity window in days from issued_at (default: 60)
        #[arg(long, value_name = "DAYS")]
        expires_in_days: Option<u64>,
        /// Directory of release archives to discover and hash
        #[arg(long, value_name = "DIR")]
        artifacts_dir: Option<PathBuf>,
        /// Explicit target archive mapping: <target_key>=<file_path>[@<inner_rel_path>:<inner_bin_path>]
        #[arg(long = "target", value_name = "SPEC")]
        targets: Vec<String>,
        /// Path to web-assets-manifest.json (36.1) to embed into release-manifest.v1.json
        #[arg(long, value_name = "PATH")]
        web_assets_manifest: Option<PathBuf>,
        /// Path to native shared library (e.g. librust_lib_s3nomi_app.so or rust_lib_s3nomi_app.dll) to emit <filename>.sig (repeatable)
        #[arg(long = "shared-lib", value_name = "LIB_PATH")]
        shared_libs: Vec<PathBuf>,
        /// Path to 2-of-2 signing key JSON produced by --keygen (opened with O_NOFOLLOW)
        #[arg(long, value_name = "PATH")]
        signing_key_file: Option<PathBuf>,
        /// Read 2-of-2 signing key JSON from stdin
        #[arg(long)]
        signing_key_stdin: bool,
        /// Output directory for release-manifest.v1.json, latest.json, SHA256SUMS, witness, and .so.sig
        #[arg(long, value_name = "DIR", default_value = ".")]
        out_dir: PathBuf,
        /// Allow overwriting an existing --keygen signing key file
        #[arg(long)]
        overwrite: bool,
    },

    /// Sign one or more bundled native shared libraries in-place emitting only canonical <lib>.sig files
    SignFfiLib {
        /// Path to native shared library (e.g. librust_lib_s3nomi_app.so or rust_lib_s3nomi_app.dll) to sign (repeatable)
        #[arg(long = "shared-lib", value_name = "LIB_PATH", required = true)]
        shared_libs: Vec<PathBuf>,
        /// Path to 2-of-2 signing key JSON produced by sign-release --keygen (opened with O_NOFOLLOW)
        #[arg(long, value_name = "PATH", conflicts_with = "signing_key_stdin")]
        signing_key_file: Option<PathBuf>,
        /// Read 2-of-2 signing key JSON from stdin
        #[arg(long, conflicts_with = "signing_key_file")]
        signing_key_stdin: bool,
        /// Verify signing key pubkey matches compiled s3nomi_loader_verify::RELEASE_ROOT_PUBKEY byte-for-byte
        #[arg(long)]
        verify_embedded_root: bool,
        /// Output directory for <filename>.sig files (defaults to each library's parent directory)
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },

    /// Verify compiled 2-of-2 root fingerprints, local release manifests, archives, and detached .so.sig
    SelfVerify {
        /// Release manifest path or URL (auto-checks ./release-manifest.v1.json or ./latest.json if present)
        #[arg(long, value_name = "PATH_OR_URL")]
        manifest: Option<String>,
        /// Directory containing release archives / SHA256SUMS to verify against manifest
        #[arg(long, value_name = "DIR")]
        artifacts_dir: Option<PathBuf>,
        /// Path to librust_lib_s3nomi_app.so for detached signature verification
        #[arg(long, value_name = "SO_PATH")]
        shared_lib: Option<PathBuf>,
        /// Path to detached librust_lib_s3nomi_app.so.sig JSON
        #[arg(long, value_name = "SIG_PATH")]
        shared_lib_sig: Option<PathBuf>,
        /// Perform offline checks only (skip network P2P witness)
        #[arg(long)]
        offline: bool,
        /// Require live Autonomi P2P Pointer witness verification
        #[arg(long)]
        require_p2p_witness: bool,
    },

    /// Check for, verify (2-of-2 + P2P witness), and stage/extract verified release updates
    Update {
        /// Release manifest URL or local path (defaults to https://releases.s3nomi.net/latest.json)
        #[arg(long, value_name = "URL_OR_PATH")]
        manifest: Option<String>,
        /// Private staging directory (0700; defaults to OS app-private local data directory)
        #[arg(long, value_name = "DIR")]
        staging_dir: Option<PathBuf>,
        /// Override target key in manifest (defaults to s3nomi-cli-<platform> or platform target)
        #[arg(long, value_name = "TARGET_KEY")]
        target: Option<String>,
        /// Override archive download URL (defaults to <manifest_base>/<target.filename>)
        #[arg(long, value_name = "URL")]
        archive_url: Option<String>,
        /// Require live Autonomi P2P Pointer witness verification
        #[arg(long)]
        require_p2p_witness: bool,
        /// Check manifest + witness only without staging or extracting archive
        #[arg(long)]
        check_only: bool,
        /// Atomically replace the installed CLI binary in-place via same-directory `<name>.s3nomi-old.<pid>` rename-aside swap
        #[arg(long)]
        apply: bool,
        /// Optional target binary path for `--apply` (defaults to the running `s3nomi-cli` executable)
        #[arg(long, value_name = "BIN_PATH")]
        install_target: Option<PathBuf>,
        /// Confirm staging & extraction non-interactively
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Mint, combine, and rescue zero-custody S3G\x01 Family Guardian recovery capsules
    Guardian {
        #[command(subcommand)]
        action: GuardianCommands,
    },

    /// Claim and unlock a vault from .s3nomi-kit, s3nomi-kit-v1: token, claim QR URI/SVG, or 24-word BIP-39 phrase
    Claim {
        /// Path to kit/token/QR/SVG file, inline setup token/URI, or '-' to read from stdin
        #[arg(long, value_name = "PATH_OR_STDIN")]
        input: Option<String>,
        /// Read 24-word English BIP-39 recovery phrase from stdin (requires --endpoint, --tenant, --bucket, --access-key, --secret-key-*)
        #[arg(long)]
        bip39_stdin: bool,
        /// Atomically seal the unlocked vault into a .s3nomi-profile.v3 file (0600)
        #[arg(long, value_name = "OUT_PATH")]
        seal_profile: Option<PathBuf>,
        /// Export Complete Recovery Kit (.s3nomi-kit, 0600) — required to unlock uploads on "m":"conn" kits
        #[arg(long, value_name = "OUT_PATH")]
        export_complete_kit: Option<PathBuf>,
        /// Validate and install key material offline without contacting gateway / verifying canary
        #[arg(long)]
        offline: bool,
        /// Allow lower-entropy tablet PIN (>= 6 chars) when sealing --seal-profile
        #[arg(long)]
        allow_low_entropy_pin: bool,
        /// Overwrite existing --seal-profile or --export-complete-kit files
        #[arg(long)]
        overwrite: bool,
    },

    /// Receive or send kits/shares over SLOT4-SAS4-PIN4 hybrid X-Wing pairing relay
    Pair {
        /// Pairing relay origin URL (default: https://s3nomi.net)
        #[arg(long, value_name = "URL")]
        site_origin: Option<String>,
        /// Poll timeout in seconds in receiver mode (default: 120)
        #[arg(long, default_value_t = 120, value_name = "SECS")]
        timeout_secs: u64,
        /// Poll interval in milliseconds in receiver mode (default: 1500)
        #[arg(long, default_value_t = 1500, value_name = "MS")]
        poll_interval_ms: u64,
        /// Atomically seal received kit into a .s3nomi-profile.v3 file (0600) in receiver mode
        #[arg(long, value_name = "OUT_PATH")]
        seal_profile: Option<PathBuf>,
        /// Export Complete Recovery Kit (.s3nomi-kit, 0600) when receiver receives a "m":"conn" setup kit
        #[arg(long, value_name = "OUT_PATH")]
        export_complete_kit: Option<PathBuf>,
        /// Skip live gateway / canary check in receiver mode
        #[arg(long)]
        offline: bool,
        /// Allow lower-entropy tablet PIN (>= 6 chars) when sealing --seal-profile
        #[arg(long)]
        allow_low_entropy_pin: bool,
        /// Overwrite existing --seal-profile or --export-complete-kit files
        #[arg(long)]
        overwrite: bool,
        /// Sender mode: 12-char SLOT4-SAS4-PIN4 pairing code (e.g. K7M4-9R2W-T8X3)
        #[arg(long, value_name = "CODE", requires = "send_kit")]
        send_code: Option<String>,
        /// Sender mode: path to kit/token/QR or guardian_share envelope file to seal to --send-code
        #[arg(long, value_name = "PATH", requires = "send_code")]
        send_kit: Option<PathBuf>,
    },

    /// Rotate S3 access/secret keys offline (--kit) or live via /account/rotate-key while preserving vault key
    Rotate {
        /// Site origin URL for live POST <origin>/account/rotate-key (default: https://s3nomi.net)
        #[arg(long, value_name = "URL")]
        site_origin: Option<String>,
        /// Language code sent to POST /account/rotate-key (default: en)
        #[arg(long, default_value = "en", value_name = "LANG")]
        lang: String,
        /// Save rotated Complete Recovery Kit (if keyless) to path (0600)
        #[arg(long, value_name = "OUT_PATH")]
        save_kit: Option<PathBuf>,
        /// Skip live S3 gateway canary verification after applying offline rotation kit
        #[arg(long)]
        offline: bool,
        /// Allow lower-entropy tablet PIN when atomically re-sealing --profile
        #[arg(long)]
        allow_low_entropy_pin: bool,
        /// Overwrite --save-kit if present
        #[arg(long)]
        overwrite: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum VersioningCommands {
    /// Get bucket versioning policy
    Get { target: Option<String> },
    /// Set bucket versioning policy
    Set {
        mode: VersioningArg,
        target: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DatamapEncryptionCommands {
    /// Query bucket DataMap encryption policy and verify local key fingerprint when available
    Status {
        /// Target bucket name (defaults to --bucket / S3NOMI_BUCKET)
        #[arg(long, value_name = "BUCKET")]
        bucket: Option<String>,
    },
    /// Enable hybrid-PQ client-sealed DataMaps (s3dm1:) using the active vault keypair
    Enable {
        /// Target bucket name (defaults to --bucket / S3NOMI_BUCKET)
        #[arg(long, value_name = "BUCKET")]
        bucket: Option<String>,
    },
    /// Opt a bucket into unsealed gateway-interop mode for external S3 clients (rclone/restic/kopia)
    GatewayInterop {
        /// Target bucket name (defaults to --bucket / S3NOMI_BUCKET)
        #[arg(long, value_name = "BUCKET")]
        bucket: Option<String>,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersioningArg {
    Unversioned,
    #[value(alias = "economic", alias = "economic_coalesced")]
    EconomicCoalesced,
    #[value(alias = "strict", alias = "strict_s3")]
    StrictS3,
}

#[derive(Subcommand, Debug)]
pub enum ManifestCommands {
    /// Export committed coordinate manifest via GET /_s3nomi/manifest/{bucket} (works under 64 MiB rescue)
    Export {
        target: Option<String>,
        #[arg(short = 'o', long = "output", value_name = "DEST_PATH")]
        output: PathBuf,
        /// Export unsealed UTF-8 NDJSON instead of sealed S3N\x03 .s3nomi-manifest.v3
        #[arg(long)]
        plain_ndjson: bool,
        /// Overwrite destination file atomically if it already exists
        #[arg(long)]
        overwrite: bool,
    },
    /// Mount an offline .s3nomi-manifest.v3 / .ndjson archive and recover objects directly via Autonomi P2P
    Recover {
        #[arg(long, value_name = "PATH")]
        manifest: PathBuf,
        /// Bucket label for the recovered session
        #[arg(long, value_name = "BUCKET")]
        bucket: Option<String>,
        /// Tenant ID required for Argon2id decryption of S3N\x03 manifests/objects
        #[arg(long, value_name = "TENANT")]
        tenant: Option<String>,
        /// Recover raw ciphertext from plain NDJSON without passphrase
        #[arg(long)]
        raw_ciphertext: bool,
        /// List recovered objects (default when --key is omitted)
        #[arg(long)]
        list: bool,
        /// Object key to download directly via Autonomi P2P
        #[arg(short = 'k', long = "key", value_name = "KEY")]
        key: Option<String>,
        /// Destination path for --key recovery download
        #[arg(short = 'o', long = "output", value_name = "DEST_PATH")]
        output: Option<PathBuf>,
        /// Overwrite destination file atomically if it already exists
        #[arg(long)]
        overwrite: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ShareCommands {
    /// Mint a zero-knowledge S3S\x01 share capsule URL (never mints S3 presigned URLs)
    Create {
        target: String,
        /// Link TTL duration (e.g. 24h, 7d, 3600s, 3600)
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// Maximum number of opens before expiry
        #[arg(long, value_name = "COUNT")]
        max_opens: Option<u64>,
        /// Embed sanitized display filename inside the sealed S3S\x01 capsule
        #[arg(long)]
        include_filename: bool,
        /// Allow sharing raw ciphertext instead of decryptable S3N\x03 v3 payload key
        #[arg(long)]
        raw_ciphertext: bool,
        /// Re-upload an existing batched object as standalone (< 18 MiB) before minting share
        #[arg(long)]
        reupload_standalone: bool,
        /// Share-drop origin for the output share link (default: https://s3nomi.link)
        #[arg(long, value_name = "URL")]
        web_origin: Option<String>,
    },
    /// List active share links (and surface AdminDisabled DMCA takedowns)
    Ls { target: Option<String> },
    /// Revoke a share link by share_id using X-S3nomi-Share-Revoke-Token or deterministic slot derivation
    Revoke {
        share_id: String,
        /// Explicit 43-char base64url_nopad 32-byte revoke token
        #[arg(long, value_name = "TOKEN")]
        revoke_token: Option<String>,
        /// Target object URI (s3://bucket/key) to derive deterministic capability slots 0..16
        #[arg(long, value_name = "S3_URI")]
        target: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum GuardianCommands {
    /// Mint a T-of-N S3G\x01 Guardian share set, printable 21:1 SVG fridge sheet, and optional K_rec-sealed manifest kits
    Mint {
        /// Post-KDF 256-bit master_key (64-char hex or 43-char base64url_nopad; prefer --master-key-file or passphrase)
        #[arg(long, value_name = "HEX_OR_B64", conflicts_with_all = ["master_key_file", "keyless_vault_key_hex", "keyless_vault_key_file"])]
        master_key_hex: Option<String>,
        /// Path to file containing post-KDF 256-bit master_key (opened with O_NOFOLLOW; 64 hex or 43 base64url chars)
        #[arg(long, value_name = "PATH", conflicts_with_all = ["keyless_vault_key_hex", "keyless_vault_key_file"])]
        master_key_file: Option<PathBuf>,
        /// Pre-KDF 256-bit keyless vault key (vk) from a Complete Recovery Kit (derived with tenant before sealing; prefer --keyless-vault-key-file)
        #[arg(
            long,
            value_name = "HEX_OR_B64",
            conflicts_with = "keyless_vault_key_file"
        )]
        keyless_vault_key_hex: Option<String>,
        /// Path to file containing pre-KDF 256-bit keyless vault key (vk) (opened with O_NOFOLLOW; 64 hex or 43 base64url chars)
        #[arg(long, value_name = "PATH")]
        keyless_vault_key_file: Option<PathBuf>,
        /// Removed ambiguous flag (use --master-key-hex or --keyless-vault-key-hex)
        #[arg(long, hide = true, value_name = "HEX_OR_B64")]
        vault_key_hex: Option<String>,
        /// Removed ambiguous flag (use --master-key-file or --keyless-vault-key-file)
        #[arg(long, hide = true, value_name = "PATH")]
        vault_key_file: Option<PathBuf>,
        /// Minimum distinct shares required to reconstruct K_rec (2 <= threshold <= total <= 5)
        #[arg(long, default_value_t = 2)]
        threshold: u8,
        /// Total Guardian shares minted in the set (2 <= threshold <= total <= 5)
        #[arg(long, default_value_t = 3)]
        total: u8,
        /// Optional .s3nomi-manifest.v3 or .ndjson archive to seal under K_rec into helper .s3nomi-guardian-kit files
        #[arg(long, value_name = "PATH")]
        manifest: Option<PathBuf>,
        /// Output directory for share-*.s3nomi-guardian, share-1-fridge-sheet.svg (or share-1-plain-matrix.svg with --plain-matrix), and .s3nomi-guardian-kit files (0600)
        #[arg(long, value_name = "DIR", default_value = ".")]
        out_dir: PathBuf,
        /// Export a brand-free plain QR matrix SVG (Wall Art / Plain Matrix) instead of the labeled fridge sheet
        #[arg(long)]
        plain_matrix: bool,
        /// Overwrite existing share/kit/SVG files in --out-dir
        #[arg(long)]
        overwrite: bool,
    },

    /// Verify share_macs, interpolate K_rec, and unseal T+ S3G\x01 Guardian share inputs
    Combine {
        /// Guardian share file (.s3nomi-guardian / .s3nomi-guardian-kit / URI file) or inline S3NOMI://GUARDIAN/V1/... URI (repeatable)
        #[arg(long = "share", value_name = "PATH_OR_QR_URI", required = true)]
        shares: Vec<String>,
        /// Optional output path to write canonical recovered claim JSON atomically with 0600 permissions
        #[arg(short = 'o', long = "output", value_name = "OUT_PATH")]
        output: Option<PathBuf>,
        /// Overwrite existing -o claim output file
        #[arg(long)]
        overwrite: bool,
        /// Print raw secret credentials (access_key, secret_key, vault_key) to stdout
        #[arg(long)]
        reveal_secrets: bool,
    },

    /// Combine T+ shares and mount offline K_rec-sealed manifest P2P recovery or verify live gateway vault access
    Rescue {
        /// Guardian share file (.s3nomi-guardian / .s3nomi-guardian-kit / URI file) or inline S3NOMI://GUARDIAN/V1/... URI (repeatable)
        #[arg(long = "share", value_name = "PATH_OR_QR_URI", required = true)]
        shares: Vec<String>,
        /// Optional K_rec-sealed .s3nomi-manifest.v3 bundle path (overrides any kit-embedded manifest)
        #[arg(long, value_name = "PATH")]
        sealed_manifest: Option<PathBuf>,
        /// List recovered objects from offline manifest or live gateway
        #[arg(long)]
        list: bool,
        /// Object key to download and decrypt using recovered credentials/vault_key
        #[arg(short = 'k', long = "key", value_name = "KEY")]
        key: Option<String>,
        /// Destination path for --key download
        #[arg(short = 'o', long = "output", value_name = "DEST_PATH")]
        output: Option<PathBuf>,
        /// Overwrite existing destination file atomically
        #[arg(long)]
        overwrite: bool,
        /// Verify live gateway vault connectivity and canary even when listing/recovering
        #[arg(long)]
        verify_gateway: bool,
    },
}
