use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_HEALTH_RETRIES: usize = 120;

/// Explicit environment and filesystem configuration for local `s3nomi` daemon discovery,
/// health probing, sandbox directories, and shutdown (`30.12`).
///
/// Populated from `std::env` exclusively at the public FFI boundary (`from_process_env*`),
/// enabling multi-threaded unit tests to run against isolated sandboxes without mutating
/// process-global environment variables.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DaemonEnvConfig {
    #[zeroize(skip)]
    pub disabled_bins: HashSet<String>,
    #[zeroize(skip)]
    pub bin_overrides: HashMap<String, PathBuf>,
    #[zeroize(skip)]
    pub s3nomi_dir: Option<PathBuf>,
    #[zeroize(skip)]
    pub exe_extension: String,
    #[zeroize(skip)]
    pub sibling_roots: Vec<PathBuf>,
    #[zeroize(skip)]
    pub temp_dir: PathBuf,
    pub metrics_token: Option<Zeroizing<String>>,
    #[zeroize(skip)]
    pub health_retries: usize,
}

impl std::fmt::Debug for DaemonEnvConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonEnvConfig")
            .field("disabled_bins", &self.disabled_bins)
            .field("bin_overrides", &self.bin_overrides)
            .field("s3nomi_dir", &self.s3nomi_dir)
            .field("exe_extension", &self.exe_extension)
            .field("sibling_roots", &self.sibling_roots)
            .field("temp_dir", &self.temp_dir)
            .field(
                "metrics_token",
                &self.metrics_token.as_ref().map(|_| "***REDACTED***"),
            )
            .field("health_retries", &self.health_retries)
            .finish()
    }
}

impl DaemonEnvConfig {
    /// Creates a clean, hermetic configuration rooted at `temp_dir` with no sibling binary
    /// search roots and default health-check retries.
    pub fn hermetic(temp_dir: PathBuf) -> Self {
        Self {
            disabled_bins: HashSet::new(),
            bin_overrides: HashMap::new(),
            s3nomi_dir: None,
            exe_extension: std::env::consts::EXE_EXTENSION.to_string(),
            sibling_roots: Vec::new(),
            temp_dir,
            metrics_token: None,
            health_retries: DEFAULT_HEALTH_RETRIES,
        }
    }

    /// Reads the host process environment once at the public FFI boundary.
    pub fn from_process_env() -> Self {
        Self::from_process_env_for_names(&["onboard", "s3nomi"])
    }

    /// Reads the host process environment including `<NAME>_BIN` / `DISABLE_<NAME>_BIN`
    /// for an arbitrary binary `name` at the FFI boundary.
    pub fn from_process_env_for_binary(name: &str) -> Self {
        Self::from_process_env_for_names(&[name, "onboard", "s3nomi"])
    }

    fn from_process_env_for_names(names: &[&str]) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = names;
            return Self::hermetic(PathBuf::new());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut disabled_bins = HashSet::new();
            let mut bin_overrides = HashMap::new();
            for raw_name in names {
                let upper = raw_name.to_ascii_uppercase();
                if std::env::var(format!("DISABLE_{upper}_BIN"))
                    .ok()
                    .is_some_and(|v| v == "1")
                {
                    disabled_bins.insert(upper.clone());
                }
                if let Ok(override_val) = std::env::var(format!("{upper}_BIN")) {
                    bin_overrides.insert(upper, PathBuf::from(override_val));
                }
            }

            let s3nomi_dir = std::env::var("S3NOMI_DIR").ok().map(PathBuf::from);
            let metrics_token = std::env::var("S3NOMI_METRICS_TOKEN")
                .ok()
                .map(|mut s| {
                    let trimmed = s.trim().to_string();
                    s.zeroize();
                    trimmed
                })
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new);
            let health_retries = std::env::var("S3NOMI_HEALTH_RETRIES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(DEFAULT_HEALTH_RETRIES);

            #[cfg(windows)]
            let sibling_roots = Vec::new();
            #[cfg(not(windows))]
            let sibling_roots = vec![PathBuf::from("../s3nomi"), PathBuf::from("../../s3nomi")];

            Self {
                disabled_bins,
                bin_overrides,
                s3nomi_dir,
                exe_extension: std::env::consts::EXE_EXTENSION.to_string(),
                sibling_roots,
                temp_dir: std::env::temp_dir(),
                metrics_token,
                health_retries,
            }
        }
    }

    pub fn with_bin_override(mut self, name: &str, path: impl Into<PathBuf>) -> Self {
        self.bin_overrides
            .insert(name.to_ascii_uppercase(), path.into());
        self
    }

    pub fn with_bin_disabled(mut self, name: &str, disabled: bool) -> Self {
        let upper = name.to_ascii_uppercase();
        if disabled {
            self.disabled_bins.insert(upper);
        } else {
            self.disabled_bins.remove(&upper);
        }
        self
    }

    pub fn with_s3nomi_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.s3nomi_dir = dir;
        self
    }

    pub fn with_exe_extension(mut self, ext: impl Into<String>) -> Self {
        self.exe_extension = ext.into();
        self
    }

    pub fn with_sibling_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.sibling_roots = roots;
        self
    }

    pub fn with_metrics_token(mut self, token: Option<String>) -> Self {
        self.metrics_token = token
            .map(|mut s| {
                let trimmed = s.trim().to_string();
                s.zeroize();
                trimmed
            })
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        self
    }

    pub fn with_health_retries(mut self, retries: usize) -> Self {
        self.health_retries = retries;
        self
    }
}

pub fn is_regular_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn executable_name_candidates_for_ext(name: &str, exe_ext: &str) -> Vec<String> {
    let trimmed_ext = exe_ext.trim().trim_start_matches('.');
    if trimmed_ext.is_empty() {
        return vec![name.to_string()];
    }
    let suffix = format!(".{trimmed_ext}");
    if name
        .get(name.len().saturating_sub(suffix.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(&suffix))
    {
        return vec![name.to_string()];
    }
    vec![format!("{name}{suffix}"), name.to_string()]
}

pub fn find_s3nomi_binary_in_roots(
    name: &str,
    exe_ext: &str,
    roots: &[&Path],
    require_exec_bit: bool,
) -> Option<PathBuf> {
    let candidate_names = executable_name_candidates_for_ext(name, exe_ext);
    for root in roots {
        for profile in ["release", "debug"] {
            for cand_name in &candidate_names {
                let p = root.join("target").join(profile).join(cand_name);
                let ok = if require_exec_bit {
                    is_regular_executable_file(&p)
                } else {
                    std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false)
                };
                if ok {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub fn find_s3nomi_binary_with_env(name: &str, env: &DaemonEnvConfig) -> Option<PathBuf> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (name, env);
        return None;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let upper = name.to_ascii_uppercase();
        if env.disabled_bins.contains(&upper) {
            return None;
        }

        let exe_ext = env.exe_extension.trim().trim_start_matches('.');
        if let Some(override_path) = env.bin_overrides.get(&upper) {
            if override_path.exists() {
                return Some(override_path.clone());
            }
            if !exe_ext.is_empty() {
                let p_exe = PathBuf::from(format!("{}.{exe_ext}", override_path.to_string_lossy()));
                if p_exe.exists() {
                    return Some(p_exe);
                }
            }
        }

        if let Some(ref base) = env.s3nomi_dir {
            if let Some(found) = find_s3nomi_binary_in_roots(name, exe_ext, &[base.as_path()], true)
            {
                return Some(found);
            }
        }

        let root_refs: Vec<&Path> = env.sibling_roots.iter().map(PathBuf::as_path).collect();
        find_s3nomi_binary_in_roots(name, exe_ext, &root_refs, true)
    }
}

pub fn are_local_s3nomi_dev_binaries_available_with_env(env: &DaemonEnvConfig) -> bool {
    #[cfg(any(target_arch = "wasm32", target_os = "android", target_os = "ios"))]
    {
        let _ = env;
        return false;
    }
    #[cfg(not(any(target_arch = "wasm32", target_os = "android", target_os = "ios")))]
    {
        find_s3nomi_binary_with_env("onboard", env).is_some_and(|p| is_regular_executable_file(&p))
            && find_s3nomi_binary_with_env("s3nomi", env)
                .is_some_and(|p| is_regular_executable_file(&p))
    }
}

/// Actionable Windows operator guidance when native Win32 local daemon binaries are absent
/// (`s3nomi` server is Linux/Unix-only; WSL2, Docker, or remote `https://s3.s3nomi.net` supported) (`42.1.4`).
pub fn windows_local_daemon_guidance_message(missing_bin: &str) -> String {
    format!(
        "Cannot find '{missing_bin}' binary. The s3nomi server daemon runs on Linux/Unix (not native Win32). On Windows, run `s3nomi` inside WSL2 or Docker (e.g. https://127.0.0.1:9000 or http://127.0.0.1:9000), or connect directly to a remote gateway such as https://s3.s3nomi.net."
    )
}

pub fn is_local_s3nomi_running_with_env(port: u16, env: &DaemonEnvConfig) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (port, env);
        return false;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if port == 0 {
            return false;
        }
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpStream};
        use std::time::Duration;

        let addr: SocketAddr = match format!("127.0.0.1:{port}").parse() {
            Ok(a) => a,
            Err(_) => return false,
        };

        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            let auth_header = env
                .metrics_token
                .as_ref()
                .filter(|tok| !tok.is_empty())
                .map(|tok| Zeroizing::new(format!("Authorization: Bearer {}\r\n", tok.as_str())))
                .unwrap_or_default();
            let req = Zeroizing::new(format!(
                "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n{}Connection: close\r\n\r\n",
                auth_header.as_str()
            ));
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut buf = [0u8; 1024];
                let mut total = 0usize;
                while total < buf.len() {
                    match stream.read(&mut buf[total..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            total += n;
                            let partial = String::from_utf8_lossy(&buf[..total]);
                            if partial.contains("s3nomi_spool_")
                                || partial.contains("s3nomi_tenant_")
                                || partial.contains("s3nomi_pending_uploads")
                                || partial
                                    .contains("# Unauthorized: Invalid or missing metrics token")
                                || partial
                                    .contains("# Access Denied: /metrics endpoint is restricted")
                            {
                                return true;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
        }
        false
    }
}
