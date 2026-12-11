//! Local configuration and origin policy.
//!
//! The configuration is intentionally constructible without touching global
//! process state so tests can exercise every precedence rule in parallel.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use url::{Host, Url};

use crate::error::Error;
use tracing::warn;

/// Default daemon socket verified against `immurok/app-linux-rs`.
pub const DEFAULT_SOCKET: &str = "/run/immurok/pam.sock";
/// Default verification timeout, matching the official client gate.
pub const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 40;
/// Lowest timeout accepted: the daemon BLE gate alone runs for 30 seconds.
pub const MIN_VERIFY_TIMEOUT_SECS: u64 = 35;

const CONFIG_DIR: &str = "immurok-passkey";
const CONFIG_FILE: &str = "config.toml";

/// Runtime configuration for the native host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    socket_path: PathBuf,
    verify_timeout_secs: u64,
    allowed_rp_ids: Vec<String>,
    require_uv_on_register: bool,
    allowed_extension_origins: Vec<String>,
}

/// On-disk `config.toml` representation. Every field is optional so defaults
/// and partial files are supported.
#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    socket_path: Option<PathBuf>,
    verify_timeout_secs: Option<u64>,
    allowed_rp_ids: Option<Vec<String>>,
    require_uv_on_register: Option<bool>,
    allowed_extension_origins: Option<Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET),
            verify_timeout_secs: DEFAULT_VERIFY_TIMEOUT_SECS,
            allowed_rp_ids: Vec::new(),
            require_uv_on_register: true,
            allowed_extension_origins: Vec::new(),
        }
    }
}

impl Config {
    /// Builds a configuration from explicit values, validating the timeout.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when `verify_timeout_secs` is below
    /// [`MIN_VERIFY_TIMEOUT_SECS`].
    pub fn from_parts(
        socket_path: impl Into<PathBuf>,
        verify_timeout_secs: u64,
        allowed_rp_ids: Vec<String>,
        require_uv_on_register: bool,
        allowed_extension_origins: Vec<String>,
    ) -> Result<Self, Error> {
        let config = Self {
            socket_path: socket_path.into(),
            verify_timeout_secs,
            allowed_rp_ids,
            require_uv_on_register,
            allowed_extension_origins,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.verify_timeout_secs < MIN_VERIFY_TIMEOUT_SECS {
            return Err(Error::Config(format!(
                "verify_timeout_secs must be >= {MIN_VERIFY_TIMEOUT_SECS}, got {}",
                self.verify_timeout_secs
            )));
        }
        Ok(())
    }

    /// Path of the immurok daemon socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Verification timeout in seconds.
    #[must_use]
    pub fn verify_timeout_secs(&self) -> u64 {
        self.verify_timeout_secs
    }

    /// Verification timeout as a [`Duration`].
    #[must_use]
    pub fn verify_timeout(&self) -> Duration {
        Duration::from_secs(self.verify_timeout_secs)
    }

    /// Relying party allowlist.
    #[must_use]
    pub fn allowed_rp_ids(&self) -> &[String] {
        &self.allowed_rp_ids
    }

    /// Whether registration requires a fresh biometric verification.
    #[must_use]
    pub fn require_uv_on_register(&self) -> bool {
        self.require_uv_on_register
    }

    /// Optional allowlist for the browser extension caller argument.
    #[must_use]
    pub fn allowed_extension_origins(&self) -> &[String] {
        &self.allowed_extension_origins
    }

    /// Loads the configuration using the process environment.
    ///
    /// Precedence for the file: `IMMUROK_PASSKEY_CONFIG` >
    /// `$XDG_CONFIG_HOME/immurok-passkey/config.toml` >
    /// `~/.config/immurok-passkey/config.toml`. The socket is overridden by
    /// `IMMUROK_SOCKET` after the file is parsed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for unreadable or invalid files, or when an
    /// explicit `IMMUROK_PASSKEY_CONFIG` path does not exist.
    pub fn load() -> Result<Self, Error> {
        let explicit = std::env::var_os("IMMUROK_PASSKEY_CONFIG")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        let xdg_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        let home = dirs::home_dir();
        let socket_override = std::env::var("IMMUROK_SOCKET")
            .ok()
            .filter(|value| !value.is_empty());
        Self::load_from(
            explicit.as_deref(),
            xdg_home.as_deref(),
            home.as_deref(),
            socket_override.as_deref(),
        )
    }

    /// Environment-free loader used by tests and embedders.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the explicit path is missing, the file
    /// cannot be read, the TOML is invalid or the timeout is too small.
    pub fn load_from(
        explicit: Option<&Path>,
        xdg_config_home: Option<&Path>,
        home: Option<&Path>,
        socket_override: Option<&str>,
    ) -> Result<Self, Error> {
        let resolved = resolve_config_path(explicit, xdg_config_home, home);
        let mut config = match resolved {
            Some(path) if path.exists() => {
                let text = std::fs::read_to_string(&path).map_err(|err| {
                    Error::Config(format!("read config `{}`: {err}", path.display()))
                })?;
                Self::from_toml_str(&text)?
            }
            Some(path) if explicit.is_some() => {
                return Err(Error::Config(format!(
                    "config file `{}` does not exist",
                    path.display()
                )));
            }
            _ => Self::default(),
        };

        if let Some(socket) = socket_override.filter(|value| !value.is_empty()) {
            config.socket_path = PathBuf::from(socket);
        }

        Ok(config)
    }

    /// Parses a TOML document on top of the defaults.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the TOML is malformed or the timeout is
    /// below the minimum.
    pub fn from_toml_str(text: &str) -> Result<Self, Error> {
        let file: FileConfig =
            toml::from_str(text).map_err(|err| Error::Config(format!("parse config: {err}")))?;

        let config = Self {
            socket_path: file
                .socket_path
                .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)),
            verify_timeout_secs: file
                .verify_timeout_secs
                .unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS),
            allowed_rp_ids: file.allowed_rp_ids.unwrap_or_default(),
            require_uv_on_register: file.require_uv_on_register.unwrap_or(true),
            allowed_extension_origins: file.allowed_extension_origins.unwrap_or_default(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Exact (`case-sensitive`) membership test for the relying party allowlist.
    /// An empty allowlist rejects everything.
    #[must_use]
    pub fn rp_allowed(&self, rp_id: &str) -> bool {
        !rp_id.is_empty() && self.allowed_rp_ids.iter().any(|entry| entry == rp_id)
    }

    /// Validates that `rp_id` is allowlisted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OriginNotAllowed`] when the RP is not allowlisted.
    pub fn validate_rp(&self, rp_id: &str) -> Result<(), Error> {
        if self.rp_allowed(rp_id) {
            Ok(())
        } else {
            Err(Error::OriginNotAllowed(format!(
                "rpId `{rp_id}` is not in allowed_rp_ids"
            )))
        }
    }

    /// Validates the strict binding between `origin` and `rp_id`.
    ///
    /// Accepted: `https://<rpId>` (default port, no userinfo, root path) and,
    /// for development, `http://localhost:<any>`, `http://127.0.0.1:<any>` and
    /// `http://[::1]:<any>` when `rp_id` is the same local host.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OriginNotAllowed`] on any mismatch.
    pub fn validate_origin(&self, origin: &str, rp_id: &str) -> Result<(), Error> {
        self.validate_rp(rp_id)?;

        let url = Url::parse(origin)
            .map_err(|err| Error::OriginNotAllowed(format!("invalid origin `{origin}`: {err}")))?;

        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::OriginNotAllowed(
                "origin must not contain userinfo".to_owned(),
            ));
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(Error::OriginNotAllowed(format!(
                "origin `{origin}` must not contain path, query or fragment"
            )));
        }

        match url.scheme() {
            "https" => {
                if let Some(port) = url.port()
                    && port != 443
                {
                    return Err(Error::OriginNotAllowed(format!(
                        "origin `{origin}` uses a non-default HTTPS port"
                    )));
                }
                if url.host_str() != Some(rp_id) {
                    return Err(Error::OriginNotAllowed(format!(
                        "origin host does not match rpId `{rp_id}`"
                    )));
                }
                Ok(())
            }
            "http" => {
                let host = url
                    .host()
                    .ok_or_else(|| Error::OriginNotAllowed("origin has no host".to_owned()))?;
                if !is_local_host(&host) || !local_host_matches(&host, rp_id) {
                    return Err(Error::OriginNotAllowed(format!(
                        "origin `{origin}` is not an allowed local development origin"
                    )));
                }
                Ok(())
            }
            scheme => Err(Error::OriginNotAllowed(format!(
                "scheme `{scheme}` is not allowed"
            ))),
        }
    }

    /// Whether the caller argument passed by the browser is allowed.
    ///
    /// An empty allowlist disables this check (the native manifest is the only
    /// restriction). Chrome's origin is accepted with or without a trailing
    /// slash; Firefox passes a bare extension ID.
    #[must_use]
    pub fn extension_origin_allowed(&self, caller: &str) -> bool {
        if self.allowed_extension_origins.is_empty() {
            return true;
        }
        let normalized = caller.trim_end_matches('/');
        self.allowed_extension_origins
            .iter()
            .any(|entry| entry.trim_end_matches('/') == normalized)
    }

    /// Validates the browser extension caller argument.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OriginNotAllowed`] when an allowlist is configured and
    /// the argument is missing or does not match.
    pub fn validate_extension_origin(&self, caller: Option<&str>) -> Result<(), Error> {
        if self.allowed_extension_origins.is_empty() {
            return Ok(());
        }
        match caller {
            Some(value) if self.extension_origin_allowed(value) => Ok(()),
            Some(value) => {
                warn!(
                    received = %value,
                    allowed = ?self.allowed_extension_origins,
                    "extension origin rejected: not in allowlist"
                );
                Err(Error::OriginNotAllowed(format!(
                    "extension origin `{value}` is not allowed"
                )))
            }
            None => {
                warn!(
                    allowed = ?self.allowed_extension_origins,
                    "extension origin rejected: missing caller argument"
                );
                Err(Error::OriginNotAllowed(
                    "missing browser extension origin argument".to_owned(),
                ))
            }
        }
    }
}

fn is_local_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => *domain == "localhost",
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

fn local_host_matches(host: &Host<&str>, rp_id: &str) -> bool {
    match host {
        Host::Domain(domain) => *domain == rp_id,
        Host::Ipv4(ip) => ip.to_string() == rp_id,
        Host::Ipv6(ip) => {
            let bare = ip.to_string();
            let bracketed = format!("[{bare}]");
            rp_id == bare || rp_id == bracketed
        }
    }
}

/// Resolves the configuration file path using explicit inputs.
#[must_use]
pub fn resolve_config_path(
    explicit: Option<&Path>,
    xdg_config_home: Option<&Path>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    let base = xdg_config_home
        .map(Path::to_path_buf)
        .or_else(|| home.map(|dir| dir.join(".config")))?;
    Some(base.join(CONFIG_DIR).join(CONFIG_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn config_with_rps(rps: &[&str]) -> Config {
        Config::from_parts(
            DEFAULT_SOCKET,
            DEFAULT_VERIFY_TIMEOUT_SECS,
            rps.iter().map(|s| (*s).to_owned()).collect(),
            true,
            Vec::new(),
        )
        .expect("valid config")
    }

    #[test]
    fn defaults_match_the_plan() {
        let config = Config::default();
        assert_eq!(config.socket_path(), Path::new("/run/immurok/pam.sock"));
        assert_eq!(config.verify_timeout_secs(), 40);
        assert_eq!(config.verify_timeout(), Duration::from_secs(40));
        assert!(config.require_uv_on_register());
        assert!(config.allowed_rp_ids().is_empty());
        assert!(config.allowed_extension_origins().is_empty());
    }

    #[test]
    fn timeout_below_minimum_is_rejected() {
        let err = Config::from_parts(DEFAULT_SOCKET, 34, Vec::new(), true, Vec::new())
            .expect_err("timeout must be rejected");
        assert!(matches!(err, Error::Config(_)));
        assert_eq!(err.code(), "HOST_INTERNAL");
    }

    #[test]
    fn timeout_at_minimum_is_accepted() {
        let config = Config::from_parts(DEFAULT_SOCKET, 35, Vec::new(), true, Vec::new())
            .expect("35 s is accepted");
        assert_eq!(config.verify_timeout_secs(), 35);
    }

    #[test]
    fn toml_overrides_and_keeps_defaults() {
        let toml = r#"
            socket_path = "/tmp/immurok.sock"
            verify_timeout_secs = 50
            allowed_rp_ids = ["auth.example"]
            require_uv_on_register = false
        "#;
        let config = Config::from_toml_str(toml).expect("parse config");
        assert_eq!(config.socket_path(), Path::new("/tmp/immurok.sock"));
        assert_eq!(config.verify_timeout_secs(), 50);
        assert_eq!(config.allowed_rp_ids(), ["auth.example"]);
        assert!(!config.require_uv_on_register());
        assert!(config.allowed_extension_origins().is_empty());
    }

    #[test]
    fn toml_with_small_timeout_is_rejected() {
        let err = Config::from_toml_str("verify_timeout_secs = 20")
            .expect_err("timeout must be rejected");
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn malformed_toml_is_a_config_error() {
        let err =
            Config::from_toml_str("this is = = not toml").expect_err("must reject malformed toml");
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn explicit_path_wins_over_xdg_and_home() {
        let explicit = Path::new("/etc/immurok/explicit.toml");
        let resolved = resolve_config_path(
            Some(explicit),
            Some(Path::new("/xdg")),
            Some(Path::new("/home/user")),
        );
        assert_eq!(resolved.as_deref(), Some(explicit));
    }

    #[test]
    fn xdg_wins_over_home() {
        let resolved =
            resolve_config_path(None, Some(Path::new("/xdg")), Some(Path::new("/home/user")));
        assert_eq!(
            resolved.as_deref(),
            Some(Path::new("/xdg/immurok-passkey/config.toml"))
        );
    }

    #[test]
    fn home_is_the_last_resort() {
        let resolved = resolve_config_path(None, None, Some(Path::new("/home/user")));
        assert_eq!(
            resolved.as_deref(),
            Some(Path::new("/home/user/.config/immurok-passkey/config.toml"))
        );
        assert_eq!(resolve_config_path(None, None, None), None);
    }

    #[test]
    fn load_from_reads_explicit_file_and_applies_socket_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        let mut file = std::fs::File::create(&path).expect("create");
        writeln!(file, "allowed_rp_ids = [\"auth.example\"]").expect("write");
        writeln!(file, "socket_path = \"/from/config.sock\"").expect("write");
        drop(file);

        let config =
            Config::load_from(Some(&path), None, None, Some("/override.sock")).expect("load");
        assert_eq!(config.socket_path(), Path::new("/override.sock"));
        assert_eq!(config.allowed_rp_ids(), ["auth.example"]);
    }

    #[test]
    fn load_from_uses_config_socket_without_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "socket_path = \"/from/config.sock\"\n").expect("write");
        let config = Config::load_from(Some(&path), None, None, None).expect("load");
        assert_eq!(config.socket_path(), Path::new("/from/config.sock"));
    }

    #[test]
    fn load_from_missing_explicit_file_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("absent.toml");
        let err = Config::load_from(Some(&path), None, None, None).expect_err("missing");
        assert!(matches!(err, Error::Config(_)));
    }

    #[test]
    fn load_from_missing_discovered_file_uses_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = Config::load_from(None, Some(dir.path()), None, None).expect("defaults");
        assert_eq!(config, Config::default());
    }

    #[test]
    fn empty_rp_allowlist_is_fail_closed() {
        let config = Config::default();
        assert!(!config.rp_allowed("auth.example"));
        assert!(matches!(
            config.validate_rp("auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn rp_matching_is_exact_and_case_sensitive() {
        let config = config_with_rps(&["auth.example"]);
        assert!(config.rp_allowed("auth.example"));
        assert!(!config.rp_allowed("Auth.example"));
        assert!(!config.rp_allowed("evil.a.auth.example"));
    }

    #[test]
    fn accepts_exact_https_origin() {
        let config = config_with_rps(&["auth.example"]);
        assert!(
            config
                .validate_origin("https://auth.example", "auth.example")
                .is_ok()
        );
    }

    #[test]
    fn rejects_https_subdomain_mismatch() {
        let config = config_with_rps(&["auth.example"]);
        assert!(matches!(
            config.validate_origin("https://login.auth.example", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn rejects_remote_http() {
        let config = config_with_rps(&["auth.example"]);
        assert!(matches!(
            config.validate_origin("http://auth.example", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn rejects_https_non_default_port() {
        let config = config_with_rps(&["auth.example"]);
        assert!(matches!(
            config.validate_origin("https://auth.example:8443", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn accepts_explicit_default_https_port() {
        let config = config_with_rps(&["auth.example"]);
        assert!(
            config
                .validate_origin("https://auth.example:443", "auth.example")
                .is_ok()
        );
    }

    #[test]
    fn rejects_userinfo() {
        let config = config_with_rps(&["auth.example"]);
        assert!(matches!(
            config.validate_origin("https://user:pass@auth.example", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn accepts_local_http_origins() {
        let localhost = config_with_rps(&["localhost"]);
        assert!(
            localhost
                .validate_origin("http://localhost:3000", "localhost")
                .is_ok()
        );

        let ipv4 = config_with_rps(&["127.0.0.1"]);
        assert!(
            ipv4.validate_origin("http://127.0.0.1:8080", "127.0.0.1")
                .is_ok()
        );

        let ipv6 = config_with_rps(&["[::1]"]);
        assert!(ipv6.validate_origin("http://[::1]:5000", "[::1]").is_ok());
        let ipv6_bare = config_with_rps(&["::1"]);
        assert!(
            ipv6_bare
                .validate_origin("http://[::1]:5000", "::1")
                .is_ok()
        );
    }

    #[test]
    fn rejects_local_http_with_mismatched_rp() {
        let config = config_with_rps(&["localhost", "auth.example"]);
        assert!(matches!(
            config.validate_origin("http://localhost:3000", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn rejects_unknown_scheme_and_rp_not_allowlisted() {
        let config = config_with_rps(&["auth.example"]);
        assert!(matches!(
            config.validate_origin("ftp://auth.example", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
        assert!(matches!(
            config.validate_origin("https://auth.example", "other.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn rejects_origin_with_path_or_query() {
        let config = config_with_rps(&["auth.example"]);
        assert!(matches!(
            config.validate_origin("https://auth.example/login", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
        assert!(matches!(
            config.validate_origin("https://auth.example/?x=1", "auth.example"),
            Err(Error::OriginNotAllowed(_))
        ));
    }

    #[test]
    fn empty_extension_allowlist_skips_validation() {
        let config = Config::default();
        assert!(config.validate_extension_origin(None).is_ok());
        assert!(config.validate_extension_origin(Some("anything")).is_ok());
    }

    #[test]
    fn chrome_extension_matches_with_or_without_trailing_slash() {
        let config = Config::from_parts(
            DEFAULT_SOCKET,
            40,
            Vec::new(),
            true,
            vec!["chrome-extension://abcdefghijklmnop".to_owned()],
        )
        .expect("valid config");
        assert!(
            config
                .validate_extension_origin(Some("chrome-extension://abcdefghijklmnop/"))
                .is_ok()
        );
        assert!(
            config
                .validate_extension_origin(Some("chrome-extension://abcdefghijklmnop"))
                .is_ok()
        );
        assert!(
            config
                .validate_extension_origin(Some("chrome-extension://other/"))
                .is_err()
        );
    }

    #[test]
    fn firefox_extension_id_matches_exactly() {
        let config = Config::from_parts(
            DEFAULT_SOCKET,
            40,
            Vec::new(),
            true,
            vec!["immurok-passkey@atareao.es".to_owned()],
        )
        .expect("valid config");
        assert!(
            config
                .validate_extension_origin(Some("immurok-passkey@atareao.es"))
                .is_ok()
        );
        assert!(
            config
                .validate_extension_origin(Some("other@atareao.es"))
                .is_err()
        );
        assert!(matches!(
            config.validate_extension_origin(None),
            Err(Error::OriginNotAllowed(_))
        ));
    }
}
