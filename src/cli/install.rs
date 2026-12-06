//! Native messaging manifest installation.
//!
//! A single executable is shared by every supported browser. Chromium-based
//! browsers read `allowed_origins` (a `chrome-extension://` origin); Firefox
//! reads `allowed_extensions` (a bare add-on ID).
//!
//! Installation never fails because a browser is missing unless `--force` was
//! requested: absent browser roots are reported as skipped.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::error::Error;

/// Native messaging host name shared by every manifest.
pub const HOST_NAME: &str = "es.atareao.immurok.passkey";
/// Default Firefox add-on ID.
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "immurok-passkey@atareao.es";

/// Chromium-family browser roots, relative to the user configuration
/// directory.
const CHROMIUM_BROWSERS: &[&str] = &[
    "chromium",
    "google-chrome",
    "BraveSoftware/Brave-Browser",
    "BraveSoftware/Brave-Origin",
    "vivaldi",
];

const CHROMIUM_HOSTS_DIR: &str = "NativeMessagingHosts";
const FIREFOX_HOSTS_DIR: &str = "native-messaging-hosts";

/// Options for the `install` subcommand.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Unpacked Chrome extension ID (32 characters in `a..=p`).
    pub extension_id: Option<String>,
    /// Firefox add-on ID.
    pub firefox_extension_id: String,
    /// Write even when the browser root directory does not exist.
    pub force: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            extension_id: None,
            firefox_extension_id: DEFAULT_FIREFOX_EXTENSION_ID.to_owned(),
            force: false,
        }
    }
}

/// What [`install`] did.
#[derive(Debug, Clone, Default)]
pub struct InstallReport {
    /// Manifests written or refreshed.
    pub written: Vec<PathBuf>,
    /// Browser roots that were absent (and `--force` was not given).
    pub skipped: Vec<PathBuf>,
    /// True when no Chrome extension ID was supplied, so only Firefox was set
    /// up.
    pub firefox_only: bool,
}

/// Installs the native messaging manifests.
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] for an invalid Chrome extension ID and
/// [`Error::HostInternal`] when the executable path or the user directories
/// cannot be resolved, or when a manifest cannot be written.
pub fn install(options: &InstallOptions) -> Result<InstallReport, Error> {
    if let Some(extension_id) = &options.extension_id {
        validate_chrome_extension_id(extension_id)?;
    }

    let executable = executable_path()?;
    let config_base = dirs::config_dir().ok_or_else(|| {
        Error::HostInternal("cannot resolve the user configuration directory".to_owned())
    })?;
    let home = dirs::home_dir()
        .ok_or_else(|| Error::HostInternal("cannot resolve the home directory".to_owned()))?;

    let mut report = InstallReport {
        firefox_only: options.extension_id.is_none(),
        ..InstallReport::default()
    };

    if let Some(extension_id) = &options.extension_id {
        let manifest = chromium_manifest(&executable, extension_id)?;
        for browser in CHROMIUM_BROWSERS {
            let root = config_base.join(browser);
            install_into(
                &root,
                CHROMIUM_HOSTS_DIR,
                &manifest,
                options.force,
                &mut report,
            )?;
        }
    }

    let firefox_root = home.join(".mozilla");
    let firefox_manifest = firefox_manifest(&executable, &options.firefox_extension_id)?;
    install_into(
        &firefox_root,
        FIREFOX_HOSTS_DIR,
        &firefox_manifest,
        options.force,
        &mut report,
    )?;

    Ok(report)
}

/// Validates a Chrome unpacked extension ID (32 characters in `a..=p`).
///
/// # Errors
///
/// Returns [`Error::InvalidRequest`] when the ID has the wrong length or
/// contains characters outside the Chrome alphabet.
pub fn validate_chrome_extension_id(extension_id: &str) -> Result<(), Error> {
    let valid =
        extension_id.len() == 32 && extension_id.bytes().all(|byte| matches!(byte, b'a'..=b'p'));
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidRequest(format!(
            "invalid Chrome extension id `{extension_id}`: expected 32 characters in `a-p`"
        )))
    }
}

/// Builds a Chromium-family manifest.
///
/// # Errors
///
/// Returns [`Error::HostInternal`] when the executable path is not valid UTF-8.
pub fn chromium_manifest(executable: &Path, extension_id: &str) -> Result<Value, Error> {
    let path = executable_path_str(executable)?;
    Ok(json!({
        "name": HOST_NAME,
        "description": "immurok passkey bridge",
        "path": path,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    }))
}

/// Builds a Firefox manifest.
///
/// # Errors
///
/// Returns [`Error::HostInternal`] when the executable path is not valid UTF-8.
pub fn firefox_manifest(executable: &Path, firefox_extension_id: &str) -> Result<Value, Error> {
    let path = executable_path_str(executable)?;
    Ok(json!({
        "name": HOST_NAME,
        "description": "immurok passkey bridge",
        "path": path,
        "type": "stdio",
        "allowed_extensions": [firefox_extension_id],
    }))
}

fn executable_path_str(executable: &Path) -> Result<&str, Error> {
    executable
        .to_str()
        .ok_or_else(|| Error::HostInternal("executable path is not valid UTF-8".to_owned()))
}

fn install_into(
    browser_root: &Path,
    hosts_dir: &str,
    manifest: &Value,
    force: bool,
    report: &mut InstallReport,
) -> Result<(), Error> {
    if !browser_root.exists() && !force {
        report.skipped.push(browser_root.to_path_buf());
        return Ok(());
    }

    let hosts = browser_root.join(hosts_dir);
    std::fs::create_dir_all(&hosts)
        .map_err(|err| Error::HostInternal(format!("create `{}`: {err}", hosts.display())))?;

    let path = hosts.join(format!("{HOST_NAME}.json"));
    let mut bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|err| Error::HostInternal(format!("encode manifest: {err}")))?;
    bytes.push(b'\n');
    std::fs::write(&path, bytes)
        .map_err(|err| Error::HostInternal(format!("write `{}`: {err}", path.display())))?;
    set_mode(&path, 0o644)?;

    report.written.push(path);
    Ok(())
}

fn executable_path() -> Result<PathBuf, Error> {
    let executable = std::env::current_exe().map_err(|err| {
        Error::HostInternal(format!("cannot resolve the current executable: {err}"))
    })?;
    Ok(executable.canonicalize().unwrap_or(executable))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| {
        Error::HostInternal(format!("set mode {mode:o} on `{}`: {err}", path.display()))
    })
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), Error> {
    Ok(())
}
