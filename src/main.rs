//! Thin entry point: resolve the mode (CLI subcommand or native host), initialise
//! logging on stderr and delegate to the library.

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use immurok_passkey::Error;
use immurok_passkey::cli::install::{self, HOST_NAME, InstallOptions};
use immurok_passkey::cli::{self as commands};
use immurok_passkey::storage::sqlite::CredentialStore;
use immurok_passkey::{Config, run_host};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "immurok-passkey",
    version,
    about = "WebAuthn/Passkey bridge for the immurok fingerprint authenticator"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Install native messaging manifests for the supported browsers.
    Install {
        /// Unpacked Chrome extension ID (32 characters in `a-p`).
        #[arg(long, value_name = "ID")]
        extension_id: Option<String>,
        /// Firefox add-on ID.
        #[arg(long, value_name = "ID", default_value = "immurok-passkey@atareao.es")]
        firefox_extension_id: String,
        /// Write manifests even when the browser root directory is missing.
        #[arg(long)]
        force: bool,
    },
    /// List stored credentials.
    List,
    /// Revoke a credential by hexadecimal prefix of its credential id.
    Revoke {
        /// Case-insensitive hexadecimal prefix.
        prefix: String,
    },
}

fn main() -> ExitCode {
    init_tracing();

    let args: Vec<OsString> = std::env::args_os().collect();

    if is_cli_invocation(&args) {
        let cli = match Cli::try_parse_from(&args) {
            Ok(cli) => cli,
            Err(err) => {
                let code = if err.use_stderr() { 2 } else { 0 };
                let _ = err.print();
                return ExitCode::from(code);
            }
        };
        return match run_cli(cli.command) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                tracing::error!(error = %err, "command failed");
                ExitCode::FAILURE
            }
        };
    }

    // Native host mode: the browser appends positional arguments (the calling
    // extension origin/ID). Firefox also prepends the manifest path, so we
    // detect and skip it: if the second argument looks like a JSON manifest
    // path, the real caller is the third argument.
    let raw_caller = args.get(1).and_then(|arg| arg.to_str());
    let caller = raw_caller
        .filter(|s| !(s.ends_with(".json") && s.contains('/')))
        .or_else(|| args.get(2).and_then(|arg| arg.to_str()));
    let config = match Config::load() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "cannot load configuration");
            return ExitCode::FAILURE;
        }
    };

    match run_host(&config, caller) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // stdout is the protocol channel; a write failure means the browser
            // is gone. Log and exit cleanly.
            tracing::warn!(error = %err, "native host loop ended");
            ExitCode::SUCCESS
        }
    }
}

/// Only route to clap when the first argument starts a known invocation. The
/// browser passes arbitrary positional arguments in host mode.
fn is_cli_invocation(args: &[OsString]) -> bool {
    matches!(
        args.get(1).and_then(|arg| arg.to_str()),
        Some("install" | "list" | "revoke" | "--help" | "-h" | "--version" | "-V")
    )
}

fn run_cli(command: Command) -> Result<(), Error> {
    match command {
        Command::Install {
            extension_id,
            firefox_extension_id,
            force,
        } => {
            let options = InstallOptions {
                extension_id,
                firefox_extension_id,
                force,
            };
            let report = install::install(&options)?;
            let mut stdout = std::io::stdout().lock();
            for path in &report.written {
                print_line(&mut stdout, &format!("wrote {}", path.display()))?;
            }
            for path in &report.skipped {
                print_line(
                    &mut stdout,
                    &format!(
                        "skipped {} (browser not installed; use --force)",
                        path.display()
                    ),
                )?;
            }
            if report.firefox_only {
                print_line(
                    &mut stdout,
                    "only Firefox was configured; pass --extension-id to install the Chromium family too",
                )?;
            }
            print_line(&mut stdout, &format!("host name: {HOST_NAME}"))
        }
        Command::List => {
            let store = CredentialStore::open_default()?;
            let mut stdout = std::io::stdout().lock();
            commands::list(&store, &mut stdout)
        }
        Command::Revoke { prefix } => {
            let mut store = CredentialStore::open_default()?;
            let mut stdout = std::io::stdout().lock();
            commands::revoke(&mut store, &prefix, &mut stdout)
        }
    }
}

fn print_line(out: &mut impl Write, line: &str) -> Result<(), Error> {
    writeln!(out, "{line}").map_err(|err| Error::HostInternal(format!("write output: {err}")))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
