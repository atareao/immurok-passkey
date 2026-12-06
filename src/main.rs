//! Thin entry point: resolve the mode (CLI subcommand or native host), initialise
//! logging on stderr and delegate to the library.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use immurok_passkey::Error;
use immurok_passkey::cli::install::{self, HOST_NAME, InstallOptions};
use immurok_passkey::cli::{self as commands};
use immurok_passkey::crypto::UnlockProvider;
use immurok_passkey::storage::sqlite::{CredentialStore, default_db_path};
use immurok_passkey::{Config, run_host};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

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
    /// Manage at-rest encryption: the PIN is always read from stdin.
    Pin {
        #[command(subcommand)]
        action: PinAction,
    },
    /// Choose how the store is unlocked: PIN, Secret Service or TPM.
    Unlock {
        #[command(subcommand)]
        action: UnlockAction,
    },
    /// List stored credentials.
    List,
    /// Revoke a credential by hexadecimal prefix of its credential id.
    Revoke {
        /// Case-insensitive hexadecimal prefix.
        prefix: String,
    },
}

#[derive(Debug, Subcommand)]
enum PinAction {
    /// Report whether the store is encrypted and its schema version.
    Status,
    /// Encrypt every credential with a PIN read from stdin (v1 -> v2).
    Migrate,
    /// Re-encrypt the store with a new PIN read from stdin.
    Rotate,
}

#[derive(Debug, Subcommand)]
enum UnlockAction {
    /// Report the active unlock provider and the store schema.
    Provider,
    /// Re-encrypt the store and protect it with a new PIN read from stdin.
    SetPin,
    /// Re-encrypt the store and custody the key in the desktop Secret Service.
    SetKeyring,
    /// Re-encrypt the store and seal the key to this machine's TPM.
    SetTpm2,
}

fn main() -> ExitCode {
    init_tracing();

    let args: Vec<OsString> = std::env::args_os().collect();

    if is_cli_invocation(&args) {
        // The PIN must never travel through argv (shell history, `ps`). The
        // message is fixed: clap would echo the rejected token, leaking it.
        if pin_has_unexpected_argument(&args) {
            eprintln!("{PIN_ARGUMENT_REJECTED}");
            return ExitCode::from(2);
        }
        if unlock_has_unexpected_argument(&args) {
            eprintln!("{UNLOCK_ARGUMENT_REJECTED}");
            return ExitCode::from(2);
        }
        if has_pin_argument(&args) {
            eprintln!("error: the PIN is read from stdin, never from command-line arguments");
            return ExitCode::from(2);
        }
        let cli = match Cli::try_parse_from(&args) {
            Ok(cli) => cli,
            Err(err) => {
                let code = if err.use_stderr() { 2 } else { 0 };
                let _ = err.print();
                return ExitCode::from(code);
            }
        };
        return match run_cli(cli.command) {
            Ok(code) => code,
            Err(err) => {
                // Always visible, independent of `RUST_LOG`; `tracing` keeps the
                // structured detail for whoever wants it.
                eprintln!("error: {err}");
                tracing::debug!(error = %err, "command failed");
                error_exit_code(&err)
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
        Some(
            "install" | "pin" | "unlock" | "list" | "revoke" | "--help" | "-h" | "--version" | "-V"
        )
    )
}

/// Whether the invocation tries to pass the PIN as an argument.
///
/// `--pin` is not a declared option on purpose: the PIN is read from stdin. The
/// value is never printed, so a `--pin=secret` attempt cannot leak it to logs.
fn has_pin_argument(args: &[OsString]) -> bool {
    args.iter().skip(1).any(|arg| {
        arg.to_str()
            .is_some_and(|text| text == "--pin" || text.starts_with("--pin="))
    })
}

/// Tokens accepted after the `pin` subcommand.
const PIN_TOKENS: [&str; 5] = ["status", "migrate", "rotate", "-h", "--help"];

/// Fixed rejection message for an unexpected `pin` argument. It never echoes
/// the offending token, because that token may be the PIN itself.
const PIN_ARGUMENT_REJECTED: &str =
    "error: unexpected argument for 'pin'; the PIN is read from stdin";

/// Whether `pin` was invoked with any token outside [`PIN_TOKENS`].
///
/// `immurok-passkey pin migrate 1234` would otherwise reach clap, whose
/// `unexpected argument '1234' found` message echoes the PIN.
fn pin_has_unexpected_argument(args: &[OsString]) -> bool {
    has_unexpected_argument(args, "pin", &PIN_TOKENS)
}

/// Tokens accepted after the `unlock` subcommand.
const UNLOCK_TOKENS: [&str; 6] = [
    "provider",
    "set-pin",
    "set-keyring",
    "set-tpm2",
    "-h",
    "--help",
];

/// Fixed rejection message for an unexpected `unlock` argument. It never echoes
/// the offending token, because that token may be the PIN itself.
const UNLOCK_ARGUMENT_REJECTED: &str =
    "error: unexpected argument for 'unlock'; the PIN is read from stdin";

/// Whether `unlock` was invoked with any token outside [`UNLOCK_TOKENS`].
///
/// `immurok-passkey unlock set-pin 1234` would otherwise reach clap, whose
/// `unexpected argument '1234' found` message echoes the PIN.
fn unlock_has_unexpected_argument(args: &[OsString]) -> bool {
    has_unexpected_argument(args, "unlock", &UNLOCK_TOKENS)
}

/// Whether `subcommand` was invoked with a token outside `allowed`.
fn has_unexpected_argument(args: &[OsString], subcommand: &str, allowed: &[&str]) -> bool {
    if args.get(1).and_then(|arg| arg.to_str()) != Some(subcommand) {
        return false;
    }
    args.iter()
        .skip(2)
        .any(|arg| arg.to_str().is_none_or(|token| !allowed.contains(&token)))
}

/// Reads one PIN: from the terminal without echo when stdin is a TTY, from
/// stdin when it is a pipe. Both paths return a zeroizing buffer.
fn read_pin(prompt: &str) -> Result<Zeroizing<String>, Error> {
    if std::io::stdin().is_terminal() {
        read_pin_from_terminal(prompt)
    } else {
        read_pin_from_pipe(prompt)
    }
}

/// TTY path: the prompt goes to stderr and `rpassword` turns echo off while
/// reading from the terminal, so the PIN is neither displayed nor kept in the
/// shell history. Not covered by automated tests: it needs a pseudo-terminal.
fn read_pin_from_terminal(prompt: &str) -> Result<Zeroizing<String>, Error> {
    {
        let stderr = std::io::stderr();
        let mut prompt_out = stderr.lock();
        write!(prompt_out, "{prompt}")
            .and_then(|()| prompt_out.flush())
            .map_err(|err| Error::HostInternal(format!("write PIN prompt: {err}")))?;
    }
    let pin = rpassword::read_password()
        .map_err(|err| Error::HostInternal(format!("read PIN from the terminal: {err}")))?;
    let pin = Zeroizing::new(pin);
    commands::pin::validate_pin(&pin)?;
    Ok(pin)
}

/// Pipe path: one bounded line from stdin, with the prompt on stderr so stdout
/// keeps only command results.
fn read_pin_from_pipe(prompt: &str) -> Result<Zeroizing<String>, Error> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stderr = std::io::stderr();
    let mut prompt_out = stderr.lock();
    commands::pin::read_pin(&mut reader, prompt, &mut prompt_out)
}

/// Usage errors exit 2; every other failure exits 1.
fn error_exit_code(err: &Error) -> ExitCode {
    match err {
        Error::InvalidRequest(_) => ExitCode::from(2),
        _ => ExitCode::FAILURE,
    }
}

fn run_cli(command: Command) -> Result<ExitCode, Error> {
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
            print_line(&mut stdout, &format!("host name: {HOST_NAME}"))?;
            Ok(ExitCode::SUCCESS)
        }
        Command::List => {
            let store = CredentialStore::open_default()?;
            let mut stdout = std::io::stdout().lock();
            commands::list(&store, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Pin { action } => match action {
            PinAction::Status => pin_status(),
            PinAction::Migrate => {
                // Read and validate the PIN first: an out-of-range PIN must not
                // create or open the database.
                let pin = read_pin("PIN: ")?;
                let mut store = CredentialStore::open_default()?;
                let mut stdout = std::io::stdout().lock();
                commands::pin::migrate(&mut store, pin.as_str(), &mut stdout)?;
                Ok(ExitCode::SUCCESS)
            }
            PinAction::Rotate => {
                let old_pin = read_pin("current PIN: ")?;
                let new_pin = read_pin("new PIN: ")?;
                let mut store = CredentialStore::open_default()?;
                let mut stdout = std::io::stdout().lock();
                commands::pin::rotate(&mut store, old_pin.as_str(), new_pin.as_str(), &mut stdout)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Unlock { action } => match action {
            UnlockAction::Provider => {
                // Reporting the provider must not modify a v1 store: open it
                // read-only, without the schema step `open_default` performs.
                let store = open_existing_store_read_only()?;
                let mut stdout = std::io::stdout().lock();
                commands::unlock::provider(&store, &mut stdout)?;
                Ok(ExitCode::SUCCESS)
            }
            UnlockAction::SetPin => {
                // The new PIN is read and validated first: an out-of-range PIN
                // must not open (or create) the database.
                let new_pin = read_pin("new PIN: ")?;
                let mut store = open_existing_store()?;
                let current_pin = if store.provider()? == UnlockProvider::Pin {
                    Some(read_pin("current PIN: ")?)
                } else {
                    None
                };
                let mut stdout = std::io::stdout().lock();
                commands::unlock::set_pin(
                    &mut store,
                    current_pin.as_ref().map(|pin| pin.as_str()),
                    new_pin.as_str(),
                    &mut stdout,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            UnlockAction::SetKeyring => {
                let mut store = open_existing_store()?;
                // Already on keyring: nothing to read, nothing to write.
                let current_pin = if store.provider()? == UnlockProvider::Pin {
                    Some(read_pin("current PIN: ")?)
                } else {
                    None
                };
                let mut stdout = std::io::stdout().lock();
                commands::unlock::set_keyring(
                    &mut store,
                    current_pin.as_ref().map(|pin| pin.as_str()),
                    &mut stdout,
                )?;
                Ok(ExitCode::SUCCESS)
            }
            UnlockAction::SetTpm2 => {
                // A build without the feature has no TPM backend at all, so it
                // must fail before opening the store: opening would run the
                // schema step and mutate a legacy database, and reading the
                // current PIN would prompt for a secret that no code can use.
                #[cfg(not(feature = "tpm2"))]
                {
                    Err(Error::UnlockUnavailable(
                        "built without tpm2 support".to_owned(),
                    ))
                }
                #[cfg(feature = "tpm2")]
                {
                    let mut store = open_existing_store()?;
                    // Already on tpm2: nothing to read, nothing to write.
                    let current_pin = if store.provider()? == UnlockProvider::Pin {
                        Some(read_pin("current PIN: ")?)
                    } else {
                        None
                    };
                    let mut stdout = std::io::stdout().lock();
                    commands::unlock::set_tpm2(
                        &mut store,
                        current_pin.as_ref().map(|pin| pin.as_str()),
                        &mut stdout,
                    )?;
                    Ok(ExitCode::SUCCESS)
                }
            }
        },
        Command::Revoke { prefix } => {
            let mut store = CredentialStore::open_default()?;
            let mut stdout = std::io::stdout().lock();
            commands::revoke(&mut store, &prefix, &mut stdout)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Reports the store state without ever creating it.
///
/// When the database does not exist, `status` prints where it is expected on
/// stdout and exits 1, leaving the filesystem untouched (the spec forbids
/// `status` from modifying the store).
fn pin_status() -> Result<ExitCode, Error> {
    let path = default_db_path()?;
    let mut stdout = std::io::stdout().lock();
    if !path.exists() {
        print_line(
            &mut stdout,
            &format!("no credential store ({})", path.display()),
        )?;
        return Ok(ExitCode::FAILURE);
    }
    let store = CredentialStore::open(&path)?;
    commands::pin::status(&store, &mut stdout)?;
    Ok(ExitCode::SUCCESS)
}

/// Opens the default store without ever creating it.
///
/// `unlock` commands operate on an existing installation: a missing database is
/// reported instead of being created as an empty cleartext store.
fn open_existing_store() -> Result<CredentialStore, Error> {
    let path = default_db_path()?;
    if !path.exists() {
        return Err(Error::StorageError(format!(
            "no credential store ({}); run `immurok-passkey pin migrate` first",
            path.display()
        )));
    }
    CredentialStore::open_default()
}

/// Opens the default store read-only.
///
/// `unlock provider` only reports metadata, so it must neither create a missing
/// database nor let [`CredentialStore::open`] apply the v2 schema to a v1 store.
fn open_existing_store_read_only() -> Result<CredentialStore, Error> {
    let path = default_db_path()?;
    if !path.exists() {
        return Err(Error::StorageError(format!(
            "no credential store ({}); run `immurok-passkey pin migrate` first",
            path.display()
        )));
    }
    CredentialStore::open_read_only(&path)
}

fn print_line(out: &mut impl Write, line: &str) -> Result<(), Error> {
    writeln!(out, "{line}").map_err(|err| Error::HostInternal(format!("write output: {err}")))
}

fn init_tracing() {
    // `tss-esapi` logs one INFO line per context and floods a normal CLI run.
    // Keep third-party TPM crates at `warn`; `RUST_LOG` still overrides it.
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,tss_esapi=warn,tss_esapi_sys=warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
