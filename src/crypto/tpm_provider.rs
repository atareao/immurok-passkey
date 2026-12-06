//! The `tpm2` unlock provider: 32 random bytes sealed to this machine's TPM.
//!
//! A store using this provider keeps `provider = tpm2` in `storage_config` and
//! the sealed blob in `<db_dir>/master.key.tpm` (mode `0600`). The cleartext
//! master key never reaches the disk: it is generated here, sealed by the TPM
//! and only unsealed while a request is being served.
//!
//! # How it works
//!
//! The key is sealed as a TPM sealed-data object under a Storage Root Key that
//! lives in the owner hierarchy. The SRK is the standard restricted
//! AES-128-CFB decryption primary, persisted at handle `0x81000001` on first
//! use and recreated transiently when the TPM refuses the eviction (some
//! firmware does). The primary seed makes the transient SRK deterministic, so
//! the same machine always derives the parent that can load the blob.
//!
//! # Threat model
//!
//! The object is created with an empty policy: it can be unsealed by anyone who
//! can open `/dev/tpmrm0`, with no PIN and no PCR state. That protects the
//! master key against **offline theft of the file** — a copied
//! `master.key.tpm` is useless on another machine and the blob is not
//! decryptable without the TPM — but *not* against a compromised running
//! system, where the attacker can simply talk to the same TPM. Locking the
//! object to a PCR policy would harden that case at the cost of breaking
//! unlock across kernel or bootloader updates; it is deliberately out of scope.
//!
//! # Unavailability
//!
//! Every failure to reach or use the TPM (missing `/dev/tpmrm0`, a user outside
//! the `tss` group, a blob sealed by another machine, a corrupted blob) is
//! [`Error::UnlockUnavailable`]. There is no fallback to the PIN, to the
//! keyring or to cleartext.

use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::debug;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::handles::{KeyHandle, ObjectHandle, PersistentTpmHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::dynamic_handles::Persistent;
use tss_esapi::interface_types::resource_handles::{Hierarchy, Provision};
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Digest, KeyedHashScheme, Private, Public, PublicBuffer, PublicBuilder,
    PublicKeyedHashParameters, SensitiveData, SymmetricCipherParameters, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::DeviceConfig;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::{Context, TctiNameConf};
use zeroize::Zeroizing;

use crate::crypto::age_wrapper::{MASTER_KEY_LEN, MasterKey};
use crate::crypto::generate_master_key;
use crate::error::Error;

/// Name of the sealed blob kept next to the database.
pub const TPM_BLOB_NAME: &str = "master.key.tpm";

/// TPM device node used when the caller does not choose one.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";

/// Debug-build override for the device node, used by the tests that exercise
/// the "no TPM" path deterministically. Ignored by release builds.
pub const DEBUG_DEVICE_ENV: &str = "IMMUROK_PASSKEY_TPM_DEVICE";

/// Persistent handle of the Storage Root Key this provider seals under.
const SRK_PERSISTENT_HANDLE: u32 = 0x8100_0001;

/// Magic prefix of a serialized sealed blob (`IMMUROK` + version).
const BLOB_MAGIC: &[u8; 8] = b"IMMTPM01";
/// Magic plus the public-part length.
const BLOB_HEADER_LEN: usize = BLOB_MAGIC.len() + 4;
/// Largest sealed blob accepted from disk, in bytes.
///
/// The real object is a couple of hundred bytes; the cap keeps a swapped-in
/// multi-megabyte file from being slurped into memory before it is parsed.
const MAX_BLOB_LEN: u64 = 4096;
/// [`MAX_BLOB_LEN`] as a `usize`, for the bounds of the buffered read.
const MAX_BLOB_LEN_BYTES: usize = MAX_BLOB_LEN as usize;

/// Seal/unseal primitive behind [`TpmProvider`].
///
/// The trait keeps the provider independent from `tss-esapi` (and from the
/// hardware), so the storage and CLI layers can be exercised with a software
/// double. Implementations are `Send + Sync` because the host resolves a
/// session per frame.
pub trait TpmBackend: Send + Sync {
    /// Seals `key` with this machine's TPM and returns the opaque blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the TPM cannot be reached or
    /// refuses to create the sealed object.
    fn seal(&self, key: &MasterKey) -> Result<Vec<u8>, Error>;

    /// Recovers the master key from a blob produced by [`Self::seal`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] for a corrupted blob, a blob sealed
    /// by a different machine or an unreachable TPM.
    fn unseal(&self, blob: &[u8]) -> Result<MasterKey, Error>;
}

/// Path of the sealed blob that belongs to the database at `db_path`.
///
/// The blob lives beside the database (`<db_dir>/master.key.tpm`), so moving
/// the store takes its sealed key along and two stores never share one.
#[must_use]
pub fn tpm_blob_path(db_path: &Path) -> PathBuf {
    let directory = db_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    directory.join(TPM_BLOB_NAME)
}

/// Provider handle bound to one sealed blob on disk.
#[derive(Clone)]
pub struct TpmProvider {
    backend: Arc<dyn TpmBackend>,
    blob_path: PathBuf,
}

impl TpmProvider {
    /// Binds `backend` to an explicit blob path.
    #[must_use]
    pub fn new(backend: Arc<dyn TpmBackend>, blob_path: impl Into<PathBuf>) -> Self {
        Self {
            backend,
            blob_path: blob_path.into(),
        }
    }

    /// Binds `backend` to the blob derived from `db_path`.
    #[must_use]
    pub fn for_database(backend: Arc<dyn TpmBackend>, db_path: &Path) -> Self {
        Self::new(backend, tpm_blob_path(db_path))
    }

    /// Path of the sealed blob this provider reads and writes.
    #[must_use]
    pub fn blob_path(&self) -> &Path {
        &self.blob_path
    }

    /// Whether a sealed blob is present on disk.
    #[must_use]
    pub fn has_blob(&self) -> bool {
        self.blob_path.is_file()
    }

    /// Seals `key` and persists the blob with mode `0600`.
    ///
    /// The write goes through a temporary file in the same directory and a
    /// rename, so a crash never leaves a half-written blob where a full one is
    /// expected. On failure nothing is kept on disk.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the TPM cannot seal the key or
    /// the blob cannot be written.
    pub fn seal(&self, key: &MasterKey) -> Result<Vec<u8>, Error> {
        let blob = self.backend.seal(key)?;
        write_blob_0600(&self.blob_path, &blob)?;
        Ok(blob)
    }

    /// Generates a fresh random key, seals it and persists the blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when the TPM or the filesystem
    /// fails and [`Error::CryptoError`] when the OS RNG is unavailable.
    pub fn store_key(&self) -> Result<MasterKey, Error> {
        let key = generate_master_key()?;
        self.seal(&key)?;
        Ok(key)
    }

    /// Recovers the master key from `blob`.
    ///
    /// # Errors
    ///
    /// See [`TpmBackend::unseal`].
    pub fn unseal(&self, blob: &[u8]) -> Result<MasterKey, Error> {
        self.backend.unseal(blob)
    }

    /// Loads the persisted blob and unseals it.
    ///
    /// The file is opened first and read through a `Read::take` bounded to
    /// [`MAX_BLOB_LEN`] + 1 bytes, so the size limit is enforced *while*
    /// reading: a file that is swapped or that grows after it was opened can
    /// never be buffered whole.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when there is no blob yet (naming
    /// the command that creates one), when it cannot be read, when it is larger
    /// than [`MAX_BLOB_LEN`] or when the TPM refuses to unseal it.
    pub fn load(&self) -> Result<MasterKey, Error> {
        let file = match std::fs::File::open(&self.blob_path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::UnlockUnavailable(format!(
                    "no sealed TPM blob at `{}`; seal one with `immurok-passkey unlock set-tpm2`",
                    self.blob_path.display()
                )));
            }
            Err(err) => return Err(blob_io_error(&self.blob_path, err)),
        };

        let mut blob = Vec::new();
        file.take(MAX_BLOB_LEN.saturating_add(1))
            .read_to_end(&mut blob)
            .map_err(|err| blob_io_error(&self.blob_path, err))?;
        if blob.len() > MAX_BLOB_LEN_BYTES {
            return Err(Error::UnlockUnavailable(format!(
                "sealed TPM blob `{}` is larger than the {MAX_BLOB_LEN}-byte limit",
                self.blob_path.display()
            )));
        }
        self.unseal(&blob)
    }

    /// Deletes the persisted blob; a missing blob is not an error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnlockUnavailable`] when an existing blob cannot be
    /// removed.
    pub fn remove_blob(&self) -> Result<(), Error> {
        match std::fs::remove_file(&self.blob_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(blob_io_error(&self.blob_path, err)),
        }
    }
}

impl fmt::Debug for TpmProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmProvider")
            .field("blob", &self.blob_path)
            .finish_non_exhaustive()
    }
}

/// Production backend: the kernel TPM resource manager (`tss-esapi`).
///
/// Each call opens its own [`Context`], so the backend holds no session and can
/// be shared across frames. The device node defaults to [`DEFAULT_TPM_DEVICE`];
/// debug builds honour [`DEBUG_DEVICE_ENV`] (tests only).
#[derive(Debug, Clone, Default)]
pub struct TssBackend {
    device: Option<PathBuf>,
}

impl TssBackend {
    /// Creates the backend for the default device.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the backend for an explicit device node.
    #[must_use]
    pub fn with_device(device: impl Into<PathBuf>) -> Self {
        Self {
            device: Some(device.into()),
        }
    }

    /// Device node this backend connects to.
    fn device_path(&self) -> PathBuf {
        if let Some(device) = &self.device {
            return device.clone();
        }
        #[cfg(debug_assertions)]
        if let Some(device) = std::env::var_os(DEBUG_DEVICE_ENV).filter(|value| !value.is_empty()) {
            return PathBuf::from(device);
        }
        PathBuf::from(DEFAULT_TPM_DEVICE)
    }

    /// Opens a fresh context and hands it to `operation`.
    fn with_context<T>(
        &self,
        operation: impl FnOnce(&mut Context) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let device = self.device_path();
        let config = DeviceConfig::from_str(&device.to_string_lossy())
            .map_err(|err| tpm_error(&format!("open `{}`", device.display()), err))?;
        let mut context = Context::new(TctiNameConf::Device(config))
            .map_err(|err| tpm_error(&format!("connect to `{}`", device.display()), err))?;
        operation(&mut context)
    }

    /// Returns the SRK that seals this provider's objects, and where it came
    /// from.
    ///
    /// Tries the persisted handle first; when it is absent (first run, or a
    /// TPM that never had it) it creates the deterministic primary and asks the
    /// owner hierarchy to persist it. A TPM that refuses the eviction (locked
    /// owner hierarchy, no free persistent slot) still gets a usable parent:
    /// the transient primary, which is derivable again on every run.
    ///
    /// A failed lookup of the persistent handle is **not** retried in a loop:
    /// some firmware answers `TPM_RC_RETRY` under load, and one warning plus the
    /// deterministic transient primary is enough. The source is reported so a
    /// later `load` failure can explain a Name mismatch with the persisted SRK.
    fn storage_root_key(&self, context: &mut Context) -> Result<StorageRoot, Error> {
        let persistent = PersistentTpmHandle::new(SRK_PERSISTENT_HANDLE)
            .map_err(|err| tpm_error("build the SRK handle", err))?;

        match context.execute_with_nullauth_session(|ctx| {
            ctx.tr_from_tpm_public(TpmHandle::Persistent(persistent))
        }) {
            Ok(object) => {
                return Ok(StorageRoot {
                    handle: KeyHandle::from(object),
                    source: SrkSource::Persisted,
                });
            }
            Err(err) => debug!(
                error = %err,
                "the persistent SRK handle is not usable; deriving the transient primary (not retried)"
            ),
        }

        let template = storage_root_public()?;
        let primary = context
            .execute_with_nullauth_session(|ctx| {
                ctx.create_primary(Hierarchy::Owner, template, None, None, None, None)
            })
            .map_err(|err| tpm_error("create the storage root key", err))?;

        let evicted = context.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.evict_control(
                Provision::Owner,
                ObjectHandle::from(primary.key_handle),
                Persistent::Persistent(persistent),
            )
        });

        match evicted {
            Ok(object) => Ok(StorageRoot {
                handle: KeyHandle::from(object),
                source: SrkSource::Persisted,
            }),
            Err(err) => {
                debug!(
                    error = %err,
                    "the TPM refused to persist the SRK; using the transient primary"
                );
                Ok(StorageRoot {
                    handle: primary.key_handle,
                    source: SrkSource::Transient,
                })
            }
        }
    }
}

/// Parent handle for sealed objects and where it came from.
struct StorageRoot {
    handle: KeyHandle,
    source: SrkSource,
}

/// Whether the SRK loaded from the persistent handle or was derived afresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SrkSource {
    /// Loaded from the persisted handle used by this project.
    Persisted,
    /// Deterministic primary, used when the TPM has no usable persisted handle.
    Transient,
}

impl TpmBackend for TssBackend {
    fn seal(&self, key: &MasterKey) -> Result<Vec<u8>, Error> {
        let template = sealed_object_public()?;
        let sensitive = Zeroizing::new(key.as_bytes().to_vec());
        let sensitive = SensitiveData::try_from(sensitive.as_slice())
            .map_err(|err| tpm_error("prepare the sealed data", err))?;

        self.with_context(|context| {
            let parent = self.storage_root_key(context)?.handle;
            let created = context
                .execute_with_nullauth_session(|ctx| {
                    ctx.create(
                        parent,
                        template.clone(),
                        None,
                        Some(sensitive.clone()),
                        None,
                        None,
                    )
                })
                .map_err(|err| tpm_error("create the sealed object", err))?;
            encode_blob(&created.out_public, &created.out_private)
        })
    }

    fn unseal(&self, blob: &[u8]) -> Result<MasterKey, Error> {
        let (public, private) = decode_blob(blob)?;
        self.with_context(|context| {
            let root = self.storage_root_key(context)?;
            let loaded = context
                .execute_with_nullauth_session(|ctx| {
                    ctx.load(root.handle, private.clone(), public.clone())
                })
                .map_err(|err| match root.source {
                    // The persisted handle may belong to another tool: its Name
                    // then differs from what the blob was sealed under.
                    SrkSource::Persisted => persistent_srk_error("load the sealed object", err),
                    SrkSource::Transient => tpm_error("load the sealed object", err),
                })?;
            let sensitive = context
                .execute_with_nullauth_session(|ctx| ctx.unseal(loaded.into()))
                .map_err(|err| tpm_error("unseal the master key", err))?;
            master_key_from_bytes(sensitive.value(), "the sealed TPM object")
        })
    }
}

/// The restricted decryption primary used as Storage Root Key.
fn storage_root_public() -> Result<Public, Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_st_clear(false)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_decrypt(true)
        .with_restricted(true)
        .build()
        .map_err(|err| tpm_error("build the SRK attributes", err))?;

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::SymCipher)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_symmetric_cipher_parameters(SymmetricCipherParameters::new(
            SymmetricDefinitionObject::AES_128_CFB,
        ))
        .with_symmetric_cipher_unique_identifier(Digest::default())
        .build()
        .map_err(|err| tpm_error("build the SRK template", err))
}

/// The sealed-data object template: a keyed-hash key with a null scheme.
fn sealed_object_public() -> Result<Public, Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_st_clear(true)
        .with_user_with_auth(true)
        .build()
        .map_err(|err| tpm_error("build the sealed attributes", err))?;

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(|err| tpm_error("build the sealed template", err))
}

/// Serializes the two halves of a TPM object into one self-describing blob.
fn encode_blob(public: &Public, private: &Private) -> Result<Vec<u8>, Error> {
    let public = PublicBuffer::try_from(public.clone())
        .and_then(|buffer| buffer.marshall())
        .map_err(|err| tpm_error("serialize the public part", err))?;
    let public_len = u32::try_from(public.len())
        .map_err(|_| Error::UnlockUnavailable("the sealed object is too large".to_owned()))?;

    let mut blob = Vec::with_capacity(BLOB_HEADER_LEN + public.len() + private.len());
    blob.extend_from_slice(BLOB_MAGIC);
    blob.extend_from_slice(&public_len.to_le_bytes());
    blob.extend_from_slice(&public);
    blob.extend_from_slice(private.value());
    Ok(blob)
}

/// Splits a blob written by [`encode_blob`] back into its TPM structures.
fn decode_blob(blob: &[u8]) -> Result<(Public, Private), Error> {
    let header = blob
        .get(..BLOB_HEADER_LEN)
        .filter(|header| header.starts_with(BLOB_MAGIC))
        .ok_or_else(|| {
            Error::UnlockUnavailable(
                "the sealed TPM blob is corrupted or was not produced by this build".to_owned(),
            )
        })?;
    let length: [u8; 4] = header[BLOB_MAGIC.len()..]
        .try_into()
        .map_err(|_| Error::UnlockUnavailable("invalid sealed TPM blob header".to_owned()))?;
    let public_len = usize::try_from(u32::from_le_bytes(length))
        .map_err(|_| Error::UnlockUnavailable("invalid sealed TPM blob length".to_owned()))?;
    let public_end = BLOB_HEADER_LEN
        .checked_add(public_len)
        .ok_or_else(|| Error::UnlockUnavailable("invalid sealed TPM blob length".to_owned()))?;
    let public_bytes = blob
        .get(BLOB_HEADER_LEN..public_end)
        .ok_or_else(|| Error::UnlockUnavailable("the sealed TPM blob is truncated".to_owned()))?;
    let private_bytes = blob
        .get(public_end..)
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| {
            Error::UnlockUnavailable("the sealed TPM blob has no private part".to_owned())
        })?;

    let public = PublicBuffer::unmarshall(public_bytes)
        .and_then(Public::try_from)
        .map_err(|err| tpm_error("parse the public part", err))?;
    let private =
        Private::try_from(private_bytes).map_err(|err| tpm_error("parse the private part", err))?;
    Ok((public, private))
}

/// Turns a TPM failure into the wire-level "unlock unavailable" error with an
/// actionable hint (the `tss` group is the usual cause).
fn tpm_error(operation: &str, err: tss_esapi::Error) -> Error {
    Error::UnlockUnavailable(format!(
        "TPM2 could not {operation}: {err}; check that {DEFAULT_TPM_DEVICE} exists and that \
         your user is in the `tss` group (`sudo usermod -aG tss $USER`, then log in again)"
    ))
}

/// Failure to load an object under the *persisted* SRK.
///
/// The usual cause is another tool (or an older install with a different
/// template) owning handle `0x81000001`: its Name no longer matches the sealed
/// blob. Say so, instead of only reporting a generic TPM error.
fn persistent_srk_error(operation: &str, err: tss_esapi::Error) -> Error {
    Error::UnlockUnavailable(format!(
        "TPM2 could not {operation}: {err}; the persistent storage root key at \
         `0x81000001` was probably created by another tool with a different template, \
         so its Name does not match the sealed blob. Evict it with \
         `tpm2_evictcontrol -C o -c 0x81000001` and retry, or seal again with \
         `immurok-passkey unlock set-tpm2` from a provider that still holds the key"
    ))
}

/// Validates a raw secret recovered from the TPM or from a test double.
///
/// The intermediate fixed-size buffer is wiped on drop.
fn master_key_from_bytes(bytes: &[u8], source: &str) -> Result<MasterKey, Error> {
    let bytes = Zeroizing::new(<[u8; MASTER_KEY_LEN]>::try_from(bytes).map_err(|_| {
        Error::UnlockUnavailable(format!(
            "{source} holds {} bytes, expected {MASTER_KEY_LEN}",
            bytes.len()
        ))
    })?);
    Ok(MasterKey::new(*bytes))
}

/// Filesystem failure while handling the sealed blob.
fn blob_io_error(path: &Path, err: std::io::Error) -> Error {
    Error::UnlockUnavailable(format!("sealed TPM blob `{}`: {err}", path.display()))
}

/// Writes `blob` to `path` atomically, owner-only.
///
/// The temporary file name carries the process id and a nanosecond stamp so two
/// concurrent `set-tpm2` runs cannot overwrite each other's partial write. After
/// the rename the containing directory is fsynced: without that, a power cut can
/// leave a committed `provider = tpm2` whose blob never reached the platter.
///
/// Every failure *before* the rename removes the temporary file, so a failed
/// write never leaves a `.tmp` behind. After the rename the blob is published,
/// so the defensive `0600` re-application cannot fail the call: that would
/// report an error for a blob that is already on disk.
fn write_blob_0600(path: &Path, blob: &[u8]) -> Result<(), Error> {
    let directory = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    if let Some(directory) = directory {
        std::fs::create_dir_all(directory).map_err(|err| blob_io_error(directory, err))?;
        // A bare `.` is the process working directory, not one this command
        // owns: never change its mode.
        if directory != Path::new(".") {
            set_mode(directory, 0o700)?;
        }
    }

    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| TPM_BLOB_NAME.to_owned());
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let temporary = path.with_file_name(format!("{file_name}.tmp.{}.{stamp}", std::process::id()));

    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|err| blob_io_error(&temporary, err))?;
        file.write_all(blob)
            .map_err(|err| blob_io_error(&temporary, err))?;
        file.sync_all()
            .map_err(|err| blob_io_error(&temporary, err))
    })();

    if let Err(err) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(blob_io_error(path, err));
    }

    if let Some(directory) = directory {
        sync_directory(directory)?;
    }
    // The file was created `0600` by `OpenOptions` and the rename preserves
    // that mode, so this only overrides a destination a previous run left
    // wider. It is deliberately not fatal: the blob is already published at
    // this point, and failing here would leave a `master.key.tpm` nobody
    // references and make `set-tpm2` skip its own cleanup.
    if let Err(err) = set_mode(path, 0o600) {
        debug!(
            error = %err,
            path = %path.display(),
            "could not re-apply 0600 to the published sealed blob"
        );
    }
    Ok(())
}

/// Flushes the directory entry created by a rename to stable storage.
fn sync_directory(directory: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        let handle = std::fs::File::open(directory).map_err(|err| blob_io_error(directory, err))?;
        handle
            .sync_all()
            .map_err(|err| blob_io_error(directory, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
    }
    Ok(())
}

/// Applies `mode` to `path` (Unix only; a no-op elsewhere).
fn set_mode(path: &Path, mode: u32) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|err| blob_io_error(path, err))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// Software TPM used by tests and by headless setups.
///
/// It is **compiled out of release builds** (`cfg(debug_assertions)`), exactly
/// like the file-backed keyring mock, so a release binary can never be pointed
/// at it. It keeps a per-instance "machine identity": a blob sealed by one
/// instance cannot be unsealed by another, which is how the "blob from another
/// machine" scenario is reproduced.
#[cfg(debug_assertions)]
pub mod test_support {
    use std::collections::HashMap;
    use std::fmt;
    use std::sync::Mutex;

    use rand_core::{OsRng, RngCore};
    use sha2::{Digest as _, Sha256};

    use super::{Error, MASTER_KEY_LEN, MasterKey, TpmBackend, master_key_from_bytes};

    /// Magic prefix of a software-sealed blob.
    const SOFT_MAGIC: &[u8; 4] = b"MTM1";
    /// How the double reports a missing TPM; mirrors the real hint.
    const UNAVAILABLE_HINT: &str = "no TPM is available to this process; make sure \
         /dev/tpmrm0 exists and that your user is in the `tss` group \
         (`sudo usermod -aG tss $USER`, then log in again)";

    /// In-process [`TpmBackend`] with no hardware behind it.
    pub struct MemoryTpm {
        machine: Option<[u8; MASTER_KEY_LEN]>,
        /// Accepted blobs, keyed by their own bytes. Only used to make the
        /// "another machine" case explicit rather than accidental.
        sealed: Mutex<HashMap<Vec<u8>, [u8; MASTER_KEY_LEN]>>,
    }

    impl MemoryTpm {
        /// A working software TPM with a fresh random identity.
        #[must_use]
        pub fn new() -> Self {
            let mut machine = [0u8; MASTER_KEY_LEN];
            match OsRng.try_fill_bytes(&mut machine) {
                Ok(()) => Self {
                    machine: Some(machine),
                    sealed: Mutex::new(HashMap::new()),
                },
                Err(_) => Self::unavailable(),
            }
        }

        /// A working software TPM with a fixed identity, for reproducible tests.
        #[must_use]
        pub fn with_machine_key(machine: [u8; MASTER_KEY_LEN]) -> Self {
            Self {
                machine: Some(machine),
                sealed: Mutex::new(HashMap::new()),
            }
        }

        /// A backend that behaves like a machine with no usable TPM.
        #[must_use]
        pub fn unavailable() -> Self {
            Self {
                machine: None,
                sealed: Mutex::new(HashMap::new()),
            }
        }

        /// The identity of this (software) TPM, if it is available.
        #[must_use]
        pub fn machine_key(&self) -> Option<[u8; MASTER_KEY_LEN]> {
            self.machine
        }

        fn sealed(&self) -> std::sync::MutexGuard<'_, HashMap<Vec<u8>, [u8; MASTER_KEY_LEN]>> {
            match self.sealed.lock() {
                Ok(guard) => guard,
                // A poisoned lock only means another thread panicked; the map
                // is still consistent, so recover instead of panicking.
                Err(poisoned) => poisoned.into_inner(),
            }
        }
    }

    impl Default for MemoryTpm {
        fn default() -> Self {
            Self::new()
        }
    }

    impl fmt::Debug for MemoryTpm {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MemoryTpm")
                .field("available", &self.machine.is_some())
                .finish_non_exhaustive()
        }
    }

    /// Deterministic mask derived from the machine identity.
    fn keystream(machine: &[u8; MASTER_KEY_LEN]) -> [u8; MASTER_KEY_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(b"immurok-passkey/software-tpm/v1");
        hasher.update(machine);
        let digest = hasher.finalize();
        let mut mask = [0u8; MASTER_KEY_LEN];
        mask.copy_from_slice(&digest[..MASTER_KEY_LEN]);
        mask
    }

    impl TpmBackend for MemoryTpm {
        fn seal(&self, key: &MasterKey) -> Result<Vec<u8>, Error> {
            let machine = self
                .machine
                .ok_or_else(|| Error::UnlockUnavailable(UNAVAILABLE_HINT.to_owned()))?;

            let mask = keystream(&machine);
            let mut blob = Vec::with_capacity(SOFT_MAGIC.len() + MASTER_KEY_LEN + MASTER_KEY_LEN);
            blob.extend_from_slice(SOFT_MAGIC);
            blob.extend_from_slice(&machine);
            blob.extend(
                key.as_bytes()
                    .iter()
                    .zip(mask)
                    .map(|(byte, mask)| byte ^ mask),
            );

            self.sealed().insert(blob.clone(), *key.as_bytes());
            Ok(blob)
        }

        fn unseal(&self, blob: &[u8]) -> Result<MasterKey, Error> {
            let machine = self
                .machine
                .ok_or_else(|| Error::UnlockUnavailable(UNAVAILABLE_HINT.to_owned()))?;

            let expected_len = SOFT_MAGIC.len() + MASTER_KEY_LEN + MASTER_KEY_LEN;
            let magic_ok = blob.starts_with(SOFT_MAGIC);
            if !magic_ok || blob.len() != expected_len {
                return Err(Error::UnlockUnavailable(
                    "the sealed TPM blob is corrupted".to_owned(),
                ));
            }

            let sealed_machine = &blob[SOFT_MAGIC.len()..SOFT_MAGIC.len() + MASTER_KEY_LEN];
            if sealed_machine != machine {
                return Err(Error::UnlockUnavailable(
                    "the sealed TPM blob belongs to another machine".to_owned(),
                ));
            }

            let ciphertext = &blob[SOFT_MAGIC.len() + MASTER_KEY_LEN..];
            let mask = keystream(&machine);
            let plaintext: Vec<u8> = ciphertext
                .iter()
                .zip(mask)
                .map(|(byte, mask)| byte ^ mask)
                .collect();
            let key = master_key_from_bytes(&plaintext, "the software TPM blob")?;
            debug_assert_eq!(self.sealed().get(blob), Some(key.as_bytes()));
            Ok(key)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blob_lives_next_to_the_database() {
        assert_eq!(
            tpm_blob_path(Path::new(
                "/home/alice/.local/share/immurok-passkey/credentials.db"
            )),
            Path::new("/home/alice/.local/share/immurok-passkey/master.key.tpm")
        );
    }

    #[test]
    fn decoding_rejects_anything_that_is_not_our_blob() {
        for blob in [
            &b""[..],
            &b"IMMTPM01"[..],
            &b"XXXXXXXX\x04\x00\x00\x00abcd"[..],
            &b"IMMTPM01\x10\x00\x00\x00abc"[..],
        ] {
            let err = decode_blob(blob).expect_err("not a valid blob");
            assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
        }
    }

    #[test]
    fn master_keys_of_the_wrong_length_are_refused() {
        let err = master_key_from_bytes(&[0u8; 31], "test").expect_err("short");
        assert!(matches!(err, Error::UnlockUnavailable(_)), "got {err:?}");
    }

    #[test]
    fn writing_the_blob_leaves_no_temporary_file_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(TPM_BLOB_NAME);

        write_blob_0600(&path, b"sealed-bytes").expect("write the blob");

        assert_eq!(
            std::fs::read(&path).expect("read the blob"),
            b"sealed-bytes"
        );
        let leftovers: Vec<std::ffi::OsString> = std::fs::read_dir(dir.path())
            .expect("read the directory")
            .map(|entry| entry.expect("dir entry").file_name())
            .collect();
        assert_eq!(
            leftovers,
            vec![std::ffi::OsString::from(TPM_BLOB_NAME)],
            "the .tmp file is renamed away, never left on disk"
        );
        assert!(dir.path().is_dir(), "the parent directory still exists");
    }

    #[test]
    fn sealing_over_a_published_blob_succeeds_and_keeps_it_owner_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(TPM_BLOB_NAME);
        let provider = TpmProvider::new(Arc::new(test_support::MemoryTpm::new()), &path);

        provider
            .seal(&MasterKey::new([0x11; MASTER_KEY_LEN]))
            .expect("first seal");

        // A blob left wider by a previous run must not make the re-seal fail:
        // by the time the mode is corrected the rename has already published
        // the new blob, and a failure there used to orphan it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("widen the published blob");
        }

        provider
            .seal(&MasterKey::new([0x22; MASTER_KEY_LEN]))
            .expect("re-sealing over a published blob succeeds");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("blob metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "the re-sealed blob is owner-only again");
        }
        assert_eq!(
            provider.load().expect("load the re-sealed blob").as_bytes(),
            MasterKey::new([0x22; MASTER_KEY_LEN]).as_bytes()
        );
        assert!(
            !std::fs::read_dir(dir.path())
                .expect("read the directory")
                .any(|entry| entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")),
            "the temporary file is renamed away"
        );
    }
}
