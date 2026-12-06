//! age (X25519) encryption keyed by an Argon2id-derived master key.
//!
//! The master key is the raw 32-byte output of Argon2id. It is serialized as
//! an age X25519 identity (`age-secret-key-1...`) so that the identity is
//! fully determined by the PIN and salt, and never persisted.

use std::io::{Read, Write};

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use argon2::{Algorithm, Argon2, Params as RawArgon2Params, Version};
use bech32::{ToBase32, Variant};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::Error;

/// Length of a master key / X25519 secret key, in bytes.
pub const MASTER_KEY_LEN: usize = 32;
/// Length of the Argon2 salt, in bytes.
pub const SALT_LEN: usize = 16;
/// Current on-disk blob format version.
pub const BLOB_VERSION: u8 = 1;
/// Upper bound on the plaintext produced by [`AgeEncryptor::decrypt`], in bytes.
///
/// Credentials and the canary are tiny; capping the stream keeps a maliciously
/// inflated `encrypted_blob` from exhausting memory (anti-DoS).
pub const MAX_PLAINTEXT_LEN: usize = 64 * 1024;

/// Accepted Argon2 memory cost range, in KiB (8 MiB..=1 GiB).
const MIN_MEMORY_KIB: u32 = 8 * 1024;
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
/// Accepted number of Argon2 passes.
const MIN_ITERATIONS: u32 = 1;
const MAX_ITERATIONS: u32 = 10;
/// Accepted degree of parallelism.
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 16;

/// Lower-case human-readable prefix of an age X25519 identity.
///
/// `age` only exposes identity parsing from its Bech32 string form, so the raw
/// master key is round-tripped through this encoding. `Variant::Bech32` renders
/// the payload in lower case, hence the lower-case prefix.
const AGE_SECRET_KEY_HRP: &str = "age-secret-key-";

/// A 32-byte master key derived from the user PIN.
///
/// The bytes are private; borrow them with [`MasterKey::as_bytes`]. They are
/// wiped when the value is dropped and can be wiped explicitly through
/// [`Zeroize`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl MasterKey {
    /// Wraps raw key bytes.
    #[must_use]
    pub fn new(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Argon2id parameters used to stretch the PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
    /// Output length in bytes.
    pub hash_len: usize,
    /// Salt length in bytes.
    pub salt_len: usize,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
            hash_len: MASTER_KEY_LEN,
            salt_len: SALT_LEN,
        }
    }
}

impl Argon2Params {
    /// Validates that the parameters are within the supported bounds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] when `memory_kib` is outside
    /// 8 MiB..=1 GiB, `iterations` outside 1..=10, `parallelism` outside
    /// 1..=16, `hash_len` is not [`MASTER_KEY_LEN`] or `salt_len` is not
    /// [`SALT_LEN`].
    pub fn validate(&self) -> Result<(), Error> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(Error::CryptoError(format!(
                "memory_kib {} out of range {MIN_MEMORY_KIB}..={MAX_MEMORY_KIB}",
                self.memory_kib
            )));
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(Error::CryptoError(format!(
                "iterations {} out of range {MIN_ITERATIONS}..={MAX_ITERATIONS}",
                self.iterations
            )));
        }
        if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(Error::CryptoError(format!(
                "parallelism {} out of range {MIN_PARALLELISM}..={MAX_PARALLELISM}",
                self.parallelism
            )));
        }
        if self.hash_len != MASTER_KEY_LEN {
            return Err(Error::CryptoError(format!(
                "unsupported hash_len {} (expected {MASTER_KEY_LEN})",
                self.hash_len
            )));
        }
        if self.salt_len != SALT_LEN {
            return Err(Error::CryptoError(format!(
                "unsupported salt_len {} (expected {SALT_LEN})",
                self.salt_len
            )));
        }
        Ok(())
    }
}

/// An age-armored ciphertext plus the format version.
///
/// The Argon2 salt is **not** part of the blob: the single store-wide salt
/// lives in `storage_config` and is the only source of truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlob {
    /// Armored age ciphertext (PEM).
    pub ciphertext: Vec<u8>,
    /// Format version, see [`BLOB_VERSION`].
    pub version: u8,
}

/// The blobs that must be re-encrypted together when the PIN changes.
///
/// The canary is a mandatory field, so it is impossible to rotate the PIN
/// while forgetting to re-seal the canary the store uses to validate the PIN.
pub struct RotationSet<'a> {
    /// Canary blob from `storage_config`; mandatory.
    pub canary: &'a mut EncryptedBlob,
    /// One blob per stored credential.
    pub credentials: &'a mut [EncryptedBlob],
}

/// Encrypts and decrypts age blobs with a derived identity.
pub struct AgeEncryptor {
    identity: age::x25519::Identity,
    recipient: age::x25519::Recipient,
    salt: [u8; SALT_LEN],
}

impl std::fmt::Debug for AgeEncryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The identity is secret; only the public recipient is safe to print.
        f.debug_struct("AgeEncryptor")
            .field("public_key", &self.recipient.to_string())
            .finish_non_exhaustive()
    }
}

impl AgeEncryptor {
    /// Derives a master key from `pin` and `salt` with Argon2id.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPin`] for an empty PIN and
    /// [`Error::CryptoError`] if the parameters are invalid or the derivation
    /// fails.
    pub fn derive_master_key(
        pin: &str,
        salt: &[u8; SALT_LEN],
        params: &Argon2Params,
    ) -> Result<MasterKey, Error> {
        if pin.is_empty() {
            return Err(Error::InvalidPin);
        }
        params.validate()?;

        let raw = RawArgon2Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(params.hash_len),
        )
        .map_err(|err| Error::CryptoError(format!("invalid Argon2 parameters: {err}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, raw);

        let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        argon2
            .hash_password_into(pin.as_bytes(), salt, &mut key[..])
            .map_err(|err| Error::CryptoError(format!("Argon2id derivation failed: {err}")))?;

        Ok(MasterKey::new(*key))
    }

    /// Builds an encryptor from a master key and the store's global salt.
    ///
    /// The salt is kept so that [`Self::rotate_pin`] derives the new master key
    /// with the very salt persisted in `storage_config`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if the master key cannot be encoded as an
    /// age identity.
    pub fn from_master_key_with_salt(
        master: MasterKey,
        salt: [u8; SALT_LEN],
    ) -> Result<Self, Error> {
        let identity = identity_from_master(&master)?;
        let recipient = identity.to_public();
        Ok(Self {
            identity,
            recipient,
            salt,
        })
    }

    /// The age recipient (`age1...`) matching this encryptor's identity.
    #[must_use]
    pub fn public_key(&self) -> String {
        self.recipient.to_string()
    }

    /// The Argon2 salt this encryptor was built with.
    ///
    /// Rotating the PIN reuses this salt: the salt never changes on rotation.
    #[must_use]
    pub fn salt(&self) -> [u8; SALT_LEN] {
        self.salt
    }

    /// Encrypts `plaintext` into an armored age blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if age fails to encrypt or write.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncryptedBlob, Error> {
        let encryptor = age::Encryptor::with_recipients(std::iter::once(
            &self.recipient as &dyn age::Recipient,
        ))
        .map_err(|err| Error::CryptoError(format!("age encryptor: {err}")))?;

        let mut ciphertext = Vec::new();
        {
            let armor = ArmoredWriter::wrap_output(&mut ciphertext, Format::AsciiArmor)
                .map_err(|err| Error::CryptoError(format!("age armor: {err}")))?;
            let mut writer = encryptor
                .wrap_output(armor)
                .map_err(|err| Error::CryptoError(format!("age header: {err}")))?;
            writer
                .write_all(plaintext)
                .map_err(|err| Error::CryptoError(format!("age write: {err}")))?;
            writer
                .finish()
                .and_then(|armor| armor.finish())
                .map_err(|err| Error::CryptoError(format!("age finalize: {err}")))?;
        }

        Ok(EncryptedBlob {
            ciphertext,
            version: BLOB_VERSION,
        })
    }

    /// Decrypts an armored age blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecryptionFailed`] for a wrong key or tampered or
    /// malformed ciphertext, [`Error::CryptoError`] for an unsupported format
    /// version, and [`Error::CryptoError`] when the plaintext would exceed
    /// [`MAX_PLAINTEXT_LEN`].
    pub fn decrypt(&self, blob: &EncryptedBlob) -> Result<Vec<u8>, Error> {
        if blob.version != BLOB_VERSION {
            return Err(Error::CryptoError(format!(
                "unsupported blob version {} (expected {BLOB_VERSION})",
                blob.version
            )));
        }

        let decryptor = age::Decryptor::new(ArmoredReader::new(blob.ciphertext.as_slice()))
            .map_err(|_| Error::DecryptionFailed)?;
        let reader = decryptor
            .decrypt(std::iter::once(&self.identity as &dyn age::Identity))
            .map_err(|_| Error::DecryptionFailed)?;

        // Wipe any partial plaintext if the stream fails half-way, and never
        // read more than one byte past the cap to detect oversize input.
        let mut plaintext = Zeroizing::new(Vec::new());
        reader
            .take(MAX_PLAINTEXT_LEN as u64 + 1)
            .read_to_end(&mut plaintext)
            .map_err(|_| Error::DecryptionFailed)?;

        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::CryptoError(format!(
                "decrypted plaintext exceeds {MAX_PLAINTEXT_LEN} bytes"
            )));
        }

        Ok(std::mem::take(&mut *plaintext))
    }

    /// Re-encrypts a [`RotationSet`] from this encryptor to `target`.
    ///
    /// Everything is decrypted before anything is rewritten, so a key that
    /// cannot decrypt one blob leaves the whole set untouched. Neither
    /// encryptor is mutated: the caller must persist the rewritten blobs first
    /// and only then adopt the target key, avoiding a "new key, old disk" state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::DecryptionFailed`] if this key cannot decrypt a blob
    /// and [`Error::CryptoError`] when `target` cannot encrypt.
    pub fn reencrypt_to(&self, target: &Self, set: RotationSet<'_>) -> Result<(), Error> {
        let canary_plaintext = Zeroizing::new(self.decrypt(set.canary)?);
        let mut plaintexts: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(set.credentials.len());
        for blob in set.credentials.iter() {
            plaintexts.push(Zeroizing::new(self.decrypt(blob)?));
        }

        // Prepare every replacement before committing any of them.
        let new_canary = target.encrypt(canary_plaintext.as_slice())?;
        let mut reencrypted = Vec::with_capacity(plaintexts.len());
        for plaintext in &plaintexts {
            reencrypted.push(target.encrypt(plaintext.as_slice())?);
        }

        *set.canary = new_canary;
        for (target_slot, replacement) in set.credentials.iter_mut().zip(reencrypted) {
            *target_slot = replacement;
        }
        Ok(())
    }

    /// Re-encrypts the canary and every credential after a PIN change.
    ///
    /// Rotating the PIN does **not** change the Argon2 salt: the new master key
    /// is derived with [`Self::salt`], the same salt persisted in
    /// `storage_config`. A salt mismatch is therefore impossible by
    /// construction.
    ///
    /// Everything is decrypted before anything is rewritten, so a wrong
    /// `old_pin` leaves the whole [`RotationSet`] untouched. The receiver is
    /// never mutated: the caller must persist the rewritten blobs first and
    /// only then adopt the returned encryptor, avoiding a "new key, old disk"
    /// state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPin`] for an empty new PIN,
    /// [`Error::DecryptionFailed`] if `old_pin` cannot decrypt a blob, and
    /// [`Error::CryptoError`] on derivation or encryption failures.
    pub fn rotate_pin(
        &self,
        old_pin: &str,
        new_pin: &str,
        params: &Argon2Params,
        set: RotationSet<'_>,
    ) -> Result<Self, Error> {
        if new_pin.is_empty() {
            return Err(Error::InvalidPin);
        }

        // The salt is the encryptor's own; it never changes on rotation.
        let salt = self.salt;
        let old_master = Self::derive_master_key(old_pin, &salt, params)?;
        let old_encryptor = Self::from_master_key_with_salt(old_master, salt)?;
        let new_master = Self::derive_master_key(new_pin, &salt, params)?;
        let new_encryptor = Self::from_master_key_with_salt(new_master, salt)?;

        old_encryptor.reencrypt_to(&new_encryptor, set)?;

        Ok(new_encryptor)
    }
}

/// Generates a fresh Argon2 salt from the operating system RNG.
///
/// # Errors
///
/// Returns [`Error::CryptoError`] if the OS RNG is unavailable.
pub fn generate_salt() -> Result<[u8; SALT_LEN], Error> {
    let mut salt = [0u8; SALT_LEN];
    let mut rng = OsRng;
    rng.try_fill_bytes(&mut salt)
        .map_err(|err| Error::CryptoError(format!("OS RNG unavailable: {err}")))?;
    Ok(salt)
}

/// Bech32 payload of a master key, wiped when dropped.
///
/// `bech32::u5` exposes no way to zero its private byte and does not implement
/// `Zeroize`, so the payload cannot be held in a `Zeroizing`; this guard
/// overwrites every symbol with zero instead of leaving the base32 form of the
/// key on the heap.
struct WipedBase32(Vec<bech32::u5>);

impl Drop for WipedBase32 {
    fn drop(&mut self) {
        if let Ok(zero) = bech32::u5::try_from_u8(0) {
            for symbol in &mut self.0 {
                *symbol = zero;
            }
        }
    }
}

/// Turns the raw master key bytes into an age X25519 identity.
fn identity_from_master(master: &MasterKey) -> Result<age::x25519::Identity, Error> {
    let payload = WipedBase32(master.as_bytes().to_base32());
    let encoded = bech32::encode(AGE_SECRET_KEY_HRP, &payload.0, Variant::Bech32)
        .map_err(|err| Error::CryptoError(format!("encode age identity: {err}")))?;
    let encoded = Zeroizing::new(encoded);

    encoded
        .parse::<age::x25519::Identity>()
        .map_err(|_| Error::CryptoError("invalid age identity".to_owned()))
}
