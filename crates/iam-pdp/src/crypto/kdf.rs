//! Key derivation function traits.

use crate::error::IamError;

/// Key derivation / password hashing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfAlgorithm {
    /// PBKDF2 with HMAC-SHA-256 (RFC 2898).
    Pbkdf2Sha256,
    /// Argon2id — the OWASP-recommended password hashing algorithm.
    Argon2id,
    /// scrypt (RFC 7914).
    Scrypt,
    /// HKDF (RFC 5869) — HMAC-based Extract-and-Expand.
    Hkdf,
}

/// Parameters for a KDF invocation.
#[derive(Debug, Clone)]
pub struct KdfParams {
    /// The algorithm to use.
    pub algorithm: KdfAlgorithm,
    /// Salt bytes. For password hashing, use a fresh random 16-byte salt per password.
    pub salt: Vec<u8>,
    /// Iteration count (PBKDF2) or cost parameter (bcrypt).
    pub iterations: Option<u32>,
    /// Memory cost in KiB (Argon2 / scrypt).
    pub memory_kib: Option<u32>,
    /// Parallelism factor (Argon2 / scrypt).
    pub parallelism: Option<u32>,
    /// Desired output key length in bytes.
    pub output_len: usize,
    /// Context / info string (HKDF only).
    pub info: Option<Vec<u8>>,
}

/// Key derivation and password hashing.
pub trait KeyDerivation: Send + Sync {
    /// Derive a key from `input_key_material` (or password) using `params`.
    fn derive_key(&self, ikm: &[u8], params: &KdfParams) -> Result<Vec<u8>, IamError>;

    /// Hash a password, returning a PHC-format string (includes algorithm and parameters).
    ///
    /// The returned string can be stored directly and later passed to [`verify_password`][Self::verify_password].
    fn hash_password(&self, password: &str) -> Result<String, IamError>;

    /// Verify a plaintext `password` against a stored PHC-format `hash`.
    ///
    /// Returns `Ok(true)` on match, `Ok(false)` on mismatch.
    fn verify_password(&self, password: &str, hash: &str) -> Result<bool, IamError>;

    /// Return the algorithm this KDF implements.
    fn algorithm(&self) -> KdfAlgorithm;
}
