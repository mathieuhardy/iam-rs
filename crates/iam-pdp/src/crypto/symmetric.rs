//! Symmetric authenticated encryption traits.

use crate::error::IamError;

/// Authenticated symmetric encryption algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymmetricAlgorithm {
    /// AES-128 in Galois/Counter Mode (AEAD).
    Aes128Gcm,
    /// AES-256 in Galois/Counter Mode (AEAD).
    Aes256Gcm,
    /// ChaCha20-Poly1305 (AEAD, RFC 8439).
    ChaCha20Poly1305,
    /// XChaCha20-Poly1305 — extended nonce variant.
    XChaCha20Poly1305,
}

/// A symmetric encryption key (raw bytes).
#[derive(Debug, Clone)]
pub struct SymmetricKey {
    /// The algorithm this key is intended for.
    pub algorithm: SymmetricAlgorithm,
    /// Raw key bytes. Length is algorithm-dependent (16 or 32 bytes for AES).
    pub bytes: Vec<u8>,
}

/// A nonce / initialisation vector.
#[derive(Debug, Clone)]
pub struct Nonce(pub Vec<u8>);

/// Authenticated ciphertext with appended authentication tag.
#[derive(Debug, Clone)]
pub struct Ciphertext {
    /// The encrypted bytes (ciphertext ‖ tag).
    pub bytes: Vec<u8>,
    /// The nonce used during encryption (must be provided alongside the ciphertext).
    pub nonce: Nonce,
}

/// Authenticated symmetric encryption and decryption.
pub trait SymmetricCipher: Send + Sync {
    /// Encrypt `plaintext` with optional `aad` (additional authenticated data).
    ///
    /// A fresh random nonce is generated internally and included in the returned
    /// [`Ciphertext`].
    fn encrypt(
        &self,
        key: &SymmetricKey,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Ciphertext, IamError>;

    /// Decrypt `ciphertext` and verify its authentication tag.
    ///
    /// Returns [`IamError::CryptographicError`] if the tag does not verify.
    fn decrypt(
        &self,
        key: &SymmetricKey,
        ciphertext: &Ciphertext,
        aad: Option<&[u8]>,
    ) -> Result<Vec<u8>, IamError>;

    /// Return the algorithm this cipher implements.
    fn algorithm(&self) -> SymmetricAlgorithm;
}
