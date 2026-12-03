//! Asymmetric key operation traits.

use crate::error::IamError;

/// Asymmetric key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsymmetricAlgorithm {
    /// RSA with a 2048-bit modulus.
    Rsa2048,
    /// RSA with a 4096-bit modulus.
    Rsa4096,
    /// ECDSA / ECDH on NIST P-256.
    P256,
    /// ECDSA / ECDH on NIST P-384.
    P384,
    /// EdDSA signatures on Curve25519.
    Ed25519,
    /// ECDH key exchange on Curve25519.
    X25519,
}

/// A raw public key (DER-encoded SubjectPublicKeyInfo or raw bytes).
#[derive(Debug, Clone)]
pub struct PublicKey {
    /// The algorithm this key belongs to.
    pub algorithm: AsymmetricAlgorithm,
    /// DER-encoded key bytes (SubjectPublicKeyInfo for RSA/EC, raw 32 bytes for Ed25519/X25519).
    pub bytes: Vec<u8>,
}

/// A raw private key (DER-encoded PKCS#8 or raw bytes). Handle with care.
#[derive(Debug, Clone)]
pub struct PrivateKey {
    /// The algorithm this key belongs to.
    pub algorithm: AsymmetricAlgorithm,
    /// DER-encoded PKCS#8 PrivateKeyInfo, or raw bytes for Edwards-curve keys.
    pub bytes: Vec<u8>,
}

/// A public/private key pair.
#[derive(Debug, Clone)]
pub struct KeyPair {
    /// The public half.
    pub public: PublicKey,
    /// The private half.
    pub private: PrivateKey,
}

/// Asymmetric cryptographic operations: key generation, signing, verification,
/// encryption, and decryption.
pub trait AsymmetricOps: Send + Sync {
    /// Generate a fresh key pair.
    fn generate(&self, algorithm: AsymmetricAlgorithm) -> Result<KeyPair, IamError>;

    /// Derive the public key from a private key.
    fn public_key(&self, private: &PrivateKey) -> Result<PublicKey, IamError>;

    /// Sign `message` with the given private key.
    ///
    /// Returns the raw signature bytes (format is algorithm-dependent).
    fn sign(&self, private: &PrivateKey, message: &[u8]) -> Result<Vec<u8>, IamError>;

    /// Verify `signature` over `message` using `public`.
    ///
    /// Returns `Ok(())` on success, [`IamError::CryptographicError`] on failure.
    fn verify(
        &self,
        public: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), IamError>;

    /// Encrypt `plaintext` using the recipient's public key (RSA-OAEP or ECDH-based).
    fn encrypt(&self, public: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, IamError>;

    /// Decrypt `ciphertext` using the private key.
    fn decrypt(&self, private: &PrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>, IamError>;
}
