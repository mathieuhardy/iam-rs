//! Digital signature traits.

use crate::error::IamError;

/// Signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// Ed25519 (RFC 8032) — 64-byte signatures.
    Ed25519,
    /// ECDSA with NIST P-256 and SHA-256.
    EcdsaP256,
    /// ECDSA with NIST P-384 and SHA-384.
    EcdsaP384,
    /// RSA-PSS with a 2048-bit key and SHA-256.
    RsaPss2048,
    /// RSA-PSS with a 4096-bit key and SHA-256.
    RsaPss4096,
}

/// A digital signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The algorithm used to produce this signature.
    pub algorithm: SignatureAlgorithm,
    /// Raw signature bytes.
    pub bytes: Vec<u8>,
}

/// Signs messages with a private key.
pub trait Signer: Send + Sync {
    /// Sign `message` and return the signature.
    fn sign(&self, message: &[u8]) -> Result<Signature, IamError>;

    /// Return the signature algorithm this signer uses.
    fn algorithm(&self) -> SignatureAlgorithm;
}

/// Verifies signatures against a public key.
pub trait Verifier: Send + Sync {
    /// Verify `signature` over `message`.
    ///
    /// Returns `Ok(())` on success, [`IamError::CryptographicError`] on failure.
    fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), IamError>;

    /// Return the signature algorithm this verifier expects.
    fn algorithm(&self) -> SignatureAlgorithm;
}
