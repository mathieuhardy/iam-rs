//! Post-quantum cryptographic primitive traits (feature = "crypto-postquantum").
//!
//! Covers the NIST PQC standardised algorithms:
//! - **ML-KEM** (CRYSTALS-Kyber) — key encapsulation mechanism (FIPS 203).
//! - **ML-DSA** (CRYSTALS-Dilithium) — digital signature (FIPS 204).
//! - **SLH-DSA** (SPHINCS+) — hash-based signature (FIPS 205).

use crate::error::IamError;

/// ML-KEM key encapsulation mechanism parameter sets (FIPS 203).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqKemAlgorithm {
    /// ML-KEM-512 — 128-bit security.
    MlKem512,
    /// ML-KEM-768 — 192-bit security.
    MlKem768,
    /// ML-KEM-1024 — 256-bit security.
    MlKem1024,
}

/// ML-DSA and SLH-DSA signature parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSignatureAlgorithm {
    /// ML-DSA-44 (FIPS 204) — 128-bit security.
    MlDsa44,
    /// ML-DSA-65 (FIPS 204) — 192-bit security.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204) — 256-bit security.
    MlDsa87,
    /// SLH-DSA-SHA2-128s (FIPS 205) — small signature size, SHA-2 based.
    SlhDsaSha2128s,
    /// SLH-DSA-SHA2-192s (FIPS 205).
    SlhDsaSha2192s,
    /// SLH-DSA-SHA2-256s (FIPS 205).
    SlhDsaSha2256s,
}

/// A unified post-quantum algorithm enum for the aggregated [`Algorithm`][super::Algorithm] type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqAlgorithm {
    /// A KEM algorithm.
    Kem(PqKemAlgorithm),
    /// A signature algorithm.
    Signature(PqSignatureAlgorithm),
}

/// A KEM public key.
#[derive(Debug, Clone)]
pub struct PqPublicKey {
    /// Algorithm this key belongs to.
    pub algorithm: PqKemAlgorithm,
    /// Raw public key bytes.
    pub bytes: Vec<u8>,
}

/// A KEM private key.
#[derive(Debug, Clone)]
pub struct PqPrivateKey {
    /// Algorithm this key belongs to.
    pub algorithm: PqKemAlgorithm,
    /// Raw private key bytes.
    pub bytes: Vec<u8>,
}

/// A KEM key pair.
#[derive(Debug, Clone)]
pub struct PqKeyPair {
    /// Public key.
    pub public: PqPublicKey,
    /// Private key.
    pub private: PqPrivateKey,
}

/// The result of KEM encapsulation.
#[derive(Debug, Clone)]
pub struct Encapsulation {
    /// The ciphertext sent to the recipient.
    pub ciphertext: Vec<u8>,
    /// The shared secret known to the sender.
    pub shared_secret: Vec<u8>,
}

/// A post-quantum signature.
#[derive(Debug, Clone)]
pub struct PqSignature {
    /// Algorithm used to produce this signature.
    pub algorithm: PqSignatureAlgorithm,
    /// Raw signature bytes.
    pub bytes: Vec<u8>,
}

/// A post-quantum signature key pair.
#[derive(Debug, Clone)]
pub struct PqSignatureKeyPair {
    /// Algorithm.
    pub algorithm: PqSignatureAlgorithm,
    /// Raw public key bytes.
    pub public_key: Vec<u8>,
    /// Raw private key bytes.
    pub private_key: Vec<u8>,
}

/// ML-KEM key encapsulation mechanism.
pub trait PqKem: Send + Sync {
    /// Generate a fresh KEM key pair.
    fn generate_keypair(&self) -> Result<PqKeyPair, IamError>;

    /// Encapsulate a shared secret using the recipient's public key.
    ///
    /// Returns a ciphertext and the shared secret. Send only the ciphertext.
    fn encapsulate(&self, public_key: &PqPublicKey) -> Result<Encapsulation, IamError>;

    /// Decapsulate the shared secret using the private key.
    ///
    /// Returns the shared secret.
    fn decapsulate(
        &self,
        private_key: &PqPrivateKey,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, IamError>;

    /// Return the algorithm this KEM implements.
    fn algorithm(&self) -> PqKemAlgorithm;
}

/// Post-quantum digital signatures (ML-DSA / SLH-DSA).
pub trait PqSigner: Send + Sync {
    /// Generate a fresh signature key pair.
    fn generate_keypair(&self) -> Result<PqSignatureKeyPair, IamError>;

    /// Sign `message` with the private key.
    fn sign(&self, private_key: &[u8], message: &[u8]) -> Result<PqSignature, IamError>;

    /// Verify `signature` over `message` with the public key.
    ///
    /// Returns `Ok(())` on success, [`IamError::CryptographicError`] on failure.
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &PqSignature,
    ) -> Result<(), IamError>;

    /// Return the algorithm this signer implements.
    fn algorithm(&self) -> PqSignatureAlgorithm;
}
