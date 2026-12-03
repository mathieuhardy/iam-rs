//! Cryptographic hash function traits.

use crate::error::IamError;

/// Hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    /// SHA-256 (FIPS 180-4) — 32-byte digest.
    Sha256,
    /// SHA-384 (FIPS 180-4) — 48-byte digest.
    Sha384,
    /// SHA-512 (FIPS 180-4) — 64-byte digest.
    Sha512,
    /// BLAKE3 — 32-byte digest by default (variable-length output supported).
    Blake3,
}

/// A fixed-size hash digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest {
    /// The algorithm that produced this digest.
    pub algorithm: HashAlgorithm,
    /// Raw digest bytes.
    pub bytes: Vec<u8>,
}

impl Digest {
    /// Return the digest as a lowercase hex string.
    pub fn to_hex(&self) -> String {
        self.bytes.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
    }
}

/// A cryptographic hash function.
pub trait HashFunction: Send + Sync {
    /// Compute the hash of `data` and return the digest.
    fn hash(&self, data: &[u8]) -> Result<Digest, IamError>;

    /// Compute the hash of `data` and write the raw bytes into `output`.
    ///
    /// `output` must be at least as long as the digest size for this algorithm.
    fn hash_into(&self, data: &[u8], output: &mut [u8]) -> Result<(), IamError>;

    /// Return the algorithm this function implements.
    fn algorithm(&self) -> HashAlgorithm;

    /// Return the byte length of digests produced by this function.
    fn digest_len(&self) -> usize;
}
