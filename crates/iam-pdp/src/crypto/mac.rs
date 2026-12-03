//! Message Authentication Code (MAC) traits.

use crate::error::IamError;

/// MAC algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    /// HMAC-SHA-256 — 32-byte tag.
    HmacSha256,
    /// HMAC-SHA-384 — 48-byte tag.
    HmacSha384,
    /// HMAC-SHA-512 — 64-byte tag.
    HmacSha512,
    /// Poly1305 — 16-byte tag (usually paired with ChaCha20).
    Poly1305,
}

/// A MAC authentication tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// The algorithm that produced this tag.
    pub algorithm: MacAlgorithm,
    /// Raw tag bytes.
    pub bytes: Vec<u8>,
}

/// Computes and verifies message authentication codes.
///
/// A MAC is a keyed integrity check: only someone with the same key can
/// compute or verify a tag.
pub trait Mac: Send + Sync {
    /// Compute a MAC tag over `message` using `key`.
    fn compute(&self, key: &[u8], message: &[u8]) -> Result<Tag, IamError>;

    /// Verify that `tag` is a valid MAC over `message` with `key`.
    ///
    /// Uses a constant-time comparison. Returns [`IamError::CryptographicError`]
    /// if the tag does not match.
    fn verify(&self, key: &[u8], message: &[u8], tag: &Tag) -> Result<(), IamError>;

    /// Return the algorithm this MAC implements.
    fn algorithm(&self) -> MacAlgorithm;

    /// Return the byte length of tags produced by this MAC.
    fn tag_len(&self) -> usize;
}
