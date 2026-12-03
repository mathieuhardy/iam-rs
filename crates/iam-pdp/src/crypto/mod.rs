//! Cryptographic primitive traits.
//!
//! This module defines algorithm enums and traits for symmetric encryption,
//! asymmetric operations, hashing, MACs, signatures, and key derivation.
//! Post-quantum algorithms are gated behind the `crypto-postquantum` feature.

pub mod asymmetric;
pub mod hash;
pub mod kdf;
pub mod mac;
pub mod signature;
pub mod symmetric;

#[cfg(feature = "crypto-postquantum")]
pub mod postquantum;

/// Aggregated algorithm enum covering all cryptographic primitive categories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Algorithm {
    /// A symmetric encryption algorithm.
    Symmetric(symmetric::SymmetricAlgorithm),
    /// An asymmetric key algorithm.
    Asymmetric(asymmetric::AsymmetricAlgorithm),
    /// A hash algorithm.
    Hash(hash::HashAlgorithm),
    /// A message authentication code algorithm.
    Mac(mac::MacAlgorithm),
    /// A signature algorithm.
    Signature(signature::SignatureAlgorithm),
    /// A key derivation function.
    Kdf(kdf::KdfAlgorithm),
    /// A post-quantum algorithm.
    #[cfg(feature = "crypto-postquantum")]
    PostQuantum(postquantum::PqAlgorithm),
}
