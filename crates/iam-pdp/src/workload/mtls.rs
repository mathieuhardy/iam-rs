//! Mutual TLS policy traits (feature = "workload-mtls").

use crate::error::IamError;
use crate::identity::{context::AuthContext, PrincipalId};

/// An ordered chain of DER-encoded X.509 certificates.
///
/// Index 0 is the client leaf certificate; subsequent entries are intermediates.
#[derive(Debug, Clone)]
pub struct ClientCertChain(pub Vec<Vec<u8>>);

/// Policy for mutual-TLS client authentication.
///
/// Implementations validate the presented certificate chain against trust anchors
/// and extract an authenticated principal.
pub trait MtlsPolicy: Send + Sync {
    /// Validate the client certificate chain.
    ///
    /// Returns an error if the chain is not trusted, the leaf is expired or
    /// revoked, or any other validation step fails.
    fn validate(&self, chain: &ClientCertChain) -> Result<(), IamError>;

    /// Extract the principal identifier from the validated leaf certificate.
    ///
    /// Typically reads the Subject CN, a SAN URI, or a SPIFFE ID.
    fn extract_principal(&self, chain: &ClientCertChain) -> Result<PrincipalId, IamError>;

    /// Check whether the leaf certificate has been revoked (CRL or OCSP).
    fn check_revocation(&self, cert_der: &[u8]) -> Result<bool, IamError>;

    /// Validate the chain and return a full [`AuthContext`].
    fn authenticate(&self, chain: &ClientCertChain) -> Result<AuthContext, IamError>;
}
