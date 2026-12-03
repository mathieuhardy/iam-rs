//! Client-certificate authentication traits (feature = "auth-certificate").

use crate::error::IamError;
use crate::identity::{context::AuthContext, PrincipalId};

/// Authenticates principals using X.509 client certificates.
///
/// Callers present a DER-encoded certificate (or chain); the implementation
/// validates the chain against trust anchors and extracts the principal identity.
pub trait CertificateAuthenticator: Send + Sync {
    /// Validate the full certificate chain and return the authenticated context.
    ///
    /// `chain` is an ordered slice of DER-encoded certificates: leaf first,
    /// intermediates in order, root last (root may be omitted if anchored).
    fn authenticate_chain(&self, chain: &[Vec<u8>]) -> Result<AuthContext, IamError>;

    /// Validate the certificate chain and return only the principal identifier
    /// without constructing a full [`AuthContext`].
    fn validate_chain(&self, chain: &[Vec<u8>]) -> Result<(), IamError>;

    /// Extract the principal identifier from a DER-encoded leaf certificate
    /// without validating the chain.
    ///
    /// Typically reads the Subject CN or a SAN URI (e.g. SPIFFE ID).
    fn extract_principal(&self, cert_der: &[u8]) -> Result<PrincipalId, IamError>;

    /// Return `true` if the given certificate (DER) has been revoked.
    fn is_revoked(&self, cert_der: &[u8]) -> Result<bool, IamError>;
}
