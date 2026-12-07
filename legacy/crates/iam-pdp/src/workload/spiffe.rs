//! SPIFFE / SPIRE workload identity traits (feature = "workload-spiffe").

use crate::error::IamError;

/// A SPIFFE ID URI of the form `spiffe://trust-domain/path`.
///
/// Example: `spiffe://example.org/ns/default/sa/my-service`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpiffeId(pub String);

impl SpiffeId {
    /// Wrap a raw URI string as a SpiffeId.
    ///
    /// Does not validate the format; call [`SpiffeId::parse`] for validation.
    pub fn new(uri: impl Into<String>) -> Self {
        Self(uri.into())
    }

    /// Parse and validate a SPIFFE ID URI.
    ///
    /// Returns an error if the URI does not conform to the SPIFFE ID format.
    pub fn parse(uri: &str) -> Result<Self, IamError> {
        if !uri.starts_with("spiffe://") {
            return Err(IamError::InvalidCredential(format!(
                "not a SPIFFE ID: {uri}"
            )));
        }
        Ok(Self(uri.to_owned()))
    }

    /// Return the raw URI string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Extract the trust domain from the SPIFFE ID.
    ///
    /// For `spiffe://example.org/ns/default/sa/svc`, returns `"example.org"`.
    pub fn trust_domain(&self) -> Option<&str> {
        self.0
            .strip_prefix("spiffe://")
            .and_then(|s| s.split('/').next())
    }
}

impl std::fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A SPIFFE Verifiable Identity Document.
///
/// Can be either an X.509 SVID or a JWT-SVID.
#[derive(Debug, Clone)]
pub enum Svid {
    /// X.509 SVID: a DER-encoded X.509 certificate with a SPIFFE ID in a SAN URI.
    X509 {
        /// The SPIFFE ID encoded in the SAN URI extension.
        spiffe_id: SpiffeId,
        /// DER-encoded leaf certificate.
        cert_der: Vec<u8>,
        /// DER-encoded intermediate and root certificates (chain).
        chain: Vec<Vec<u8>>,
    },
    /// JWT-SVID: a signed JWT carrying the SPIFFE ID as the `sub` claim.
    Jwt {
        /// The SPIFFE ID in the `sub` claim.
        spiffe_id: SpiffeId,
        /// The raw JWT token string.
        token: String,
    },
}

/// Validates SPIFFE SVIDs.
pub trait SpiffeValidator: Send + Sync {
    /// Validate the given SVID against the configured trust bundle.
    ///
    /// Returns the validated SPIFFE ID on success.
    fn validate_svid(&self, svid: &Svid) -> Result<SpiffeId, IamError>;

    /// Extract the SPIFFE ID from an SVID without full chain validation.
    fn extract_spiffe_id(&self, svid: &Svid) -> Result<SpiffeId, IamError>;

    /// Return `true` if `spiffe_id` belongs to a trusted domain.
    fn is_trusted_domain(&self, spiffe_id: &SpiffeId) -> bool;
}
