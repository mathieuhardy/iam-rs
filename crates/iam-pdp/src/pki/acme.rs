//! ACME (Automatic Certificate Management Environment) traits — RFC 8555 (feature = "pki-acme").

use super::{Certificate, CertificateRequest};
use crate::error::IamError;

/// An ACME challenge type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeChallenge {
    /// HTTP-01: serve a token file at `/.well-known/acme-challenge/<token>`.
    Http01 {
        token: String,
        key_authorization: String,
    },
    /// DNS-01: publish a TXT record at `_acme-challenge.<domain>`.
    Dns01 {
        token: String,
        dns_txt_value: String,
    },
    /// TLS-ALPN-01: respond to a TLS handshake with an ACME-specific certificate.
    TlsAlpn01 {
        token: String,
        key_authorization: String,
    },
}

/// An ACME order for one or more identifiers (domain names, IP addresses).
#[derive(Debug, Clone)]
pub struct AcmeOrder {
    /// Opaque order URL assigned by the ACME server.
    pub order_url: String,
    /// The identifiers this order covers.
    pub identifiers: Vec<String>,
    /// Current status of the order (`"pending"`, `"ready"`, `"valid"`, `"invalid"`).
    pub status: String,
    /// Challenges that must be completed, one per identifier.
    pub challenges: Vec<AcmeChallenge>,
    /// When the order expires (Unix seconds).
    pub expires_at: Option<u64>,
}

/// An ACME client for automated certificate issuance and renewal.
pub trait AcmeClient: Send + Sync {
    /// Create a new order for the given domain names.
    fn new_order(&self, identifiers: &[String]) -> Result<AcmeOrder, IamError>;

    /// Signal to the ACME server that a challenge has been provisioned.
    fn complete_challenge(&self, challenge: &AcmeChallenge) -> Result<(), IamError>;

    /// Poll the order until it reaches `"ready"` state, then finalize by
    /// submitting the CSR and return the signed certificate.
    fn finalize(
        &self,
        order: &AcmeOrder,
        csr: &CertificateRequest,
    ) -> Result<Certificate, IamError>;

    /// Revoke a previously issued certificate.
    fn revoke(&self, cert: &Certificate, reason: Option<u8>) -> Result<(), IamError>;
}
