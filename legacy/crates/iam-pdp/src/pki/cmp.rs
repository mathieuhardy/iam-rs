//! Certificate Management Protocol (CMP) traits — RFC 4210 (feature = "pki-cmp").

use super::{Certificate, CertificateRequest, CertificateStatus};
use crate::error::IamError;

/// A CMP request message (DER-encoded PKIMessage).
#[derive(Debug, Clone)]
pub struct CmpRequest {
    /// DER-encoded PKIMessage bytes.
    pub der: Vec<u8>,
    /// Human-readable description of the request type for logging.
    pub description: Option<String>,
}

/// A CMP response message (DER-encoded PKIMessage).
#[derive(Debug, Clone)]
pub struct CmpResponse {
    /// DER-encoded PKIMessage bytes.
    pub der: Vec<u8>,
    /// Status string extracted from the PKIStatusInfo (`"accepted"`, `"rejection"`, …).
    pub status: String,
}

/// A CMP client for CA interaction per RFC 4210.
///
/// CMP is widely used in PKI-intensive environments (telecom, automotive, IoT)
/// for initial enrolment, certificate update, and revocation.
pub trait CmpClient: Send + Sync {
    /// Send an Initialization Request (IR) to enrol a new entity.
    fn initialize(&self, csr: &CertificateRequest) -> Result<Certificate, IamError>;

    /// Send a Certificate Request (CR) for renewal with the same key pair.
    fn renew(
        &self,
        csr: &CertificateRequest,
        old_cert: &Certificate,
    ) -> Result<Certificate, IamError>;

    /// Send a Key Update Request (KUR) to update the key pair.
    fn key_update(
        &self,
        csr: &CertificateRequest,
        old_cert: &Certificate,
    ) -> Result<Certificate, IamError>;

    /// Send a Revocation Request (RR) for a certificate.
    fn revoke(&self, cert: &Certificate, reason: u8) -> Result<(), IamError>;

    /// Query the status of a certificate.
    fn get_status(&self, serial: &str) -> Result<CertificateStatus, IamError>;

    /// Send a raw PKIMessage and return the raw response.
    fn send_raw(&self, request: &CmpRequest) -> Result<CmpResponse, IamError>;
}
