//! Enrollment over Secure Transport (EST) traits — RFC 7030 (feature = "pki-est").

use crate::error::IamError;
use super::{Certificate, CertificateRequest};

/// An EST client per RFC 7030.
///
/// EST uses HTTPS as its transport and provides simple certificate enrolment,
/// re-enrolment, and CA certificate retrieval endpoints.
pub trait EstClient: Send + Sync {
    /// `/simpleenroll` — enrol a new certificate from a CSR.
    fn simple_enroll(&self, csr: &CertificateRequest) -> Result<Certificate, IamError>;

    /// `/simplereenroll` — renew an existing certificate.
    ///
    /// The client authenticates with the existing certificate via mTLS.
    fn re_enroll(&self, csr: &CertificateRequest) -> Result<Certificate, IamError>;

    /// `/cacerts` — retrieve the current CA certificate chain.
    fn get_ca_certs(&self) -> Result<Vec<Vec<u8>>, IamError>;

    /// `/csrattrs` — retrieve the CSR attributes the CA requires.
    ///
    /// Returns a DER-encoded SEQUENCE OF OID.
    fn get_csr_attrs(&self) -> Result<Vec<u8>, IamError>;
}
