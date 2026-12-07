//! Simple Certificate Enrolment Protocol (SCEP) traits (feature = "pki-scep").

use super::{Certificate, CertificateRequest};
use crate::error::IamError;

/// A SCEP client for enrolling and renewing certificates.
///
/// SCEP is widely used in network device provisioning (routers, VPN clients,
/// MDM-managed devices). It operates over HTTP and uses CMS/PKCS#7 packaging.
pub trait ScepClient: Send + Sync {
    /// `GetCACert` — retrieve the CA certificate (and optionally RA certificates).
    ///
    /// Returns DER-encoded certificates.
    fn get_ca_cert(&self) -> Result<Vec<Vec<u8>>, IamError>;

    /// `PKCSReq` — enrol a new certificate from a PKCS#10 CSR.
    fn enroll(&self, csr: &CertificateRequest) -> Result<Certificate, IamError>;

    /// `RenewalReq` — renew an existing certificate (authenticated by the existing cert).
    fn renew(
        &self,
        csr: &CertificateRequest,
        existing_cert: &Certificate,
    ) -> Result<Certificate, IamError>;

    /// `GetCRL` — download the latest Certificate Revocation List.
    ///
    /// Returns the DER-encoded CRL.
    fn get_crl(&self) -> Result<Vec<u8>, IamError>;

    /// `GetCert` — retrieve a certificate by serial number.
    fn get_cert(&self, serial: &str) -> Result<Certificate, IamError>;
}
