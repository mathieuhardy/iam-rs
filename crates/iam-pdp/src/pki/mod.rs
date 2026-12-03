//! Shared PKI types and enrollment protocol traits.

#[cfg(feature = "pki-acme")]
pub mod acme;

#[cfg(feature = "pki-cmp")]
pub mod cmp;

#[cfg(feature = "pki-est")]
pub mod est;

#[cfg(feature = "pki-scep")]
pub mod scep;

/// A certificate signing request (raw DER or PEM bytes).
#[derive(Debug, Clone)]
pub struct CertificateRequest {
    /// DER-encoded PKCS#10 CSR.
    pub csr_der: Vec<u8>,
    /// Subject distinguished name string (e.g. `"CN=my-service,O=Example"`).
    pub subject_dn: Option<String>,
    /// Requested Subject Alternative Names.
    pub san: Vec<String>,
}

/// A signed certificate returned by a CA.
#[derive(Debug, Clone)]
pub struct Certificate {
    /// DER-encoded X.509 certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded certificates forming the chain up to (but not including) the root.
    pub chain: Vec<Vec<u8>>,
    /// When the certificate expires (Unix seconds).
    pub expires_at: u64,
    /// The serial number as a hex string.
    pub serial: String,
}

/// Revocation status of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateStatus {
    /// The certificate is valid and not revoked.
    Good,
    /// The certificate has been revoked.
    Revoked {
        /// When the revocation occurred (Unix seconds).
        revocation_time: u64,
        /// The CRL reason code.
        reason: Option<String>,
    },
    /// The responder does not know about this certificate.
    Unknown,
}
