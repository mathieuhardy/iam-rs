# PKI: Public Key Infrastructure

## What is it?

A **PKI** (Public Key Infrastructure) is the set of policies, procedures, hardware and software needed to manage X.509 digital certificates. It relies on asymmetric cryptography: each entity has a key pair (public/private), and a certificate binds the public key to an identity.

PKI is the foundation of trust in TLS/HTTPS, mTLS, code signing, client certificates, and workload identities (SPIFFE). Without PKI, there would be no reliable way to know who owns a public key.

## How it works

### Hierarchical CA: Root CA, Intermediate CA, Leaf

```
Root CA (self-signed)
│  Private key: stored offline (HSM in a physical vault)
│  Certificate: in the OS/browser trust stores
│  Validity: 10-25 years
│
├── Intermediate CA (signed by Root CA)
│   │  Private key: online HSM
│   │  Certificate: distributed with the leaf certs
│   │  Validity: 3-10 years
│   │
│   ├── Leaf Certificate (signed by Intermediate CA)
│   │   CN=api.example.com
│   │   Validity: 90 days (Let's Encrypt) to 1 year
│   │
│   └── Leaf Certificate
│       CN=service-orders (mTLS client certificate)
│       Validity: 1 hour (SPIFFE) to 1 year
│
└── Intermediate CA (other use: code signing)
    └── ...
```

**Why Intermediate CAs?**
- The Root CA can stay offline (maximum security).
- If an Intermediate CA is compromised, it can be revoked without touching the Root.
- Different intermediate CAs for different uses (TLS, client auth, code signing).

### Structure of an X.509 certificate

```
Certificate:
    Version: 3 (v3)
    Serial Number: 0a:1b:2c:3d:...
    Signature Algorithm: ecdsa-with-SHA256
    
    Issuer:
        C=FR, O=Example Corp, CN=Intermediate CA

    Validity:
        Not Before: 2024-01-01 00:00:00 UTC
        Not After:  2025-01-01 00:00:00 UTC
    
    Subject:
        C=FR, O=Example Corp, CN=api.example.com
    
    Subject Public Key Info:
        Algorithm: id-ecPublicKey (P-256)
        Public Key: 04:ab:cd:ef:...
    
    X509v3 Extensions:
        Basic Constraints: CA:FALSE
        Key Usage: Digital Signature, Key Encipherment
        Extended Key Usage: TLS Web Server Authentication
        Subject Alternative Names:
            DNS: api.example.com
            DNS: api.internal.example.com
        Subject Key Identifier: ab:cd:ef:...
        Authority Key Identifier: 12:34:56:...
        CRL Distribution Points:
            URI: http://crl.example.com/intermediate.crl
        Authority Information Access:
            OCSP: http://ocsp.example.com
            CA Issuers: http://certs.example.com/intermediate.crt
    
    Signature: (signed by the Intermediate CA's private key)
```

### Certificate lifecycle

```
Enrollment                 Active                    Revocation/Expiration
    │                         │                              │
    ▼                         ▼                              ▼
┌─────────┐           ┌─────────────┐              ┌───────────────────┐
│ Generate│           │ Certificate │  Compromised  │ Revocation:       │
│ private │  Issue    │ valid       │ ──────────── ►│ - CRL: list       │
│ key     │ ─────────►│             │               │ - OCSP: real      │
│         │           │             │   Expired    │   time            │
│ CSR     │           │             │ ──────────── ►│ Renewal           │
└─────────┘           └─────────────┘               └───────────────────┘
```

## What is it used for?

- **TLS/HTTPS**: web servers present their certificate to prove their identity.
- **mTLS**: mutual service-to-service authentication.
- **Client certificates**: authentication of employees or services.
- **Code signing**: proving that a binary has not been tampered with.
- **S/MIME encryption**: encrypted and signed email.
- **SPIFFE**: automated PKI for cloud-native workloads.

## Revocation: CRL vs OCSP vs OCSP Stapling

### CRL (Certificate Revocation List)

Signed list of revoked serial numbers, published periodically by the CA.

```
Advantages:
  - Works offline once downloaded
  - No dependency on the CA server during verification

Drawbacks:
  - Delayed updates (typically 12-24h)
  - Can become large (MBs for big PKIs)
  - Latency on first connection (download)
```

### OCSP (Online Certificate Status Protocol)

Real-time query to check the status of a single certificate.

```
Client → OCSP Responder: "Is certificate SN:0a:1b... valid?"
OCSP Responder → Client: "Good" / "Revoked" / "Unknown"
                           + response signature
                           + timestamp
```

### OCSP Stapling

The TLS server (not the client) queries the OCSP responder regularly and includes the signed response in the TLS handshake.

```
Advantages:
  - No network request on the client side
  - Better privacy (the OCSP responder does not see the clients)
  - OCSP response cached on the server side

Drawbacks:
  - The server must implement stapling
  - If the server does not staple, browsers may soft-fail
```

## Enrollment protocols: overview

| Protocol  | RFC    | Main uses                            | Complexity |
|-----------|--------|--------------------------------------|------------|
| ACME      | 8555   | Let's Encrypt, public web certificates| Low       |
| CMP       | 4210   | Enterprise PKI, internal automation   | High      |
| EST       | 7030   | Modern replacement for SCEP           | Medium    |
| SCEP      | 8894   | IoT, MDM, Cisco network equipment     | Low       |

## Key terms

- **CA (Certificate Authority)**: entity that signs and issues certificates.
- **Root CA**: root CA of trust, self-signed.
- **Intermediate CA**: intermediate CA signed by the Root.
- **CSR (Certificate Signing Request)**: certificate request containing the public key and the desired identity.
- **X.509**: ITU-T standard for PKI certificates (version 3 is the current one).
- **CRL (Certificate Revocation List)**: list of revoked certificates.
- **OCSP**: protocol for real-time verification of a certificate's status.
- **HSM (Hardware Security Module)**: secure hardware for storing CA private keys.
- **Trust store**: set of trusted Root CAs. Maintained by the OS, the browser, or the application.

## In iam-pdp

```rust
use iam_pdp::pki::{
    CaConfig, CertificateManager, CertificateRequest, IssuedCertificate,
};

// Configure the certificate manager (internal PKI)
let ca_config = CaConfig::builder()
    // Intermediate CA key and certificate
    .ca_key_pem(include_str!("../keys/intermediate-ca.key"))
    .ca_cert_pem(include_str!("../keys/intermediate-ca.pem"))
    // Full bundle (intermediate + root) for the chain
    .ca_bundle_pem(include_str!("../keys/ca-bundle.pem"))
    // Default lifetime of issued certificates
    .default_validity(Duration::days(90))
    // OCSP responder URL included in issued certs
    .ocsp_url("http://ocsp.internal.example.com")
    .build()?;

let cert_manager = CertificateManager::new(ca_config);

// Issue a client certificate for a service
let csr = CertificateRequest {
    common_name: "service-orders",
    san_uris: vec!["spiffe://example.com/services/orders".to_string()],
    san_dns: vec![],
    key_usage: KeyUsage::CLIENT_AUTH,
    validity: Duration::hours(1),  // short lifetime for workloads
};

let cert: IssuedCertificate = cert_manager.issue(csr).await?;
// cert.certificate_pem: certificate
// cert.chain_pem      : intermediates
// cert.serial         : serial number (for revocation)

// Revoke a certificate
cert_manager.revoke(cert.serial, RevocationReason::KeyCompromise).await?;
```

## References

- [RFC 5280 — Internet X.509 PKI](https://www.rfc-editor.org/rfc/rfc5280)
- [RFC 6960 — OCSP](https://www.rfc-editor.org/rfc/rfc6960)
- [Mozilla Root Store Policy](https://wiki.mozilla.org/CA/Root_Store_Policy)
- [Let's Encrypt — How It Works](https://letsencrypt.org/how-it-works/)
- [NIST SP 800-57 — Key Management](https://csrc.nist.gov/publications/detail/sp/800-57-part-1/rev-5/final)
