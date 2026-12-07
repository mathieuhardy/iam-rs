# mTLS: Mutual TLS

## What is it?

**mTLS** (Mutual TLS) is an extension of the TLS protocol in which **both parties** to the
connection authenticate each other with a certificate. In standard TLS, only the server presents a
certificate (to prove its identity to the client). In mTLS, the client also presents a certificate.

mTLS is the reference authentication mechanism for **service-to-service** communications in
microservice and Zero Trust architectures. It provides both mutual authentication and transport
encryption.

## How it works

### Standard TLS vs mTLS

```
Standard TLS:
  Client ──────────────────────────► Server
         "I want to connect"
         ◄──────────────────────────
         Server certificate (CN=api.example.com)
         ──────────────────────────►
         Verification: CA signature OK, CN match
         ──────────────────────────►
         Encrypted connection (session key)

mTLS (addition):
  Client ──────────────────────────► Server
         (after server cert is sent)
         ◄──────────────────────────
         "CertificateRequest: send me your cert"
         ──────────────────────────►
         Client certificate (CN=service-orders)
         CertificateVerify (proof of private key possession)
         Mutual verification: CA signature OK
         ──────────────────────────►
         mTLS connection established
```

### TLS 1.3 handshake with mTLS

```
Client                              Server
  │                                    │
  │ ClientHello                        │
  │ ─────────────────────────────────► │
  │                                    │
  │                       ServerHello  │
  │                     {Certificate}  │
  │             {CertificateRequest}   │  ← mTLS only
  │             {CertificateVerify}    │
  │                        {Finished}  │
  │ ◄───────────────────────────────── │
  │                                    │
  │ {Certificate}                      │  ← client sends its cert
  │ {CertificateVerify}                │  ← proves private key possession
  │ {Finished}                         │
  │ ─────────────────────────────────► │
  │                                    │
  │ ◄─────────────────────────────────► │
  │      Application Data (encrypted)   │
```

### Certificate Chain Validation

The server validates the client's certificate chain:

```
Client certificate presented: CN=service-orders
  │ signed by
Intermediate CA: CN=Internal Services CA
  │ signed by
Root CA: CN=Corp Root CA
  │ self-signed, in the server's trust store

Checks:
✓ Every signature in the chain is valid
✓ Root CA is in the trust store
✓ No certificate is revoked (OCSP/CRL)
✓ No certificate is expired
✓ The client certificate has the "TLS Web Client Authentication" extension
✓ The CN or SAN matches the expected identity (if strict verification)
```

## What is it used for?

- **Service mesh**: Istio, Linkerd inject sidecars that automatically terminate mTLS for each pod.
- **Internal APIs**: backend-to-backend APIs use mTLS to ensure that only authorized services can
  call.
- **Client VPN**: some VPN clients (OpenVPN, WireGuard via plugins) use mTLS or client certs.
- **IoT to gateway**: IoT devices authenticate to the gateway with their embedded certificate.
- **Zero Trust Network Access (ZTNA)**: every connection is authenticated, no "trusted" network.

## Key terms

- **Trust store**: set of trusted Root CAs. The server verifies that the client cert is signed by a
  CA in its trust store.
- **Client certificate**: X.509 certificate presented by the client during the TLS handshake.
- **CertificateVerify**: TLS message where the client proves it holds the private key (signature
  over a transcript of the handshake).
- **ALPN**: Application-Layer Protocol Negotiation. TLS extension to negotiate the application
  protocol (HTTP/2, gRPC...).
- **SNI**: Server Name Indication. TLS extension allowing the client to indicate the target server
  (for virtual hosting).
- **cert-manager**: Kubernetes operator for managing certificates. Common source for provisioning
  mTLS certs.
- **SPIFFE ID**: standard workload identifier used in the URI SAN of mTLS certificates in
  cloud-native environments.

## Challenges: rotation and revocation

**Certificate rotation**: certificates have a limited lifetime (typically 1 year for manual certs, 1
hour for SPIFFE). Rotation must be automated to avoid service outages.

Common tools:
- **cert-manager** (Kubernetes): automatic renewal via ACME, Vault, or an internal CA.
- **HashiCorp Vault**: PKI Secrets Engine that issues and renews certificates.
- **AWS ACM PCA**: AWS-managed Private Certificate Authority.
- **SPIRE**: automatic renewal every hour.

**Revocation**: with short-lived certificates (SPIFFE: 1h), revocation is less critical — a
compromised cert expires quickly. For long-lived certs, CRL or OCSP are necessary.

```
Trade-off:
  Long lifetime   → less rotation, revocation critical
  Short lifetime  → frequent rotation, revocation secondary
                    (SPIFFE/SPIRE recommends 1 hour)
```

## Practical configuration

### Server side (Rust with rustls)

```rust
use rustls::{ServerConfig, AllowAnyAuthenticatedClient, RootCertStore};

let mut root_store = RootCertStore::empty();
// Add the CA authorized to issue client certificates
root_store.add_pem_file(&mut ca_pem_file)?;

let verifier = AllowAnyAuthenticatedClient::new(root_store);

let config = ServerConfig::builder()
    .with_safe_defaults()
    .with_client_cert_verifier(Arc::new(verifier))
    .with_single_cert(cert_chain, private_key)?;
```

### Client side (Rust with reqwest + rustls)

```rust
use reqwest::{Certificate, Identity};

let client_cert = Identity::from_pem(&client_cert_pem)?;
let ca_cert = Certificate::from_pem(&ca_pem)?;

let http_client = reqwest::Client::builder()
    .identity(client_cert)              // client cert to authenticate
    .add_root_certificate(ca_cert)      // server's CA
    .build()?;

let resp = http_client
    .get("https://api.internal.example.com/data")
    .send()
    .await?;
```

## In iam-pdp

```rust
use iam_pdp::workload::mtls::{MtlsConfig, MtlsCredential};
use iam_pdp::Credential;

// Configure mTLS authentication in iam-pdp
let mtls_config = MtlsConfig::builder()
    .trust_store_pem(ca_bundle_pem)
    // Extract the identity from the SPIFFE ID (URI SAN) if present
    .identity_source(IdentitySource::SpiffeId)
    // Otherwise from the CN or the email SAN
    .fallback_source(IdentitySource::CommonName)
    // OCSP check
    .ocsp_check(true)
    .build()?;

// In the middleware (after TLS termination at the server level)
// The client certificate is available in peer_certificates
let peer_cert: Vec<u8> = tls_stream
    .get_ref()
    .peer_certificates()
    .and_then(|c| c.first())
    .map(|c| c.0.clone())
    .ok_or(IamError::MissingCredential)?;

let credential = Credential::ClientCertificate(peer_cert);
let ctx = engine.authenticate(credential).await?;

// For outbound service-to-service calls, iam-pdp can
// provide the client cert to use (from SPIFFE or config)
let outbound_cert = engine
    .workload_identity()
    .get_x509_svid()
    .await?;
```

## References

- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 5280 — X.509 Certificates](https://www.rfc-editor.org/rfc/rfc5280)
- [cert-manager — Kubernetes Certificate Manager](https://cert-manager.io/)
- [HashiCorp Vault PKI Secrets Engine](https://www.vaultproject.io/docs/secrets/pki)
- [Istio — mTLS
  Architecture](https://istio.io/latest/docs/concepts/security/#mutual-tls-authentication)
- [NIST SP 800-207 — Zero Trust
  Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
