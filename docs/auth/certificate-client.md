# Client certificate authentication

## What is it?

Client certificate authentication (or **mTLS**, mutual TLS) is a strong authentication method where
the client presents an X.509 certificate during the TLS connection setup, in addition to the usual
server certificate.

In standard TLS, only the server proves its identity to the client. In **mTLS**, both parties
authenticate each other. It is a form of PKI (Public Key Infrastructure) applied to authentication.

Client certificates are used in two main contexts:
- **Enterprise user authentication**: employees receive a certificate on their workstation or smart
  card.
- **Service-to-service authentication**: each microservice has a certificate that identifies it.

## How it works

### mTLS handshake

```
Client                              Server
  │                                    │
  │  1. ClientHello                    │
  │ ─────────────────────────────────► │
  │                                    │
  │  2. ServerHello                    │
  │     Certificate (server)           │
  │     CertificateRequest ◄── new     │
  │ ◄───────────────────────────────── │
  │                                    │
  │  3. Certificate (client)           │
  │     CertificateVerify              │
  │     (signature with private key)   │
  │ ─────────────────────────────────► │
  │                                    │
  │  4. Validation of the trust chain  │
  │     of the client cert             │
  │ ◄───────────────────────────────── │
  │                                    │
  │  5. Finished / Application Data    │
  │ ◄──────────────────────────────── ► │
```

**What the server verifies:**
1. The certificate is signed by a trusted CA (trust chain)
2. The certificate is not revoked (CRL or OCSP)
3. The certificate is not expired
4. The `Common Name` or the `Subject Alternative Name` matches the expected identity
5. The client actually holds the corresponding private key (via `CertificateVerify`)

### X.509 certificate structure

```
Certificate:
    Data:
        Version: 3
        Serial Number: 01:23:45:67:89:ab:cd:ef
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: CN=Intermediate CA, O=Example Corp, C=FR
        Validity:
            Not Before: 2024-01-01 00:00:00 UTC
            Not After:  2025-01-01 00:00:00 UTC
        Subject: CN=alice@example.com, O=Example Corp
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
            EC Public Key: (256 bit)
        X509v3 extensions:
            X509v3 Key Usage: Digital Signature
            X509v3 Extended Key Usage: TLS Web Client Authentication
            X509v3 Subject Alternative Name: email:alice@example.com
            X509v3 CRL Distribution Points: http://crl.example.com/int.crl
            Authority Information Access:
                OCSP - http://ocsp.example.com/
```

### Trust chain validation

```
Root CA (self-signed, in the trust store)
    └── Intermediate CA (signed by Root CA)
            └── Client Certificate (signed by Intermediate CA)
```

Validation walks up the chain to the Root CA. The server must configure its trust store with the CAs
authorized to issue client certificates.

## What is it used for?

- **Service-to-service**: each microservice proves its identity via its certificate (see
  SPIFFE/SPIRE).
- **VPN access**: VPN clients authenticate with a certificate rather than a password.
- **B2B APIs**: a partner authenticates to an API with its organization certificate.
- **Smartcard**: in enterprises, the private key is stored in the card, and the user authenticates
  with a PIN.
- **IoT**: devices authenticate with their embedded certificate.

## Key terms

- **X.509**: ITU-T standard defining the PKI certificate format.
- **Subject**: identity of the certificate holder (CN, O, OU, C...).
- **Issuer**: CA that signed the certificate.
- **SAN (Subject Alternative Name)**: X.509 extension containing alternative names (email, DNS, IP,
  SPIFFE URI...).
- **CRL (Certificate Revocation List)**: signed list of revoked certificates. Can be downloaded
  periodically.
- **OCSP (Online Certificate Status Protocol)**: real-time verification of a certificate's status.
- **OCSP Stapling**: the TLS server downloads and caches the OCSP response, and includes it in the
  handshake (reduces latency).
- **Certificate pinning**: explicit configuration of accepted certificates or CAs, without trusting
  the system trust store.
- **mTLS**: TLS with mutual authentication (client + server).
- **Trust store**: set of trusted Root CAs.

## Revocation: CRL vs OCSP

**CRL**:
- Complete list of revoked certificates, published periodically (often every 24h).
- Can be large for big PKIs.
- Revocation latency = delay until the next publication.
- Works offline once downloaded.

**OCSP**:
- Real-time request for each certificate.
- Near-immediate revocation latency.
- Network dependency (what to do if the OCSP responder is unavailable?).
- Privacy risk: the OCSP server sees which certificates are being checked.

**OCSP Stapling**:
- The TLS server (not the client) queries the OCSP responder regularly.
- The signed response is included in the TLS handshake.
- No network dependency on the client side.
- Best approach in most cases.

## In iam-pdp

```rust
use iam_pdp::auth::certificate::{
    ClientCertificateExtractor, CertificateValidator, TrustStore,
};
use iam_pdp::Credential;

// Certificate validator configuration
let trust_store = TrustStore::from_pem_file("/etc/iam/client-ca-chain.pem")?;
let validator = CertificateValidator::builder()
    .trust_store(trust_store)
    // Check revocation via OCSP
    .ocsp_check(true)
    // Fall back to CRL if OCSP is unavailable
    .crl_fallback(true)
    // Resolve identity from the Subject or the SAN email
    .identity_from(IdentitySource::SanEmail)
    .build();

// In the middleware: extract the certificate from the request
// (after TLS termination, the cert is in the headers if behind a proxy)
let der_bytes: Vec<u8> = extract_client_cert_from_request(&req)?;

let credential = Credential::ClientCertificate(der_bytes);
let ctx = engine.authenticate(credential).await?;

// ctx.subject() → "alice@example.com" (extracted from the SAN)
// ctx.assurance_level() → AssuranceLevel::Aal2 (private key possession)
// ctx.attributes().get("cert.issuer") → "CN=Intermediate CA, ..."
```

## References

- [RFC 5280 — Internet X.509 PKI Certificate and CRL
  Profile](https://www.rfc-editor.org/rfc/rfc5280)
- [RFC 6960 — OCSP](https://www.rfc-editor.org/rfc/rfc6960)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) (section on the client certificate)
- [NIST SP 800-63B — AAL3 with hardware
  authenticator](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [SPIFFE — Workload identity via SVID (X.509)](https://spiffe.io/)
