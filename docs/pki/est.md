# EST: Enrollment over Secure Transport

## What is it?

**EST** (Enrollment over Secure Transport, RFC 7030) is a PKI certificate enrollment protocol
carried over HTTPS. It was designed as a modern, simpler alternative to **SCEP** (Simple Certificate
Enrollment Protocol), using contemporary HTTP/REST standards rather than proprietary mechanisms.

EST was published by the IETF in 2013. It is used in enterprise PKI environments, IoT, and network
automation.

## How it works

### HTTPS transport

EST uses HTTPS with optional mTLS for transport. All operations are HTTP requests on standardized
endpoints under `.well-known/est`:

```
Base endpoint: https://est-server.example.com/.well-known/est/

Sub-endpoints:
  /cacerts                → download the CA certificates
  /simpleenroll           → initial enrollment (CSR → certificate)
  /simplereenroll         → renewal
  /fullcmc                → full CMC enrollment (optional)
  /serverkeygen           → server-side key generation (optional)
  /csrattrs               → attributes required in the CSR
```

### Initial enrollment flow

```
Client                              EST Server (RA + CA)
  │                                        │
  │  1. GET /.well-known/est/cacerts       │
  │ ──────────────────────────────────────►│
  │  ← CA certificates (DER multipart)    │
  │                                        │
  │  2. Generate private key + CSR         │
  │                                        │
  │  3. POST /.well-known/est/simpleenroll │
  │     Content-Type: application/pkcs10  │
  │     Authorization: ...                 │
  │     <CSR in DER, base64-encoded>       │
  │ ──────────────────────────────────────►│
  │                                        │  Validate the CSR
  │                                        │  Authenticate the client
  │                                        │  Issue the certificate
  │  ← 200 OK                             │
  │  Content-Type: application/pkcs7-mime  │
  │  <Certificate in DER, base64>          │
```

### Client authentication

EST supports several authentication methods depending on the context:

**For an initial enrollment** (client without an existing certificate):
- HTTP Basic authentication (username/password): simple, but less secure.
- TLS-SRP (Secure Remote Password): more secure.
- Out-of-band authentication: the client presents a voucher or OTP.

**For a re-enrollment** (client with an existing certificate to renew):
- mTLS with the existing certificate: the client presents its current certificate in the TLS
  handshake. The EST Server can then automatically authorize the renewal.

```
Client (with existing cert)         EST Server
  │                                     │
  │  TLS Handshake with client cert     │
  │ ───────────────────────────────────►│
  │  ← TLS established                  │
  │                                     │  Verify client cert:
  │                                     │  - Signed by our CA
  │                                     │  - Not revoked
  │                                     │  - Expiring soon?
  │                                     │
  │  POST /simplereenroll               │
  │  <new CSR>                          │
  │ ───────────────────────────────────►│
  │                                     │  Issue new cert
  │                                     │  (same subject, new key)
  │  ← New certificate                  │
```

### Endpoints in detail

**GET /cacerts**: returns the CA certificates in PKCS#7 format (certs multipart).
```
HTTP/1.1 200 OK
Content-Type: application/pkcs7-mime; smime-type=certs-only
Content-Transfer-Encoding: base64

MIIBYgYJ...
```

**POST /simpleenroll**: initial enrollment with a PKCS#10 CSR.
```
POST /.well-known/est/simpleenroll HTTP/1.1
Authorization: Basic dXNlcjpwYXNz
Content-Type: application/pkcs10
Content-Transfer-Encoding: base64

MIIBWTCCAQMCAQAwMzE...
```

**POST /simplereenroll**: renewal, authenticated by mTLS.
```
POST /.well-known/est/simplereenroll HTTP/1.1
Content-Type: application/pkcs10
Content-Transfer-Encoding: base64

MIIBWTCCAQMCAQAwMzE...  ← new CSR
(client cert present in the TLS handshake)
```

**GET /csrattrs**: attributes required in the CSR (mandatory extensions, key algorithm...).
```json
30 1f 06 09 60 86 48 01 86 f8 42 01 02  ← OID of the required attribute
```

## What is it used for?

- **IoT and embedded**: resource-constrained devices can make simple HTTPS requests.
- **Enterprise PKI**: automatic renewal of machine and server certificates.
- **Network automation**: network equipment (routers, switches) automatically receives its certs
  during Zero Touch provisioning.
- **Cloud-native**: cert-manager supports EST via the `est-issuer` plugin.

## Key terms

- **CSR (Certificate Signing Request)**: signed request containing the public key and the desired
  attributes. PKCS#10 format.
- **PKCS#7 / CMS**: format used for responses containing certificates.
- **TLS-SRP**: Secure Remote Password over TLS. Authentication without a certificate and without a
  transmitted password.
- **Re-enrollment**: renewal of an existing certificate. Can use the existing cert to authenticate.
- **Voucher (RFC 8366)**: manufacturer-signed token proving that a device is legitimate, used for
  secure initial enrollment (BRSKI).

## Difference with SCEP

| Criterion        | SCEP (RFC 8894)            | EST (RFC 7030)              |
|------------------|----------------------------|-----------------------------|
| Age              | 1999 (Cisco), RFC 2019     | 2013                        |
| Transport        | HTTP (not natively secure) | HTTPS (TLS mandatory)       |
| Crypto format    | CMS/PKCS#7                 | PKCS#10, PKCS#7             |
| Initial auth     | Challenge password (SHA1)  | HTTP Basic, mTLS, Voucher   |
| Renewal          | Manual re-enrollment       | /simplereenroll automatic   |
| MDM support      | Universal (Apple, Android) | Growing                     |
| REST/HTTP        | Non-standard               | Native REST                 |

## In iam-pdp

```rust
use iam_pdp::pki::est::{EstClient, EstConfig, EnrollmentMethod};

// EST client
let est_config = EstConfig {
    server_url: "https://est.internal.example.com/.well-known/est".to_string(),
    // EST server CA for TLS validation
    server_ca_pem: include_str!("../certs/est-ca.pem").to_string(),
    // Timeout
    request_timeout: Duration::from_secs(30),
};

let est_client = EstClient::new(est_config)?;

// 1. Retrieve the CA certs
let ca_certs = est_client.get_ca_certs().await?;

// 2. Initial enrollment (with HTTP Basic auth)
let (private_key, csr) = generate_rsa_key_and_csr(
    "CN=device-001, O=Example Corp"
)?;

let cert = est_client
    .simple_enroll(
        &csr,
        EnrollmentMethod::HttpBasic {
            username: "device-001".to_string(),
            password: "registration-token-abc".to_string(),
        },
    )
    .await?;

// 3. Re-enrollment (with the existing cert as auth)
let (new_key, new_csr) = generate_rsa_key_and_csr(
    "CN=device-001, O=Example Corp"
)?;

let renewed_cert = est_client
    .simple_reenroll(
        &new_csr,
        EnrollmentMethod::ClientCertificate {
            cert: &cert,
            key: &private_key,
        },
    )
    .await?;

// iam-pdp integration: use the cert obtained via EST
// for mTLS authentication of workloads
engine
    .workload_identity()
    .set_certificate(cert, private_key)
    .await?;
```

## References

- [RFC 7030 — Enrollment over Secure Transport (EST)](https://www.rfc-editor.org/rfc/rfc7030)
- [RFC 8366 — Voucher for BRSKI (IoT enrollment)](https://www.rfc-editor.org/rfc/rfc8366)
- [RFC 8995 — BRSKI (Bootstrapping Remote Secure Key
  Infrastructures)](https://www.rfc-editor.org/rfc/rfc8995)
- [cert-manager EST Issuer](https://github.com/djblets/certbot-est)
- [libest — Cisco C implementation](https://github.com/cisco/libest)
