# CMP: Certificate Management Protocol

## What is it?

**CMP** (Certificate Management Protocol, RFC 4210) is an enterprise PKI protocol designed for
managing the full lifecycle of X.509 certificates: initial issuance, key update, revocation, and
publication. It is mainly used in corporate environments where the PKI is controlled internally and
compliance requirements are strict.

CMP is far more complete (and complex) than ACME: it covers scenarios that ACME does not touch, such
as key recovery, cross-certification between CAs, and publication in LDAP directories.

It is standardized by the IETF and is used in the automotive sector (PKI for connected vehicles),
industry, and military/government-grade enterprise CAs.

## How it works

### CMP messages

CMP defines specific message types for each operation:

| Message  | Acronym | Description                                       |
|----------|-------|---------------------------------------------------|
| `ir`     | Initial Request | First certificate request (entity without an existing cert) |
| `ip`     | Initial Response | CA's response to an ir |
| `cr`     | Certification Request | Request for an additional certificate |
| `cp`     | Certification Response | Response to cr |
| `kur`    | Key Update Request | Renewal with a new key pair |
| `kup`    | Key Update Response | Response to kur |
| `rr`     | Revocation Request | Revocation request |
| `rp`     | Revocation Response | Revocation confirmation |
| `certConf` | Certificate Confirmation | Acknowledgment of cert receipt by the client |
| `pkiConf`  | PKI Confirmation | End of transaction from the CA |
| `genm`   | General Message | General messages (polling, capabilities) |

### Flow: Initial Request (ir)

```
Client (no certificate)              RA (optional)           CA
     │                                      │                 │
     │  1. Generate private key             │                 │
     │  2. Create PKIMessage (ir)           │                 │
     │     - sender: DN or KeyIdentifier    │                 │
     │     - protection: MAC (shared secret)│                 │
     │       or signature if existing cert  │                 │
     │  ───────────────────────────────────►│                 │
     │                                      │  Verification   │
     │                                      │  ─────────────► │
     │                                      │  ip             │
     │                                      │ ◄───────────────│
     │  ip (response with certificate)      │                 │
     │ ◄────────────────────────────────────│                 │
     │                                      │                 │
     │  3. certConf (acknowledgment)        │                 │
     │ ─────────────────────────────────────────────────────► │
     │                                      │  pkiConf        │
     │ ◄─────────────────────────────────────────────────────  │
```

### Structure of a CMP PKIMessage

CMP uses ASN.1/DER (not XML, not JSON):

```asn1
PKIMessage ::= SEQUENCE {
    header           PKIHeader,
    body             PKIBody,
    protection   [0] PKIProtection OPTIONAL,
    extraCerts   [1] SEQUENCE OF CMPCertificate OPTIONAL
}

PKIHeader ::= SEQUENCE {
    pvno             INTEGER,            -- protocol version
    sender           GeneralName,        -- sender
    recipient        GeneralName,        -- recipient (CA)
    messageTime  [0] GeneralizedTime OPTIONAL,
    protectionAlg[1] AlgorithmIdentifier OPTIONAL,
    senderKID    [2] KeyIdentifier OPTIONAL,
    recipKID     [3] KeyIdentifier OPTIONAL,
    transactionID[4] OCTET STRING OPTIONAL, -- transaction correlation
    senderNonce  [5] OCTET STRING OPTIONAL,
    recipNonce   [6] OCTET STRING OPTIONAL,
    freeText     [7] PKIFreeText OPTIONAL,
    generalInfo  [8] SEQUENCE OF InfoTypeAndValue OPTIONAL
}
```

### CMP over HTTP (RFC 6712)

Recommended transport over HTTPS:

```http
POST /pki/cmp HTTP/1.1
Host: ca.example.com
Content-Type: application/pkixcmp
Content-Length: 1234

<binary DER-encoded PKIMessage>

---

HTTP/1.1 200 OK
Content-Type: application/pkixcmp

<binary DER-encoded PKIMessage response>
```

### CMP Lightweight Profile (RFC 9483)

A simplified version of CMP, published in 2023, for IoT environments and simple use cases. It
reduces complexity while retaining security.

## What is it used for?

- **Enterprise PKI**: centralized certificate issuance for employees, servers, and devices.
- **Automotive PKI (V2X)**: connected vehicles use CMP to obtain their certificates (ITS -
  Intelligent Transportation Systems).
- **Industrial PKI (OT/ICS)**: industrial equipment with long lifecycles.
- **Renewal with a new key (kur)**: distinct from a simple renewal (where the same key is used).

## Key terms

- **RA (Registration Authority)**: intermediate entity that validates requests before forwarding
  them to the CA. Can perform identity verification.
- **ir (Initial Request)**: first request from a client without an existing certificate.
  Authenticated by shared secret.
- **cr (Certification Request)**: certificate request by a client that already has a valid
  certificate.
- **kur (Key Update Request)**: renewal with a **new** key pair (security hardening).
- **PKIProtection**: message protection mechanism (HMAC with shared secret, or signature with
  existing cert).
- **transactionID**: transaction identifier used to correlate request and response in multi-message
  exchanges.

## Difference with ACME

| Criterion           | ACME (RFC 8555)             | CMP (RFC 4210)              |
|---------------------|-----------------------------|-----------------------------|
| Complexity          | Low                         | High                        |
| Format              | JSON/JWS                    | ASN.1/DER                   |
| Validation          | Domain (HTTP/DNS)           | Identity (RA, shared secret)|
| Wildcard            | Via DNS-01                  | Native                      |
| Key recovery        | No                          | Yes                         |
| Revocation          | Basic                       | Full                        |
| Internal PKI        | Via extension (Step CA)     | Native                      |
| IoT / Enterprise    | Simple IoT                  | Enterprise PKI, V2X         |

## In iam-pdp

```rust
use iam_pdp::pki::cmp::{CmpClient, CmpConfig, InitialRequest, KeyUpdateRequest};

// CMP configuration
let cmp_config = CmpConfig {
    ca_url: "https://ca.internal.example.com/pki/cmp".to_string(),
    // RA if present
    ra_url: Some("https://ra.internal.example.com/pki/cmp".to_string()),
    // Shared secret for the initial request (before having a certificate)
    initial_shared_secret: Some(b"my-registration-secret".to_vec()),
    // CA certificate to verify responses
    ca_cert_pem: include_str!("../certs/ca-cert.pem").to_string(),
    // Transaction timeout
    transaction_timeout: Duration::from_secs(30),
};

let cmp = CmpClient::new(cmp_config)?;

// Initial Request: obtain the first certificate
let (private_key, csr) = generate_ec_key_and_csr("CN=service-orders")?;

let issued_cert = cmp
    .initial_request(InitialRequest {
        csr,
        // Shared secret authentication for the first cert
        authentication: CmpAuth::SharedSecret("my-registration-secret"),
        // Extension for V2X certificates: pseudonymous ID
        extensions: vec![],
    })
    .await?;

// Key Update Request: renewal with a new key
let (new_key, new_csr) = generate_ec_key_and_csr("CN=service-orders")?;

let renewed_cert = cmp
    .key_update_request(KeyUpdateRequest {
        old_cert: &issued_cert,
        old_key: &private_key,  // to sign the request
        new_csr,
    })
    .await?;
```

## References

- [RFC 4210 — Certificate Management Protocol](https://www.rfc-editor.org/rfc/rfc4210)
- [RFC 6712 — CMP over HTTP](https://www.rfc-editor.org/rfc/rfc6712)
- [RFC 9483 — Lightweight CMP Profile](https://www.rfc-editor.org/rfc/rfc9483)
- [RFC 9480 — CMP Updates](https://www.rfc-editor.org/rfc/rfc9480)
- [ETSI EN 319 530 — CMP for V2X
  (ITS)](https://www.etsi.org/deliver/etsi_en/319500_319599/31953001/)
