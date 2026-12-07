# SCEP: Simple Certificate Enrollment Protocol

## What is it?

**SCEP** (Simple Certificate Enrollment Protocol) is a PKI certificate management protocol
originally developed by **Cisco Systems** in the 1990s for the automatic enrollment of network
equipment (routers, switches, VPN gateways). Despite its proprietary origins and its security
limitations, SCEP has remained the most universally supported protocol for certificate enrollment on
mobile devices (MDM), IoT equipment, and network infrastructure.

RFC 8894 (Simple Certificate Enrollment Protocol) was published in 2020, officially standardizing
what was previously a de facto protocol defined by Cisco documentation.

## How it works

### HTTP transport

SCEP uses plain HTTP (or HTTPS). Operations are encoded in GET or POST parameters:

```
GET /scep?operation=GetCACert&message=CAIdentifier
GET /scep?operation=GetCACaps
POST /scep?operation=PKIOperation  (message in the body)
```

### Challenge Password

Initial authentication relies on a **challenge password**: a secret shared out-of-band between the
CA and the client. The client includes this password, encrypted, in its enrollment request.

```
1. The administrator creates an account in the CA with a challenge password
2. The challenge is communicated out-of-band to the device (config, QR code...)
3. The device includes this challenge in the PKCS#10 CSR
4. The CA verifies the challenge before issuing the certificate
```

### SCEP operations

**GetCACert**: retrieve the CA certificate(s).

```
GET /scep?operation=GetCACert&message=

Response:
  - If a single CA: application/x-x509-ca-cert (DER)
  - If a CA chain: application/x-x509-ca-ra-cert (PKCS#7)
```

**GetCACaps**: discover the SCEP server's capabilities.

```
GET /scep?operation=GetCACaps

Response (plain text):
  Renewal
  SHA-512
  AES
  POSTPKIOperation
  SCEPStandard
```

**PKIOperation** (GetCertInitial, GetCert, GetCRL): main PKI operations.

```
SCEP enrollment flow:
                                             
Client                        SCEP Server (CA/RA)
  │                                   │
  │  1. GetCACert                     │
  │ ─────────────────────────────────►│
  │  ← CA cert (DER or PKCS#7)       │
  │                                   │
  │  2. Generate private key + CSR    │
  │                                   │
  │  3. POST PKIOperation              │
  │  (CMS message encrypted with      │
  │   CA public key + signed with     │
  │   temporary self-signed cert)     │
  │  Body: PKCS#7 PKIMessage          │
  │   - Type: PKCSReq (CSR)           │
  │   - Challenge password (encrypted)│
  │ ─────────────────────────────────►│
  │                                   │  Verify challenge
  │                                   │  Validate the CSR
  │                                   │  Issue certificate
  │  ← PKCS#7 response:              │
  │    - CertRep with certificate     │
  │    - Or PENDING if manual         │
  │      approval is required         │
  │                                   │
  │  (If PENDING) Polling:            │
  │  POST PKIOperation                │
  │  (Type: GetCertInitial)           │
  │ ─────────────────────────────────►│
  │  ← Certificate or still PENDING   │
```

### Message encryption

SCEP uses CMS (Cryptographic Message Syntax, RFC 5652) to secure the exchanges:

- The CSR is **encrypted** with the CA's public key (DES3 or AES-256).
- The CMS message is **signed** by the client (with a temporary self-signed certificate for the
  first enrollment).
- The response is encrypted and signed by the CA.

**Supported algorithms**:
- Encryption: DES3 (legacy), AES-128, AES-256.
- Signature: MD5 (legacy), SHA-1 (legacy), SHA-256, SHA-512.
- Always use AES-256 and SHA-256+ for new deployments.

## What is it used for?

- **MDM (Mobile Device Management)**: iOS and Android natively support SCEP for enrolling enterprise
  WiFi certificates (WPA2-Enterprise EAP-TLS) via MDM (Jamf, Microsoft Intune, Apple DEP).
- **Cisco/other network equipment**: IOS, NX-OS, Palo Alto Networks natively support SCEP.
- **IoT**: resource-constrained devices able to make simple HTTP requests.
- **VPN clients**: some VPN clients use SCEP to obtain their authentication certificate.

## Key terms

- **PKIOperation**: main SCEP operation. Types: PKCSReq (enrollment), GetCertInitial (polling),
  GetCert (retrieval), GetCRL.
- **Challenge password**: secret shared out-of-band to authenticate the initial enrollment. Included
  in the CSR.
- **CMS/PKCS#7**: signed/encrypted cryptographic message format used by SCEP.
- **PENDING**: status returned when manual approval is required.
- **GetCACaps**: capability discovery (supported algorithms, features).
- **Self-signed certificate**: temporary self-signed certificate that the client creates to sign its
  first SCEP request.
- **CertRep**: response message containing the issued certificate.

## SCEP limitations

SCEP has several limitations inherited from its design in the 1990s:

1. **Weak challenge password**: typically a simple password. If intercepted, it allows requesting
   fraudulent certificates.
2. **DES3 and MD5 still supported**: make sure strong algorithms are configured.
3. **No native secure transport**: SCEP was designed for HTTP, HTTPS is an add-on (GetCACaps:
   `POSTPKIOperation`).
4. **Synchronous polling**: manual approval requires polling, no push notification.
5. **No standard revocation**: GetCRL is available but revocation push is not provided for.

## In iam-pdp

```rust
use iam_pdp::pki::scep::{ScepClient, ScepConfig, ScepOperation};

// SCEP client
let scep_config = ScepConfig {
    server_url: "https://ca.example.com/scep".to_string(),
    // CA identifier (often empty or the CA name)
    ca_identifier: "".to_string(),
    // Challenge password provided out-of-band by the administrator
    challenge_password: "one-time-registration-password".to_string(),
    // Algorithms to use (always the modern ones)
    encryption_algorithm: ScepEncryption::Aes256,
    signature_algorithm: ScepSignature::Sha256WithRsa,
};

let scep = ScepClient::new(scep_config)?;

// 1. Retrieve the CA certs
let ca_certs = scep.get_ca_cert().await?;
let capabilities = scep.get_ca_caps().await?;

// 2. Enrollment
let (private_key, csr) = generate_rsa_key_and_csr("CN=device-mobile-001")?;

let result = scep
    .enroll(csr, private_key)
    .await?;

match result {
    ScepResult::Issued(cert) => {
        // Certificate issued immediately
        println!("Certificate issued: {}", cert.serial());
    }
    ScepResult::Pending(transaction_id) => {
        // Manual approval required, polling needed
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if let Some(cert) = scep.poll_pending(&transaction_id).await? {
                println!("Certificate issued after approval");
                break;
            }
        }
    }
}

// 3. Renewal (re-enrollment with the existing cert)
let (new_key, new_csr) = generate_rsa_key_and_csr("CN=device-mobile-001")?;
// For renewal, the challenge is not needed
// (the existing cert is used to sign the PKCSReq)
let renewed = scep.reenroll(new_csr, new_key, &existing_cert, &existing_key).await?;
```

## References

- [RFC 8894 — Simple Certificate Enrollment Protocol](https://www.rfc-editor.org/rfc/rfc8894)
- [Apple — MDM Protocol Reference —
  SCEP](https://developer.apple.com/documentation/devicemanagement/implementing-certificate-enrollment)
- [Microsoft Intune — SCEP
  Profile](https://learn.microsoft.com/en-us/mem/intune/protect/certificates-scep-configure)
- [Cisco — SCEP Configuration
  Guide](https://www.cisco.com/c/en/us/td/docs/ios/sec_user_services/configuration/guide/convert/sec_enroll_certs_xe_book/sec_pki_scep.html)
- [NDES (Network Device Enrollment Service) —
  Microsoft](https://learn.microsoft.com/en-us/mem/intune/protect/certificate-authority-add-scep-overview)
