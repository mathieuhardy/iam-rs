# ACME: Automatic Certificate Management Environment

## What is it?

**ACME** (Automatic Certificate Management Environment, RFC 8555) is a protocol that fully automates
obtaining, renewing and revoking TLS certificates from a Certificate Authority. It was developed by
the ISRG (Internet Security Research Group) to power **Let's Encrypt**, the free CA that
revolutionized HTTPS deployment in 2015.

Before ACME, obtaining a TLS certificate required costly manual processes (filling in forms, sending
emails, waiting for validation) that took days. ACME reduces this to a few seconds, fully automated.

ACME is now supported by many CAs (Let's Encrypt, ZeroSSL, Buypass, DigiCert) and by the whole tool
ecosystem (Certbot, Caddy, Traefik, cert-manager).

## How it works

### Full flow: account → order → challenge → finalize → certificate

```
ACME Client                           ACME Server (CA)
    │                                       │
    │  1. Create or retrieve an account     │
    │  POST /acme/new-account               │
    │  { "contact": ["mailto:admin@..."],   │
    │    "termsOfServiceAgreed": true }     │
    │ ─────────────────────────────────────►│
    │  ← Account URL                        │
    │                                       │
    │  2. Submit a certificate order        │
    │  POST /acme/new-order                 │
    │  { "identifiers": [                   │
    │      {"type": "dns", "value": "example.com"} │
    │  ]}                                   │
    │ ─────────────────────────────────────►│
    │  ← Order + list of Authorizations     │
    │                                       │
    │  3. Solve the challenges              │
    │  GET /acme/authz/xxx                  │
    │ ─────────────────────────────────────►│
    │  ← { challenges: [HTTP-01, DNS-01] }  │
    │                                       │
    │  4. Satisfy the chosen challenge      │
    │  (place the file or create the TXT)   │
    │                                       │
    │  5. Notify the CA                     │
    │  POST /acme/challenge/xxx             │
    │ ─────────────────────────────────────►│
    │  ← Challenge validated                │
    │                                       │
    │  6. Finalize the order (CSR)          │
    │  POST /acme/order/xxx/finalize        │
    │  { "csr": "<base64url DER>" }         │
    │ ─────────────────────────────────────►│
    │  ← Order status: valid               │
    │                                       │
    │  7. Download the certificate          │
    │  POST /acme/order/xxx/certificate     │
    │ ─────────────────────────────────────►│
    │  ← PEM certificate (chain included)  │
```

### The 3 challenge types

**HTTP-01**:
- Prove control of the domain by serving a specific file on port 80.
- File: `http://example.com/.well-known/acme-challenge/<token>`
- Content: `<token>.<account_key_thumbprint>`
- **Limitations**: does not work for wildcards. Requires port 80 to be reachable.

**DNS-01**:
- Create a DNS TXT record: `_acme-challenge.example.com`
- Value: `Base64URL(SHA256(<token>.<thumbprint>))`
- **Advantages**: works for wildcards (`*.example.com`). Does not require an open port.
- **Drawbacks**: requires API access to the DNS. DNS propagation delay.

**TLS-ALPN-01**:
- Prove control of the domain via a TLS connection on port 443.
- The server presents a self-signed certificate with a SAN containing the challenge.
- Used by tools like Caddy.

### Wildcard certificates with DNS-01

Wildcard certificates (`*.example.com`) cover all direct subdomains. They can only be obtained via
DNS-01 (it is the only way to prove control of the domain without HTTP access to each subdomain).

```
Challenge for *.example.com:
  _acme-challenge.example.com. IN TXT "Base64URL(SHA256(token.thumbprint))"

Resulting certificate:
  SAN: DNS:*.example.com, DNS:example.com
  → covers api.example.com, app.example.com, etc.
  → does NOT cover sub.sub.example.com
```

## What is it used for?

- **Automatic TLS certificates** for web servers (Nginx, Caddy, Traefik).
- **Automatic renewal**: Let's Encrypt certificates expire after 90 days. ACME allows renewal
  without human intervention.
- **Internal PKI**: CAs like Step CA, Vault PKI and NetBox support ACME for internal PKIs.
- **Kubernetes**: cert-manager uses ACME to issue TLS certificates for Ingresses.

## Key terms

- **Account**: identity of the ACME client (EC/RSA key pair, identified by URL).
- **Order**: certificate request for one or more identifiers (domains).
- **Authorization**: process of validating control of an identifier.
- **Challenge**: proof mechanism (HTTP-01, DNS-01, TLS-ALPN-01).
- **CSR (Certificate Signing Request)**: signed request containing the public key and the desired
  SANs.
- **JWS (JSON Web Signature)**: ACME uses JWS to sign all its requests.
- **Nonce**: single-use value included in each request to prevent replays.

## Automatic renewal

Let's Encrypt issues certificates valid for 90 days. Renewal should be done around day 60 (30 days
before expiry).

```
Day 0 : Certificate issued (valid for 90 days)
Day 60: Renewal triggered (30 days ahead)
         → New certificate valid for 90 days
         → Old cert still valid during the transition
Day 90: Old certificate expires
```

Certbot (the official client) installs a cron job or systemd timer that checks and renews
automatically.

## In iam-pdp

`iam-pdp` can use ACME to obtain its own TLS certificates or to manage certificates on behalf of its
services:

```rust
use iam_pdp::pki::acme::{AcmeClient, AcmeConfig, ChallengeType, DnsProvider};

// ACME configuration
let acme_config = AcmeConfig {
    directory_url: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
    // Contact email (expiry notifications)
    contact: vec!["mailto:admin@example.com".to_string()],
    // Storage path for the ACME account
    account_storage: AcmeAccountStorage::file("/etc/iam/acme-account.json"),
};

let acme = AcmeClient::new(acme_config)?;

// Obtain a certificate with HTTP-01
let cert = acme
    .request_certificate(
        vec!["api.example.com".to_string()],
        ChallengeType::Http01 {
            // Callback to serve the challenge file
            serve_challenge: Box::new(|token, key_auth| async move {
                challenge_store.set(token, key_auth).await
            }),
        },
    )
    .await?;

// Obtain a wildcard with DNS-01
let wildcard_cert = acme
    .request_certificate(
        vec!["*.example.com".to_string(), "example.com".to_string()],
        ChallengeType::Dns01 {
            // DNS provider (Cloudflare, Route53, etc.)
            dns_provider: Box::new(CloudflareDnsProvider::new(cf_api_token)),
        },
    )
    .await?;

// Automatic renewal
engine
    .pki()
    .schedule_renewal(cert.id, Duration::days(30))
    .await?;
```

## References

- [RFC 8555 — ACME](https://www.rfc-editor.org/rfc/rfc8555)
- [Let's Encrypt — How It Works](https://letsencrypt.org/how-it-works/)
- [Certbot — Official EFF ACME client](https://certbot.eff.org/)
- [cert-manager — ACME for Kubernetes](https://cert-manager.io/docs/configuration/acme/)
- [ZeroSSL — Let's Encrypt alternative](https://zerossl.com/)
- [Step CA — Internal PKI with ACME](https://smallstep.com/docs/step-ca/)
