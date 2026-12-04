# Kerberos v5

## What is it?

**Kerberos** is a network authentication protocol developed at MIT in the 1980s (Project Athena).
Version 5 (RFC 4120) is the current standard. Its name comes from the three-headed dog of Greek
mythology guarding the underworld.

Kerberos is the core authentication mechanism in **Active Directory** (Microsoft) and is widely used
in Linux/Unix environments (via Heimdal or MIT Kerberos). It provides strong authentication without
passwords ever travelling over the network.

The fundamental principle: a **Key Distribution Center (KDC)** issues cryptographic **tickets** that
clients present to services to prove their identity. Tickets have a limited lifetime and can be
renewed.

## How it works

### Components

```
┌─────────────────────────────────────────────────────────────────┐
│                    KDC (Key Distribution Center)               │
│                                                                 │
│  ┌────────────────────┐    ┌────────────────────────────────┐  │
│  │  AS                │    │  TGS                           │  │
│  │  (Authentication   │    │  (Ticket Granting Service)     │  │
│  │  Service)          │    │                                │  │
│  │                    │    │  Issues Service Tickets        │  │
│  │  Issues the TGT    │    │  on presentation of the TGT    │  │
│  └────────────────────┘    └────────────────────────────────┘  │
│                                                                 │
│  Database: all the principals' secrets                         │
└─────────────────────────────────────────────────────────────────┘

Clients                         Services
(alice, bob, ...)               (HTTP, LDAP, SSH, SQL...)
```

### The 3 Kerberos exchanges

**Exchange 1: AS Exchange (Authentication Service)**

The client obtains a TGT (Ticket Granting Ticket).

```
Client                              KDC (AS)
  │                                     │
  │  AS-REQ:                            │
  │  { username: "alice",               │
  │    service: "krbtgt/EXAMPLE.COM",   │
  │    nonce, timestamp (optional) }    │
  │ ───────────────────────────────────►│
  │                                     │  Check that alice exists
  │                                     │  Derive alice's key from
  │                                     │  her password (AES-256)
  │                                     │
  │  AS-REP:                            │
  │  { TGT encrypted with TGS key,      │
  │    Session Key encrypted with       │
  │    alice's key }                    │
  │ ◄───────────────────────────────────│
  │                                     │
  │  Decrypt with password              │
  │  → obtain Session Key               │
```

**Exchange 2: TGS Exchange (Ticket Granting Service)**

The client obtains a Service Ticket for a specific service.

```
Client                              KDC (TGS)
  │                                     │
  │  TGS-REQ:                           │
  │  { TGT,                             │
  │    Authenticator (encrypted with    │
  │      KDC Session Key) {             │
  │      username, timestamp },         │
  │    service: "http/api.example.com" }│
  │ ───────────────────────────────────►│
  │                                     │  Decrypt TGT
  │                                     │  Verify Authenticator
  │                                     │  Check that alice can
  │                                     │  access the service
  │  TGS-REP:                           │
  │  { Service Ticket encrypted with    │
  │    service key,                     │
  │    Service Session Key encrypted    │
  │    with KDC Session Key }           │
  │ ◄───────────────────────────────────│
```

**Exchange 3: AP Exchange (Application)**

The client authenticates to the service.

```
Client                              Service (HTTP, SSH...)
  │                                     │
  │  AP-REQ:                            │
  │  { Service Ticket,                  │
  │    Authenticator encrypted with     │
  │    Service Session Key }            │
  │ ───────────────────────────────────►│
  │                                     │  Decrypt Service Ticket
  │                                     │  (with its own long-term key)
  │                                     │  Verify Authenticator
  │                                     │  → alice is authenticated!
  │  (optional) AP-REP:                 │
  │  { timestamp + 1, encrypted with    │
  │    Service Session Key }            │
  │ ◄───────────────────────────────────│
  │  → Mutual authentication            │
```

### Tickets and keys

```
TGT (Ticket Granting Ticket):
  Encrypted with the TGS key (only the KDC can read it)
  Contains: { alice, timestamp, lifetime, session_key }
  Duration: typically 8-10 hours
  
Service Ticket:
  Encrypted with the service key (only the service can read it)
  Contains: { alice, timestamp, lifetime, service_session_key }
  Duration: typically 8-10 hours
  
Authenticator:
  Encrypted with the session key (proves the client possesses the session key)
  Contains: { alice, timestamp }
  Single use: the service rejects Authenticators with the same timestamp
```

### Cross-realm authentication

Kerberos supports federation between domains (realms) via trust relationships:

```
CORP.EXAMPLE.COM ←──── trust ────► PARTNER.EXAMPLE.ORG

Alice (CORP) wants to access a service in PARTNER:
  1. TGT in CORP.EXAMPLE.COM
  2. TGS-REQ for krbtgt/PARTNER@CORP (cross-realm TGT)
  3. TGS-REQ in PARTNER for the service
  4. Service Ticket in PARTNER
```

## What is it used for?

- **Active Directory**: Kerberos is AD's native authentication protocol since Windows 2000. Every
  connection to a network share, service, or AD-aware application uses Kerberos.
- **Linux PAM**: integration with AD or an MIT Kerberos KDC for SSO.
- **SSH**: Kerberos + GSSAPI enables SSH SSO (no SSH password if the TGT is valid).
- **Distributed services**: NFS with Kerberos, LDAP with SASL/GSSAPI.
- **Delegation**: Kerberos constrained delegation lets a service act "on behalf of a user"
  (impersonation).

## Key terms

- **Principal**: identity in Kerberos. Format: `alice@EXAMPLE.COM` (user) or
  `http/api.example.com@EXAMPLE.COM` (service).
- **Realm**: Kerberos domain (always uppercase by convention). Equivalent to the AD domain.
- **TGT (Ticket Granting Ticket)**: ticket obtained after initial authentication, valid for
  requesting Service Tickets.
- **Service Ticket**: ticket granting access to a specific service.
- **KDC (Key Distribution Center)**: central server combining AS and TGS.
- **Keytab**: file containing a service's long-term keys. Used by services to decrypt Service
  Tickets.
- **GSSAPI**: Generic Security Services API. Standard interface for using Kerberos from
  applications.
- **Delegation**: ability for a service to obtain additional tickets on behalf of a user.

## In iam-pdp

`iam-pdp` can validate Kerberos tokens (SPNEGO/GSSAPI) presented by clients:

```rust
use iam_pdp::network::kerberos::{
    KerberosValidator, KerberosConfig, SpnegoToken,
};
use iam_pdp::Credential;

// Kerberos configuration
let krb_config = KerberosConfig {
    // Service principal name of the application
    service_principal: "HTTP/api.example.com@EXAMPLE.COM".to_string(),
    // Path of the keytab containing the service key
    keytab_path: "/etc/iam/api.keytab".to_string(),
    // KDC for validation
    kdc: "kdc.example.com:88".to_string(),
    // Default realm
    default_realm: "EXAMPLE.COM".to_string(),
};

let krb_validator = KerberosValidator::new(krb_config)?;

// In the middleware: extract the SPNEGO token from the header
// Authorization: Negotiate <base64 SPNEGO token>
let spnego_token: Vec<u8> = extract_spnego_token(&req)?;

let credential = Credential::Kerberos(spnego_token);
let ctx = engine.authenticate(credential).await?;

// ctx.subject() → "alice@EXAMPLE.COM"
// ctx.attributes().get("krb.realm") → "EXAMPLE.COM"
// No password on the network: the client proved its identity
// via the Service Ticket encrypted with the service's long-term key

// For Active Directory integration
let ad_config = KerberosConfig {
    service_principal: "HTTP/api.example.com@CORP.EXAMPLE.COM".to_string(),
    keytab_path: "/etc/krb5.keytab".to_string(),
    kdc: "dc01.corp.example.com:88".to_string(),
    default_realm: "CORP.EXAMPLE.COM".to_string(),
};
```

## References

- [RFC 4120 — Kerberos v5](https://www.rfc-editor.org/rfc/rfc4120)
- [MIT Kerberos Documentation](https://web.mit.edu/kerberos/krb5-latest/doc/)
- [Heimdal Kerberos](https://github.com/heimdal/heimdal)
- [Microsoft — Kerberos in Active
  Directory](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-kerberos)
- [RFC 2743 — GSSAPI](https://www.rfc-editor.org/rfc/rfc2743)
- [RFC 4178 — SPNEGO (Simple and Protected GSSAPI Negotiation
  Mechanism)](https://www.rfc-editor.org/rfc/rfc4178)
