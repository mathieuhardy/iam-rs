# IEEE 802.1X and EAP

## What is it?

**IEEE 802.1X** is a port-based network access control standard (Port-Based Network Access Control).
It defines how to authenticate devices before allowing them onto the local network (wired LAN or
WiFi).

**EAP** (Extensible Authentication Protocol, RFC 3748) is the authentication protocol used by
802.1X. It is "extensible" because it defines a general framework that can be instantiated with
different authentication methods (certificates, passwords, tokens...).

802.1X is used in **enterprise WiFi** networks (WPA2/WPA3-Enterprise) and secured enterprise **wired
LANs**.

## How it works

### 802.1X roles

```
Supplicant              Authenticator                Auth Server
(Client device)         (Switch / WiFi AP)           (RADIUS)
     │                        │                           │
     │  EAP Request/Identity  │                           │
     │ ◄──────────────────────│                           │
     │                        │                           │
     │  EAP Response/Identity │                           │
     │  (username@domain)     │                           │
     │ ──────────────────────►│                           │
     │                        │  RADIUS Access-Request    │
     │                        │  (encapsulated EAP message)│
     │                        │ ─────────────────────────►│
     │                        │                           │
     │        (EAP exchange via RADIUS)                   │
     │ ◄──────────────────────────────────────────────── ►│
     │                        │                           │
     │                        │  RADIUS Access-Accept     │
     │                        │  (or Access-Reject)       │
     │                        │ ◄─────────────────────────│
     │  EAP-Success           │                           │
     │ ◄──────────────────────│                           │
     │                        │  Port open!               │
     │ ◄──────────────────────│                           │
```

- **Supplicant**: the client (PC, phone, IoT device). Implemented in the OS (Windows, macOS, Linux
  wpa_supplicant).
- **Authenticator**: the switch or WiFi AP. It controls access to the physical port/WiFi. Does not
  authenticate by itself, relays to RADIUS.
- **Authentication Server**: typically a RADIUS server (FreeRADIUS, Windows NPS, Cisco ISE).

### Main EAP methods

**EAP-TLS (RFC 5216)**: authentication by client certificate + server certificate. The most secure.

```
Advantages:
  - Mutual authentication (certificates on both sides)
  - No password on the network
  - Phishing-resistant (certificate bound to the identity)
  
Drawbacks:
  - PKI required (deployment and management of client certs)
  - More complex to deploy
  
Tunnel: no (direct TLS)
Server auth: certificate
Client auth: certificate
AAL: AAL3 possible (if private key in hardware/TPM)
```

**EAP-TTLS (RFC 5281)**: TLS tunnel to carry an inner method.

```
Phase 1: TLS tunnel establishment
  → SERVER authentication by certificate
  → The client verifies the identity of the RADIUS server
  
Phase 2 (inside the tunnel): client authentication
  → Inner methods: PAP, CHAP, MSCHAPv2, EAP-MD5
  → MSCHAPv2 is the most common

Advantages:
  - No client certificate required
  - Server authentication protects against rogue RADIUS servers
  
Server auth: certificate
Client auth: username/password inside the tunnel
```

**PEAP (Protected EAP)**: similar to EAP-TTLS, developed by Microsoft/Cisco/RSA.

```
Phase 1: TLS tunnel (server authentication by certificate)
Phase 2: inner EAP (usually EAP-MSCHAPv2)

Variants:
  - PEAP-MSCHAPv2: the most common on Windows (Active Directory)
  - PEAP-EAP-TLS : tunnel + client certificate (double auth)
  
Server auth: certificate
Client auth: MSCHAPv2 (username/password or Active Directory)
```

**EAP-FAST (RFC 4851)**: Fast Authentication via Secure Tunneling, developed by Cisco.

```
Uses a PAC (Protected Access Credential) for the tunnel
instead of a server certificate.
Designed for environments without a PKI.
Rarely deployed outside Cisco environments.
```

### WPA2/WPA3-Enterprise

| Mode             | EAP Method   | Typical usage                      |
|------------------|--------------|------------------------------------|
| WPA2-Enterprise  | EAP-TLS      | Companies with a mature PKI         |
| WPA2-Enterprise  | PEAP-MSCHAPv2| Windows/Active Directory companies  |
| WPA2-Enterprise  | EAP-TTLS     | Variety of devices                 |
| WPA3-Enterprise  | EAP-TLS 1.3  | High security, modern              |

## What is it used for?

- **Enterprise WiFi** (WPA2/3-Enterprise): each device is authenticated individually. More secure
  than WPA2-Personal (which uses a shared key).
- **Wired LAN**: a switch with 802.1X only allows authenticated devices on its ports.
- **VPN network**: some VPN clients use EAP for authentication.
- **Conditional access**: with RADIUS, attributes can be sent that place the device in the right
  VLAN according to its identity.

## Key terms

- **NAC (Network Access Control)**: generic term for network access control solutions. 802.1X is one
  of the implementations.
- **VLAN assignment**: the Authentication Server can send a RADIUS attribute indicating which VLAN
  to place the client in.
- **MAB (MAC Authentication Bypass)**: fallback for devices that do not support 802.1X (printers,
  IoT). Authenticates via the MAC address (less secure).
- **WPA2-Enterprise**: WiFi mode using 802.1X for authentication. Each user/device has its own
  credentials.
- **PAC (Protected Access Credential)**: EAP-FAST-specific credential replacing certificates.
- **RADIUS**: the Authentication Server's protocol. See `docs/network/radius.md`.
- **NPS**: Network Policy Server, Microsoft's RADIUS server implementation.

## In iam-pdp

`iam-pdp` can act as a RADIUS backend (via an adapter) to make 802.1X access decisions based on IAM
policies:

```rust
use iam_pdp::network::dot1x::{
    Dot1xContext, EapMethod, NetworkAccessDecision,
};

// iam-pdp as the decision backend for the RADIUS server
// (the RADIUS server relays EAP information to iam-pdp)
async fn handle_dot1x_auth(
    engine: Arc<IamEngine>,
    dot1x_ctx: Dot1xContext,
) -> NetworkAccessDecision {
    // Build the credential from the 802.1X context
    let credential = match dot1x_ctx.eap_method {
        EapMethod::Tls { client_cert } => {
            Credential::ClientCertificate(client_cert)
        }
        EapMethod::PeapMschapv2 { username, response } => {
            Credential::Mschapv2 { username, challenge: dot1x_ctx.challenge, response }
        }
        EapMethod::TtlsPap { username, password } => {
            Credential::Password { username, password }
        }
    };

    match engine.authenticate(credential).await {
        Ok(ctx) => {
            // Evaluate the network access policies
            let network_resource = Resource::network_access(
                dot1x_ctx.ssid.as_deref().unwrap_or("wired"),
                dot1x_ctx.nas_ip,
            );

            match engine.authorize(&ctx, &Action::NETWORK_ACCESS, &network_resource).await {
                Ok(Decision::Allow { .. }) => NetworkAccessDecision::Accept {
                    // Place in the appropriate VLAN according to the role
                    vlan: derive_vlan(&ctx),
                    // Session timeout
                    session_timeout: Duration::from_secs(8 * 3600),
                },
                _ => NetworkAccessDecision::Reject,
            }
        }
        Err(_) => NetworkAccessDecision::Reject,
    }
}
```

## References

- [IEEE 802.1X-2020 Standard](https://standards.ieee.org/ieee/802.1X/7345/)
- [RFC 3748 — EAP](https://www.rfc-editor.org/rfc/rfc3748)
- [RFC 5216 — EAP-TLS](https://www.rfc-editor.org/rfc/rfc5216)
- [RFC 5281 — EAP-TTLS](https://www.rfc-editor.org/rfc/rfc5281)
- [RFC 7170 — TEAP (Tunnel EAP)](https://www.rfc-editor.org/rfc/rfc7170)
- [FreeRADIUS — Open source RADIUS server](https://freeradius.org/)
- [hostapd / wpa_supplicant — Linux 802.1X implementations](https://w1.fi/)
