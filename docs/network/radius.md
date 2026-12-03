# RADIUS

## What is it?

**RADIUS** (Remote Authentication Dial In User Service, RFC 2865/2866) is a client-server network protocol providing authentication, authorization and accounting (AAA) for users accessing a network. It was developed by Livingston Enterprises in 1991 to handle dial-up connections, and has remained the dominant standard for network authentication.

RADIUS is used by ISPs, enterprise WiFi networks (802.1X), VPNs, and network equipment as a centralized authentication backend.

## How it works

### Architecture

```
Client (NAS)                    RADIUS Server
(Switch, AP, VPN GW)            (FreeRADIUS, NPS, Cisco ISE)
      │                                    │
      │  UDP port 1812 (auth)              │
      │  UDP port 1813 (accounting)        │
      │                                    │
      │  Access-Request                    │
      │ ─────────────────────────────────► │
      │  (User-Name, User-Password,        │
      │   NAS-IP, NAS-Port, etc.)          │
      │                                    │  Authenticate
      │                                    │  Check policies
      │  Access-Accept / Access-Reject /   │
      │  Access-Challenge                  │
      │ ◄───────────────────────────────── │
      │                                    │
      │  (If Access-Accept)                │
      │  Accounting-Request (Start)        │
      │ ─────────────────────────────────► │
      │  Accounting-Response               │
      │ ◄───────────────────────────────── │
      │                                    │
      │  ... session in progress ...       │
      │                                    │
      │  Accounting-Request (Stop)         │
      │ ─────────────────────────────────► │
```

**NAS (Network Access Server)**: the network device (switch, WiFi AP, VPN server) that receives the user's connection and queries RADIUS.

### RADIUS packets

| Code | Name                  | Direction   | Description                              |
|------|-----------------------|-------------|------------------------------------------|
| 1    | Access-Request        | NAS → Srv   | Authentication request                   |
| 2    | Access-Accept         | Srv → NAS   | Authentication succeeded + attributes    |
| 3    | Access-Reject         | Srv → NAS   | Authentication denied                    |
| 4    | Accounting-Request    | NAS → Srv   | Session start/stop/interim               |
| 5    | Accounting-Response   | Srv → NAS   | Accounting acknowledgment                |
| 11   | Access-Challenge      | Srv → NAS   | MFA challenge (OTP, etc.)               |

### Important RADIUS attributes

| Attribute           | Type   | Description                                     |
|---------------------|--------|-------------------------------------------------|
| User-Name (1)       | String | User identifier                                 |
| User-Password (2)   | String | **RC4-encrypted** password (see below)          |
| NAS-IP-Address (4)  | IP     | NAS IP address                                  |
| NAS-Port (5)        | Int    | Physical port of the NAS                        |
| Reply-Message (18)  | String | Message to display to the user                  |
| State (24)          | Binary | Links an Access-Challenge to its response       |
| Session-Timeout (27)| Int    | Maximum session duration in seconds             |
| Called-Station-Id (30) | String | MAC/SSID of the WiFi AP                      |
| Calling-Station-Id (31) | String | MAC of the client device                    |
| NAS-Identifier (32) | String | NAS name                                        |
| Tunnel-Type (64)    | Int    | For VLAN assignment (VLAN = 13)                 |
| Tunnel-Medium-Type (65)| Int | 802 for VLAN                                    |
| Tunnel-Private-Group-Id (81)| String | VLAN number                            |
| EAP-Message (79)    | Binary | EAP payload (for 802.1X)                        |
| Message-Authenticator (80)| Binary | HMAC-MD5 of the whole packet (mandatory with EAP)|

### Password encryption (User-Password)

RADIUS uses a home-grown "encryption" mechanism for the password, based on MD5 and the shared secret:

```
MD5(shared_secret || authenticator) XOR password[0:16]
MD5(shared_secret || previous_block) XOR password[16:32]
...

Weaknesses:
  - RC4/XOR with MD5: breakable via collision attack
  - The shared secret is critical: if it leaks, all passwords are compromised
  - EAP-Message with Message-Authenticator mitigates the risks
```

### RADIUS Accounting (RFC 2866)

RADIUS accounting makes it possible to trace network sessions:

```
Accounting-Request (Acct-Status-Type = Start):
  → Start of session
  
Accounting-Request (Acct-Status-Type = Interim-Update):
  → Periodic update (bytes transferred, duration)
  
Accounting-Request (Acct-Status-Type = Stop):
  → End of session, full statistics
  Acct-Session-Time, Acct-Input-Octets, Acct-Output-Octets
  Acct-Terminate-Cause (User-Request, Admin-Reset, Idle-Timeout...)
```

## What is it used for?

- **Enterprise WiFi** (802.1X): central RADIUS server to authenticate all WiFi devices.
- **VPN**: VPN concentrators (Cisco ASA, PAN, OpenVPN) delegate auth to RADIUS.
- **Network equipment access**: network administrators authenticate to switches/routers via RADIUS.
- **ISP dial-up / PPPoE**: subscriber authentication (although RADIUS was designed for this, its use is now declining).

## Security: weaknesses and mitigations

**Historical weaknesses**:
- Unsecured UDP transport by default (can be sniffed on the network)
- Password encryption based on MD5 (weak)
- No authentication of Access-Request packets without EAP

**Mitigations**:
- **RadSec (RADIUS over TLS, RFC 6614)**: replaces UDP with TLS/TCP. Strong transport encryption.
- **Message-Authenticator**: mandatory for EAP exchanges. HMAC-MD5 over the whole packet.
- **Dedicated network**: put RADIUS on an isolated management network.
- **IPsec**: encrypted tunnel between NAS and RADIUS Server.

## Key terms

- **NAS (Network Access Server)**: device that controls network access and queries RADIUS.
- **Shared Secret**: key shared between NAS and RADIUS Server. Critical for security.
- **Authenticator**: 16-byte random value in each RADIUS packet. Used for encryption and integrity.
- **VSA (Vendor Specific Attributes)**: proprietary attributes for extensions (Cisco-AV-Pair, Microsoft-CHAP, etc.).
- **RadSec**: RADIUS over TLS/TCP, RFC 6614. Replaces UDP for transport security.
- **DIAMETER**: successor to RADIUS, more modern and secure. Used in mobile networks (4G/5G).

## In iam-pdp

`iam-pdp` can be exposed as an authentication backend for FreeRADIUS via the `rlm_rest` or `rlm_python` module:

```rust
use iam_pdp::network::radius::{
    RadiusRequest, RadiusResponse, RadiusPacketType,
};

// Handler for an incoming Access-Request
// (via an HTTP wrapper between FreeRADIUS rlm_rest and iam-pdp)
async fn handle_radius_access_request(
    engine: Arc<IamEngine>,
    radius_req: RadiusRequest,
) -> RadiusResponse {
    // Build the credential from the RADIUS request
    let credential = if let Some(eap_msg) = radius_req.attribute(79) {
        // EAP packet (802.1X)
        Credential::Eap(eap_msg)
    } else if let Some(password) = radius_req.user_password() {
        // PAP/CHAP
        Credential::Password {
            username: radius_req.user_name().unwrap_or_default(),
            password,
        }
    } else {
        return RadiusResponse::reject("Missing credentials");
    };

    match engine.authenticate(credential).await {
        Ok(ctx) => {
            // Build the Access-Accept with the return attributes
            let mut accept = RadiusResponse::accept();

            // Assign the VLAN according to the policies
            if let Some(vlan) = compute_vlan(&ctx) {
                accept.set_tunnel_attributes(vlan);
            }

            // Session timeout
            accept.set_attribute(27, ctx.session_timeout().as_secs() as u32);
            accept
        }
        Err(IamError::MfaRequired) => {
            RadiusResponse::challenge("OTP required")
        }
        Err(_) => RadiusResponse::reject("Authentication failed"),
    }
}
```

## References

- [RFC 2865 — RADIUS](https://www.rfc-editor.org/rfc/rfc2865)
- [RFC 2866 — RADIUS Accounting](https://www.rfc-editor.org/rfc/rfc2866)
- [RFC 6614 — RadSec (RADIUS over TLS)](https://www.rfc-editor.org/rfc/rfc6614)
- [FreeRADIUS — Documentation](https://freeradius.org/documentation/)
- [RFC 6733 — DIAMETER (successor to RADIUS)](https://www.rfc-editor.org/rfc/rfc6733)
