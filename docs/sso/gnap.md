# GNAP: Grant Negotiation and Authorization Protocol

## What is it?

**GNAP** (Grant Negotiation and Authorization Protocol) is an authorization protocol developed at
the IETF as a potential successor to OAuth 2.0. RFC 9635 (GNAP Core) was published in 2024.

GNAP does not aim to replace OAuth 2.0 overnight, but to address structural limitations that OAuth
2.0 cannot fix without breaking compatibility:

- OAuth 2.0 assumes the client can open a browser for redirects.
- OAuth 2.0 natively supports only one access token per request.
- OAuth 2.0 is hard to use for clients that do not control their own URI (IoT, CLI, shared devices).
- OAuth 2.0 flows (Authorization Code, Implicit, Client Credentials...) are separate and
  incompatible.

GNAP unifies all of this in a single negotiation protocol.

## How does it work?

### Core concepts

```
GNAP actors:
  - Client Instance   : the application requesting access
  - Resource Owner    : the user who owns the resources
  - Authorization Server (AS) : negotiates and issues grants
  - Resource Server   : hosts the protected resources
```

### Negotiation flow

GNAP is centered on an initial POST request sent directly to the AS:

```
Client → AS :
POST /tx
{
  "access_token": {
    "access": [
      { "type": "photo-api", "actions": ["read"], "locations": ["https://api.example.com"] }
    ]
  },
  "subject": { "formats": ["id_token", "account"] },
  "client": {
    "key": {
      "proof": "httpsig",
      "jwk": { "kty": "EC", "crv": "P-256", ... }
    }
  },
  "interact": {
    "start": ["redirect"],
    "finish": {
      "method": "redirect",
      "uri": "https://app.example.com/callback",
      "nonce": "LKLTI25DK82FX4T4QFZC"
    }
  }
}
```

The AS can respond immediately (if the grant can be issued without interaction) or request an
interaction:

```
AS → Client :
{
  "interact": {
    "redirect": "https://as.example.com/interact/4CF492MLVMSW9MKMXL",
    "finish": "MBDOFXG4Y5CVJCX821LH"
  },
  "continue": {
    "uri": "https://as.example.com/tx/4CF492MLVMSW9",
    "access_token": { "value": "80UPRY5NM33OMUKMKSKU" },
    "wait": 30
  },
  "instance_id": "7C7C4AZ9KHRS6X63AJAO"
}
```

After interaction (if needed), the client continues the transaction:

```
Client → AS :
POST /tx/4CF492MLVMSW9
{
  "interact_ref": "4IFWWIKYBC2PQ6U56NL1"
}

AS → Client :
{
  "access_token": {
    "value": "OS9M2PMHKUR64TB8N6BW7OZB8CDFONP219RP1LT0",
    "manage": "https://as.example.com/token/PRY5NM33OM4TB8N6BW7OZB8CDFONP219",
    "access": [{ "type": "photo-api", "actions": ["read"] }]
  },
  "subject": {
    "sub_ids": [{ "format": "email", "email": "alice@example.com" }]
  }
}
```

### Clients without a redirect URI

GNAP supports clients that cannot receive redirects:

```json
"interact": {
  "start": ["user_code"],    ← code displayed to the user (like Device Flow)
  "start": ["qr_code"],      ← QR code
  "start": ["app_auth"]      ← mobile deep link
}
```

### Multiple Access Tokens in a single request

```json
"access_token": [
  {
    "label": "token-storage",
    "access": [{ "type": "cloud-storage" }]
  },
  {
    "label": "token-calendar",
    "access": [{ "type": "calendar-api" }]
  }
]

→ Response with two distinct tokens in a single transaction
```

## What is it used for?

- **Browserless clients**: IoT, CLI, kiosks, shared devices.
- **Fine-grained delegation**: specify exactly which resources and which actions.
- **Complex applications**: obtain multiple tokens with different scopes in a single transaction.
- **Token rotation and revocation**: built-in management via the `manage` endpoint.
- **Push-based communication**: the AS can contact the client directly (without redirection).

## Key terms

- **Grant**: authorization granted by the AS after negotiation.
- **Continuation**: mechanism allowing the client to resume an ongoing transaction.
- **Interaction**: user engagement (redirect, user code, QR code...).
- **Instance ID**: client identifier for future transactions.
- **Access descriptor**: precise description of the requested access (type, actions, locations).
- **Key Proof**: method for proving the client possesses its key (httpsig, dpop, etc.).
- **DPoP (Demonstrating Proof of Possession)**: OAuth 2.0 mechanism also supported by GNAP.

## Current status (IETF, 2024)

- **RFC 9635**: GNAP Core Access Token (published in 2024).
- **GNAP Resource Servers**: draft in progress.
- **GNAP Multi-Party**: multi-party support under discussion.

GNAP is an emerging technology. OAuth 2.0 remains the dominant standard. GNAP adoption will depend
on support from the major Identity Providers.

## In iam-pdp

`iam-pdp` can act as a GNAP Authorization Server via its federation engine. Full support is planned
for environments that require GNAP (notably clients without a redirect URI):

```rust
use iam_pdp::sso::gnap::{
    GnapEngine, TransactionRequest, TransactionResponse, AccessDescriptor,
};

// AS side: process a GNAP transaction
let gnap = engine.gnap_server();

let tx_request: TransactionRequest = serde_json::from_str(body)?;

let tx_response: TransactionResponse = gnap
    .process_transaction(tx_request)
    .await?;

match tx_response {
    TransactionResponse::PendingInteraction { interact_url, continuation } => {
        // Redirect the user to interact_url
    }
    TransactionResponse::Granted { access_tokens, subject } => {
        // Issue the tokens
    }
}

// Client side: initiate a GNAP transaction
let gnap_client = GnapClient::builder()
    .as_url("https://auth.example.com/tx")
    .client_key(ed25519_key)
    .key_proof(KeyProof::HttpSig)
    .build();

let (tx_response, state) = gnap_client
    .request_access(TransactionRequest {
        access_token: vec![AccessDescriptor {
            access: vec![AccessRight {
                resource_type: "photo-api".into(),
                actions: vec!["read".into()],
                locations: vec!["https://api.example.com".into()],
            }],
            ..Default::default()
        }],
        interact: Some(InteractRequest {
            start: vec![InteractionMethod::Redirect],
            finish: Some(FinishMethod::redirect(callback_uri, nonce)),
        }),
        ..Default::default()
    })
    .await?;
```

## References

- [RFC 9635 — GNAP Core Access Token](https://www.rfc-editor.org/rfc/rfc9635)
- [IETF GNAP Working Group](https://datatracker.ietf.org/wg/gnap/about/)
- [GNAP — Justin Richer's blog (co-author)](https://aaronparecki.com/tag/gnap/)
- [OAuth 2.0 vs GNAP comparison](https://oauth.net/2/grant-negotiation-and-authorization-protocol/)
