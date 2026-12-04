# SPIFFE and SPIRE

## What is it?

**SPIFFE** (Secure Production Identity Framework for Everyone) is a set of open standards for
workload identity in cloud-native environments. It defines how a workload (microservice, Kubernetes
pod, Lambda function...) can prove its identity to other workloads, without shared secrets or manual
configuration.

**SPIRE** (SPIFFE Runtime Environment) is the reference implementation of SPIFFE, maintained by the
CNCF (Cloud Native Computing Foundation).

The fundamental problem SPIFFE solves: in a microservice architecture, how does service A prove to
service B that it really is service A, and not an attacker? Traditional approaches (shared secrets,
API keys) are hard to manage at scale and create risks if a secret is compromised.

## How it works

### SPIFFE ID

Each workload receives a **SPIFFE ID**: a unique hierarchical URI.

```
spiffe://trust-domain/workload-path

Examples:
  spiffe://example.com/ns/production/sa/api-service
  spiffe://corp.internal/datacenter/dc1/workload/payments
  spiffe://k8s.example.com/cluster/prod/ns/default/sa/frontend
```

- `trust-domain`: trust domain (generally the organization or the cluster).
- `workload-path`: hierarchical path identifying the workload within the trust domain.

### SVID (SPIFFE Verifiable Identity Document)

An SVID is the cryptographic proof of the SPIFFE identity. There are two types:

**X.509-SVID**: X.509 certificate with the SPIFFE ID in the Subject Alternative Name (URI SAN).
```
X.509 Certificate:
  Subject: CN=api-service
  SAN: URI:spiffe://example.com/ns/production/sa/api-service
  Validity: 1 hour (automatic rotation)
  Issuer: SPIRE Intermediate CA
```

**JWT-SVID**: signed JWT containing the SPIFFE ID in the `sub` claim.
```json
{
  "sub": "spiffe://example.com/ns/production/sa/api-service",
  "aud": "spiffe://example.com/ns/production/sa/database",
  "exp": 1700000000,
  "iat": 1699996400
}
```

### SPIRE architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      Trust Domain                           │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐  │
│  │  SPIRE Server                                        │  │
│  │  ┌──────────┐  ┌──────────────┐  ┌──────────────┐  │  │
│  │  │  Node    │  │  Workload    │  │   CA (Root   │  │  │
│  │  │  Attestor│  │  Attestor   │  │   Signing)   │  │  │
│  │  └──────────┘  └──────────────┘  └──────────────┘  │  │
│  └──────────────────────────────────────────────────────┘  │
│                           │                                 │
│                     mTLS / SPIFFE                          │
│                           │                                 │
│  ┌────────────────────────▼────────────────────────────┐   │
│  │  SPIRE Agent (per node)                             │   │
│  │  ┌─────────────────────────────────────────────┐   │   │
│  │  │  Workload API (Unix socket)                 │   │   │
│  │  └─────────────────────────────────────────────┘   │   │
│  └───────────┬────────────────────────┬────────────────┘   │
│              │                        │                     │
│         ┌────▼────┐             ┌─────▼─────┐              │
│         │Workload │             │ Workload  │              │
│         │   A     │             │     B     │              │
│         └─────────┘             └───────────┘              │
└─────────────────────────────────────────────────────────────┘
```

### Workload API: how a workload retrieves its SVID

```
1. The workload calls the Workload API (local Unix socket)
   without any prior credential.

2. The SPIRE Agent identifies the workload via attestation:
   - Process PID
   - Process UID/GID
   - Kubernetes pod labels
   - Docker image hash
   - etc.

3. The Agent returns the matching SVIDs (X.509 or JWT)
   and the trust bundles of the trust domains.

4. The workload uses the SVIDs to authenticate
   (mTLS with X.509-SVID, or Bearer token with JWT-SVID).

5. SVIDs are renewed automatically before expiration
   (typical lifetime: 1 hour).
```

## What is it used for?

- **Service mesh**: Istio and Linkerd use SPIFFE/SPIRE for workload identity and automatic mTLS.
- **Kubernetes**: each pod can have its SPIFFE ID based on its ServiceAccount, namespace, cluster.
- **Multi-cloud**: workloads in different clouds can trust each other via SPIFFE federation.
- **Automatic secret rotation**: SVIDs expire and are renewed automatically, eliminating long-lived
  static secrets.

## Key terms

- **Workload**: any process or service that needs an identity (microservice, function, batch
  job...).
- **Trust Domain**: administrative namespace for SPIFFE IDs. Each organization or cluster has its
  own trust domain.
- **Node Attestation**: process by which a SPIRE Agent proves to a SPIRE Server that it is running
  on a legitimate node.
- **Workload Attestation**: process by which the SPIRE Agent identifies the workload calling the
  Workload API.
- **Bundle**: set of root public keys of a trust domain. Shared via SPIFFE federation.
- **Federation**: mechanism to trust SVIDs issued by another trust domain.

## Comparison with traditional mTLS

| Criterion            | Traditional mTLS           | SPIFFE/SPIRE               |
|----------------------|----------------------------|----------------------------|
| Cert provisioning    | Manual / cert-manager      | Automatic (SPIRE Agent)    |
| Rotation             | Manual or scripted         | Automatic (1h by default)  |
| Identity             | Free-form CN/SAN           | Standardized SPIFFE ID     |
| Discovery            | Directory or config        | Workload API               |
| Multi-cloud          | Complex                    | Native (federation)        |
| Revocation           | CRL/OCSP                   | Short lifetime             |

## In iam-pdp

```rust
use iam_pdp::workload::spiffe::{
    SpiffeWorkloadClient, SvidBundle, X509Svid, JwtSvid,
};

// Retrieve SVIDs from the Workload API (Unix socket)
let spiffe_client = SpiffeWorkloadClient::new(
    "/run/spire/sockets/agent.sock"
)?;

// Listen for SVID updates (automatic renewal)
let mut svid_stream = spiffe_client.watch_x509_svids().await?;

while let Some(bundle) = svid_stream.next().await {
    let bundle: SvidBundle = bundle?;
    
    // Update the TLS server with the new certs
    tls_server.update_certificates(
        bundle.svids[0].cert_chain.clone(),
        bundle.svids[0].private_key.clone(),
    ).await?;
}

// Use a JWT-SVID to authenticate to another service
let jwt_svid: JwtSvid = spiffe_client
    .fetch_jwt_svid(
        "spiffe://example.com/ns/production/sa/database"  // audience
    )
    .await?;

let credential = Credential::Fido2Assertion(jwt_svid.token.into_bytes());
// Or more precisely:
let credential = Credential::SpiffeJwt(jwt_svid.token);
let ctx = engine.authenticate(credential).await?;
```

## References

- [SPIFFE Specification](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/)
- [SPIRE Documentation](https://spiffe.io/docs/latest/spire-about/)
- [CNCF SPIFFE/SPIRE Project](https://www.cncf.io/projects/spiffe-spire/)
- [RFC — SPIFFE Workload
  Endpoint](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_Endpoint.md)
- [Istio + SPIFFE](https://istio.io/latest/docs/concepts/security/)
