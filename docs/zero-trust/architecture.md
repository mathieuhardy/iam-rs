# Zero Trust Architecture

## What is it?

**Zero Trust** is a security model based on the principle "**Never trust, always verify**". It
stands in contrast to the traditional "castle-and-moat" model, where the internal network is
considered trusted and protections are concentrated on the perimeter.

The origin of Zero Trust goes back to John Kindervag (Forrester Research, 2010), but it was **Google
BeyondCorp** (2014) that popularized the approach by putting it into production at large scale:
Google migrated its ~50,000 employees from a traditional VPN to a model where every access is
verified regardless of network location.

The fundamental problem with the perimeter model: once an attacker is "inside" (via phishing,
lateral movement, insider threat), they can access everything freely. Zero Trust eliminates this
concept of "inside" and "outside".

## The 5 Zero Trust pillars

```
┌─────────────────────────────────────────────────────────────────┐
│                      ZERO TRUST                                  │
│                                                                  │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────┐  ┌────┐ │
│  │          │  │          │  │          │  │        │  │    │ │
│  │ IDENTITY │  │  DEVICE  │  │ NETWORK  │  │  APP   │  │DATA│ │
│  │          │  │          │  │          │  │        │  │    │ │
│  │ Who are  │  │ Is the   │  │Micro-seg-│  │ RBAC,  │  │Encr│ │
│  │ you?     │  │ device   │  │mentation │  │ ABAC,  │  │ypti│ │
│  │ AAL/IAL  │  │ healthy? │  │ Access   │  │ PBAC   │  │on  │ │
│  │ MFA      │  │ MDM, EDR │  │ explicit │  │        │  │DLP │ │
│  │ FIDO2    │  │ patch    │  │ for all  │  │        │  │    │ │
│  └──────────┘  └──────────┘  └──────────┘  └────────┘  └────┘ │
│                                                                  │
│  Principle: continuous verification + least privilege           │
└─────────────────────────────────────────────────────────────────┘
```

**Pillar 1 — Identity**: verify the identity of every user and service. Strong MFA (AAL2+),
privileged identity management, Zero Trust for service accounts.

**Pillar 2 — Device**: ensure the device is managed, patched, and healthy. MDM (Mobile Device
Management), EDR (Endpoint Detection and Response), compliance check before granting access.

**Pillar 3 — Network**: micro-segmentation. No more "trusted" network. All connections are
authenticated, even between internal services. mTLS, SPIFFE/SPIRE.

**Pillar 4 — Application**: fine-grained access control on applications. RBAC/ABAC/PBAC. Every
endpoint is protected.

**Pillar 5 — Data**: encryption of data at rest and in transit. DLP (Data Loss Prevention). Data
classification.

## Implicit trust vs Explicit verification

```
Traditional (perimeter) model:
  Internal network? → Trust
  External network? → Block
  
  Problem: compromised VPN → full access to the internal network
  
Zero Trust:
  Internal network? → Verify anyway
  External network? → Verify as well
  
  "The network is hostile. Always."
  
Explicit verification mechanisms:
  - Identity: strong authentication (MFA, FIDO2)
  - Device  : compliance check (MDM, certificate)
  - Network : mTLS between services
  - Context : IP, time of day, risk, behavior
  - Continuous: periodic re-verification, not only at login
```

## Continuous Verification

Zero Trust is not limited to the initial authentication. Access is continuously re-evaluated:

```
t=0s   : Initial authentication + authorization
         → Session established

t=15min: Risk signal received (IP change, abnormal behavior)
         → Identity re-verification
         → May trigger an MFA step-up

t=1h   : Session / short-lived token expiration
         → Silent re-authentication (if refresh token valid)
         → Or interactive MFA if sensitivity is high

t=X    : Role change or admin session revocation
         → Immediate invalidation of all sessions
```

## Micro-segmentation

Micro-segmentation replaces traditional VLANs (macro-segmentation) with access policies between
individual workloads:

```
Traditional model (VLAN):
  VLAN-Production → full access between members
  
  Service A can call Service B, C, D, E...
  → compromise of A → access to B, C, D, E...

Zero Trust micro-segmentation:
  Service A can only call Service B (its declared dependency)
  Everything else is blocked by default
  
  Implementation:
  - Kubernetes NetworkPolicy
  - Service mesh with mTLS (Istio, Linkerd)
  - SPIFFE SVID for workload identity
  - Central Policy Engine (OPA, iam-pdp)
```

## How iam-pdp fits into Zero Trust

```
┌──────────────────────────────────────────────────────────────────┐
│                   Zero Trust Architecture                        │
│                                                                  │
│  User Browser / Mobile App / CLI                                 │
│      │                                                           │
│      ▼                                                           │
│  ┌───────────────────────┐                                       │
│  │  ZTNA / Reverse Proxy │                                       │
│  │  (Cloudflare, Zscaler,│                                       │
│  │   Pomerium, BeyondCorp│                                       │
│  │   Enterprise)         │  PEP (Policy Enforcement Point)       │
│  └──────────┬────────────┘                                       │
│             │  iam-pdp call                                     │
│             ▼                                                    │
│  ┌──────────────────────────────────────┐                        │
│  │           iam-pdp (PDP)             │                        │
│  │                                      │                        │
│  │  IamEngine                           │                        │
│  │  ├── Authentication                  │                        │
│  │  │   (JWT, FIDO2, mTLS, SPIFFE)     │                        │
│  │  ├── Risk Engine                     │                        │
│  │  │   (IP, device, behavior)          │                        │
│  │  ├── PBAC Authorization              │                        │
│  │  │   (RBAC + ABAC + AAL)            │                        │
│  │  └── Audit Log                       │                        │
│  └──────────────────────────────────────┘                        │
│             │                                                    │
│             ▼                                                    │
│  ┌──────────────────────┐  ┌────────────────────────┐           │
│  │   Resource Server     │  │  Workload Identity      │          │
│  │   (API Backend)       │  │  (SPIFFE/SPIRE)         │          │
│  │   protected by mTLS  │  │  mTLS between services  │          │
│  └──────────────────────┘  └────────────────────────┘           │
└──────────────────────────────────────────────────────────────────┘
```

**Roles of iam-pdp in Zero Trust:**
1. **Identity PDP**: validates identity (JWT tokens, certificates, SPIFFE SVIDs).
2. **Authorization PDP**: evaluates PBAC policies for every access.
3. **Risk Engine**: evaluates contextual risk and triggers step-up.
4. **Audit**: traces all accesses for detection and compliance.
5. **Policy Administration**: stores and manages RBAC/ABAC policies.

## NIST SP 800-207: Zero Trust Architecture

In 2020, NIST published the fundamental principles of Zero Trust:

1. All data sources and computing services are considered resources.
2. All communication is secured regardless of network location.
3. Access to each resource is granted on a per-session basis.
4. Access is determined by dynamic policy.
5. The organization monitors and measures the integrity and security posture of all assets.
6. Authentication and authorization are dynamic and strictly enforced before any access.
7. The organization collects information about assets, network infrastructure, and communications to
   improve its security posture.

## Key terms

- **BeyondCorp**: Google's Zero Trust implementation. Access is granted based on identity and
  device, not network location.
- **ZTNA (Zero Trust Network Access)**: a product category replacing traditional VPNs with
  contextual access.
- **Micro-segmentation**: isolation of individual workloads with explicit access policies.
- **Continuous verification**: periodic re-verification of identity and context, not only at login.
- **Device posture**: security state of a device (patch level, MDM enrollment, active
  anti-virus...).
- **Lateral movement**: an attacker's movement between systems after initial compromise. Zero Trust
  limits its scope.
- **SASE (Secure Access Service Edge)**: convergence of networking and security in the cloud
  (Zscaler, Cloudflare, etc.).

## In iam-pdp

```rust
use iam_pdp::{IamEngine, ZeroTrustConfig};
use iam_pdp::auth::risk::RiskEngine;

// Zero Trust configuration for iam-pdp
let zt_config = ZeroTrustConfig {
    // Continuous verification: re-verify every 15 minutes
    continuous_verification_interval: Duration::from_secs(900),
    // Mandatory device posture check
    require_device_compliance: true,
    // Risk scoring before each sensitive access
    risk_scoring_enabled: true,
    // Micro-segmentation: SPIFFE for workloads
    workload_identity: WorkloadIdentity::Spiffe,
};

let engine = IamEngine::builder()
    .zero_trust_config(zt_config)
    .with_risk_engine(Arc::new(risk_engine))
    .with_device_compliance_checker(Arc::new(mdm_checker))
    .build()?;

// Full Zero Trust check
async fn zero_trust_check(
    engine: Arc<IamEngine>,
    credential: Credential,
    device_posture: DevicePosture,
    action: Action,
    resource: Resource,
) -> Result<Decision, IamError> {
    // 1. Authenticate the identity
    let ctx = engine.authenticate(credential).await?;
    
    // 2. Check the device posture
    if !engine.check_device_compliance(&device_posture).await? {
        return Err(IamError::DeviceNotCompliant);
    }
    
    // 3. Evaluate contextual risk
    let risk_score = engine.risk_engine()
        .evaluate_risk(&ctx, &device_posture)
        .await?;
    
    if risk_score > THRESHOLD_HIGH {
        return Err(IamError::StepUpRequired(AalLevel::Aal3));
    }
    
    // 4. PBAC authorization
    engine.authorize(&ctx, &action, &resource).await
}
```

## References

- [NIST SP 800-207 — Zero Trust
  Architecture](https://csrc.nist.gov/publications/detail/sp/800-207/final)
- [Google BeyondCorp — Research Papers](https://research.google/pubs/?area=cloud-computing)
- [Forrester Zero Trust Extended
  Framework](https://www.forrester.com/report/the-zero-trust-extended-zte-ecosystem/RES157619)
- [CISA Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model)
- [ANSSI — Zero Trust recommendations](https://www.ssi.gouv.fr/)
- [Cloudflare — What is Zero
  Trust?](https://www.cloudflare.com/learning/security/glossary/what-is-zero-trust/)
