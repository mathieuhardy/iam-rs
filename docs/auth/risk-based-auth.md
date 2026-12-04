# Risk-Based Authentication (RBA)

## What is it?

**Risk-Based Authentication** (RBA), also called **Adaptive Authentication**, is an approach that
dynamically adjusts the required authentication level based on the estimated risk of each login
attempt. Rather than applying the same authentication level to all accesses, RBA evaluates the
context and requires an authentication effort proportional to the risk.

The core idea is simple: if Alice logs in from her usual Mac, in Paris, at 9 a.m., with the same
browser as yesterday, the risk is low — her password is enough. If Alice logs in from an IP address
in Russia, at 3 a.m., from an unknown browser, the risk is high — a second factor is required.

RBA is officially recognized in **NIST SP 800-63B** as a mechanism for adapting the assurance level
to the context.

## How it works

### Risk signal collection

```
Login attempt
         │
         ▼
┌────────────────────────────────────────────┐
│           Risk Signal Collection           │
│                                            │
│  ┌──────────────┐  ┌───────────────────┐  │
│  │ IP Reputation│  │  Geolocation      │  │
│  │ (blacklists, │  │  (country, city,  │  │
│  │  Tor, VPN,   │  │   distance vs     │  │
│  │  proxy)      │  │   last login)     │  │
│  └──────────────┘  └───────────────────┘  │
│  ┌──────────────┐  ┌───────────────────┐  │
│  │   Device     │  │    Velocity       │  │
│  │Fingerprinting│  │  (no. of attempts │  │
│  │  (UA, screen,│  │   in X minutes,   │  │
│  │  fonts, TZ)  │  │   stuffing?)      │  │
│  └──────────────┘  └───────────────────┘  │
│  ┌──────────────┐  ┌───────────────────┐  │
│  │  Behavioral  │  │  Threat Intel     │  │
│  │  (usual      │  │  (credential in   │  │
│  │  hours,      │  │   recent leak,    │  │
│  │  patterns)   │  │   target account?)│  │
│  └──────────────┘  └───────────────────┘  │
└────────────────────────────────────────────┘
         │
         ▼
   Risk Score
```

### Risk score calculation

Several scoring models exist:

**Additive (simple)**: each signal contributes a fixed value.
```
score = 0
score += ip_reputation_score   // 0-30
score += geo_anomaly_score     // 0-25
score += device_known ? 0 : 20
score += velocity_score        // 0-25
// total score: 0-100
```

**Multiplicative**: factors are multiplied (amplifies combined risks).

**ML-based**: model trained on login history. More accurate, more complex. Can detect subtle
patterns.

### Adaptive decision

```
Risk Score → Action
─────────────────────────────────────────
0  - 30   : Low     → Normal authentication (AAL1)
31 - 60   : Medium  → Step-up MFA required (AAL2)
61 - 85   : High    → Strong MFA + email notification
86 - 100  : Critical → Block + manual investigation
```

### Impossible Travel Detection

A particularly powerful risk signal: if a user logs in from Paris, and 30 minutes later from Tokyo,
it is physically impossible.

```
Last login : Paris (48.8566° N, 2.3522° E), 10:00 UTC
New login  : Tokyo (35.6762° N, 139.6503° E), 10:30 UTC

Distance: ~9700 km
Elapsed time: 30 min
Required speed: 9700 / 0.5h = 19400 km/h → IMPOSSIBLE

→ Maximum risk score, block or strong MFA required
```

## What is it used for?

- Reducing friction for legitimate logins (no systematic MFA if the risk is low)
- Detecting and blocking account compromises (credential stuffing, session hijacking)
- Protecting accounts without imposing FIDO2/hardware on all users
- Compliance with NIST SP 800-63B section 7.2 recommendations (adaptive risk)

## Key terms

- **Risk Score**: numeric value (0-100) representing the estimated risk of the attempt.
- **Risk Signal**: individual risk indicator (suspicious IP, new device, etc.).
- **Step-up Authentication**: requesting an additional authentication factor when the risk exceeds a
  threshold.
- **Device Fingerprinting**: identifying a device via collected attributes (User-Agent, timezone,
  screen resolution, canvas fingerprint, etc.).
- **Impossible Travel**: detection of a geographically impossible login given the previous login.
- **Credential Stuffing**: automated use of login/password pairs from data leaks.
- **Behavioral Biometrics**: analysis of behavioral patterns (typing speed, mouse movement) to
  identify the user.
- **AAL (Authentication Assurance Level)**: authentication assurance level according to NIST SP
  800-63B (AAL1, AAL2, AAL3).

## Integration with NIST AAL

RBA makes it possible to dynamically decide which AAL to apply:

```
Resource requires: AAL1 minimum
High risk score → raise to AAL2 de facto
Critical risk score → raise to AAL3 or block
```

RBA can also **lower** friction: a resource that would normally require AAL2 may be accessible with
AAL1 if the context is very well known and the score very low.

## In iam-pdp

```rust
use iam_pdp::auth::risk::{
    RiskEngine, RiskContext, RiskSignal, RiskScore, RiskDecision,
};

// Building the risk engine
let risk_engine = RiskEngine::builder()
    .with_ip_reputation(Arc::new(MaxmindIpReputation::new(db_path)?))
    .with_geo_provider(Arc::new(MaxmindGeoIp::new(db_path)?))
    .with_device_store(Arc::new(pg_device_store))
    .with_velocity_store(Arc::new(redis_velocity_store))
    // Configurable thresholds
    .low_risk_threshold(30)
    .high_risk_threshold(60)
    .critical_threshold(85)
    .build();

// Risk evaluation during a login attempt
let risk_ctx = RiskContext {
    user_id: user_id.clone(),
    ip_address: "203.0.113.42".parse()?,
    user_agent: req.headers().get("User-Agent")...,
    // Fingerprint computed client-side and sent
    device_fingerprint: Some(device_fp),
    // Last known login for impossible travel
    last_known_location: user_store.get_last_location(user_id).await?,
    timestamp: Utc::now(),
};

let risk_result = risk_engine.evaluate(&risk_ctx).await?;

match risk_result.decision {
    RiskDecision::Allow => {
        // Continue with normal authentication
        engine.authenticate(credential).await
    }
    RiskDecision::StepUp { required_aal } => {
        // Require an additional factor
        Err(IamError::StepUpRequired(required_aal))
    }
    RiskDecision::Block { reason } => {
        // Block and notify
        audit_log.record_blocked_attempt(user_id, reason).await?;
        Err(IamError::Forbidden(reason))
    }
}

// After successful authentication, update the risk profile
risk_engine.record_successful_auth(&risk_ctx).await?;
```

## References

- [NIST SP 800-63B — Section 7.2: Risk-Based
  Authentication](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Google BeyondCorp — Context-Aware Access](https://cloud.google.com/beyondcorp)
- [OWASP — Credential Stuffing
  Prevention](https://owasp.org/www-community/attacks/Credential_stuffing)
- [ENISA — Risk-based Authentication](https://www.enisa.europa.eu/)
- [MaxMind GeoIP2](https://www.maxmind.com/en/geoip2-databases)
