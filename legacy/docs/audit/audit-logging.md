# IAM Audit and Logging

## What is it?

**Audit logging** in an IAM system is the systematic, non-repudiable recording of all events related
to identity, authentication, authorization, and administration. It is a mandatory security component
for compliance (SOC2, ISO 27001, GDPR, HIPAA, PCI-DSS) and indispensable for incident detection,
forensic investigations, and traceability.

IAM audit answers three questions:
- **Who** did what?
- **When** and from where?
- **With what result?**

## Why IAM audit is critical

```
Compliance:
  SOC2    → access logs, policy changes, admin actions
  ISO 27001 → traceability of access to sensitive data
  GDPR    → access to personal data, PII in logs
  HIPAA   → access to health data (PHI)
  PCI-DSS → access to payment data

Security:
  Detection → identify abnormal behavior
  Response  → reconstruct the timeline of an incident
  Forensics → evidence for legal investigations

Operational:
  Debugging → understand why an access failed
  Capacity  → measure resource usage
```

## Events to log

### Authentication

```json
{
  "event_type": "authentication.success",
  "timestamp": "2024-12-01T10:30:00.123Z",
  "correlation_id": "req-01HQKP7M5D-abc",
  "session_id": "sess-xyz789",
  "subject": {
    "id": "user-123",
    "type": "human"
  },
  "auth_method": "password+totp",
  "aal_achieved": "aal2",
  "source": {
    "ip": "203.0.113.42",
    "user_agent": "Mozilla/5.0 ...",
    "country": "FR"
  },
  "outcome": "success"
}
```

```json
{
  "event_type": "authentication.failure",
  "timestamp": "2024-12-01T10:29:55.890Z",
  "correlation_id": "req-01HQKP7M5D-aaa",
  "subject_hint": "user-123",    // ← not the real ID if the user doesn't exist yet
  "auth_method": "password",
  "failure_reason": "invalid_credential",  // generic so as not to reveal whether the account exists
  "source": { "ip": "203.0.113.42" },
  "outcome": "failure",
  "attempt_count": 3   // for rate limiting
}
```

### Authorization

```json
{
  "event_type": "authorization.decision",
  "timestamp": "2024-12-01T10:30:15.456Z",
  "correlation_id": "req-01HQKP7M5D-bbb",
  "subject": { "id": "user-123", "type": "human" },
  "action": "document:write",
  "resource": {
    "type": "document",
    "id": "doc-456",
    "classification": "confidential"
  },
  "decision": "allow",
  "policy_matched": "finance-manager-write",
  "aal_verified": "aal2",
  "obligations_executed": ["audit_log"]
}
```

### Token issuance and revocation

```json
{ "event_type": "token.issued",    "token_type": "access_token",  "jti": "...", "subject": "user-123", "scopes": ["read:orders"], "expires_in": 900 }
{ "event_type": "token.refreshed", "old_jti": "...", "new_jti": "...", "subject": "user-123" }
{ "event_type": "token.revoked",   "jti": "...", "reason": "user_logout" }
```

### Administration actions

```json
{
  "event_type": "admin.policy_changed",
  "timestamp": "2024-12-01T09:00:00.000Z",
  "admin": { "id": "admin-001", "name": "Admin Alice" },
  "change": {
    "type": "policy_update",
    "policy_id": "finance-access",
    "diff": { "before": { "aal_required": "aal1" }, "after": { "aal_required": "aal2" } }
  }
}

{ "event_type": "admin.user_created", ... }
{ "event_type": "admin.user_deactivated", "user_id": "...", "reason": "offboarding" }
{ "event_type": "admin.role_assigned", "user_id": "...", "role": "finance_manager" }
{ "event_type": "admin.api_key_created", "key_prefix": "ak_live_xxx...", "user_id": "..." }
{ "event_type": "admin.api_key_revoked", "key_prefix": "ak_live_xxx...", "reason": "rotation" }
```

## Log format

### Recommended structure

```json
{
  "schema_version": "1.0",
  "event_id": "01HQKP7M5DCVJCX821LH",    // ULID (chronological sorting)
  "event_type": "authentication.success",  // namespace.action
  "timestamp": "2024-12-01T10:30:00.123Z", // RFC 3339, always UTC
  "correlation_id": "req-01HQKP7M5D",     // link request → event
  "trace_id": "00-0af7651916cd43dd...",    // OpenTelemetry W3C trace
  "service": {
    "name": "iam-pdp",
    "version": "1.2.3",
    "environment": "production",
    "region": "eu-west-3"
  },
  "subject": { ... },
  "resource": { ... },
  "action": "...",
  "outcome": "success|failure|challenge",
  "severity": "INFO|WARN|ERROR|CRITICAL",
  "tags": ["mfa", "login", "risk_score:15"]
}
```

**UTC timestamps**: always record in UTC (explicit timezone). Never use local timestamps. Use
millisecond or microsecond precision.

**Correlation ID**: pass the correlation ID of the incoming HTTP request through all logs to link
all events of the same request.

## Non-repudiation and log integrity

Audit logs must be **tamper-proof**: an attacker must not be able to erase or modify their traces.

Strategies:
- **Append-only storage**: logs written only in append mode, no modification.
- **Write-once storage**: S3 Object Lock, AWS CloudTrail.
- **Hash chaining**: each log includes the hash of the previous log (Merkle chain). Any modification
  breaks the chain.
- **Signing**: sign log batches with an HSM key.
- **Immediate external destination**: forward to a SIEM or external storage in real time.

## Retention and archiving

| Compliance    | Minimum retention  | Recommended retention |
|---------------|--------------------|-----------------------|
| SOC2 Type II  | 12 months          | 24 months             |
| ISO 27001     | 12 months          | 36 months             |
| GDPR          | Variable           | Minimum necessary     |
| PCI-DSS       | 12 months          | 12 months             |
| HIPAA         | 6 years            | 7 years               |

## PII in logs: pseudonymization

The GDPR requires minimizing personal data in logs:

```
Problem: logging "alice@example.com" = personal data
         → potential access to logs = access to personal data
         → retention period = PII processing period

Solution: pseudonymization
  user_hash = HMAC-SHA256(user_id, log_pseudonymization_secret)
  → "user-7f8b9c2a..." in the logs
  
  Reversible if needed (in case of an incident):
  original_id = lookup(user_hash, pseudonymization_table)
  
Alternative: log only the opaque user_id
  "sub": "user-123456"  (internal UUID, no personal info)
```

## SIEM Integration

IAM logs must be forwarded in real time to a SIEM (Security Information and Event Management) for
detection and alerting:

```
iam-pdp logs
     │
     ▼
Fluentd / Vector / Logstash    ←── normalization, enrichment
     │
     ▼
┌─────────────────────────────────────────┐
│          SIEM Platform                  │
│  (Splunk, ELK Stack, Datadog, Sentinel) │
│                                         │
│  Detection rules:                       │
│  - 5+ auth failures in 5min → alert     │
│  - Login from unusual country           │
│  - Mass token revocation                │
│  - Admin access outside business hours  │
└─────────────────────────────────────────┘
```

## In iam-pdp

```rust
use iam_pdp::audit::{
    AuditLog, AuditEvent, AuditEventType, AuditOutcome,
    AuditConfig, AuditExporter,
};

// Audit configuration
let audit_config = AuditConfig {
    // Minimum level to log
    min_severity: AuditSeverity::Info,
    // Export to multiple destinations
    exporters: vec![
        // Structured JSON logs to stdout (collected by the infrastructure)
        Arc::new(JsonStdoutExporter::new()),
        // Asynchronous send to a SIEM webhook
        Arc::new(SiemWebhookExporter::new("https://siem.internal/ingest")),
    ],
    // Pseudonymization of PII in logs
    pseudonymize_pii: true,
    pseudonymization_key: load_secret("audit-pseudonymization-key"),
};

let audit = AuditLog::new(audit_config);

// Log an authentication event
audit.record(AuditEvent {
    event_type: AuditEventType::AuthenticationSuccess,
    subject: ctx.subject().clone(),
    source_ip: Some(client_ip),
    auth_method: Some("password+totp".to_string()),
    aal_achieved: Some(ctx.assurance_level()),
    outcome: AuditOutcome::Success,
    correlation_id: request_id.clone(),
    ..Default::default()
}).await;

// Log an authorization decision
audit.record(AuditEvent {
    event_type: AuditEventType::AuthorizationDecision,
    subject: ctx.subject().clone(),
    action: Some(action.to_string()),
    resource: Some(resource.id().to_string()),
    decision: Some("allow".to_string()),
    policy_matched: Some("finance-read-policy".to_string()),
    ..Default::default()
}).await;

// Audit obligations are automatically executed
// by iam-pdp after a Decision::Allow with Obligation::AuditLog
match engine.authorize(&ctx, &action, &resource).await? {
    Decision::Allow { obligations } => {
        // iam-pdp executes the audit obligations automatically
        engine.fulfill_obligations(&ctx, obligations).await?;
    }
    // ...
}
```

## References

- [SOC2 — AICPA Trust Services
  Criteria](https://www.aicpa.org/resources/article/aicpa-trust-services-criteria)
- [ISO/IEC 27001:2022 — Annex A.8 (Logs)](https://www.iso.org/standard/82875.html)
- [GDPR Article 30 — Records of processing
  activities](https://eur-lex.europa.eu/legal-content/FR/TXT/?uri=CELEX%3A32016R0679)
- [NIST SP 800-92 — Guide to Computer Security Log
  Management](https://csrc.nist.gov/publications/detail/sp/800-92/final)
- [OpenTelemetry — Logging](https://opentelemetry.io/docs/specs/otel/logs/)
- [OWASP — Logging Cheat
  Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
