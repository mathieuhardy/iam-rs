# PBAC: Policy-Based Access Control

## What is it?

**Policy-Based Access Control** (PBAC) is an authorization model that combines and unifies several
paradigms (RBAC, ABAC, ReBAC) in the form of expressive policies. Rather than a distinct model, PBAC
is a **composition architecture**: a PBAC policy can specify role, attribute, relationship, and
assurance requirements in a unified structure.

In `iam-pdp`, PBAC is the high-level model that orchestrates the others. A PBAC policy can express:
"access is permitted if the user has the `manager` role OR (has the attribute `department ==
finance` AND their assurance level is AAL2)".

The key distinction from pure ABAC: PBAC explicitly includes **authentication assurance
requirements** (NIST AAL) as a policy condition. Authorization depends not only on who you are, but
also on **how** you proved your identity.

## How it works

### RBAC + ABAC + ReBAC + Assurance composition

```
PBAC Policy
│
├── RBAC check    : user.roles ∩ required_roles ≠ ∅
├── ABAC check    : conditions on attributes
├── ReBAC check   : relations in the graph
└── Assurance req : ctx.aal >= required_aal

                    ┌─────────────────────────────┐
                    │       Combining Algorithm    │
                    │                             │
   RBAC Permit ──► │                             │
   ABAC Permit ──► │   DenyOverrides /           │──► Final Decision
   ReBAC Permit──► │   AllowOverrides /          │    (Allow/Deny/StepUp)
   Assurance OK──► │   FirstApplicable           │
                    └─────────────────────────────┘
```

### Policies with NIST assurance requirements

Assurance integration is the central feature that distinguishes PBAC in `iam-pdp`:

```
Resource: /api/admin/users (user management)
PBAC policy:
  - Required role: admin
  - Required AAL : AAL2 (MFA)
  - Result if AAL1: Decision::StepUp { required_aal: Aal2 }
```

If an administrator is authenticated only by password (AAL1), the decision is not `Deny` but
`StepUp`: the user must re-authenticate with MFA before accessing the resource.

### Combining algorithms

PBAC distinguishes four combining algorithms for resolving conflicts between rules:

- **DenyOverrides**: a single Deny is enough (fail-safe). This is the default.
- **AllowOverrides**: a single Allow is enough (permissive).
- **FirstApplicable**: the first applicable rule wins (short-circuit).
- **OnlyOneApplicable**: exactly one rule must be applicable (exclusive).

See `docs/authz/combining-algorithms.md` for details.

## What is it used for?

- **Critical systems**: healthcare, finance, defense. Policies can require both a specific role AND
  strong authentication (AAL3 with a hardware token) for sensitive actions.
- **Zero Trust architectures**: each access is re-evaluated with the full context (identity +
  assurance + attributes + relationships).
- **Regulatory compliance**: GDPR, HIPAA, SOC2 impose precise policies that combine several
  dimensions.
- **Multi-tenant SaaS**: each tenant can have its own RBAC/ABAC policies, composed with system
  policies.

## Key terms

- **Policy**: coherent set of rules with a combining algorithm.
- **Rule**: condition → effect (Permit/Deny/StepUp).
- **Assurance Requirement**: minimum AAL level required by a policy.
- **Combining Algorithm**: way of resolving conflicts between rules.
- **Obligation**: action to execute on a positive decision (audit log, notification...).
- **Policy target**: set of conditions that determine whether a policy applies to a request.
- **Policy set**: hierarchy of policies with a higher-level combining algorithm.

## Difference from pure ABAC

| Aspect              | Pure ABAC                      | PBAC (iam-pdp)                    |
|---------------------|--------------------------------|------------------------------------|
| Integrated models   | Attributes only                | RBAC + ABAC + ReBAC                |
| Assurance           | Non-standard                   | Native AAL requirement             |
| Outcomes            | Permit / Deny                  | Allow / Deny / StepUp              |
| Obligations         | Optional                       | First-class                        |
| Standard            | XACML                          | iam-pdp (inspired by XACML + Zanzibar)|

## In iam-pdp

```rust
use iam_pdp::authz::pbac::{
    PbacPolicy, PolicyRule, PolicyTarget, AssuranceRequirement,
    CombiningAlgorithm, Effect, Obligation,
};
use iam_pdp::authz::rbac::RoleCheck;
use iam_pdp::authz::abac::Condition;
use iam_pdp::assurance::AalLevel;

// Policy for access to sensitive financial data
let finance_policy = PbacPolicy::builder("finance-sensitive-data")
    .combining_algorithm(CombiningAlgorithm::DenyOverrides)

    // Rule 1: finance managers can read with AAL2
    .rule(PolicyRule {
        id: "finance-manager-read",
        target: PolicyTarget::new()
            .action_in(["read", "list"]),
        conditions: vec![
            // Must have the finance_manager role
            Condition::RoleCheck(RoleCheck::has_role("finance_manager")),
            // OR be in the finance-team group (ReBAC)
            Condition::RelationCheck {
                subject: SubjectRef::Current,
                relation: "member",
                object: "group:finance-team",
            },
        ],
        // Require AAL2 (MFA); if AAL1, return StepUp
        assurance: AssuranceRequirement::minimum(AalLevel::Aal2),
        effect: Effect::Permit,
        obligations: vec![
            Obligation::AuditLog { level: AuditLevel::Info },
        ],
    })

    // Rule 2: admins can do everything with AAL3
    .rule(PolicyRule {
        id: "admin-full-access",
        target: PolicyTarget::any(),
        conditions: vec![
            Condition::RoleCheck(RoleCheck::has_role("admin")),
        ],
        assurance: AssuranceRequirement::minimum(AalLevel::Aal3),
        effect: Effect::Permit,
        obligations: vec![
            Obligation::AuditLog { level: AuditLevel::High },
            Obligation::Notify { channel: "security-team" },
        ],
    })

    // Rule 3: everything else is denied
    .rule(PolicyRule {
        id: "default-deny",
        target: PolicyTarget::any(),
        conditions: vec![],
        assurance: AssuranceRequirement::none(),
        effect: Effect::Deny,
        obligations: vec![],
    })

    .build()?;

// Usage
let decision = engine.authorize(&ctx, &action, &resource).await?;

match decision {
    Decision::Allow { obligations } => {
        // Execute the obligations (audit log, notifications)
        for ob in obligations {
            obligation_executor.execute(ob).await?;
        }
        Ok(())
    }
    Decision::Deny { reason } => Err(IamError::Forbidden(reason)),
    Decision::StepUp { required_aal } => {
        // Redirect to the appropriate MFA flow
        Err(IamError::StepUpRequired(required_aal))
    }
}
```

## References

- [OASIS XACML 3.0 — the reference standard for policies](https://docs.oasis-open.org/xacml/3.0/)
- [NIST SP 800-63B — AAL levels](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [NIST SP 800-162 — ABAC Guide](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [Open Policy Agent (OPA) — for comparing approaches](https://www.openpolicyagent.org/)
- [AWS Cedar — attribute-based policy language](https://www.cedarpolicy.com/)
