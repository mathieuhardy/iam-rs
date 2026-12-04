# Policy combining algorithms

## What is it?

When several rules or policies apply to the same access request, their individual effects (Permit,
Deny, NotApplicable) may conflict. **Combining algorithms** define how to resolve these conflicts to
produce a single final decision.

This concept comes from XACML (OASIS), where it is fundamental. In `iam-pdp`, combining algorithms
apply at two levels:
- At the **rule** level within a policy (how to combine the rules of a single policy)
- At the **policy** level within a policy set (how to combine several policies)

## How it works

### The possible effects of a rule

Before describing the algorithms, here are the effects a rule can produce:

| Effect           | Meaning                                                    |
|------------------|------------------------------------------------------------|
| `Permit`         | The rule allows access                                    |
| `Deny`           | The rule denies access                                    |
| `NotApplicable`  | The rule does not apply to this request (target miss)     |
| `Indeterminate`  | The rule cannot be evaluated (error, missing attr.)       |

### DenyOverrides (default in iam-pdp)

**Principle**: a single Deny is enough to block everything. This is the **fail-safe** algorithm.

```
Rules:    Permit  NotApplicable  Deny  Permit
                                  │
                              ────┴────
                              Result: Deny
```

**Behavior:**
- If at least one rule returns `Deny` → `Deny`
- If all return `Permit` or `NotApplicable` → `Permit` (if at least one Permit)
- If all return `NotApplicable` → `NotApplicable`

**Advantage**: secure by default. An explicit deny rule cannot be bypassed by other permissive
rules.

**Recommended use**: critical systems, finance, healthcare, government.

### AllowOverrides (alias: PermitOverrides)

**Principle**: a single Permit is enough to authorize. Permissive by default.

```
Rules:    Deny  NotApplicable  Permit  Deny
                                  │
                              ────┴────
                              Result: Permit
```

**Behavior:**
- If at least one rule returns `Permit` → `Permit`
- If all return `Deny` or `NotApplicable` → `Deny` (if at least one Deny)
- If all return `NotApplicable` → `NotApplicable`

**Recommended use**: public read access with exceptions, systems where accessibility is the
priority.

**Warning**: dangerous in sensitive contexts. A misconfigured rule can open unwanted access.

### FirstApplicable (short-circuit)

**Principle**: the first rule whose **target** matches the request determines the result. The
following ones are ignored.

```
Rules (ordered):
  1. target: admin role       → Permit
  2. target: any              → Deny

Request: admin
  → Rule 1 applies → Permit → STOP

Request: regular user
  → Rule 1 does not apply
  → Rule 2 applies → Deny → STOP
```

**Recommended use**: ordered whitelists/blacklists, systems where rule order is semantically
important (firewalls, network ACLs).

**Risk**: rule order is critical. A rule placed before another can shadow different intentions.

### OnlyOneApplicable

**Principle**: exactly one rule must be applicable. If zero or several apply, the evaluation returns
`Indeterminate`.

**Use**: rare in practice. Useful for very strict systems where any ambiguity must be detected.

## Interaction with AssuranceRequirements

In `iam-pdp`, combining algorithms interact with assurance requirements in a special way:

```
Rule 1: Permit if role=admin AND AAL >= AAL2
           → if AAL1: StepUp(AAL2)  ← not a standard Deny!

Rule 2: Deny if default

DenyOverrides applied:
  - If AAL2: Rule 1 = Permit → result = Permit
  - If AAL1: Rule 1 = StepUp → DenyOverrides treats StepUp as taking priority over Deny
  - If not admin: Rule 1 = NotApplicable, Rule 2 = Deny → result = Deny
```

The `StepUp` decision has a particular semantic: it is a temporary denial that prompts the user to
raise their assurance level. It is handled differently depending on the context.

## When to use which?

| Algorithm         | When to use it                                                |
|-------------------|---------------------------------------------------------------|
| DenyOverrides     | Default. Sensitive systems, compliance, explicit deny rules.  |
| AllowOverrides    | Public content with exceptions. Open baseline access.         |
| FirstApplicable   | Ordered lists such as ACLs, firewalls, whitelist/blacklist.   |
| OnlyOneApplicable | Very strict systems where ambiguity is an error.              |

## In iam-pdp

```rust
use iam_pdp::authz::pbac::{
    PbacPolicy, PolicyRule, CombiningAlgorithm, Effect, PolicySet,
};

// Policy with DenyOverrides (recommended default)
let policy = PbacPolicy::builder("example")
    .combining_algorithm(CombiningAlgorithm::DenyOverrides)
    .rule(allow_admins)
    .rule(allow_finance_read)
    .rule(deny_external_ips)   // ← this Deny wins over any Permit
    .rule(default_deny)
    .build()?;

// Policy set combining several policies
let policy_set = PolicySet::builder()
    // System policies take priority (DenyOverrides globally)
    .combining_algorithm(CombiningAlgorithm::DenyOverrides)
    .policy(system_security_policy)    // e.g. deny if IP is blacklisted
    .policy(application_rbac_policy)   // e.g. allow if right role
    .policy(data_residency_policy)     // e.g. deny if country not allowed
    .build()?;

// FirstApplicable example for an ordered access list
let acl_policy = PbacPolicy::builder("ip-acl")
    .combining_algorithm(CombiningAlgorithm::FirstApplicable)
    // Whitelist admin IPs (first = highest priority)
    .rule(PolicyRule {
        target: PolicyTarget::ip_in(["10.0.0.0/8"]),
        effect: Effect::Permit,
        ..
    })
    // Blacklist known bad actors
    .rule(PolicyRule {
        target: PolicyTarget::ip_in(["203.0.113.0/24"]),
        effect: Effect::Deny,
        ..
    })
    // Default: allow
    .rule(PolicyRule {
        target: PolicyTarget::any(),
        effect: Effect::Permit,
        ..
    })
    .build()?;
```

## References

- [OASIS XACML 3.0 — Section 7.18: Combining
  Algorithms](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html#_Toc325047194)
- [NIST SP 800-162 — ABAC Policy
  Combining](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [OASIS XACML 3.0 — Multiple Decision
  Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/)
