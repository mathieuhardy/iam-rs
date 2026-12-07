# ABAC: Attribute-Based Access Control

## What is it?

**Attribute-Based Access Control** (ABAC) is an access control model in which authorization
decisions are based on **attributes**: properties of the subject (user), the resource, the requested
action, and the environment.

Unlike RBAC, which reasons in terms of fixed roles, ABAC allows very fine-grained and contextual
policies: "employees in the HR department can read the payslips of employees at their site, but only
during business hours".

The architectural reference is **XACML** (eXtensible Access Control Markup Language), an OASIS
standard that defines the policy language, the architecture and the request/decision protocol.

## How it works

### The 4 attribute categories

```
┌─────────────────────────────────────────────────────────────────┐
│                    Access request                               │
│                                                                 │
│  Subject Attributes    Resource Attributes                      │
│  ──────────────────    ──────────────────                       │
│  user.id               resource.id                             │
│  user.department       resource.type                           │
│  user.clearance        resource.owner                          │
│  user.location         resource.classification                 │
│  user.role             resource.department                     │
│                                                                 │
│  Action Attributes     Environment Attributes                   │
│  ─────────────────     ──────────────────────                   │
│  action.type           env.time                                │
│  action.method         env.network                             │
│                        env.risk_score                          │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                      Policy evaluation
                              │
                     Allow / Deny / N/A
```

### XACML architecture

```
                    PAP (Policy Administration Point)
                    ┌──────────────────────────────┐
                    │  Policy editor                │
                    │  Policy storage               │
                    └───────────────┬──────────────┘
                                    │ policies
                                    ▼
Client ──► PEP ──► PDP ◄──────────────────────────
              ◄────      │                        ▲
                         │ attribute query         │ attributes
                         ▼                         │
                        PIP ────────────────────────
                    (Attribute sources: DB, LDAP,
                     external API, session context)
```

### ABAC policies: structure

An ABAC policy is a set of rules of the form:

```
IF (conditions on attributes) THEN (effect: Permit / Deny)

Examples:
  IF user.department == resource.department
     AND action == "read"
  THEN Permit

  IF resource.classification == "SECRET"
     AND user.clearance < "SECRET"
  THEN Deny

  IF env.time.hour NOT IN [8..18]
     AND action IN ["write", "delete"]
  THEN Deny
```

### AST-based conditions in iam-pdp

`iam-pdp` does not implement a textual language parser (no XACML XML, no Rego, no CEL). Policies are
built as an AST (Abstract Syntax Tree) directly in Rust. This provides:
- Compile-time type safety
- No policy injection via strings
- Maximum performance (no parsing at runtime)

## What is it used for?

- **Conditional access by department**: an employee only sees the documents of their department.
- **Schedule-based access**: on-call technicians can access production systems only at night.
- **Clearance-based access**: "CONFIDENTIAL" documents are only accessible to users with the
  matching clearance.
- **Data residency**: a country's data can only be accessed from that country.

## Key terms

- **Policy**: set of rules that describe the access conditions.
- **Rule**: an individual rule with a condition and an effect.
- **Effect**: result of a rule: `Permit` or `Deny`.
- **Combining algorithm**: how to combine the effects of several rules (DenyOverrides,
  AllowOverrides...). See `docs/authz/combining-algorithms.md`.
- **Policy Set**: set of policies with a combining algorithm.
- **Obligation**: action to execute on Permit (e.g. log the access).
- **Advice**: non-binding information returned with the decision.
- **PIP attribute query**: request for additional attributes from an external source during
  evaluation.

## In iam-pdp

```rust
use iam_pdp::authz::abac::{
    Policy, Rule, Effect, Condition, AttributeRef, Comparator,
    PolicySet, CombiningAlgorithm,
};

// Build an ABAC policy via a Rust AST (no textual parsing)

// Condition: user.department == resource.department
let dept_match = Condition::Equals {
    left: AttributeRef::subject("department"),
    right: AttributeRef::resource("department"),
};

// Condition: action is "read" or "list"
let read_action = Condition::In {
    value: AttributeRef::action("type"),
    set: vec!["read".into(), "list".into()],
};

// Condition: business hours (8am-6pm)
let business_hours = Condition::Between {
    value: AttributeRef::environment("time.hour"),
    min: 8.into(),
    max: 18.into(),
};

// Rule: same department + read action → Permit
let rule_read_same_dept = Rule {
    id: "read-same-dept",
    condition: Condition::And(vec![dept_match.clone(), read_action]),
    effect: Effect::Permit,
};

// Rule: outside business hours → Deny for writes
let rule_no_write_after_hours = Rule {
    id: "no-write-after-hours",
    condition: Condition::And(vec![
        Condition::Not(Box::new(business_hours)),
        Condition::Equals {
            left: AttributeRef::action("type"),
            right: "write".into(),
        },
    ]),
    effect: Effect::Deny,
};

// Policy with Deny-Override: a single Deny is enough
let policy = Policy::builder("departmental-access")
    .combining_algorithm(CombiningAlgorithm::DenyOverrides)
    .rules(vec![rule_read_same_dept, rule_no_write_after_hours])
    .build();

// Attach to the iam-pdp engine
let engine = IamEngine::builder()
    .with_policy_set(PolicySet::new(vec![policy], CombiningAlgorithm::DenyOverrides))
    .with_attribute_provider(Arc::new(pg_attribute_provider))
    .build()?;
```

## References

- [OASIS XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html)
- [NIST SP 800-162 — Guide to ABAC](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [NIST SP 800-205 — ABAC Standard for Enterprise
  Systems](https://csrc.nist.gov/publications/detail/sp/800-205/final)
- [Open Policy Agent (OPA) — for comparison](https://www.openpolicyagent.org/)
- [Google Cedar — for comparison](https://www.cedarpolicy.com/)
