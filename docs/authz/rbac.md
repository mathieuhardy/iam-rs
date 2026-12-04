# RBAC: Role-Based Access Control

## What is it?

**Role-Based Access Control** (RBAC) is the most widespread access control model in information
systems. It was formalized by NIST in 1992 (Ferraiolo & Kuhn) and then standardized via ANSI/INCITS
359-2004.

The fundamental principle: permissions are not assigned directly to users, but to **roles**. Users
are given roles. This indirection greatly simplifies permission management at scale.

**Intuitive example**: in a company, all members of the HR department have access to HR data. Rather
than listing each employee in the access rule, a role `hr_member` is created and the permissions are
attached to it.

## How it works

### Core components

```
USERS            ROLES           PERMISSIONS
─────────        ──────          ──────────────
Alice       →   manager    →    read:orders
Bob         →   manager    →    write:orders
Charlie     →   viewer     →    read:orders
                viewer     →    (no write)
```

The four components of the NIST RBAC model:

1. **Users**: human or system entities that can be authenticated.
2. **Roles**: functions or responsibilities within the organization.
3. **Permissions**: rights to perform actions on resources.
4. **Sessions**: activation of a subset of a user's roles.

### The 4 NIST RBAC levels

**RBAC0 — Core RBAC**: the minimum. Users, Roles, Permissions, Sessions. Each session activates one
or more of the user's roles.

**RBAC1 — Hierarchical RBAC**: role inheritance. A `senior_admin` role inherits all the permissions
of `admin`, which inherits from `viewer`.

```
   super_admin
       │ inherits
     admin
       │ inherits
     manager
       │ inherits
     viewer
```

**RBAC2 — Constrained RBAC**: addition of constraints, notably **Separation of Duties (SoD)**:
- **Static SoD**: a user cannot simultaneously have the roles `accountant` and `auditor`.
- **Dynamic SoD**: within a single session, a user cannot activate `approver` and `requester` at the
  same time.

**RBAC3 — Symmetric RBAC**: combines RBAC1 and RBAC2.

### Role hierarchy

```
              super_admin
             /           \
           admin          finance_admin
          /     \              |
       manager  viewer    accountant
          |
        editor
```

In this hierarchy:
- `admin` inherits all the permissions of `manager` and `viewer`.
- `super_admin` inherits everything.
- A user with the `manager` role also gets the permissions of `editor` and `viewer`.

## What is it used for?

- **Simplified administration**: adding an employee = giving them a role, not listing their
  permissions.
- **Compliance and audit**: easy to answer "who has access to what" and "why".
- **Principle of least privilege**: each role only has the necessary permissions.
- **Separation of duties**: fraud prevention through SoD constraints.

**E-commerce example**, each role adding to the one above it:

- `viewer` — read orders.
- `support` — the `viewer` permissions, plus issuing refunds.
- `manager` — the `support` permissions, plus editing prices and viewing analytics.
- `admin` — the `manager` permissions, plus administering users.

## Key terms

- **Role assignment**: user → role association.
- **Permission assignment**: role → permission association.
- **Role activation**: within a session, the user activates the roles they wish to use (RBAC0
  concept).
- **Separation of Duties (SoD)**: constraint preventing the same user from holding certain roles
  together.
- **Least privilege**: principle of granting the minimum necessary permissions.
- **Role explosion**: common problem where the number of roles grows uncontrollably (a sign that
  ABAC would be more suitable).

## Advantages vs ABAC

| Criterion         | RBAC              | ABAC              |
|-------------------|-------------------|-------------------|
| Complexity        | Low               | High              |
| Flexibility       | Medium            | Very high         |
| Auditability      | Excellent         | Complex           |
| Use case          | Stable roles      | Fine-grained conditions |
| Performance       | Very fast         | More costly       |
| Granularity       | Coarse-grained    | Fine-grained      |

RBAC and ABAC are complementary in PBAC (Policy-Based Access Control).

## In iam-pdp

```rust
use iam_pdp::authz::rbac::{Role, Permission, RbacPolicy, RoleHierarchy};
use iam_pdp::authz::{Action, Resource, Decision};

// Definition of roles and permissions
let viewer_perms = vec![
    Permission::new("orders", Action::READ),
    Permission::new("products", Action::READ),
];

let manager_role = Role::builder("manager")
    .inherits("viewer")       // inherits from viewer
    .permissions(vec![
        Permission::new("orders", Action::WRITE),
        Permission::new("prices", Action::WRITE),
    ])
    .build();

let admin_role = Role::builder("admin")
    .inherits("manager")
    .permissions(vec![
        Permission::new("users", Action::ALL),
    ])
    .build();

// SoD constraint: one cannot be both accountant and auditor
let sod = StaticSoD::new()
    .mutual_exclusion(["accountant", "auditor"])
    .mutual_exclusion(["requester", "approver"]);

// Building the RBAC policy
let rbac_policy = RbacPolicy::builder()
    .roles(vec![viewer_role, manager_role, admin_role])
    .separation_of_duties(sod)
    .build();

// Authorization
let ctx: AuthContext = /* ... */;
let resource = Resource::named("orders");
let action = Action::WRITE;

// iam-pdp evaluates the user's roles (from ctx.attributes())
// and determines whether at least one role has the permission
let decision: Decision = engine.authorize(&ctx, &action, &resource).await?;
```

## References

- [NIST — Role Based Access Control](https://csrc.nist.gov/projects/role-based-access-control)
- [ANSI/INCITS 359-2004 — RBAC Standard](https://profsandhu.com/cs6393_s12/ansi-incits-359-2004.pdf)
- [NIST SP 800-162 — Guide to ABAC Definition and
  Considerations](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [Ferraiolo & Kuhn 1992 — Role-Based Access Controls (original
  paper)](https://csrc.nist.gov/publications/detail/conference-paper/1992/10/13/role-based-access-controls)
