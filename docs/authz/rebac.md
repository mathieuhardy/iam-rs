# ReBAC: Relationship-Based Access Control

## What is it?

**Relationship-Based Access Control** (ReBAC) is an access control model in which decisions are based on the **relationships between entities** rather than on attributes or roles. The question asked is: "what is the relationship graph between this user and this resource?"

The main reference is **Google Zanzibar**, Google's authorization system published in 2019, which handles trillions of decisions per second for Google Drive, YouTube, Google Maps, etc.

In ReBAC, if Alice can read a folder shared with Bob who shared it with her, the access decision follows directly from the relationship graph: `alice --viewer--> folder`. If Alice is in the `editors` group and `editors --editor--> folder`, this also grants access via the transitive relationship.

## How it works

### Relation tuples

The fundamental data is a **relation tuple**: a triple describing a relationship between a user (or group) and an object:

```
(user_or_userset, relation, object)

Examples:
  (alice,           owner,   document:readme)
  (bob,             viewer,  document:readme)
  (group:editors,   member,  alice)        ← Alice is in the editors group
  (group:editors,   editor,  document:plan) ← editors have the editor relation on plan
```

### Namespace configurations and rewrites

**Namespaces** define object types and **rewrites** define how relations compose.

Example: a document has `owner`, `editor`, `viewer` relations. An `owner` implies `editor`, which implies `viewer`:

```
namespace: document {
  relation owner: user
  relation editor: user | group#member
  relation viewer: user | group#member

  permission read  = viewer | editor | owner
  permission write = editor | owner
  permission admin = owner

  // "editor" implies "viewer" (union)
  // "owner" implies "editor" implies "viewer"
}
```

### Check algorithm

The `check(user, relation, object)` verification is recursive:

```
check(alice, viewer, document:readme) ?

1. Find all tuples (X, viewer, document:readme)
   → (bob, viewer, document:readme)  ← not alice
   → (group:editors, viewer, document:readme) ?

2. Resolve the rewrite: "viewer" includes "editor" via union
   check(alice, editor, document:readme) ?
   → (group:editors, editor, document:readme)
   check(alice, member, group:editors) ?
   → (alice, member, group:editors) ✓

3. Result: alice can access via editors → editor → viewer
```

### Zanzibar architecture

```
Application
    │  check(user, relation, object)
    ▼
┌───────────────────────────────────┐
│          Zanzibar / SpiceDB       │
│                                   │
│  ┌─────────┐  ┌───────────────┐  │
│  │ Check   │  │  Namespace    │  │
│  │  API    │  │  Configs      │  │
│  └────┬────┘  └───────────────┘  │
│       │                           │
│  ┌────▼────────────────────────┐  │
│  │      Relation Tuples DB     │  │
│  │  (alice, owner, doc:X)      │  │
│  │  (bob, viewer, doc:X)       │  │
│  └─────────────────────────────┘  │
└───────────────────────────────────┘
```

## What is it used for?

- **Google Drive**: sharing files and folders with users or groups, inheritance from parent folders.
- **GitHub**: access to repositories via organizations, teams and explicit permissions.
- **Notion**: pages shared with workspaces, teams, users.
- **Multi-tenant systems**: resource isolation between organizations with controlled cross-tenant relationships.
- **Fine-grained delegation**: "Alice can share this document with Bob, but only as read-only".

## Key terms

- **Relation tuple**: triple `(user_or_userset, relation, object)` stored in the database.
- **Userset**: set of users, typically a group or a relation on another object (e.g. `document:X#owner`).
- **Namespace**: object type with its defined relations and rewrites.
- **Rewrite**: rule defining how a relation is derived from other relations (union, intersection, exclusion).
- **Check**: operation determining whether a user has a relation with an object.
- **Expand**: operation listing all the subjects that have a relation with an object.
- **ListObjects**: operation listing all the objects on which a subject has a relation.
- **Zookie / Consistency token**: token guaranteeing read-after-write consistency (Zanzibar).

## RBAC / ABAC / ReBAC comparison

| Criterion             | RBAC              | ABAC              | ReBAC             |
|-----------------------|-------------------|-------------------|-------------------|
| Mental model          | Static roles      | Conditions/attrs  | Relationship graph|
| Flexibility           | Low               | Very high         | High              |
| Performance           | Very fast         | Variable          | Depends on graph  |
| Typical use case      | Hierarchical org. | Conditional access| Social sharing    |
| Scales to             | Millions users    | Depends on policies | Trillions (Google)|
| Admin complexity      | Low               | High              | Medium            |

## In iam-pdp

```rust
use iam_pdp::authz::rebac::{
    Relationship, NamespaceConfig, RebaecPolicy, Relation,
    Rewrite, UserSet,
};

// Definition of the "document" namespace
let doc_namespace = NamespaceConfig::builder("document")
    .relation("owner")
    .relation("editor")
    .relation("viewer")
    // "editor" implies "viewer"
    .rewrite("viewer", Rewrite::Union(vec![
        UserSet::This,                        // direct viewer relation
        UserSet::ComputedUserset("editor"),   // or be an editor
        UserSet::ComputedUserset("owner"),    // or be the owner
    ]))
    .rewrite("editor", Rewrite::Union(vec![
        UserSet::This,
        UserSet::ComputedUserset("owner"),
    ]))
    .permission("read",  Rewrite::ComputedUserset("viewer"))
    .permission("write", Rewrite::ComputedUserset("editor"))
    .build();

// Adding relation tuples
engine.rebac()
    .write_relationship(Relationship {
        subject: "alice".into(),
        relation: "owner".into(),
        object: "document:readme".into(),
    })
    .await?;

engine.rebac()
    .write_relationship(Relationship{
        subject: "group:editors#member".into(),
        relation: "editor".into(),
        object: "document:plan".into(),
    })
    .await?;

// Check
let can_read = engine.rebac()
    .check("alice", "read", "document:readme")
    .await?;

// Authorization via the main engine
let ctx: AuthContext = /* ... */;
let decision = engine.authorize(&ctx, &Action::READ, &Resource::document("readme")).await?;
```

## References

- [Google Zanzibar: Google's Consistent, Global Authorization System (2019)](https://research.google/pubs/pub48190/)
- [SpiceDB — Open source Zanzibar](https://github.com/authzed/spicedb)
- [OpenFGA — Open source Fine-Grained Authorization (CNCF)](https://openfga.dev/)
- [Carta: Relationship-Based Access Control for a Multi-Tenant System](https://engineering.carta.com/)
- [AuthZEN — standardization of decision APIs](https://openid.net/wg/authzen/)
