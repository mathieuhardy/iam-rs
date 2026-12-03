# iam-rs

Trait-based Identity and Access Management building blocks for Rust, split by role in the standard XACML architecture.

| Crate | Role | Status |
|-------|------|--------|
| [`iam-pip`](crates/iam-pip) | **Policy Information Point** contracts: data-source traits (roles, attributes, relationships, policies) and shared value types. | in progress (roadmap P1) |
| [`iam-pdp`](crates/iam-pdp) | **Policy Decision Point**: authentication, authorization (RBAC/ABAC/ReBAC/PBAC), tokens, SSO, PKI, audit. Depends on `iam-pip`. | scaffold |

Both crates are pure: no I/O, no database driver, no HTTP framework. You implement the traits; the crates make the decisions.

## Layout

```
iam-rs/
├── Cargo.toml       # workspace: members, shared metadata and dependency versions
├── ROADMAP.md       # delivery plan for all crates
├── docs/            # conceptual docs (architecture, authz models, protocols)
└── crates/
    ├── iam-pip/
    └── iam-pdp/
```

See [`docs/architecture.md`](docs/architecture.md) for how the crates fit together.

## Building

```sh
cargo check --workspace --all-features
cargo test  --workspace --all-features
cargo clippy --workspace --all-features
```

## Roadmap

[ROADMAP.md](ROADMAP.md): `iam-pip` contracts come first, because every `iam-pdp` authorization engine consumes them.

## License

MIT
