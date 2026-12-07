//! # iam-pip
//!
//! Policy Information Point (PIP) contracts for the `iam-rs` ecosystem.
//!
//! A PIP is where a Policy Decision Point fetches the data it needs to decide:
//! roles, permissions, attributes, relationship tuples, and policies. This crate
//! defines that boundary as traits plus the shared value types that cross it.
//! It performs no I/O and ships no backend: integrators implement the traits
//! against their own storage (SQL, LDAP, Redis, HTTP, …).
//!
//! | Module | Trait(s) | Consumed by |
//! |--------|----------|-------------|
//! | [`rbac`] | [`rbac::PolicyStore`] | RBAC engines |
//! | [`abac`] | [`abac::AttributeProvider`] | ABAC engines |
//! | [`rebac`] | [`rebac::RelationshipStore`] | ReBAC (Zanzibar-style) engines |
//! | [`pbac`] | [`pbac::PolicyRepository`] | PBAC engines |
//! | [`ssd`] | [`ssd::SsdStore`] | RBAC engines (RBAC2 constraints) |
//!
//! All traits are synchronous and `Send + Sync`; fallible methods return
//! [`PipError`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod attributes;
mod entity;
mod error;

pub mod abac;
pub mod pbac;
pub mod rbac;
pub mod rebac;
pub mod ssd;

pub use attributes::{AttributeValue, Attributes};
pub use entity::EntityKind;
pub use error::PipError;
