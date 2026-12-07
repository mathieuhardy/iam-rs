//! # iam-pip-memory
//!
//! In-memory [`iam_pip`] backend: one store per contract, each backed by a
//! `RwLock` over plain collections.
//!
//! Use it to get a working Policy Information Point without writing one, and
//! to exercise a Policy Decision Point in tests. It keeps everything in
//! process memory, so **nothing survives a restart** and nothing is shared
//! between processes.
//!
//! | Type | Implements |
//! |------|------------|
//! | [`MemoryPolicyStore`] | [`iam_pip::rbac::PolicyStore`] |
//! | [`MemoryAttributeProvider`] | [`iam_pip::abac::AttributeProvider`] |
//! | [`MemoryRelationshipStore`] | [`iam_pip::rebac::RelationshipStore`] |
//! | [`MemoryPolicyRepository`] | [`iam_pip::pbac::PolicyRepository`] |
//! | [`MemorySsdStore`] | [`iam_pip::ssd::SsdStore`] |
//!
//! Each store is filled through inherent methods, never through the trait:
//! the contracts are read-only by design, because writing policy data is the
//! Policy Administration Point's job.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod abac;
mod pbac;
mod rbac;
mod rebac;
mod ssd;

pub use abac::MemoryAttributeProvider;
pub use pbac::MemoryPolicyRepository;
pub use rbac::MemoryPolicyStore;
pub use rebac::MemoryRelationshipStore;
pub use ssd::MemorySsdStore;
