//! # iam-pip-conformance
//!
//! One suite per [`iam_pip`] contract, replayable against any backend.
//!
//! A backend does not write its own end-to-end tests. It implements a harness
//! per contract — build a store seeded with the canonical fixture, and name
//! the fixture's ids in the backend's own id types — then calls the matching
//! `run` function. `iam-pip-memory` and a future SQL backend are then held to
//! exactly the same promises.
//!
//! ```ignore
//! struct Harness;
//!
//! impl iam_pip_conformance::rbac::PolicyStoreHarness for Harness {
//!     type Store = MemoryPolicyStore;
//!     fn store() -> Self::Store { /* fill with inherent methods */ }
//!     fn alice() -> String { "alice".into() }
//!     fn nobody() -> String { "nobody".into() }
//!     fn reader() -> String { "reader".into() }
//!     fn editor() -> String { "editor".into() }
//!     fn missing_role() -> String { "missing-role".into() }
//!     fn read_permission() -> String { "documents:read".into() }
//!     fn write_permission() -> String { "documents:write".into() }
//! }
//!
//! #[test]
//! fn policy_store_conforms() {
//!     iam_pip_conformance::rbac::run::<Harness>();
//! }
//! ```
//!
//! # What the suite does not check
//!
//! These points are genuinely unspecified by the contracts, so freezing them
//! here would invent a promise `iam-pip` never made:
//!
//! - what [`iam_pip::rbac::PolicyStore::get_permissions_for`] does for a role
//!   id that does not exist (empty vector, or `NotFound`);
//! - whether [`iam_pip::pbac::PolicyRepository::get_applicable`] is allowed to
//!   return a policy twice;
//! - whether writing through [`iam_pip::rebac::RelationshipStore::write`] is
//!   visible to a reader that is already iterating.
//!
//! Decide them in `iam-pip`, then assert them here.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abac;
pub mod pbac;
pub mod rbac;
pub mod rebac;
pub mod ssd;
