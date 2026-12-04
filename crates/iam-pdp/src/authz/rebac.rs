//! Relationship-Based Access Control engine (feature = "authz-rebac").
//!
//! Inspired by Google Zanzibar. Access decisions are based on relation relationships
//! of the form `(subject, relation, object)`.

use super::{AccessRequest, Decision};
use crate::error::IamError;
use crate::identity::{PrincipalId, ResourceId};

pub use iam_pip::rebac::{Relationship, RelationshipStore, Rewrite};

/// A ReBAC authorization engine backed by a [`RelationshipStore`].
pub struct RebacEngine<S: RelationshipStore> {
    /// The relationship store.
    pub store: S,
    /// Rewrite rules that expand computed relations.
    pub rewrites: Vec<Rewrite<S::Relation>>,
}

impl<S: RelationshipStore> RebacEngine<S> {
    /// Create a new engine.
    pub fn new(store: S, rewrites: Vec<Rewrite<S::Relation>>) -> Self {
        Self { store, rewrites }
    }

    /// Return `true` if `subject` has `relation` on `object` (direct or computed).
    pub fn check(
        &self,
        subject: &S::Subject,
        relation: &S::Relation,
        object: &S::Object,
    ) -> Result<bool, IamError>
    where
        S::Subject: Clone,
        S::Relation: Clone + PartialEq,
        S::Object: Clone,
    {
        let direct = Relationship::new(subject.clone(), relation.clone(), object.clone());
        if self.store.exists(&direct)? {
            return Ok(true);
        }
        // Expand rewrites: check if any base relation resolves the computed relation.
        for rewrite in &self.rewrites {
            if &rewrite.relation == relation {
                for base in &rewrite.union_of {
                    let base_relationship =
                        Relationship::new(subject.clone(), base.clone(), object.clone());
                    if self.store.exists(&base_relationship)? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

impl<
    S: RelationshipStore<Subject = PrincipalId, Relation = String, Object = ResourceId> + Send + Sync,
> super::Authorizer for RebacEngine<S>
{
    fn authorize(&self, request: &AccessRequest) -> Decision {
        match self.check(&request.subject.id, &request.action, &request.resource) {
            Ok(true) => Decision::allow_with_reason("relationship relationship found"),
            Ok(false) => Decision::deny_with_reason("no matching relationship relationship"),
            Err(e) => Decision::deny_with_reason(format!("store error: {e}")),
        }
    }
}
