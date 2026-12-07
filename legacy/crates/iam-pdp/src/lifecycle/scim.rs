//! SCIM 2.0 provisioning traits — RFC 7644 (feature = "lifecycle-scim").

use crate::error::IamError;
use std::collections::HashMap;

/// A SCIM 2.0 User resource.
#[derive(Debug, Clone)]
pub struct ScimUser {
    /// Unique resource identifier assigned by the service provider.
    pub id: Option<String>,
    /// External unique ID set by the client (provisioning system).
    pub external_id: Option<String>,
    /// Unique username within the provider's namespace.
    pub user_name: String,
    /// Formatted full name.
    pub display_name: Option<String>,
    /// Given (first) name.
    pub given_name: Option<String>,
    /// Family (last) name.
    pub family_name: Option<String>,
    /// Primary email address.
    pub email: Option<String>,
    /// Whether the account is active.
    pub active: bool,
    /// Groups the user belongs to (returned by the SP, not writable directly).
    pub groups: Vec<String>,
    /// Extension attributes.
    pub extra: HashMap<String, String>,
}

/// A SCIM 2.0 Group resource.
#[derive(Debug, Clone)]
pub struct ScimGroup {
    /// Unique resource identifier.
    pub id: Option<String>,
    /// External unique ID.
    pub external_id: Option<String>,
    /// Human-readable display name.
    pub display_name: String,
    /// Member user IDs.
    pub members: Vec<String>,
    /// Extension attributes.
    pub extra: HashMap<String, String>,
}

/// An operation within a SCIM PATCH request (RFC 7644 Section 3.5.2).
#[derive(Debug, Clone)]
pub struct ScimPatchOp {
    /// Operation type: `"add"`, `"remove"`, or `"replace"`.
    pub op: String,
    /// Attribute path to operate on (e.g. `"name.givenName"`, `"members"`).
    pub path: Option<String>,
    /// The value to apply (for add/replace).
    pub value: Option<serde_scim_value::ScimValue>,
}

/// A thin wrapper around SCIM attribute values.
///
/// We keep this minimal to avoid a serde dependency; real implementations
/// can replace this with their own type.
pub mod serde_scim_value {
    /// A SCIM attribute value (simplified).
    #[derive(Debug, Clone)]
    pub enum ScimValue {
        /// A string value.
        String(String),
        /// A boolean value.
        Bool(bool),
        /// A list of string values.
        List(Vec<String>),
    }
}

/// A filter used to query SCIM resources.
#[derive(Debug, Clone)]
pub struct ScimFilter {
    /// Raw SCIM filter expression (e.g. `"userName eq \"alice\""`).
    pub expression: String,
}

/// Pagination parameters for SCIM list operations.
#[derive(Debug, Clone)]
pub struct ScimPage {
    /// 1-based index of the first result to return.
    pub start_index: usize,
    /// Maximum number of results per page.
    pub count: usize,
}

/// A page of SCIM results.
#[derive(Debug, Clone)]
pub struct ScimList<T> {
    /// Total number of results matching the filter (across all pages).
    pub total_results: usize,
    /// Start index of this page.
    pub start_index: usize,
    /// Results in this page.
    pub items: Vec<T>,
}

/// A SCIM 2.0 service provider (RFC 7644).
///
/// Implements the core SCIM operations for Users and Groups.
pub trait ScimProvider: Send + Sync {
    // ----- Users -----

    /// Create a new SCIM User.
    fn create_user(&self, user: ScimUser) -> Result<ScimUser, IamError>;

    /// Retrieve a user by their SCIM `id`.
    fn get_user(&self, id: &str) -> Result<ScimUser, IamError>;

    /// Replace all attributes of a user (PUT).
    fn update_user(&self, id: &str, user: ScimUser) -> Result<ScimUser, IamError>;

    /// Apply a partial update to a user (PATCH).
    fn patch_user(&self, id: &str, ops: Vec<ScimPatchOp>) -> Result<ScimUser, IamError>;

    /// Delete a user.
    fn delete_user(&self, id: &str) -> Result<(), IamError>;

    /// List or search users.
    fn list_users(
        &self,
        filter: Option<&ScimFilter>,
        page: Option<&ScimPage>,
    ) -> Result<ScimList<ScimUser>, IamError>;

    // ----- Groups -----

    /// Create a new SCIM Group.
    fn create_group(&self, group: ScimGroup) -> Result<ScimGroup, IamError>;

    /// Retrieve a group by its SCIM `id`.
    fn get_group(&self, id: &str) -> Result<ScimGroup, IamError>;

    /// Replace all attributes of a group (PUT).
    fn update_group(&self, id: &str, group: ScimGroup) -> Result<ScimGroup, IamError>;

    /// Apply a partial update to a group (PATCH).
    fn patch_group(&self, id: &str, ops: Vec<ScimPatchOp>) -> Result<ScimGroup, IamError>;

    /// Delete a group.
    fn delete_group(&self, id: &str) -> Result<(), IamError>;

    /// List or search groups.
    fn list_groups(
        &self,
        filter: Option<&ScimFilter>,
        page: Option<&ScimPage>,
    ) -> Result<ScimList<ScimGroup>, IamError>;
}
