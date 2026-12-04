//! Conformance suite for [`AttributeProvider`].

use iam_pip::abac::AttributeProvider;
use iam_pip::{AttributeValue, PipError};

/// Fixture data the suite seeds and asserts against.
///
/// Import these constants in your harness to stay in sync with the suite.
#[allow(missing_docs)]
pub mod fixture {
    pub const ALICE: &str = "alice";
    pub const GHOST: &str = "ghost";
    pub const NOBODY: &str = "nobody";

    pub const DEPARTMENT_KEY: &str = "department";
    pub const DEPARTMENT_VALUE: &str = "finance";

    pub const CLEARANCE_KEY: &str = "clearance";
    pub const CLEARANCE_VALUE: i64 = 3;
}

/// Builds an [`AttributeProvider`] seeded with the suite's fixture.
///
/// The fixture is:
///
/// | Entity | Attributes |
/// |--------|------------|
/// | `alice` | `department = "finance"`, `clearance = 3` |
/// | `ghost` | declared, but no attribute |
/// | `nobody` | not declared at all |
pub trait AttributeProviderHarness {
    /// The provider under test.
    type Provider: AttributeProvider<EntityId = String>;

    /// A provider filled with the fixture above.
    fn provider() -> Self::Provider;
}

/// Run the suite against `H`'s provider.
///
/// # Panics
///
/// Panics on the first promise the provider fails to keep.
pub fn run<H: AttributeProviderHarness>() {
    let provider = H::provider();

    let attrs = provider
        .get_attributes(&fixture::ALICE.to_string())
        .expect("get_attributes on a known entity must succeed");

    // Check attributes
    assert_eq!(attrs.len(), 2, "alice carries exactly two attributes");
    assert_eq!(
        attrs.get(fixture::DEPARTMENT_KEY),
        Some(&AttributeValue::String(fixture::DEPARTMENT_VALUE.into())),
        "a string attribute round-trips"
    );
    assert_eq!(
        attrs.get(fixture::CLEARANCE_KEY),
        Some(&AttributeValue::Integer(fixture::CLEARANCE_VALUE)),
        "an integer attribute keeps its type, it is not stringified"
    );

    // Check attributes order
    let keys: Vec<&str> = attrs.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [fixture::CLEARANCE_KEY, fixture::DEPARTMENT_KEY],
        "attributes iterate in key order, so evaluation is reproducible"
    );

    // Check entity without any attribute
    let bare = provider
        .get_attributes(&fixture::GHOST.to_string())
        .expect("a declared entity with no attribute is not an error");
    assert!(bare.is_empty(), "a bare entity yields an empty map");

    // Check missing entity
    match provider.get_attributes(&fixture::NOBODY.to_string()) {
        Err(PipError::NotFound { .. }) => {}
        Err(other) => panic!("an unknown entity must yield NotFound, got {other}"),
        Ok(_) => panic!(
            "an unknown entity must yield NotFound, not an empty map: \
             the empty map means `known but bare`"
        ),
    }
}
