//! Conformance suite for [`AttributeProvider`].

use iam_pip::abac::AttributeProvider;
use iam_pip::{AttributeValue, PipError};

/// The entity id type of a harness's provider.
pub type HarnessEntityId<H> =
    <<H as AttributeProviderHarness>::Provider as AttributeProvider>::EntityId;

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
/// | [`Self::alice`] | `department = "finance"`, `clearance = 3` |
/// | [`Self::ghost`] | declared, but no attribute |
/// | [`Self::nobody`] | not declared at all |
pub trait AttributeProviderHarness {
    /// The provider under test.
    type Provider: AttributeProvider;

    /// A provider filled with the fixture above.
    fn provider() -> Self::Provider;

    /// The fixture's `alice` entity, in the provider's own id type.
    fn alice() -> HarnessEntityId<Self>;

    /// The fixture's `ghost` entity, in the provider's own id type.
    fn ghost() -> HarnessEntityId<Self>;

    /// An entity absent from the fixture, in the provider's own id type.
    fn nobody() -> HarnessEntityId<Self>;
}

/// Run the suite against `H`'s provider.
///
/// # Panics
///
/// Panics on the first promise the provider fails to keep.
pub fn run<H: AttributeProviderHarness>() {
    let provider = H::provider();

    known_entity_reports_its_attributes::<H>(&provider);
    attributes_iterate_in_key_order::<H>(&provider);
    bare_entity_yields_empty_map::<H>(&provider);
    unknown_entity_yields_not_found::<H>(&provider);
}

/// `alice` carries exactly her two attributes, each with its original type:
/// a string stays a string, an integer is not stringified.
fn known_entity_reports_its_attributes<H: AttributeProviderHarness>(provider: &H::Provider) {
    let attrs = provider
        .get_attributes(&H::alice())
        .expect("get_attributes on a known entity must succeed");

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
}

/// Attributes iterate in key order, whatever the insertion order, so that
/// policy evaluation is reproducible.
fn attributes_iterate_in_key_order<H: AttributeProviderHarness>(provider: &H::Provider) {
    let attrs = provider
        .get_attributes(&H::alice())
        .expect("get_attributes on a known entity must succeed");

    let keys: Vec<&str> = attrs.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [fixture::CLEARANCE_KEY, fixture::DEPARTMENT_KEY],
        "attributes iterate in key order, so evaluation is reproducible"
    );
}

/// `ghost` is declared but carries no attribute: the provider returns an
/// empty map, not an error.
fn bare_entity_yields_empty_map<H: AttributeProviderHarness>(provider: &H::Provider) {
    let bare = provider
        .get_attributes(&H::ghost())
        .expect("a declared entity with no attribute is not an error");
    assert!(bare.is_empty(), "a bare entity yields an empty map");
}

/// `nobody` is not declared: the provider returns [`PipError::NotFound`],
/// never an empty map, which would mean "known but bare".
fn unknown_entity_yields_not_found<H: AttributeProviderHarness>(provider: &H::Provider) {
    match provider.get_attributes(&H::nobody()) {
        Err(PipError::NotFound { .. }) => {}
        Err(other) => panic!("an unknown entity must yield NotFound, got {other}"),
        Ok(_) => panic!(
            "an unknown entity must yield NotFound, not an empty map: \
             the empty map means `known but bare`"
        ),
    }
}
