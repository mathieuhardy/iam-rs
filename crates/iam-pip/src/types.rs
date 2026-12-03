//! Value types shared between the PIP and its consumers.

use std::collections::BTreeMap;

/// A single attribute value attached to a subject, resource, or environment.
///
/// This is the vocabulary an [`AttributeProvider`](crate::abac::AttributeProvider)
/// speaks: the integrator's directory returns values in this shape, and the PDP
/// compares them against policy conditions. The variants are distinct types
/// rather than strings so that `42` is not confused with `"42"`, nor `true`
/// with `"true"`.
///
/// # Conventions
///
/// - **Timestamps** are [`Integer`](Self::Integer) holding Unix seconds, the
///   same encoding as `iam_pdp::identity::Timestamp`. There is no dedicated
///   variant.
/// - **Ordering comparisons are integer-only.** [`Float`](Self::Float) is
///   meant for equality and membership tests; a PDP ordering condition
///   (`>`, `<`) operates on [`Integer`](Self::Integer).
///
/// # Equality
///
/// [`Float`](Self::Float) makes `PartialEq` partial: a `Float(f64::NAN)` is
/// equal to nothing, itself included, so an equality condition against NaN
/// never matches. For the same reason this enum derives neither `Eq` nor
/// `Hash`, and an `AttributeValue` cannot be used as a map key.
#[derive(Clone, Debug, PartialEq)]
pub enum AttributeValue {
    /// A boolean.
    Boolean(bool),

    /// A floating-point number, for values an [`Integer`](Self::Integer)
    /// cannot hold exactly (risk scores, amounts, ratios).
    Float(f64),

    /// A signed integer. Also carries timestamps, as Unix seconds.
    Integer(i64),

    /// An ordered list of values.
    List(Vec<AttributeValue>),

    /// A UTF-8 string.
    String(String),
}

/// A named bag of attributes.
///
/// Ordered by key: iteration is deterministic, so policy evaluation and audit
/// records are reproducible across runs and across processes.
pub type Attributes = BTreeMap<String, AttributeValue>;

#[cfg(test)]
mod tests {
    use super::{AttributeValue, Attributes};

    #[test]
    fn every_variant_survives_a_round_trip_through_attributes() {
        let values = [
            ("name", AttributeValue::String("alice".into())),
            ("clearance", AttributeValue::Integer(3)),
            ("risk", AttributeValue::Float(0.25)),
            ("active", AttributeValue::Boolean(true)),
            (
                "teams",
                AttributeValue::List(vec![
                    AttributeValue::String("finance".into()),
                    AttributeValue::Integer(7),
                ]),
            ),
        ];

        let mut attrs = Attributes::new();
        for (key, value) in &values {
            attrs.insert((*key).to_string(), value.clone());
        }

        assert_eq!(attrs.len(), values.len());
        for (key, value) in &values {
            assert_eq!(attrs.get(*key), Some(value), "key {key}");
        }
    }

    #[test]
    fn iteration_is_ordered_by_key() {
        // The sole reason `Attributes` is a `BTreeMap`: policy evaluation and
        // audit records must be reproducible. Inserted in a scrambled order.
        let mut attrs = Attributes::new();
        for key in ["risk", "name", "teams", "active", "clearance"] {
            attrs.insert(key.to_string(), AttributeValue::Boolean(true));
        }

        let keys: Vec<&str> = attrs.keys().map(String::as_str).collect();
        assert_eq!(keys, ["active", "clearance", "name", "risk", "teams"]);
    }

    #[test]
    fn nan_never_matches_an_equality_condition() {
        // Documented on `AttributeValue`: a NaN attribute is equal to nothing,
        // itself included, so an ABAC `Equals` against it can never hold.
        let nan = AttributeValue::Float(f64::NAN);

        assert_ne!(nan, nan);
        assert_ne!(AttributeValue::Float(0.1 + 0.2), AttributeValue::Float(0.3));
        assert_eq!(AttributeValue::Float(0.25), AttributeValue::Float(0.25));
    }
}
