//! Value types shared between the PIP and its consumers.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, NaiveTime, Utc};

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
/// - **Temporal values** use [`Date`](Self::Date), [`Time`](Self::Time) or
///   [`DateTime`](Self::DateTime). [`Integer`](Self::Integer) is a plain
///   integer and does not double as a Unix-seconds timestamp.
/// - **Ordering comparisons are integer-only.** A PDP ordering condition
///   (`>`, `<`) carries an `i64` threshold, so [`Float`](Self::Float) and the
///   three temporal variants are reachable through equality and membership
///   tests only, even though all four are naturally ordered.
/// - **[`Object`](Self::Object) nests without a depth limit**, as does
///   [`List`](Self::List). A provider returning deeply nested values makes
///   evaluation cost grow with depth.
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

    /// A date.
    Date(NaiveDate),

    /// A date with time.
    DateTime(DateTime<Utc>),

    /// A floating-point number, for values an [`Integer`](Self::Integer)
    /// cannot hold exactly (risk scores, amounts, ratios).
    Float(f64),

    /// A signed integer.
    Integer(i64),

    /// An ordered list of values.
    List(Vec<AttributeValue>),

    /// An object of values.
    Object(Attributes),

    /// A UTF-8 string.
    String(String),

    /// A time.
    Time(NaiveTime),
}

/// A named bag of attributes.
///
/// Ordered by key: iteration is deterministic, so policy evaluation and audit
/// records are reproducible across runs and across processes.
pub type Attributes = BTreeMap<String, AttributeValue>;

#[cfg(test)]
mod tests {
    use chrono::{NaiveDate, NaiveTime};

    use super::{AttributeValue, Attributes};

    #[test]
    fn every_variant_survives_a_round_trip_through_attributes() {
        let day = NaiveDate::from_ymd_opt(2026, 12, 3).expect("valid date");
        let time = NaiveTime::from_hms_opt(13, 45, 0).expect("valid time");

        let values = [
            ("name", AttributeValue::String("alice".into())),
            ("clearance", AttributeValue::Integer(3)),
            ("risk", AttributeValue::Float(0.25)),
            ("active", AttributeValue::Boolean(true)),
            ("hired_on", AttributeValue::Date(day)),
            ("shift_start", AttributeValue::Time(time)),
            (
                "last_seen",
                AttributeValue::DateTime(day.and_time(time).and_utc()),
            ),
            (
                "teams",
                AttributeValue::List(vec![
                    AttributeValue::String("finance".into()),
                    AttributeValue::Integer(7),
                ]),
            ),
            (
                "device",
                AttributeValue::Object(Attributes::from([
                    ("os".to_string(), AttributeValue::String("linux".into())),
                    ("managed".to_string(), AttributeValue::Boolean(true)),
                ])),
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
    fn objects_nest_and_keep_their_own_key_order() {
        let inner = Attributes::from([
            ("os".to_string(), AttributeValue::String("linux".into())),
            ("arch".to_string(), AttributeValue::String("x86_64".into())),
        ]);
        let nested = AttributeValue::Object(Attributes::from([(
            "device".to_string(),
            AttributeValue::Object(inner.clone()),
        )]));

        let AttributeValue::Object(outer) = &nested else {
            panic!("expected an object");
        };
        let Some(AttributeValue::Object(device)) = outer.get("device") else {
            panic!("expected a nested object under `device`");
        };

        assert_eq!(device, &inner);
        let keys: Vec<&str> = device.keys().map(String::as_str).collect();
        assert_eq!(keys, ["arch", "os"]);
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
