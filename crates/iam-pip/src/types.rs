//! Value types shared between the PIP and its consumers.

use std::collections::HashMap;

/// A single attribute value attached to a subject, resource, or environment.
#[derive(Debug, Clone, PartialEq)]
pub enum AttributeValue {
    /// A UTF-8 string.
    String(String),
    /// A signed integer.
    Integer(i64),
    /// A boolean.
    Boolean(bool),
    /// An ordered list of values.
    List(Vec<AttributeValue>),
}

/// A named bag of attributes.
pub type Attributes = HashMap<String, AttributeValue>;
