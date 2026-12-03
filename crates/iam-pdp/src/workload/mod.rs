//! Workload identity traits.

#[cfg(feature = "workload-spiffe")]
pub mod spiffe;

#[cfg(feature = "workload-mtls")]
pub mod mtls;
