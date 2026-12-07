//! Network authentication protocol traits.

#[cfg(feature = "network-dot1x")]
pub mod dot1x;

#[cfg(feature = "network-radius")]
pub mod radius;

#[cfg(feature = "network-kerberos")]
pub mod kerberos;
