//! Platform-backed storage for serialized private keys.

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod apple;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod linux;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
#[cfg(windows)]
pub mod windows;

#[cfg(any(
    feature = "pkcs11",
    windows,
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", feature = "secret-service")
))]
mod record;
#[cfg(any(
    feature = "pkcs11",
    windows,
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", feature = "secret-service")
))]
pub use record::{KeyId, StoredSecret};
