//! Platform-backed storage for serialized private keys.

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod apple;
#[cfg(all(target_os = "linux", feature = "secret-service"))]
pub mod linux;
#[cfg(windows)]
pub mod windows;

#[cfg(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", feature = "secret-service")
))]
mod record;
#[cfg(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    all(target_os = "linux", feature = "secret-service")
))]
pub use record::{KeyId, StoredSecret};
