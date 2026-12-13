//! Platform-backed storage for serialized private keys.

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod apple;
#[cfg(windows)]
pub mod windows;

#[cfg(any(windows, target_os = "macos", target_os = "ios"))]
mod record;
#[cfg(any(windows, target_os = "macos", target_os = "ios"))]
pub use record::{KeyId, StoredSecret};
