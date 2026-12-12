//! OpenSSL 3.5+ EVP primitives and hybrid TLS. Enable the `openssl` feature.
#![cfg(feature = "openssl")]

mod evp;
mod kem;
mod signature;
pub mod tls;

pub use kem::{Encapsulation, Kem, KemKeyPair};
pub use signature::{SignatureAlgorithm, SigningKey, VerificationKey};

/// Provider error families. OpenSSL error details are kept inside the provider.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Error {
    /// Input length is outside the profile's supported range.
    InvalidLength,
    /// The key encoding or its algorithm was rejected.
    InvalidKey,
    /// The signature did not authenticate the message.
    Authentication,
    /// The configured OpenSSL provider does not implement this algorithm.
    Unsupported,
    /// The provider failed to complete an operation.
    Provider,
    /// An input stream failed before the complete message was processed.
    Io,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid input length",
            Self::InvalidKey => "invalid key encoding or algorithm",
            Self::Authentication => "authentication failed",
            Self::Unsupported => "OpenSSL 3.5+ algorithm unavailable",
            Self::Provider => "OpenSSL operation failed",
            Self::Io => "input stream failed",
        })
    }
}
impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

/// Checks available key management implementations in the active OpenSSL provider.
/// This provider never falls back to another implementation selected by Bedplate.
pub fn capabilities() -> Vec<&'static str> {
    Kem::ALL
        .iter()
        .filter(|k| evp::supported(k.name()))
        .map(|k| k.name().to_str().unwrap())
        .chain(
            SignatureAlgorithm::ALL
                .iter()
                .filter(|s| evp::supported(s.name()))
                .map(|s| s.name().to_str().unwrap()),
        )
        .collect()
}
