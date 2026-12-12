//! Explicit provider discovery without algorithm fallback.
use crate::{Error, Result};

/// A provider and its advertised algorithms.
#[derive(Debug)]
pub struct Capabilities {
    /// Stable provider identifier.
    pub name: &'static str,
    /// Stable algorithm identifiers.
    pub algorithms: &'static [&'static str],
}

/// Returns capabilities for the named provider compiled into this build.
pub fn select(name: &str) -> Result<&'static Capabilities> {
    available()
        .iter()
        .find(|p| p.name == name)
        .ok_or(Error::Unsupported)
}

/// Lists the providers included in this build.
pub fn available() -> &'static [Capabilities] {
    &[
        #[cfg(feature = "aws-lc")]
        Capabilities {
            name: "aws-lc",
            algorithms: &[
                "ml-kem-512",
                "ml-kem-768",
                "ml-kem-1024",
                "ml-dsa-44",
                "ml-dsa-65",
                "ml-dsa-87",
                "x25519",
                "ecdh-p256",
                "ecdh-p384",
                "ed25519",
                "ecdsa-p256",
                "ecdsa-p384",
                "aes-128-gcm",
                "aes-256-gcm",
                "chacha20-poly1305",
                "sha256",
                "sha384",
                "sha512",
                "hkdf",
                "hmac-sha256",
                "hmac-sha384",
                "hmac-sha512",
                "pbkdf2",
            ],
        },
        Capabilities {
            name: "rustcrypto",
            algorithms: &[
                "sha3-256",
                "sha3-512",
                "shake128",
                "shake256",
                "argon2id",
                #[cfg(feature = "xchacha20")]
                "xchacha20-poly1305",
            ],
        },
        Capabilities {
            name: "blake3",
            algorithms: &["blake3"],
        },
    ]
}
