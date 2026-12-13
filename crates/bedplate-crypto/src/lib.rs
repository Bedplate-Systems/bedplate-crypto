//! Bedplate Crypto provides typed cryptographic primitives backed by maintained providers.
#![forbid(unsafe_code)]

#[cfg(feature = "aws-lc")]
pub mod aead;
#[cfg(feature = "aws-lc")]
pub mod agreement;
pub mod encoding;
pub mod hash;
pub mod kdf;
#[cfg(feature = "aws-lc")]
pub mod kem;
pub mod provider;
#[cfg(feature = "aws-lc")]
pub mod sign;

/// Error families shared by providers and SDKs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input length is outside the operation's permitted range.
    InvalidLength,
    /// The provider rejected the public or private key encoding.
    InvalidKey,
    /// Authentication or signature verification failed.
    Authentication,
    /// The algorithm is absent from the selected provider.
    Unsupported,
    /// The provider failed to complete an operation.
    Provider,
    /// Input or output could not be read or written.
    Io,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid input length",
            Self::InvalidKey => "invalid key encoding",
            Self::Authentication => "authentication failed",
            Self::Unsupported => "algorithm unavailable",
            Self::Provider => "cryptographic provider failed",
            Self::Io => "input/output failure",
        })
    }
}
impl std::error::Error for Error {}

/// Cryptographic operation result.
pub type Result<T> = std::result::Result<T, Error>;

/// Owned secret bytes that are wiped on drop and excluded from debug output.
pub struct SecretBytes(zeroize::Zeroizing<Vec<u8>>);

impl SecretBytes {
    #[cfg(feature = "aws-lc")]
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }

    /// Borrows the bytes. The caller is responsible for any copies it makes.
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

/// A typed key pair with private key material held by its provider.
pub struct KeyPair<P, S> {
    public: P,
    secret: S,
}

impl<P, S> KeyPair<P, S> {
    /// Borrows the public key for distribution or cryptographic operations.
    pub fn public_key(&self) -> &P {
        &self.public
    }
    /// Borrows the secret key without exporting its bytes.
    pub fn secret_key(&self) -> &S {
        &self.secret
    }

    /// Transfers the two typed keys without cloning private key material.
    pub fn into_parts(self) -> (P, S) {
        (self.public, self.secret)
    }
}
