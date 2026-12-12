//! AES-GCM and ChaCha20-Poly1305 through the AWS-LC provider.
//!
//! A sealing key is generated locally and never imported. It owns a monotonic
//! nonce sequence, is not cloneable, and must be replaced on exhaustion.
use crate::{Error, Result, SecretBytes};
use aws_lc_rs::{aead, rand};
use zeroize::Zeroizing;

#[cfg(feature = "xchacha20")]
#[path = "aead_xchacha.rs"]
mod xchacha;
#[cfg(feature = "xchacha20")]
pub use xchacha::{XChaCha20Poly1305, XChaChaOpener, XChaChaSealer};

/// Maximum plaintext and associated data length, individually.
pub const MAX_INPUT_LEN: usize = 64 * 1024 * 1024;

struct Nonces(u32);
impl aead::NonceSequence for Nonces {
    fn advance(&mut self) -> std::result::Result<aead::Nonce, aws_lc_rs::error::Unspecified> {
        let count = self.0;
        self.0 = count.checked_add(1).ok_or(aws_lc_rs::error::Unspecified)?;
        let mut bytes = [0; 12];
        bytes[8..].copy_from_slice(&count.to_be_bytes());
        Ok(aead::Nonce::assume_unique_for_key(bytes))
    }
}

/// A generated, non-cloneable sealer with exclusive ownership of its nonce sequence.
pub struct Sealer {
    algorithm: &'static aead::Algorithm,
    key: Zeroizing<Vec<u8>>,
    nonces: Nonces,
}

/// An opening key. Importing it only permits authenticated decryption.
pub struct Opener(aead::LessSafeKey);

impl Sealer {
    fn generate(algorithm: &'static aead::Algorithm) -> Result<Self> {
        let mut key = Zeroizing::new(vec![0; algorithm.key_len()]);
        rand::fill(&mut key).map_err(|_| Error::Provider)?;
        Ok(Self {
            algorithm,
            key,
            nonces: Nonces(0),
        })
    }

    /// Exports a protected copy of the key for opening only.
    pub fn export_opening_key(&self) -> SecretBytes {
        SecretBytes::new(self.key.to_vec())
    }

    /// Encrypts and authenticates a message with the next nonce.
    ///
    /// Output is the 12-byte nonce followed by ciphertext and the 16-byte tag.
    /// A sealing key must not be used by both parent and child after process fork.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        use aead::NonceSequence as _;
        if plaintext.len() > MAX_INPUT_LEN || aad.len() > MAX_INPUT_LEN {
            return Err(Error::InvalidLength);
        }
        let nonce = self.nonces.advance().map_err(|_| Error::Provider)?;
        let mut result = Vec::with_capacity(12 + plaintext.len() + 16);
        result.extend_from_slice(nonce.as_ref());
        result.extend_from_slice(plaintext);
        let key = aead::UnboundKey::new(self.algorithm, &self.key).map_err(|_| Error::Provider)?;
        let tag = aead::LessSafeKey::new(key).seal_in_place_separate_tag(
            nonce,
            aead::Aad::from(aad),
            &mut result[12..],
        );
        match tag {
            Ok(tag) => {
                result.extend_from_slice(tag.as_ref());
                Ok(result)
            }
            Err(_) => {
                use zeroize::Zeroize as _;
                result.zeroize();
                Err(Error::Provider)
            }
        }
    }
}

impl Opener {
    /// Opens one nonce-prefixed record. No plaintext is returned on authentication failure.
    pub fn open(&self, record: &[u8], aad: &[u8]) -> Result<SecretBytes> {
        if !(28..=MAX_INPUT_LEN + 28).contains(&record.len()) || aad.len() > MAX_INPUT_LEN {
            return Err(Error::InvalidLength);
        }
        let nonce = aead::Nonce::try_assume_unique_for_key(&record[..12])
            .map_err(|_| Error::InvalidLength)?;
        let mut bytes = Zeroizing::new(record[12..].to_vec());
        let len = self
            .0
            .open_in_place(nonce, aead::Aad::from(aad), &mut bytes)
            .map_err(|_| Error::Authentication)?
            .len();
        Ok(SecretBytes::new(bytes[..len].to_vec()))
    }
}

macro_rules! algorithm {
    ($name:ident, $backend:ident) => {
        #[doc = concat!(stringify!($name), " through AWS-LC.")]
        pub struct $name;
        impl $name {
            /// Generates a fresh key and starts a unique nonce sequence.
            pub fn generate() -> Result<Sealer> {
                Sealer::generate(&aead::$backend)
            }
            /// Imports a raw key for decryption only.
            pub fn opener(raw: &[u8]) -> Result<Opener> {
                let key = aead::UnboundKey::new(&aead::$backend, raw)
                    .map_err(|_| Error::InvalidLength)?;
                Ok(Opener(aead::LessSafeKey::new(key)))
            }
        }
    };
}

algorithm!(Aes128Gcm, AES_128_GCM);
algorithm!(Aes256Gcm, AES_256_GCM);
algorithm!(ChaCha20Poly1305, CHACHA20_POLY1305);
