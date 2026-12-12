//! XChaCha20-Poly1305 through the RustCrypto AEAD provider.
use super::MAX_INPUT_LEN;
use crate::{Error, Result, SecretBytes};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XNonce};
use zeroize::Zeroizing;

const OVERHEAD: usize = 24 + 16;

/// XChaCha20-Poly1305 with 24-byte nonces. Generate a new sealer for each key.
pub struct XChaCha20Poly1305;

/// A non-cloneable sealer with a random nonce prefix and monotonic counter.
pub struct XChaChaSealer {
    key: Zeroizing<[u8; 32]>,
    prefix: [u8; 16],
    counter: u64,
}

/// A decryption-only XChaCha20-Poly1305 key.
pub struct XChaChaOpener(chacha20poly1305::XChaCha20Poly1305);

impl XChaCha20Poly1305 {
    /// Generates a fresh key and nonce prefix using the provider's secure RNG.
    pub fn generate() -> Result<XChaChaSealer> {
        let mut key = Zeroizing::new([0; 32]);
        let mut prefix = [0; 16];
        aws_lc_rs::rand::fill(&mut key[..]).map_err(|_| Error::Provider)?;
        aws_lc_rs::rand::fill(&mut prefix).map_err(|_| Error::Provider)?;
        Ok(XChaChaSealer {
            key,
            prefix,
            counter: 0,
        })
    }

    /// Imports a 32-byte opening key. The resulting object can only decrypt.
    pub fn opener(key: &[u8]) -> Result<XChaChaOpener> {
        chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
            .map(XChaChaOpener)
            .map_err(|_| Error::InvalidLength)
    }
}

impl XChaChaSealer {
    /// Explicitly copies the opening key into wiping storage.
    pub fn export_opening_key(&self) -> SecretBytes {
        SecretBytes::new(self.key.to_vec())
    }

    /// Returns nonce, ciphertext and tag. Each input is limited to 64 MiB.
    /// Create a new sealer after fork; a live sealer owns its nonce sequence.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_INPUT_LEN || aad.len() > MAX_INPUT_LEN {
            return Err(Error::InvalidLength);
        }
        let count = self.counter;
        self.counter = count.checked_add(1).ok_or(Error::Provider)?;
        let mut nonce = XNonce::default();
        nonce[..16].copy_from_slice(&self.prefix);
        nonce[16..].copy_from_slice(&count.to_be_bytes());
        let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&self.key[..])
            .map_err(|_| Error::Provider)?;
        let mut ciphertext = Zeroizing::new(plaintext.to_vec());
        let tag = cipher
            .encrypt_inout_detached(&nonce, aad, ciphertext.as_mut_slice().into())
            .map_err(|_| Error::Provider)?;
        let mut record = Vec::with_capacity(ciphertext.len() + OVERHEAD);
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&ciphertext);
        record.extend_from_slice(&tag);
        Ok(record)
    }
}

impl XChaChaOpener {
    /// Authenticates a nonce-prefixed record. No plaintext is returned on failure.
    pub fn open(&self, record: &[u8], aad: &[u8]) -> Result<SecretBytes> {
        if !(OVERHEAD..=MAX_INPUT_LEN + OVERHEAD).contains(&record.len())
            || aad.len() > MAX_INPUT_LEN
        {
            return Err(Error::InvalidLength);
        }
        let (nonce, body) = record.split_at(24);
        let (ciphertext, tag) = body.split_at(body.len() - 16);
        let nonce: &XNonce = nonce.try_into().map_err(|_| Error::InvalidLength)?;
        let tag: &Tag = tag.try_into().map_err(|_| Error::InvalidLength)?;
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        self.0
            .decrypt_inout_detached(nonce, aad, plaintext.as_mut_slice().into(), tag)
            .map_err(|_| Error::Authentication)?;
        Ok(SecretBytes(plaintext))
    }
}
