//! Device-local private key records backed by Apple Keychain.

mod native;
use crate::record::encode_payload;
use std::io;

pub use crate::{KeyId, StoredSecret};

const MAGIC: &[u8] = b"BPKA\x01";

/// Stores serialized private keys as Keychain generic-password items.
pub struct KeychainStore(String);

impl KeychainStore {
    /// Selects an application namespace, usually the app's reverse-DNS bundle identifier.
    ///
    /// Use the same namespace when reopening a store. Accepts 1 to 128
    /// lowercase letters, digits, hyphens and dots.
    pub fn new(namespace: &str) -> io::Result<Self> {
        if !(1..=128).contains(&namespace.len())
            || !namespace.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Keychain namespace",
            ));
        }
        Ok(Self(format!("org.bedplate.crypto.{namespace}")))
    }

    /// Inserts a new key record. A conflicting ID is reported as `AlreadyExists`.
    ///
    /// Provide 1 byte to 1 MiB and, optionally, expiration in UTC Unix seconds.
    /// The caller owns cleanup of the supplied buffer.
    pub fn insert(&self, id: &KeyId, secret: &[u8], expires_at: Option<u64>) -> io::Result<()> {
        native::insert(&self.0, &id.0, encode_payload(MAGIC, secret, expires_at)?)
    }

    /// Reads a key if it exists, the OS allows access and its expiration is in the future.
    ///
    /// Missing items return `NotFound`. Bad record encoding returns `InvalidData`.
    /// Expiration uses the device clock.
    pub fn load(&self, id: &KeyId) -> io::Result<StoredSecret> {
        let data = native::load(&self.0, &id.0)?;
        let payload = data
            .bytes()
            .strip_prefix(MAGIC)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid Keychain record"))?;
        StoredSecret::decode(payload)
    }

    /// Removes the Keychain entry. Missing items return `NotFound`.
    pub fn remove(&self, id: &KeyId) -> io::Result<()> {
        native::remove(&self.0, &id.0)
    }
}
