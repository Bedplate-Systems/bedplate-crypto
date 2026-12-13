//! Local, user-scoped Windows DPAPI-backed key store.

mod dpapi;
use crate::record::{MAX_SECRET, encode_payload};
use bedplate_crypto::aead::Aes256Gcm;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub use crate::{KeyId, StoredSecret};

const MAGIC: &[u8; 5] = b"BPKS\x01";
const MAX_WRAPPED: usize = 8192;
const MAX_RECORD: usize = MAGIC.len() + 4 + MAX_WRAPPED + 12 + 8 + MAX_SECRET + 16;

/// A Windows store for explicitly imported, serialized private keys.
pub struct DpapiKeyStore(PathBuf);

impl DpapiKeyStore {
    /// Opens an existing private directory owned by the application user.
    ///
    /// The caller controls its ACL. Each record is bound to the current
    /// interactive or service account's DPAPI profile.
    pub fn open(directory: &Path) -> io::Result<Self> {
        let path = directory.canonicalize()?;
        if !path.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "key store directory required",
            ));
        }
        Ok(Self(path))
    }

    /// Encrypts and atomically creates a new key record. Existing IDs are preserved.
    ///
    /// Input must contain 1 byte to 1 MiB. Expiration uses UTC Unix seconds, with
    /// `None` for no expiry. Do not retain the cleartext input after importing it.
    pub fn insert(&self, id: &KeyId, secret: &[u8], expires_at: Option<u64>) -> io::Result<()> {
        let plaintext = encode_payload(&[], secret, expires_at)?;
        let context = context(id);
        let mut sealer = Aes256Gcm::generate().map_err(io::Error::other)?;
        let key = sealer.export_opening_key();
        let wrapped = dpapi::protect(key.expose_secret(), &context)?;
        if wrapped.len() > MAX_WRAPPED {
            return Err(io::Error::other("oversized DPAPI output"));
        }

        let encrypted = sealer
            .seal(&plaintext, &context)
            .map_err(io::Error::other)?;

        let mut temp = tempfile::NamedTempFile::new_in(&self.0)?;
        temp.write_all(MAGIC)?;
        temp.write_all(&(wrapped.len() as u32).to_be_bytes())?;
        temp.write_all(&wrapped)?;
        temp.write_all(&encrypted)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(self.path(id))
            .map_err(|error| error.error)?;
        Ok(())
    }

    /// Returns an authenticated key record if it exists and has not expired.
    ///
    /// Corrupted, mismatched and malformed blobs are rejected. Expiration depends
    /// on the host's clock. OS errors may indicate that DPAPI cannot open the wrapping key.
    pub fn load(&self, id: &KeyId) -> io::Result<StoredSecret> {
        let mut record = Vec::new();
        std::fs::File::open(self.path(id))?
            .take((MAX_RECORD + 1) as u64)
            .read_to_end(&mut record)?;
        if record.len() > MAX_RECORD {
            return Err(invalid());
        }
        let rest = record.strip_prefix(MAGIC).ok_or_else(invalid)?;
        let (wrapped_size, payload) = rest.split_at_checked(4).ok_or_else(invalid)?;
        let wrapped_size =
            u32::from_be_bytes(wrapped_size.try_into().map_err(|_| invalid())?) as usize;
        if !(1..=MAX_WRAPPED).contains(&wrapped_size) {
            return Err(invalid());
        }
        let (wrapped, ciphertext) = payload.split_at_checked(wrapped_size).ok_or_else(invalid)?;

        let context = context(id);
        let key = dpapi::unprotect(wrapped, &context)?;
        let opener = Aes256Gcm::opener(&key).map_err(|_| invalid())?;
        let opened = opener.open(ciphertext, &context).map_err(|_| invalid())?;
        StoredSecret::decode(opened.expose_secret())
    }

    /// Removes the record. Backup and filesystem copies may survive removal.
    pub fn remove(&self, id: &KeyId) -> io::Result<()> {
        std::fs::remove_file(self.path(id))
    }

    fn path(&self, id: &KeyId) -> PathBuf {
        self.0.join(format!("bp-{}.bpk", id.0))
    }
}

fn context(id: &KeyId) -> Vec<u8> {
    let mut context = b"Bedplate Crypto Windows key store\0".to_vec();
    context.extend_from_slice(MAGIC);
    context.extend_from_slice(id.0.as_bytes());
    context
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Windows key record")
}
