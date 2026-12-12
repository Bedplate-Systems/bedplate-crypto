//! Local, user-scoped Windows DPAPI-backed key store.

mod dpapi;
use bedplate_crypto::aead::Aes256Gcm;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"BPKS\x01";
const MAX_SECRET: usize = 1024 * 1024;
const MAX_WRAPPED: usize = 8192;
const MAX_RECORD: usize = MAGIC.len() + 4 + MAX_WRAPPED + 12 + 8 + MAX_SECRET + 16;

/// A case-independent, filesystem-safe key identifier (lowercase ASCII).
pub struct KeyId(String);

impl std::str::FromStr for KeyId {
    type Err = io::Error;

    /// Parses 1 to 64 lowercase letters, digits or hyphens.
    fn from_str(text: &str) -> io::Result<Self> {
        if !(1..=64).contains(&text.len())
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid key ID",
            ));
        }
        Ok(Self(text.to_owned()))
    }
}

/// A Windows store for explicitly imported, serialized private keys.
pub struct DpapiKeyStore(PathBuf);

/// A verified record containing private bytes and authenticated expiration.
pub struct StoredSecret {
    bytes: Zeroizing<Vec<u8>>,
    expires_at: Option<u64>,
}

impl StoredSecret {
    /// Borrows protected key bytes. Re-import them using the expected algorithm's parser.
    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns expiration in UTC Unix seconds when set.
    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }
}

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
        if !(1..=MAX_SECRET).contains(&secret.len()) || expires_at == Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid key size or expiry",
            ));
        }
        let context = context(id);
        let mut sealer = Aes256Gcm::generate().map_err(io::Error::other)?;
        let key = sealer.export_opening_key();
        let wrapped = dpapi::protect(key.expose_secret(), &context)?;
        if wrapped.len() > MAX_WRAPPED {
            return Err(io::Error::other("oversized DPAPI output"));
        }

        let mut plaintext = Zeroizing::new(Vec::with_capacity(8 + secret.len()));
        plaintext.extend_from_slice(&expires_at.unwrap_or(0).to_be_bytes());
        plaintext.extend_from_slice(secret);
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
        let (expiry, bytes) = opened
            .expose_secret()
            .split_at_checked(8)
            .ok_or_else(invalid)?;
        if !(1..=MAX_SECRET).contains(&bytes.len()) {
            return Err(invalid());
        }
        let expiry = u64::from_be_bytes(expiry.try_into().map_err(|_| invalid())?);
        let expires_at = (expiry != 0).then_some(expiry);
        if let Some(expiry) = expires_at {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?;
            if now.as_secs() >= expiry {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "key has expired",
                ));
            }
        }
        Ok(StoredSecret {
            bytes: Zeroizing::new(bytes.to_vec()),
            expires_at,
        })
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
