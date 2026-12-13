use std::io;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(crate) const MAX_SECRET: usize = 1024 * 1024;

/// A case-independent, filesystem-safe key identifier (lowercase ASCII).
pub struct KeyId(pub(crate) String);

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

    pub(crate) fn decode(payload: &[u8]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid key record");
        let (expiry, bytes) = payload.split_at_checked(8).ok_or_else(invalid)?;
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
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
            expires_at,
        })
    }
}

pub(crate) fn encode_payload(
    prefix: &[u8],
    secret: &[u8],
    expires_at: Option<u64>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if !(1..=MAX_SECRET).contains(&secret.len()) || expires_at == Some(0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid key size or expiry",
        ));
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(prefix.len() + 8 + secret.len()));
    plaintext.extend_from_slice(prefix);
    plaintext.extend_from_slice(&expires_at.unwrap_or(0).to_be_bytes());
    plaintext.extend_from_slice(secret);
    Ok(plaintext)
}
