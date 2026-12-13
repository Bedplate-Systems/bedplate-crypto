//! Token-backed AES-256-GCM storage for serialized software keys.
use crate::record::{MAX_SECRET, encode_payload};
pub use crate::{KeyId, StoredSecret};
use cryptoki::mechanism::{Mechanism, aead::GcmParams};
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"BPHK\x01";
const MAX_RECORD: usize = MAGIC.len() + 12 + 8 + MAX_SECRET + 16;

/// One private directory protected by a dedicated token key.
/// The application retains the authenticated session and manages its login.
pub struct TokenStore<'a> {
    session: &'a Session,
    directory: PathBuf,
    key: ObjectHandle,
    key_id: [u8; 32],
}

/// Generates a persistent, sensitive, non-extractable AES key in a logged-in
/// read/write session. Retain the returned public identifier with your configuration.
pub fn provision(session: &Session) -> io::Result<[u8; 32]> {
    let mut id = [0; 32];
    session.generate_random_slice(&mut id).map_err(provider)?;
    session
        .generate_key(
            &Mechanism::AesKeyGen,
            &[
                Attribute::Label(b"Bedplate Crypto store".to_vec()),
                Attribute::Id(id.to_vec()),
                Attribute::ValueLen(32.into()),
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Encrypt(true),
                Attribute::Decrypt(true),
                Attribute::Wrap(false),
                Attribute::Unwrap(false),
                Attribute::Derive(false),
                Attribute::Sign(false),
                Attribute::Verify(false),
            ],
        )
        .map_err(provider)?;
    Ok(id)
}

impl<'a> TokenStore<'a> {
    /// Resolves exactly one private token key in the supplied session.
    /// Use the identifier from `provision` and an application-owned directory.
    pub fn open(session: &'a Session, directory: &Path, key_id: [u8; 32]) -> io::Result<Self> {
        let directory = directory.canonicalize()?;
        if !directory.is_dir() {
            return Err(io::Error::new(
                ErrorKind::NotADirectory,
                "key directory required",
            ));
        }
        let objects = session
            .find_objects(&[
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::KeyType(KeyType::AES),
                Attribute::Id(key_id.to_vec()),
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::ValueLen(32.into()),
                Attribute::Encrypt(true),
                Attribute::Decrypt(true),
            ])
            .map_err(provider)?;
        let key = match objects.as_slice() {
            [] => return Err(io::Error::new(ErrorKind::NotFound, "token key unavailable")),
            [key] => *key,
            _ => return Err(invalid()),
        };
        Ok(Self {
            session,
            directory,
            key,
            key_id,
        })
    }

    /// Atomically inserts a new 1-byte to 1-MiB secret. Expiration uses Unix seconds.
    /// Rotate the token key before 2^32 encryption invocations across all writers.
    pub fn insert(&self, id: &KeyId, secret: &[u8], expires_at: Option<u64>) -> io::Result<()> {
        let payload = encode_payload(&[], secret, expires_at)?;
        let mut iv = [0; 12];
        self.session
            .generate_random_slice(&mut iv)
            .map_err(provider)?;
        let aad = self.context(id);
        let params = GcmParams::new(&mut iv, &aad, 128.into()).map_err(provider)?;
        let ciphertext = self
            .session
            .encrypt(&Mechanism::AesGcm(params), self.key, &payload)
            .map_err(provider)?;
        if ciphertext.len() != payload.len() + 16 {
            return Err(invalid());
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(MAGIC)?;
        file.write_all(&iv)?;
        file.write_all(&ciphertext)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(self.path(id))
            .map_err(|error| error.error)?;
        Ok(())
    }

    /// Authenticates a bounded record and rejects expired or malformed data.
    pub fn load(&self, id: &KeyId) -> io::Result<StoredSecret> {
        let mut bytes = Vec::new();
        std::fs::File::open(self.path(id))?
            .take(MAX_RECORD as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_RECORD || bytes.len() < MAGIC.len() + 12 + 8 + 1 + 16 {
            return Err(invalid());
        }
        let (iv, ciphertext) = bytes.strip_prefix(MAGIC).ok_or_else(invalid)?.split_at(12);
        let mut nonce = [0; 12];
        nonce.copy_from_slice(iv);
        let aad = self.context(id);
        let params = GcmParams::new(&mut nonce, &aad, 128.into()).map_err(provider)?;
        let clear = Zeroizing::new(
            self.session
                .decrypt(&Mechanism::AesGcm(params), self.key, ciphertext)
                .map_err(|_| invalid())?,
        );
        StoredSecret::decode(&clear)
    }

    /// Deletes the encrypted record. The token key remains available for other records.
    pub fn remove(&self, id: &KeyId) -> io::Result<()> {
        std::fs::remove_file(self.path(id))
    }

    fn path(&self, id: &KeyId) -> PathBuf {
        self.directory.join(format!("bp-{}.bph", id.0))
    }

    fn context(&self, id: &KeyId) -> Vec<u8> {
        [MAGIC.as_slice(), &self.key_id, id.0.as_bytes()].concat()
    }
}

fn provider(_: cryptoki::error::Error) -> io::Error {
    io::Error::other("PKCS#11 operation failed")
}

fn invalid() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidData,
        "invalid token key or encrypted record",
    )
}
