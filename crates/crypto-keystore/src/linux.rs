//! Private key records backed by the Linux desktop Secret Service.

use crate::record::encode_payload;
use rustix::fs::{FlockOperation, Mode, OFlags, flock, fstat, open};
use rustix::process::geteuid;
use secret_service::blocking::{Collection, Item, SecretService};
use secret_service::{EncryptionType, Error};
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub use crate::{KeyId, StoredSecret};

const MAGIC: &[u8] = b"BPKL\x01";
const SCHEMA: &str = "org.bedplate.crypto.keystore";

/// Stores private keys in the user's default persistent Secret Service collection.
pub struct SecretServiceKeyStore {
    namespace: String,
    lock_directory: PathBuf,
}

impl SecretServiceKeyStore {
    /// Selects an app namespace and an existing, app-owned directory for coordination.
    ///
    /// Use the same namespace and directory across processes. The directory
    /// must be owned by the effective user with group and other permission bits
    /// cleared. Secret bytes are stored in the collection.
    pub fn open(namespace: &str, lock_directory: &Path) -> io::Result<Self> {
        if !(1..=128).contains(&namespace.len())
            || !namespace.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
            })
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid Secret Service namespace",
            ));
        }
        open_private_directory(lock_directory)?;
        Ok(Self {
            namespace: namespace.to_owned(),
            lock_directory: std::path::absolute(lock_directory)?,
        })
    }

    /// Inserts a new versioned record. An existing ID is preserved.
    ///
    /// Supply 1 byte to 1 MiB and optionally a UTC Unix expiration time.
    pub fn insert(&self, id: &KeyId, secret: &[u8], expires_at: Option<u64>) -> io::Result<()> {
        let payload = encode_payload(&self.context(id), secret, expires_at)?;
        let _lock = self.lock()?;
        let service = connect()?;
        let collection = default_collection(&service)?;
        if find(&collection, self.attributes(id))?.is_some() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "key ID already exists",
            ));
        }
        collection
            .create_item(
                "Bedplate Crypto private key",
                self.attributes(id),
                &payload,
                false,
                "application/octet-stream",
            )
            .map_err(service_error)?;
        Ok(())
    }

    /// Loads a unique, unexpired key. Missing items produce `NotFound`.
    ///
    /// Duplicate or malformed items produce `InvalidData`. Locked items
    /// require the user to unlock the collection or item via their desktop.
    pub fn load(&self, id: &KeyId) -> io::Result<StoredSecret> {
        let _lock = self.lock()?;
        let service = connect()?;
        let collection = default_collection(&service)?;
        let item = find(&collection, self.attributes(id))?.ok_or_else(missing)?;
        let payload = Zeroizing::new(item.get_secret().map_err(service_error)?);
        let context = self.context(id);
        let body = payload.strip_prefix(context.as_slice()).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidData, "invalid Secret Service record")
        })?;
        StoredSecret::decode(body)
    }

    /// Deletes the unique item with this ID. Missing items produce `NotFound`.
    pub fn remove(&self, id: &KeyId) -> io::Result<()> {
        let _lock = self.lock()?;
        let service = connect()?;
        let collection = default_collection(&service)?;
        find(&collection, self.attributes(id))?
            .ok_or_else(missing)?
            .delete()
            .map_err(service_error)
    }

    fn attributes<'a>(&'a self, id: &'a KeyId) -> HashMap<&'a str, &'a str> {
        HashMap::from([
            ("schema", SCHEMA),
            ("application", &self.namespace),
            ("key-id", &id.0),
        ])
    }

    fn context(&self, id: &KeyId) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(self.namespace.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(id.0.as_bytes());
        bytes.push(0);
        bytes
    }

    fn lock(&self) -> io::Result<OwnedFd> {
        let directory = open_private_directory(&self.lock_directory)?;
        // A separate open file description per operation also serializes calls within one process.
        loop {
            match flock(&directory, FlockOperation::LockExclusive) {
                Ok(()) => return Ok(directory),
                Err(rustix::io::Errno::INTR) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

fn open_private_directory(path: &Path) -> io::Result<OwnedFd> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let metadata = fstat(&fd)?;
    if metadata.st_uid != geteuid().as_raw() || metadata.st_mode & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Secret Service coordination directory must be private",
        ));
    }
    Ok(fd)
}

fn connect() -> io::Result<SecretService<'static>> {
    SecretService::connect(EncryptionType::Dh).map_err(service_error)
}

fn default_collection<'a>(service: &'a SecretService<'a>) -> io::Result<Collection<'a>> {
    let collection = service.get_default_collection().map_err(service_error)?;
    if collection.is_locked().map_err(service_error)? {
        return Err(locked());
    }
    Ok(collection)
}

fn find<'a>(
    collection: &'a Collection<'a>,
    attributes: HashMap<&str, &str>,
) -> io::Result<Option<Item<'a>>> {
    let mut matched = collection.search_items(attributes).map_err(service_error)?;
    match matched.len() {
        0 => Ok(None),
        1 => {
            let item = matched.pop().expect("one matched item");
            if item.is_locked().map_err(service_error)? {
                return Err(locked());
            }
            Ok(Some(item))
        }
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "duplicate Secret Service key ID",
        )),
    }
}

fn missing() -> io::Error {
    io::Error::new(ErrorKind::NotFound, "Secret Service key not found")
}

fn locked() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "Secret Service collection or item is locked",
    )
}

fn service_error(error: Error) -> io::Error {
    match error {
        Error::Locked | Error::Prompt => locked(),
        Error::NoResult => io::Error::new(ErrorKind::NotFound, "Secret Service object not found"),
        Error::Unavailable => io::Error::new(
            ErrorKind::NotConnected,
            "Secret Service or session bus unavailable",
        ),
        Error::Crypto(_) => {
            io::Error::new(ErrorKind::InvalidData, "invalid Secret Service response")
        }
        _ => io::Error::other("Secret Service operation failed"),
    }
}
