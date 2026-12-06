//! C2SP age v1 envelopes with native hybrid post-quantum recipients.
#![forbid(unsafe_code)]

use age::secrecy::ExposeSecret as _;
use std::cell::Cell;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const MAX_HEADER: usize = 256 * 1024;
const MAX_RECIPIENTS: usize = 128;

/// A hybrid X25519 and ML-KEM-768 age recipient.
pub struct Recipient(age::pq::Recipient);

impl std::str::FromStr for Recipient {
    type Err = io::Error;

    /// Parses the public Bech32 key published by the age PQ profile.
    fn from_str(text: &str) -> io::Result<Self> {
        if text.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized recipient key",
            ));
        }
        text.parse()
            .map(Self)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid age PQ recipient"))
    }
}

/// A hybrid age identity for decryption. Keep it private.
pub struct Identity(age::pq::Identity);

impl Identity {
    /// Generates a fresh identity using the upstream provider's OS RNG.
    ///
    /// Reports an error if upstream panics on entropy acquisition failure.
    pub fn generate() -> io::Result<Self> {
        std::panic::catch_unwind(age::pq::Identity::generate)
            .map(Self)
            .map_err(|_| io::Error::other("age identity generation failed"))
    }

    /// Imports an unencrypted Bech32 secret key and retains it in native storage.
    pub fn import(text: &str) -> io::Result<Self> {
        if text.len() > 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "oversized identity key",
            ));
        }
        text.parse()
            .map(Self)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid age PQ identity"))
    }

    /// Exports the public Bech32 recipient key.
    pub fn recipient(&self) -> String {
        self.0.to_public().to_string()
    }

    /// Explicitly exports the cleartext Bech32 private key in wiping storage.
    pub fn export(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.to_string().expose_secret().to_owned())
    }
}

/// Encrypts a stream to 1–128 hybrid age recipients.
/// Returns an error if I/O fails or the provider cannot construct an envelope.
/// Readers must treat a partially produced ciphertext as a failed operation.
pub fn encrypt(input: impl Read, output: impl Write, recipients: &[Recipient]) -> io::Result<()> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected 1–128 age recipients",
        ));
    }
    let encryptor = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        age::Encryptor::with_recipients(recipients.iter().map(|r| &r.0 as &dyn age::Recipient))
    }))
    .map_err(|_| io::Error::other("age encryption setup failed"))?
    .map_err(|_| io::Error::other("age encryption setup failed"))?;
    let mut encrypted = encryptor.wrap_output(output)?;
    copy_plaintext(input, &mut encrypted)?;
    encrypted.finish()?.flush()
}

/// Decrypts and authenticates a complete envelope before exposing its destination.
/// The destination must be absent and reside in a trusted, access-controlled directory.
/// Any existing destination is preserved. Invalid headers or chunks produce an error.
pub fn decrypt_file(input: impl Read, output: &Path, identity: &Identity) -> io::Result<()> {
    with_decrypted(input, identity, |decrypted| {
        write_new_file(output, |file| copy_plaintext(decrypted, file))
    })
}

/// Re-encrypts an authenticated file to a new recipient set without writing plaintext to disk.
/// The ciphertext is committed only after the old stream has been fully authenticated.
/// Existing files are preserved. Previously issued ciphertext remains decryptable by old keys.
pub fn rotate_file(
    input: impl Read,
    output: &Path,
    identity: &Identity,
    new_recipients: &[Recipient],
) -> io::Result<()> {
    with_decrypted(input, identity, |decrypted| {
        write_new_file(output, |file| encrypt(decrypted, file, new_recipients))
    })
}

/// Streams encrypted data to a new file, committing after finalization.
///
/// Use a trusted destination directory. The operation fails if the destination exists.
pub fn encrypt_file(input: impl Read, output: &Path, recipients: &[Recipient]) -> io::Result<()> {
    write_new_file(output, |file| encrypt(input, file, recipients))
}

fn with_decrypted<R: Read, T>(
    input: R,
    identity: &Identity,
    f: impl FnOnce(&mut dyn Read) -> io::Result<T>,
) -> io::Result<T> {
    let budget = Cell::new(Some(MAX_HEADER));
    let input = HeaderBudget {
        input,
        remaining: &budget,
    };
    let decryptor = age::Decryptor::new_buffered(BufReader::new(input)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid or oversized age header",
        )
    })?;
    budget.set(None);
    let mut decrypted = decryptor
        .decrypt(std::iter::once(&identity.0 as &dyn age::Identity))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "age authentication failed"))?;
    f(&mut decrypted)
}

struct HeaderBudget<'a, R> {
    input: R,
    remaining: &'a Cell<Option<usize>>,
}

impl<R: Read> Read for HeaderBudget<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(remaining) = self.remaining.get() else {
            return self.input.read(buf);
        };
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "age header exceeds limit",
            ));
        }
        let limit = buf.len().min(remaining);
        let read = self.input.read(&mut buf[..limit])?;
        self.remaining.set(Some(remaining - read));
        Ok(read)
    }
}

fn write_new_file(
    path: &Path,
    f: impl FnOnce(&mut std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    f(temp.as_file_mut())?;
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

fn copy_plaintext(mut reader: impl Read, mut writer: impl Write) -> io::Result<()> {
    let mut buf = Zeroizing::new(vec![0; 65536]);
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => writer.write_all(&buf[..n])?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
