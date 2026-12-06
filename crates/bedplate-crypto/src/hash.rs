//! Fixed-length streaming hashes.
use crate::{Error, Result};
use sha3::{Digest as _, Sha3_256, Sha3_512};

/// Supported fixed-output digest algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// BLAKE3, 32-byte output.
    Blake3,
    /// SHA3-256, 32-byte output.
    Sha3_256,
    /// SHA3-512, 64-byte output.
    Sha3_512,
    #[cfg(feature = "aws-lc")]
    /// SHA-256, 32-byte output.
    Sha256,
    #[cfg(feature = "aws-lc")]
    /// SHA-384, 48-byte output.
    Sha384,
    #[cfg(feature = "aws-lc")]
    /// SHA-512, 64-byte output.
    Sha512,
}

enum State {
    Blake3(Box<blake3::Hasher>),
    Sha3_256(Sha3_256),
    Sha3_512(Sha3_512),
    #[cfg(feature = "aws-lc")]
    Sha2(aws_lc_rs::digest::Context),
}

/// Streaming hasher with fixed memory consumption.
pub struct Hasher(State);

impl Hasher {
    /// Initializes a digest for the specified algorithm.
    pub fn new(algorithm: Algorithm) -> Self {
        #[cfg(feature = "aws-lc")]
        use aws_lc_rs::digest::{Context, SHA256, SHA384, SHA512};
        Self(match algorithm {
            Algorithm::Blake3 => State::Blake3(Box::new(blake3::Hasher::new())),
            Algorithm::Sha3_256 => State::Sha3_256(Sha3_256::new()),
            Algorithm::Sha3_512 => State::Sha3_512(Sha3_512::new()),
            #[cfg(feature = "aws-lc")]
            Algorithm::Sha256 => State::Sha2(Context::new(&SHA256)),
            #[cfg(feature = "aws-lc")]
            Algorithm::Sha384 => State::Sha2(Context::new(&SHA384)),
            #[cfg(feature = "aws-lc")]
            Algorithm::Sha512 => State::Sha2(Context::new(&SHA512)),
        })
    }

    /// Feeds the next byte slice into the digest.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            State::Blake3(h) => {
                h.update(data);
            }
            State::Sha3_256(h) => h.update(data),
            State::Sha3_512(h) => h.update(data),
            #[cfg(feature = "aws-lc")]
            State::Sha2(h) => h.update(data),
        }
    }

    /// Finalizes and returns the digest bytes.
    pub fn finish(self) -> Vec<u8> {
        match self.0 {
            State::Blake3(h) => h.finalize().as_bytes().to_vec(),
            State::Sha3_256(h) => h.finalize().to_vec(),
            State::Sha3_512(h) => h.finalize().to_vec(),
            #[cfg(feature = "aws-lc")]
            State::Sha2(h) => h.finish().as_ref().to_vec(),
        }
    }
}

/// Computes a digest, streaming a reader without buffering the whole message.
pub fn reader(algorithm: Algorithm, mut input: impl std::io::Read) -> Result<Vec<u8>> {
    let mut hasher = Hasher::new(algorithm);
    let mut buffer = [0; 32 * 1024];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finish()),
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Io),
        }
    }
}

/// Computes a SHAKE128 or SHAKE256 digest of at most 1 MiB.
pub fn shake(strong: bool, input: &[u8], len: usize) -> Result<Vec<u8>> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    fn run<D: Default + Update + ExtendableOutput>(input: &[u8], out: &mut [u8]) {
        let mut state = D::default();
        state.update(input);
        state.finalize_xof().read(out);
    }
    if len > 1024 * 1024 {
        return Err(Error::InvalidLength);
    }
    let mut result = vec![0; len];
    if strong {
        run::<sha3::Shake256>(input, &mut result);
    } else {
        run::<sha3::Shake128>(input, &mut result);
    }
    Ok(result)
}
