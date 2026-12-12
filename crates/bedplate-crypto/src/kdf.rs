//! Password hashing and keyed derivation.
use crate::{Error, Result, SecretBytes};
use zeroize::Zeroizing;

#[cfg(feature = "aws-lc")]
/// Derives legacy PBKDF2-HMAC-SHA-2 output with explicit parameters.
///
/// The compatibility API accepts at most ten million iterations and 1024 output
/// bytes. Apply your protocol's minimum cost and use a unique salt. For new
/// password applications use [argon2id_v1].
pub fn pbkdf2(
    digest: Sha2,
    iterations: std::num::NonZeroU32,
    salt: &[u8],
    password: &[u8],
    len: usize,
) -> Result<SecretBytes> {
    use aws_lc_rs::pbkdf2 as backend;
    if len == 0
        || len > 1024
        || iterations.get() > 10_000_000
        || salt.len() > 1024 * 1024
        || password.len() > 1024 * 1024
    {
        return Err(Error::InvalidLength);
    }
    let algorithm = match digest {
        Sha2::Sha256 => backend::PBKDF2_HMAC_SHA256,
        Sha2::Sha384 => backend::PBKDF2_HMAC_SHA384,
        Sha2::Sha512 => backend::PBKDF2_HMAC_SHA512,
    };
    let mut output = Zeroizing::new(vec![0; len]);
    // The pinned provider's public derivation API panics on backend failure.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        backend::derive(algorithm, iterations, salt, password, &mut output);
    }))
    .map_err(|_| Error::Provider)?;
    Ok(SecretBytes(output))
}

/// Derives a 32-byte key using Argon2id v19, 64 MiB, 3 passes and 4 lanes.
/// Supply a unique, random 16-byte salt per password record.
pub fn argon2id_v1(password: &[u8], salt: &[u8; 16]) -> Result<SecretBytes> {
    use argon2::{Algorithm, Argon2, Params, Version};
    if password.len() > 1024 * 1024 {
        return Err(Error::InvalidLength);
    }
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| Error::Provider)?;
    let mut output = Zeroizing::new(vec![0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut output)
        .map_err(|_| Error::Provider)?;
    Ok(SecretBytes(output))
}

#[cfg(feature = "aws-lc")]
/// SHA-2 digest used by HMAC and HKDF.
#[derive(Clone, Copy, Debug)]
pub enum Sha2 {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

#[cfg(feature = "aws-lc")]
/// HKDF extract and expand. Use distinct protocol-specific info for each purpose.
pub fn hkdf(digest: Sha2, salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<SecretBytes> {
    use aws_lc_rs::hkdf as backend;
    struct Output(usize);
    impl backend::KeyType for Output {
        fn len(&self) -> usize {
            self.0
        }
    }
    let (algorithm, max) = match digest {
        Sha2::Sha256 => (backend::HKDF_SHA256, 255 * 32),
        Sha2::Sha384 => (backend::HKDF_SHA384, 255 * 48),
        Sha2::Sha512 => (backend::HKDF_SHA512, 255 * 64),
    };
    if len == 0 || len > max || info.len() > 1024 {
        return Err(Error::InvalidLength);
    }
    let salt = backend::Salt::new(algorithm, salt);
    let prk = salt.extract(ikm);
    let slices = [info];
    let okm = prk
        .expand(&slices, Output(len))
        .map_err(|_| Error::Provider)?;
    let mut output = Zeroizing::new(vec![0; len]);
    okm.fill(&mut output).map_err(|_| Error::Provider)?;
    Ok(SecretBytes(output))
}

#[cfg(feature = "aws-lc")]
impl Sha2 {
    fn hmac(self) -> aws_lc_rs::hmac::Algorithm {
        use aws_lc_rs::hmac::*;
        match self {
            Self::Sha256 => HMAC_SHA256,
            Self::Sha384 => HMAC_SHA384,
            Self::Sha512 => HMAC_SHA512,
        }
    }
}

#[cfg(feature = "aws-lc")]
/// Computes an HMAC tag. Use a uniformly random key suitable for the application.
pub fn hmac(digest: Sha2, key: &[u8], data: &[u8]) -> Vec<u8> {
    use aws_lc_rs::hmac as backend;
    backend::sign(&backend::Key::new(digest.hmac(), key), data)
        .as_ref()
        .to_vec()
}

#[cfg(feature = "aws-lc")]
/// Verifies an HMAC tag with the provider's constant-time comparison.
pub fn verify_hmac(digest: Sha2, key: &[u8], data: &[u8], tag: &[u8]) -> Result<()> {
    use aws_lc_rs::hmac as backend;
    backend::verify(&backend::Key::new(digest.hmac(), key), data, tag)
        .map_err(|_| Error::Authentication)
}
