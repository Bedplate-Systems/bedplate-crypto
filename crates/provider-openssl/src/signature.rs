use crate::{Error, Result, evp};
use der::Decode as _;
use openssl::hash::{Hasher, MessageDigest};
use openssl::md_ctx::MdCtx;
use openssl::pkey::{KeyType, PKey, Private, Public};
use std::ffi::CStr;
use std::io::{self, Read};
use zeroize::Zeroizing;

const MAX_MESSAGE: usize = 64 * 1024 * 1024;
const MAX_DER: usize = 8192;
const MAX_SIGNATURE: usize = 49_856;

/// An OpenSSL signature parameter set with pure and SHA-512 prehash modes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
    /// SLH-DSA-SHA2-128s.
    Sha2128s,
    /// SLH-DSA-SHA2-128f.
    Sha2128f,
    /// SLH-DSA-SHA2-192s.
    Sha2192s,
    /// SLH-DSA-SHA2-192f.
    Sha2192f,
    /// SLH-DSA-SHA2-256s.
    Sha2256s,
    /// SLH-DSA-SHA2-256f.
    Sha2256f,
    /// SLH-DSA-SHAKE-128s.
    Shake128s,
    /// SLH-DSA-SHAKE-128f.
    Shake128f,
    /// SLH-DSA-SHAKE-192s.
    Shake192s,
    /// SLH-DSA-SHAKE-192f.
    Shake192f,
    /// SLH-DSA-SHAKE-256s.
    Shake256s,
    /// SLH-DSA-SHAKE-256f.
    Shake256f,
}

/// OpenSSL-owned private signing key.
pub struct SigningKey(PKey<Private>);
/// OpenSSL-owned public verification key.
pub struct VerificationKey(PKey<Public>);

impl SignatureAlgorithm {
    pub(crate) const ALL: [Self; 15] = [
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::Sha2128s,
        Self::Sha2128f,
        Self::Sha2192s,
        Self::Sha2192f,
        Self::Sha2256s,
        Self::Sha2256f,
        Self::Shake128s,
        Self::Shake128f,
        Self::Shake192s,
        Self::Shake192f,
        Self::Shake256s,
        Self::Shake256f,
    ];

    pub(crate) fn name(self) -> &'static CStr {
        match self {
            Self::MlDsa44 => c"ML-DSA-44",
            Self::MlDsa65 => c"ML-DSA-65",
            Self::MlDsa87 => c"ML-DSA-87",
            Self::Sha2128s => c"SLH-DSA-SHA2-128s",
            Self::Sha2128f => c"SLH-DSA-SHA2-128f",
            Self::Sha2192s => c"SLH-DSA-SHA2-192s",
            Self::Sha2192f => c"SLH-DSA-SHA2-192f",
            Self::Sha2256s => c"SLH-DSA-SHA2-256s",
            Self::Sha2256f => c"SLH-DSA-SHA2-256f",
            Self::Shake128s => c"SLH-DSA-SHAKE-128s",
            Self::Shake128f => c"SLH-DSA-SHAKE-128f",
            Self::Shake192s => c"SLH-DSA-SHAKE-192s",
            Self::Shake192f => c"SLH-DSA-SHAKE-192f",
            Self::Shake256s => c"SLH-DSA-SHAKE-256s",
            Self::Shake256f => c"SLH-DSA-SHAKE-256f",
        }
    }

    /// Generates a fresh signing key with the selected parameter set.
    pub fn generate(self) -> Result<SigningKey> {
        evp::generate(self.name()).map(SigningKey)
    }

    /// Imports a SubjectPublicKeyInfo DER key and verifies its algorithm.
    pub fn import_public(self, bytes: &[u8]) -> Result<VerificationKey> {
        if bytes.len() > MAX_DER {
            return Err(Error::InvalidLength);
        }
        let key = PKey::public_key_from_der(bytes).map_err(|_| Error::InvalidKey)?;
        if !evp::key_is(&key, self.name())
            || key.public_key_to_der().map_err(|_| Error::Provider)? != bytes
        {
            return Err(Error::InvalidKey);
        }
        Ok(VerificationKey(key))
    }

    /// Imports raw FIPS 204 public bytes. SLH-DSA uses the SPKI import method.
    pub fn import_ml_dsa_raw(self, bytes: &[u8]) -> Result<VerificationKey> {
        let (kind, len) = match self {
            Self::MlDsa44 => (KeyType::ML_DSA_44, 1312),
            Self::MlDsa65 => (KeyType::ML_DSA_65, 1952),
            Self::MlDsa87 => (KeyType::ML_DSA_87, 2592),
            _ => return Err(Error::Unsupported),
        };
        if bytes.len() != len {
            return Err(Error::InvalidLength);
        }
        PKey::public_key_from_raw_bytes_ex(None, kind, None, bytes)
            .map(VerificationKey)
            .map_err(|_| Error::InvalidKey)
    }

    /// Imports a bounded, unencrypted PKCS#8 private key and checks its algorithm.
    pub fn import_private(self, bytes: &[u8]) -> Result<SigningKey> {
        if bytes.len() > MAX_DER {
            return Err(Error::InvalidLength);
        }
        // Consume one full DER object before handing it to OpenSSL's d2i parser.
        der::AnyRef::from_der(bytes).map_err(|_| Error::InvalidKey)?;
        let key = PKey::private_key_from_pkcs8(bytes).map_err(|_| Error::InvalidKey)?;
        if !evp::key_is(&key, self.name()) {
            return Err(Error::InvalidKey);
        }
        Ok(SigningKey(key))
    }
}

impl SigningKey {
    /// Exports the public key as SubjectPublicKeyInfo DER.
    pub fn public_der(&self) -> Result<Vec<u8>> {
        self.0.public_key_to_der().map_err(|_| Error::Provider)
    }

    /// Exports the public key in the provider's raw format.
    pub fn public_raw(&self) -> Result<Vec<u8>> {
        self.0.raw_public_key().map_err(|_| Error::Provider)
    }

    /// Explicitly exports unencrypted PKCS#8 in wiping storage.
    pub fn export_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.0
            .private_key_to_pkcs8()
            .map(Zeroizing::new)
            .map_err(|_| Error::Provider)
    }

    /// Signs a message of at most 64 MiB with pure mode and an empty context.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_context(message, &[])
    }

    /// Signs a bounded one-shot message with a FIPS context of up to 255 bytes.
    pub fn sign_with_context(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.sign_encoded(message, Some(context))
    }

    /// Signs a stream in HashML-DSA or HashSLH-DSA mode using SHA-512.
    ///
    /// Use the same algorithm, prehash mode and context when verifying.
    /// Read errors produce an error without a signature.
    pub fn sign_read_sha512(&self, input: impl Read, context: &[u8]) -> Result<Vec<u8>> {
        self.sign_encoded(&hash_message(input, context)?, None)
    }

    fn sign_encoded(&self, message: &[u8], context: Option<&[u8]>) -> Result<Vec<u8>> {
        check_lengths(message, context, 0)?;
        let mut operation = MdCtx::new().map_err(|_| Error::Provider)?;
        let native = operation
            .digest_sign_init(None, &self.0)
            .map_err(|_| Error::Provider)?;
        configure_encoding(native, context)?;
        let size = operation
            .digest_sign(message, None)
            .map_err(|_| Error::Provider)?;
        if size == 0 || size > MAX_SIGNATURE {
            return Err(Error::Provider);
        }
        let mut signature = vec![0; size];
        let used = operation
            .digest_sign(message, Some(&mut signature))
            .map_err(|_| Error::Provider)?;
        if used != size {
            return Err(Error::Provider);
        }
        Ok(signature)
    }
}

impl VerificationKey {
    /// Verifies an encoded signature in pure mode and empty context.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        self.verify_with_context(message, &[], signature)
    }

    /// Verifies a pure signature using its protocol-defined FIPS context.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.verify_encoded(message, Some(context), signature)
    }

    /// Verifies a HashML-DSA or HashSLH-DSA signature using SHA-512 over a stream.
    pub fn verify_read_sha512(
        &self,
        input: impl Read,
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        if signature.len() > MAX_SIGNATURE {
            return Err(Error::InvalidLength);
        }
        self.verify_encoded(&hash_message(input, context)?, None, signature)
    }

    fn verify_encoded(
        &self,
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> Result<()> {
        check_lengths(message, context, signature.len())?;
        let mut operation = MdCtx::new().map_err(|_| Error::Provider)?;
        let native = operation
            .digest_verify_init(None, &self.0)
            .map_err(|_| Error::Provider)?;
        configure_encoding(native, context)?;
        match operation.digest_verify(message, signature) {
            Ok(true) => Ok(()),
            _ => Err(Error::Authentication),
        }
    }
}

fn check_lengths(message: &[u8], context: Option<&[u8]>, signature_len: usize) -> Result<()> {
    if message.len() > MAX_MESSAGE
        || context.is_some_and(|ctx| ctx.len() > 255)
        || signature_len > MAX_SIGNATURE
    {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

fn configure_encoding<T>(
    operation: &mut openssl::pkey_ctx::PkeyCtxRef<T>,
    context: Option<&[u8]>,
) -> Result<()> {
    match context {
        Some([]) => Ok(()),
        Some(context) => operation
            .set_context_string(context)
            .map_err(|_| Error::Provider),
        None => evp::external_message_encoding(operation),
    }
}

fn hash_message(mut input: impl Read, context: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let context_len = u8::try_from(context.len()).map_err(|_| Error::InvalidLength)?;
    let mut hasher = Hasher::new(MessageDigest::sha512()).map_err(|_| Error::Provider)?;
    let mut buffer = Zeroizing::new(vec![0; 64 * 1024]);
    loop {
        match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(len) => hasher.update(&buffer[..len]).map_err(|_| Error::Provider)?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Io),
        }
    }

    // FIPS 204 Algorithms 4/5 and FIPS 205 Algorithms 23/25 use the DER
    // OID for the prehash and separate this encoding from the pure signature mode.
    const SHA512_OID: [u8; 11] = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    let digest = hasher.finish().map_err(|_| Error::Provider)?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        2 + context.len() + SHA512_OID.len() + digest.len(),
    ));
    encoded.extend_from_slice(&[1, context_len]);
    encoded.extend_from_slice(context);
    encoded.extend_from_slice(&SHA512_OID);
    encoded.extend_from_slice(&digest);
    Ok(encoded)
}
