//! Pure FIPS 204 signatures with empty context, and classical signatures.
#[path = "sign_classical.rs"]
pub mod classical;
use crate::{Error, KeyPair, Result, SecretBytes};
use aws_lc_rs::signature::{self, KeyPair as _, PqdsaKeyPair};
pub use classical::{EcdsaP256, EcdsaP384, Ed25519};
use std::marker::PhantomData;

/// Maximum length accepted by the one-shot signing API.
pub const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

mod sealed {
    pub trait Sealed {}
}

/// A supported FIPS 204 parameter set.
pub trait Parameters: sealed::Sealed {
    #[doc(hidden)]
    fn signing() -> &'static signature::PqdsaSigningAlgorithm;
    #[doc(hidden)]
    fn verification() -> &'static signature::PqdsaVerificationAlgorithm;
}

/// A raw public verification key tagged by parameter set.
pub struct PublicKey<P>(Vec<u8>, PhantomData<P>);
/// A provider-managed private signing key.
pub struct SecretKey<P>(PqdsaKeyPair, PhantomData<P>);
/// A raw signature tagged by parameter set.
pub struct Signature<P>(Vec<u8>, PhantomData<P>);

impl<P: Parameters> PublicKey<P> {
    /// Imports the fixed-size raw FIPS 204 public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::signing().public_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self(bytes.to_vec(), PhantomData))
    }

    /// Borrows the raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<P: Parameters> SecretKey<P> {
    /// Imports an unencrypted PKCS#8 private key for this parameter set.
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 8192 {
            return Err(Error::InvalidLength);
        }
        PqdsaKeyPair::from_pkcs8(P::signing(), bytes)
            .map(|key| Self(key, PhantomData))
            .map_err(|_| Error::InvalidKey)
    }

    /// Exports the private key as unencrypted PKCS#8 in wiping storage.
    pub fn export_pkcs8(&self) -> Result<SecretBytes> {
        let bytes = self.0.to_pkcs8v1().map_err(|_| Error::Provider)?;
        Ok(SecretBytes::new(bytes.as_ref().to_vec()))
    }
}

impl<P: Parameters> Signature<P> {
    /// Imports a raw signature of the correct length. Verification checks its encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::signing().signature_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self(bytes.to_vec(), PhantomData))
    }

    /// Borrows the raw signature bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

macro_rules! parameters {
    ($name:ident, $sign:ident, $verify:ident) => {
        #[doc = concat!(stringify!($name), " FIPS 204 operations using AWS-LC.")]
        pub struct $name;
        impl sealed::Sealed for $name {}
        impl Parameters for $name {
            fn signing() -> &'static signature::PqdsaSigningAlgorithm {
                &signature::$sign
            }
            fn verification() -> &'static signature::PqdsaVerificationAlgorithm {
                &signature::$verify
            }
        }
        impl $name {
            /// Generates a signing key using the provider's secure RNG.
            pub fn generate_keypair() -> Result<KeyPair<PublicKey<Self>, SecretKey<Self>>> {
                let key = PqdsaKeyPair::generate(Self::signing()).map_err(|_| Error::Provider)?;
                let public = PublicKey::from_bytes(key.public_key().as_ref())?;
                Ok(KeyPair {
                    public,
                    secret: SecretKey(key, PhantomData),
                })
            }

            /// Signs a message of at most 64 MiB with pure ML-DSA and empty context.
            pub fn sign(key: &SecretKey<Self>, message: &[u8]) -> Result<Signature<Self>> {
                if message.len() > MAX_MESSAGE_LEN {
                    return Err(Error::InvalidLength);
                }
                let mut bytes = vec![0; Self::signing().signature_len()];
                let len = key
                    .0
                    .sign(message, &mut bytes)
                    .map_err(|_| Error::Provider)?;
                if len != bytes.len() {
                    return Err(Error::Provider);
                }
                Ok(Signature(bytes, PhantomData))
            }

            /// Verifies a pure, empty-context signature or returns authentication failure.
            pub fn verify(
                key: &PublicKey<Self>,
                message: &[u8],
                sig: &Signature<Self>,
            ) -> Result<()> {
                if message.len() > MAX_MESSAGE_LEN {
                    return Err(Error::InvalidLength);
                }
                signature::UnparsedPublicKey::new(Self::verification(), key.as_bytes())
                    .verify(message, sig.as_bytes())
                    .map_err(|_| Error::Authentication)
            }
        }
    };
}

parameters!(MlDsa44, ML_DSA_44_SIGNING, ML_DSA_44);
parameters!(MlDsa65, ML_DSA_65_SIGNING, ML_DSA_65);
parameters!(MlDsa87, ML_DSA_87_SIGNING, ML_DSA_87);
