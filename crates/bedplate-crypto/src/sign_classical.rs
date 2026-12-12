//! AWS-LC Ed25519 and ECDSA with typed keys.
use crate::{Error, KeyPair, Result, SecretBytes};
use aws_lc_rs::{rand::SystemRandom, signature as backend};
use backend::KeyPair as _;
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

/// A classical signing parameter set.
pub trait Parameters: sealed::Sealed {
    #[doc(hidden)]
    const PUBLIC_LEN: usize;
    #[doc(hidden)]
    type Key;
    #[doc(hidden)]
    fn verification() -> &'static dyn backend::VerificationAlgorithm;
}

/// Typed Ed25519 or SEC1 uncompressed public key.
pub struct PublicKey<P>(Vec<u8>, PhantomData<P>);
/// Provider-managed private key for one signature parameter set.
pub struct SecretKey<P: Parameters>(P::Key);

impl<P: Parameters> PublicKey<P> {
    /// Checks the raw public key's encoding length and point marker.
    /// The provider validates curve points during verification.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::PUBLIC_LEN {
            return Err(Error::InvalidLength);
        }
        if P::PUBLIC_LEN != 32 && bytes[0] != 4 {
            return Err(Error::InvalidKey);
        }
        Ok(Self(bytes.to_vec(), PhantomData))
    }

    /// Returns the raw public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Verifies an encoded signature using the key's parameter set.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        check_length(message)?;
        if signature.len() > 104 {
            return Err(Error::InvalidLength);
        }
        backend::UnparsedPublicKey::new(P::verification(), self.as_bytes())
            .verify(message, signature)
            .map_err(|_| Error::Authentication)
    }
}

fn check_length(message: &[u8]) -> Result<()> {
    if message.len() > super::MAX_MESSAGE_LEN {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Ed25519 pure signatures (RFC 8032).
pub struct Ed25519;
impl sealed::Sealed for Ed25519 {}
impl Parameters for Ed25519 {
    const PUBLIC_LEN: usize = 32;
    type Key = backend::Ed25519KeyPair;
    fn verification() -> &'static dyn backend::VerificationAlgorithm {
        &backend::ED25519
    }
}

impl Ed25519 {
    /// Generates a fresh Ed25519 key pair through AWS-LC.
    pub fn generate_keypair() -> Result<KeyPair<PublicKey<Self>, SecretKey<Self>>> {
        let private = backend::Ed25519KeyPair::generate().map_err(|_| Error::Provider)?;
        Ok(KeyPair {
            public: PublicKey::from_bytes(private.public_key().as_ref())?,
            secret: SecretKey(private),
        })
    }

    /// Signs a message of at most 64 MiB with pure Ed25519.
    pub fn sign(secret: &SecretKey<Self>, message: &[u8]) -> Result<Vec<u8>> {
        check_length(message)?;
        Ok(secret.0.sign(message).as_ref().to_vec())
    }
}

impl SecretKey<Ed25519> {
    /// Imports a bounded, unencrypted Ed25519 PKCS#8 private key.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        if der.len() > 8192 {
            return Err(Error::InvalidLength);
        }
        backend::Ed25519KeyPair::from_pkcs8(der)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Explicitly exports an unencrypted PKCS#8 key in wiping storage.
    pub fn export_pkcs8(&self) -> Result<SecretBytes> {
        let der = self.0.to_pkcs8v1().map_err(|_| Error::Provider)?;
        Ok(SecretBytes::new(der.as_ref().to_vec()))
    }
}

macro_rules! ecdsa {
    ($name:ident, $sign:ident, $verify:ident, $len:literal) => {
        #[doc = concat!(stringify!($name), " signatures with ASN.1 DER encoding.")]
        pub struct $name;
        impl sealed::Sealed for $name {}
        impl Parameters for $name {
            const PUBLIC_LEN: usize = $len;
            type Key = backend::EcdsaKeyPair;
            fn verification() -> &'static dyn backend::VerificationAlgorithm {
                &backend::$verify
            }
        }
        impl $name {
            /// Generates a fresh ECDSA key pair with the selected curve and hash.
            pub fn generate_keypair() -> Result<KeyPair<PublicKey<Self>, SecretKey<Self>>> {
                let key = backend::EcdsaKeyPair::generate(&backend::$sign)
                    .map_err(|_| Error::Provider)?;
                let public = PublicKey::from_bytes(key.public_key().as_ref())?;
                Ok(KeyPair {
                    public,
                    secret: SecretKey(key),
                })
            }

            /// Signs a message of at most 64 MiB, returning an ASN.1 DER ECDSA signature.
            pub fn sign(secret: &SecretKey<Self>, message: &[u8]) -> Result<Vec<u8>> {
                check_length(message)?;
                let result = secret
                    .0
                    .sign(&SystemRandom::new(), message)
                    .map_err(|_| Error::Provider)?;
                Ok(result.as_ref().to_vec())
            }
        }
        impl SecretKey<$name> {
            /// Imports a bounded, unencrypted PKCS#8 key for this curve.
            pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
                if der.len() > 8192 {
                    return Err(Error::InvalidLength);
                }
                backend::EcdsaKeyPair::from_pkcs8(&backend::$sign, der)
                    .map(Self)
                    .map_err(|_| Error::InvalidKey)
            }

            /// Explicitly exports an unencrypted PKCS#8 key in wiping storage.
            pub fn export_pkcs8(&self) -> Result<SecretBytes> {
                let der = self.0.to_pkcs8v1().map_err(|_| Error::Provider)?;
                Ok(SecretBytes::new(der.as_ref().to_vec()))
            }
        }
    };
}

ecdsa!(
    EcdsaP256,
    ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P256_SHA256_ASN1,
    65
);
ecdsa!(
    EcdsaP384,
    ECDSA_P384_SHA384_ASN1_SIGNING,
    ECDSA_P384_SHA384_ASN1,
    97
);
