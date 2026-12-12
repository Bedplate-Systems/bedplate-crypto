//! Ephemeral X25519 and NIST ECDH through AWS-LC.
use crate::{Error, Result, SecretBytes};
use aws_lc_rs::{agreement as backend, rand::SystemRandom};
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

/// A supported ephemeral key agreement group.
pub trait Parameters: sealed::Sealed {
    /// Size of the raw X25519 or uncompressed SEC1 public key.
    const PUBLIC_LEN: usize;
    #[doc(hidden)]
    fn provider() -> &'static backend::Algorithm;
}

/// A public key tagged by its key agreement group.
pub struct PublicKey<P>(Vec<u8>, PhantomData<P>);

/// A single-use agreement key that cannot be cloned or exported.
pub struct EphemeralKey<P>(backend::EphemeralPrivateKey, PhantomData<P>);

impl<P: Parameters> PublicKey<P> {
    /// Checks the public wire length and the uncompressed SEC1 marker.
    /// The provider validates the public point during key agreement.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::PUBLIC_LEN {
            return Err(Error::InvalidLength);
        }
        if P::PUBLIC_LEN != 32 && bytes[0] != 4 {
            return Err(Error::InvalidKey);
        }
        Ok(Self(bytes.to_vec(), PhantomData))
    }

    /// Returns the raw public key representation.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<P: Parameters> EphemeralKey<P> {
    /// Generates a fresh ephemeral key pair using the provider's secure RNG.
    pub fn generate() -> Result<(PublicKey<P>, Self)> {
        let private = backend::EphemeralPrivateKey::generate(P::provider(), &SystemRandom::new())
            .map_err(|_| Error::Provider)?;
        let public = private.compute_public_key().map_err(|_| Error::Provider)?;
        Ok((
            PublicKey::from_bytes(public.as_ref())?,
            Self(private, PhantomData),
        ))
    }

    /// Consumes the ephemeral key and produces a wiping shared-secret buffer.
    /// Use an authenticated protocol and derive keys using its transcript-bound KDF.
    pub fn agree(self, peer: &PublicKey<P>) -> Result<SecretBytes> {
        let verifier = backend::UnparsedPublicKey::new(P::provider(), peer.as_bytes());
        backend::agree_ephemeral(self.0, verifier, Error::InvalidKey, |secret| {
            Ok(SecretBytes::new(secret.to_vec()))
        })
    }
}

macro_rules! group {
    ($name:ident, $provider:ident, $len:literal) => {
        #[doc = concat!(stringify!($name), " ephemeral key agreement.")]
        pub struct $name;
        impl sealed::Sealed for $name {}
        impl Parameters for $name {
            const PUBLIC_LEN: usize = $len;
            fn provider() -> &'static backend::Algorithm {
                &backend::$provider
            }
        }
        impl $name {
            /// Generates a single-use key pair for this group.
            pub fn generate() -> Result<(PublicKey<Self>, EphemeralKey<Self>)> {
                EphemeralKey::<Self>::generate()
            }
        }
    };
}

group!(X25519, X25519, 32);
group!(EcdhP256, ECDH_P256, 65);
group!(EcdhP384, ECDH_P384, 97);
