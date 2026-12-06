//! FIPS 203 ML-KEM key encapsulation with typed parameter sets.
use crate::{Error, KeyPair, Result, SecretBytes};
use aws_lc_rs::kem as backend;
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

/// A supported FIPS 203 parameter set.
pub trait Parameters: sealed::Sealed {
    /// Raw encapsulation key size.
    const PUBLIC_LEN: usize;
    /// Raw decapsulation key size.
    const SECRET_LEN: usize;
    /// Raw ciphertext size.
    const CIPHERTEXT_LEN: usize;
    #[doc(hidden)]
    fn backend() -> &'static backend::Algorithm;
}

/// A validated FIPS 203 encapsulation key.
pub struct PublicKey<P>(backend::EncapsulationKey, PhantomData<P>);
/// A provider-managed FIPS 203 decapsulation key.
pub struct SecretKey<P>(backend::DecapsulationKey, PhantomData<P>);
/// An encoded ciphertext for a particular parameter set.
pub struct Ciphertext<P>(Vec<u8>, PhantomData<P>);
/// Encapsulation output. Apply a protocol-defined KDF before deriving traffic keys.
pub type Encapsulation<P> = (Ciphertext<P>, SecretBytes);

fn check_public_encoding(bytes: &[u8]) -> Result<()> {
    // FIPS 203 §7.2: reject coefficients outside Z_q in the ByteEncode_12
    // portion. The trailing 32-byte public seed has no encoding constraint.
    for pair in bytes[..bytes.len() - 32].chunks_exact(3) {
        let lo = u16::from(pair[0]) | (u16::from(pair[1] & 15) << 8);
        let hi = u16::from(pair[1] >> 4) | (u16::from(pair[2]) << 4);
        if lo >= 3329 || hi >= 3329 {
            return Err(Error::InvalidKey);
        }
    }
    Ok(())
}

impl<P: Parameters> PublicKey<P> {
    /// Validates and imports a raw public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::PUBLIC_LEN {
            return Err(Error::InvalidLength);
        }
        check_public_encoding(bytes)?;
        backend::EncapsulationKey::new(P::backend(), bytes)
            .map(|key| Self(key, PhantomData))
            .map_err(|_| Error::InvalidKey)
    }

    /// Exports the standardized raw public key.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let bytes = self.0.key_bytes().map_err(|_| Error::Provider)?;
        Ok(bytes.as_ref().to_vec())
    }
}

impl<P: Parameters> SecretKey<P> {
    /// Imports a raw expanded decapsulation key. Protect the input as a private key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::SECRET_LEN {
            return Err(Error::InvalidLength);
        }
        // FIPS 203 §7.3: verify the hash of the embedded encapsulation key.
        use sha3::Digest as _;
        let hash_offset = bytes.len() - 64;
        let public = &bytes[hash_offset - P::PUBLIC_LEN..hash_offset];
        check_public_encoding(public)?;
        let expected = sha3::Sha3_256::digest(public);
        aws_lc_rs::constant_time::verify_slices_are_equal(
            &expected,
            &bytes[hash_offset..hash_offset + 32],
        )
        .map_err(|_| Error::InvalidKey)?;
        backend::DecapsulationKey::new(P::backend(), bytes)
            .map(|key| Self(key, PhantomData))
            .map_err(|_| Error::InvalidKey)
    }

    /// Explicitly exports the raw expanded decapsulation key in wiping storage.
    pub fn export(&self) -> Result<SecretBytes> {
        let bytes = self.0.key_bytes().map_err(|_| Error::Provider)?;
        Ok(SecretBytes::new(bytes.as_ref().to_vec()))
    }
}

impl<P: Parameters> Ciphertext<P> {
    /// Imports raw ciphertext after checking its standardized length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != P::CIPHERTEXT_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(Self(bytes.to_vec(), PhantomData))
    }

    /// Borrows the standardized raw ciphertext.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

macro_rules! parameters {
    ($name:ident, $alg:ident, $public:literal, $secret:literal, $ciphertext:literal) => {
        #[doc = concat!(stringify!($name), " FIPS 203 operations using AWS-LC.")]
        pub struct $name;
        impl sealed::Sealed for $name {}
        impl Parameters for $name {
            const PUBLIC_LEN: usize = $public;
            const SECRET_LEN: usize = $secret;
            const CIPHERTEXT_LEN: usize = $ciphertext;
            fn backend() -> &'static backend::Algorithm {
                &backend::$alg
            }
        }
        impl $name {
            /// Generates a key pair using the provider's secure RNG.
            pub fn generate_keypair() -> Result<KeyPair<PublicKey<Self>, SecretKey<Self>>> {
                let key = backend::DecapsulationKey::generate(Self::backend())
                    .map_err(|_| Error::Provider)?;
                let public = key.encapsulation_key().map_err(|_| Error::Provider)?;
                Ok(KeyPair {
                    public: PublicKey(public, PhantomData),
                    secret: SecretKey(key, PhantomData),
                })
            }

            /// Creates a fresh ciphertext and the corresponding 32-byte shared secret.
            pub fn encapsulate(key: &PublicKey<Self>) -> Result<Encapsulation<Self>> {
                let (ct, secret) = key.0.encapsulate().map_err(|_| Error::Provider)?;
                Ok((
                    Ciphertext(ct.as_ref().to_vec(), PhantomData),
                    SecretBytes::new(secret.as_ref().to_vec()),
                ))
            }

            /// Recovers a 32-byte shared secret using FIPS 203 implicit rejection.
            /// A successful call does not authenticate the ciphertext or its sender.
            pub fn decapsulate(
                key: &SecretKey<Self>,
                ct: &Ciphertext<Self>,
            ) -> Result<SecretBytes> {
                let secret = key
                    .0
                    .decapsulate(backend::Ciphertext::from(ct.as_bytes()))
                    .map_err(|_| Error::Provider)?;
                Ok(SecretBytes::new(secret.as_ref().to_vec()))
            }
        }
    };
}

parameters!(MlKem512, ML_KEM_512, 800, 1632, 768);
parameters!(MlKem768, ML_KEM_768, 1184, 2400, 1088);
parameters!(MlKem1024, ML_KEM_1024, 1568, 3168, 1568);
