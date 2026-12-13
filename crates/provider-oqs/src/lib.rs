//! Experimental liboqs ML-KEM integration for comparative evaluation.
#![cfg(feature = "experimental-oqs")]

mod native;
pub use bedplate_crypto::Error;
use bedplate_crypto::{Result, encoding::validate_ml_kem_public_key};
use std::ffi::CStr;
use zeroize::Zeroizing;

/// ML-KEM parameter sets available to this experimental provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kem {
    /// FIPS 203 ML-KEM-512.
    MlKem512,
    /// FIPS 203 ML-KEM-768.
    MlKem768,
    /// FIPS 203 ML-KEM-1024.
    MlKem1024,
}

/// A raw public key and its opaque, wiping private key.
pub struct KeyPair {
    kind: Kem,
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
}

/// Encapsulation output in FIPS 203 wire format with a wiping shared secret.
pub type Encapsulation = (Vec<u8>, Zeroizing<[u8; 32]>);

impl Kem {
    fn name(self) -> &'static CStr {
        match self {
            Self::MlKem512 => c"ML-KEM-512",
            Self::MlKem768 => c"ML-KEM-768",
            Self::MlKem1024 => c"ML-KEM-1024",
        }
    }

    fn lengths(self) -> (usize, usize, usize) {
        match self {
            Self::MlKem512 => (800, 1632, 768),
            Self::MlKem768 => (1184, 2400, 1088),
            Self::MlKem1024 => (1568, 3168, 1568),
        }
    }

    /// Returns true if the linked liboqs build enables this parameter set.
    pub fn is_available(self) -> bool {
        native::has_kem(self.name())
    }

    /// Generates a key pair using liboqs's system RNG.
    pub fn generate(self) -> Result<KeyPair> {
        if !self.is_available() {
            return Err(Error::Unsupported);
        }
        let (public_len, private_len, _) = self.lengths();
        let mut public = vec![0; public_len];
        let mut private = Zeroizing::new(vec![0; private_len]);
        native::keypair(self.name(), &mut public, &mut private)?;
        Ok(KeyPair {
            kind: self,
            public,
            private,
        })
    }

    /// Validates a FIPS 203 public key and encapsulates to it.
    pub fn encapsulate(self, public: &[u8]) -> Result<Encapsulation> {
        if !self.is_available() {
            return Err(Error::Unsupported);
        }
        let (public_len, _, ciphertext_len) = self.lengths();
        if public.len() != public_len {
            return Err(Error::InvalidLength);
        }

        validate_ml_kem_public_key(public)?;

        let mut ciphertext = vec![0; ciphertext_len];
        let mut secret = Zeroizing::new([0; 32]);
        native::encapsulate(self.name(), public, &mut ciphertext, &mut secret[..])?;
        Ok((ciphertext, secret))
    }
}

impl KeyPair {
    /// Borrows the raw FIPS 203 public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Recovers a wiping shared secret with FIPS 203 implicit rejection semantics.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if ciphertext.len() != self.kind.lengths().2 {
            return Err(Error::InvalidLength);
        }
        let mut secret = Zeroizing::new([0; 32]);
        native::decapsulate(self.kind.name(), &self.private, ciphertext, &mut secret[..])?;
        Ok(secret)
    }
}

/// Lists the FIPS 203 variants supported by this particular native build.
pub fn capabilities() -> Vec<Kem> {
    [Kem::MlKem512, Kem::MlKem768, Kem::MlKem1024]
        .into_iter()
        .filter(|kem| kem.is_available())
        .collect()
}
