use crate::{Error, Result, evp};
use openssl::pkey::{KeyType, PKey, Private};
use std::ffi::CStr;
use zeroize::Zeroizing;

/// ML-KEM algorithm supported by OpenSSL 3.5+.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kem {
    /// ML-KEM-512.
    MlKem512,
    /// ML-KEM-768.
    MlKem768,
    /// ML-KEM-1024.
    MlKem1024,
}

/// OpenSSL-owned private key for the selected ML-KEM parameter set.
pub struct KemKeyPair {
    kind: Kem,
    key: PKey<Private>,
}

/// Raw ciphertext and a wiping shared-secret buffer.
pub type Encapsulation = (Vec<u8>, Zeroizing<[u8; 32]>);

impl Kem {
    pub(crate) const ALL: [Self; 3] = [Self::MlKem512, Self::MlKem768, Self::MlKem1024];

    pub(crate) fn name(self) -> &'static CStr {
        match self {
            Self::MlKem512 => c"ML-KEM-512",
            Self::MlKem768 => c"ML-KEM-768",
            Self::MlKem1024 => c"ML-KEM-1024",
        }
    }

    fn key_type(self) -> KeyType {
        match self {
            Self::MlKem512 => KeyType::ML_KEM_512,
            Self::MlKem768 => KeyType::ML_KEM_768,
            Self::MlKem1024 => KeyType::ML_KEM_1024,
        }
    }

    fn lengths(self) -> (usize, usize, usize) {
        match self {
            Self::MlKem512 => (800, 1632, 768),
            Self::MlKem768 => (1184, 2400, 1088),
            Self::MlKem1024 => (1568, 3168, 1568),
        }
    }

    /// Generates a key pair with the selected OpenSSL provider.
    pub fn generate(self) -> Result<KemKeyPair> {
        Ok(KemKeyPair {
            kind: self,
            key: evp::generate(self.name())?,
        })
    }

    /// Imports a 64-byte FIPS 203 private key seed. Keep the seed secret.
    pub fn import_seed(self, seed: &[u8; 64]) -> Result<KemKeyPair> {
        let key = PKey::private_key_from_seed(None, self.key_type(), None, seed)
            .map_err(|_| Error::InvalidKey)?;
        Ok(KemKeyPair { kind: self, key })
    }

    /// Validates a raw public key and encapsulates a fresh secret.
    pub fn encapsulate(self, public: &[u8]) -> Result<Encapsulation> {
        let (public_len, _, ciphertext_len) = self.lengths();
        if public.len() != public_len {
            return Err(Error::InvalidLength);
        }
        let key = PKey::public_key_from_raw_bytes_ex(None, self.key_type(), None, public)
            .map_err(|_| Error::InvalidKey)?;
        evp::check_public(&key)?;
        evp::encapsulate(&key, ciphertext_len)
    }
}

impl KemKeyPair {
    /// Exports the standardized raw public key.
    pub fn public_key(&self) -> Result<Vec<u8>> {
        self.key.raw_public_key().map_err(|_| Error::Provider)
    }

    /// Explicitly exports the raw expanded secret in wiping storage.
    pub fn export_expanded(&self) -> Result<Zeroizing<Vec<u8>>> {
        let secret = Zeroizing::new(self.key.raw_private_key().map_err(|_| Error::Provider)?);
        if secret.len() != self.kind.lengths().1 {
            return Err(Error::Provider);
        }
        Ok(secret)
    }

    /// Recovers a shared secret. FIPS 203 implicit rejection applies.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if ciphertext.len() != self.kind.lengths().2 {
            return Err(Error::InvalidLength);
        }
        evp::decapsulate(&self.key, ciphertext)
    }
}
