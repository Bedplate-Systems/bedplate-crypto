//! Experimental portable RustCrypto profile for Rust, WASI and JavaScript bindings.
#![forbid(unsafe_code)]

use getrandom::SysRng;
use ml_kem::{Decapsulate, KeyExport, ml_kem_768 as kem};
use zeroize::Zeroizing;

pub use bedplate_crypto::{Error, Result, hash};

const MAX_SIGN_INPUT: usize = 64 * 1024 * 1024;

/// A shared secret whose owned bytes are wiped on drop.
pub struct SharedSecret(Zeroizing<ml_kem::B32>);

impl SharedSecret {
    /// Borrows the bytes. The caller owns cleanup of any copies it makes.
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// An ML-KEM-768 key pair backed by the portable provider.
pub struct MlKem768(kem::DecapsulationKey);

impl MlKem768 {
    /// Generates a key pair with the host's secure RNG.
    pub fn generate_keypair() -> Result<Self> {
        let mut seed = Zeroizing::new(ml_kem::Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Provider)?;
        Ok(Self(kem::DecapsulationKey::from_seed(*seed)))
    }

    /// Returns the raw FIPS 203 public key.
    pub fn public_key(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// Encapsulates a fresh secret for a raw FIPS 203 public key.
    ///
    /// Rejects invalid lengths and noncanonical public key encodings.
    pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
        let bytes = public_key.try_into().map_err(|_| Error::InvalidLength)?;
        let key = kem::EncapsulationKey::new(bytes).map_err(|_| Error::InvalidKey)?;
        // Use the deterministic provider primitive with fresh OS entropy so failures
        // return an error. This API never accepts caller-supplied randomness.
        let mut random = Zeroizing::new(ml_kem::B32::default());
        getrandom::fill(random.as_mut_slice()).map_err(|_| Error::Provider)?;
        let (ciphertext, secret) = key.encapsulate_deterministic(&random);
        Ok((ciphertext.to_vec(), SharedSecret(Zeroizing::new(secret))))
    }

    /// Recovers a shared secret with FIPS 203 implicit rejection.
    ///
    /// Confirm the shared secret through authenticated use before trusting a peer.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        let ciphertext = ciphertext.try_into().map_err(|_| Error::InvalidLength)?;
        Ok(SharedSecret(Zeroizing::new(self.0.decapsulate(ciphertext))))
    }
}

/// An ML-DSA-65 key pair backed by the portable provider.
pub struct MlDsa65(ml_dsa::SigningKey<ml_dsa::MlDsa65>);

impl MlDsa65 {
    /// Generates a signing key pair with the host's secure RNG.
    pub fn generate_keypair() -> Result<Self> {
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Provider)?;
        Ok(Self(ml_dsa::SigningKey::from_seed(&seed)))
    }

    /// Returns the raw FIPS 204 public key.
    pub fn public_key(&self) -> Vec<u8> {
        use ml_dsa::Keypair as _;
        self.0.verifying_key().encode().to_vec()
    }

    /// Signs with randomized pure ML-DSA and an empty context, up to 64 MiB.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        if message.len() > MAX_SIGN_INPUT {
            return Err(Error::InvalidLength);
        }
        let signature = self
            .0
            .expanded_key()
            .sign_randomized(message, &[], &mut SysRng)
            .map_err(|_| Error::Provider)?;
        Ok(signature.encode().to_vec())
    }

    /// Verifies a raw FIPS 204 signature with an empty context.
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        if message.len() > MAX_SIGN_INPUT {
            return Err(Error::InvalidLength);
        }
        let public = public_key.try_into().map_err(|_| Error::InvalidLength)?;
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(public);
        let sig = ml_dsa::Signature::try_from(signature).map_err(|_| Error::Authentication)?;
        if !key.verify_with_context(message, &[], &sig) {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}
