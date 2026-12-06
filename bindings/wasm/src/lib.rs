#![forbid(unsafe_code)]
use bedplate_crypto::hash;
use getrandom::SysRng;
use ml_kem::{Decapsulate, KeyExport, ml_kem_768 as kem};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const MAX_SIGN_INPUT: usize = 64 * 1024 * 1024;

fn invalid() -> JsError {
    JsError::new("invalid input length or encoding")
}

fn entropy() -> JsError {
    JsError::new("secure random source unavailable")
}

/// Opaque native shared secret. Free it when its final use ends.
#[wasm_bindgen]
pub struct SharedSecret(Zeroizing<Vec<u8>>);

#[wasm_bindgen]
impl SharedSecret {
    /// Copies bytes into JavaScript-managed storage.
    pub fn export(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

/// A RustCrypto ML-KEM-768 key pair backed by WASM memory.
#[wasm_bindgen]
pub struct MlKem768(kem::DecapsulationKey);

#[wasm_bindgen]
impl MlKem768 {
    /// Generates a fresh key pair with the host's secure RNG.
    #[wasm_bindgen(js_name = generateKeypair)]
    pub fn generate_keypair() -> Result<MlKem768, JsError> {
        let mut seed = Zeroizing::new(ml_kem::Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| entropy())?;
        Ok(Self(kem::DecapsulationKey::from_seed(*seed)))
    }

    /// Returns the raw FIPS 203 public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.encapsulation_key().to_bytes().to_vec()
    }

    /// Encapsulates a fresh secret for a raw FIPS 203 public key.
    pub fn encapsulate(public_key: &[u8]) -> Result<Encapsulation, JsError> {
        let bytes = public_key.try_into().map_err(|_| invalid())?;
        let key = kem::EncapsulationKey::new(bytes).map_err(|_| invalid())?;
        // The deterministic provider primitive lets entropy failures return a
        // regular JS error. No caller-supplied randomness reaches this path.
        let mut random = Zeroizing::new(ml_kem::B32::default());
        getrandom::fill(random.as_mut_slice()).map_err(|_| entropy())?;
        let (ciphertext, secret) = key.encapsulate_deterministic(&random);
        let secret = Zeroizing::new(secret);
        Ok(Encapsulation {
            ciphertext: ciphertext.to_vec(),
            secret: Some(SharedSecret(Zeroizing::new(secret.to_vec()))),
        })
    }

    /// Recovers a shared secret with FIPS 203 implicit rejection.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, JsError> {
        let ciphertext = ciphertext.try_into().map_err(|_| invalid())?;
        let secret = Zeroizing::new(self.0.decapsulate(ciphertext));
        Ok(SharedSecret(Zeroizing::new(secret.to_vec())))
    }
}

/// An encapsulated ciphertext and its single-owner shared secret.
#[wasm_bindgen]
pub struct Encapsulation {
    ciphertext: Vec<u8>,
    secret: Option<SharedSecret>,
}
#[wasm_bindgen]
impl Encapsulation {
    /// Returns the raw FIPS 203 ciphertext.
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }

    /// Transfers the shared secret out of the result once.
    #[wasm_bindgen(js_name = takeSharedSecret)]
    pub fn take_shared_secret(&mut self) -> Result<SharedSecret, JsError> {
        self.secret
            .take()
            .ok_or_else(|| JsError::new("shared secret already transferred"))
    }
}

/// A RustCrypto ML-DSA-65 key pair backed by WASM memory.
#[wasm_bindgen]
pub struct MlDsa65(ml_dsa::SigningKey<ml_dsa::MlDsa65>);

#[wasm_bindgen]
impl MlDsa65 {
    /// Generates a fresh signing key pair with the host CSPRNG.
    #[wasm_bindgen(js_name = generateKeypair)]
    pub fn generate_keypair() -> Result<MlDsa65, JsError> {
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| entropy())?;
        Ok(Self(ml_dsa::SigningKey::from_seed(&seed)))
    }

    /// Returns the raw FIPS 204 public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        use ml_dsa::Keypair as _;
        self.0.verifying_key().encode().to_vec()
    }

    /// Signs with randomized pure ML-DSA and an empty context, up to 64 MiB.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        if message.len() > MAX_SIGN_INPUT {
            return Err(invalid());
        }
        let signature = self
            .0
            .expanded_key()
            .sign_randomized(message, &[], &mut SysRng)
            .map_err(|_| JsError::new("signing failed"))?;
        Ok(signature.encode().to_vec())
    }

    /// Verifies a raw FIPS 204 signature with an empty context.
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), JsError> {
        if message.len() > MAX_SIGN_INPUT {
            return Err(invalid());
        }
        let public = public_key.try_into().map_err(|_| invalid())?;
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(public);
        let sig = ml_dsa::Signature::try_from(signature).map_err(|_| invalid())?;
        if key.verify_with_context(message, &[], &sig) {
            Ok(())
        } else {
            Err(JsError::new("authentication failed"))
        }
    }
}

/// Streaming BLAKE3 hasher. Free it after its final use.
#[wasm_bindgen]
pub struct Blake3(hash::Hasher);

#[wasm_bindgen]
impl Blake3 {
    /// Starts a new stream.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(hash::Hasher::new(hash::Algorithm::Blake3))
    }

    /// Feeds the next byte slice.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Returns the final digest and releases the hasher.
    pub fn finish(self) -> Vec<u8> {
        self.0.finish()
    }
}

impl Default for Blake3 {
    fn default() -> Self {
        Self::new()
    }
}
