#![forbid(unsafe_code)]
use bedplate_crypto_provider_rustcrypto::{self as portable, hash};
use wasm_bindgen::prelude::*;

fn js_error(error: portable::Error) -> JsError {
    JsError::new(&error.to_string())
}

/// Opaque native shared secret. Free it when its final use ends.
#[wasm_bindgen]
pub struct SharedSecret(portable::SharedSecret);

#[wasm_bindgen]
impl SharedSecret {
    /// Copies bytes into JavaScript-managed storage.
    pub fn export(&self) -> Vec<u8> {
        self.0.expose_secret().to_vec()
    }
}

/// A RustCrypto ML-KEM-768 key pair backed by WASM memory.
#[wasm_bindgen]
pub struct MlKem768(portable::MlKem768);

#[wasm_bindgen]
impl MlKem768 {
    /// Generates a fresh key pair with the host's secure RNG.
    #[wasm_bindgen(js_name = generateKeypair)]
    pub fn generate_keypair() -> Result<MlKem768, JsError> {
        portable::MlKem768::generate_keypair()
            .map(Self)
            .map_err(js_error)
    }

    /// Returns the raw FIPS 203 public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }

    /// Encapsulates a fresh secret for a raw FIPS 203 public key.
    pub fn encapsulate(public_key: &[u8]) -> Result<Encapsulation, JsError> {
        let (ciphertext, secret) = portable::MlKem768::encapsulate(public_key).map_err(js_error)?;
        Ok(Encapsulation {
            ciphertext,
            secret: Some(SharedSecret(secret)),
        })
    }

    /// Recovers a shared secret with FIPS 203 implicit rejection.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, JsError> {
        self.0
            .decapsulate(ciphertext)
            .map(SharedSecret)
            .map_err(js_error)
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
pub struct MlDsa65(portable::MlDsa65);

#[wasm_bindgen]
impl MlDsa65 {
    /// Generates a fresh signing key pair with the host CSPRNG.
    #[wasm_bindgen(js_name = generateKeypair)]
    pub fn generate_keypair() -> Result<MlDsa65, JsError> {
        portable::MlDsa65::generate_keypair()
            .map(Self)
            .map_err(js_error)
    }

    /// Returns the raw FIPS 204 public key.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }

    /// Signs with randomized pure ML-DSA and an empty context, up to 64 MiB.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.sign(message).map_err(js_error)
    }

    /// Verifies a raw FIPS 204 signature with an empty context.
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), JsError> {
        portable::MlDsa65::verify(public_key, message, signature).map_err(js_error)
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
