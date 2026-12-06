use bedplate_crypto::{Error, SecretBytes, kem, sign};
use napi::bindgen_prelude::{AsyncTask, TypeName, Uint8Array};
use napi::{Env, Result, Status, Task};
use napi_derive::napi;
use std::sync::Arc;
use zeroize::Zeroizing;

fn error(value: Error) -> napi::Error {
    let code = match value {
        Error::Authentication => "authentication failed",
        Error::InvalidKey => "invalid key encoding",
        Error::InvalidLength => "invalid input length",
        _ => "cryptographic provider failed",
    };
    let status = match value {
        Error::InvalidKey | Error::InvalidLength => Status::InvalidArg,
        _ => Status::GenericFailure,
    };
    napi::Error::new(status, code)
}

type Job<O> = Box<dyn FnOnce() -> bedplate_crypto::Result<O> + Send>;

pub struct Work<O>(Option<Job<O>>);

impl<O: Send + TypeName + napi::bindgen_prelude::ToNapiValue + 'static> Task for Work<O> {
    type Output = O;
    type JsValue = O;

    fn compute(&mut self) -> Result<O> {
        self.0.take().ok_or_else(|| error(Error::Provider))?().map_err(error)
    }

    fn resolve(&mut self, _: Env, output: O) -> Result<O> {
        Ok(output)
    }
}

fn task<O>(job: impl FnOnce() -> bedplate_crypto::Result<O> + Send + 'static) -> AsyncTask<Work<O>>
where
    O: Send + TypeName + napi::bindgen_prelude::ToNapiValue + 'static,
{
    AsyncTask::new(Work(Some(Box::new(job))))
}

fn copy_exact(bytes: &[u8], len: usize) -> Result<Vec<u8>> {
    if bytes.len() != len {
        return Err(error(Error::InvalidLength));
    }
    Ok(bytes.to_vec())
}

fn copy_message(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > sign::MAX_MESSAGE_LEN {
        return Err(error(Error::InvalidLength));
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

#[napi]
pub struct SharedSecret(SecretBytes);

#[napi]
impl SharedSecret {
    /// Explicitly copies the shared secret into JavaScript-managed storage.
    #[napi]
    pub fn export(&self) -> Uint8Array {
        self.0.expose_secret().to_vec().into()
    }
}

#[napi]
pub struct KemSecretKey(Arc<kem::SecretKey<kem::MlKem768>>);

#[napi(object, object_from_js = false)]
pub struct KemKeyPair {
    pub public_key: Uint8Array,
    pub secret_key: KemSecretKey,
}

#[napi(object, object_from_js = false)]
pub struct Encapsulation {
    pub ciphertext: Uint8Array,
    pub shared_secret: SharedSecret,
}

#[napi]
pub fn kem_generate() -> AsyncTask<Work<KemKeyPair>> {
    task(|| {
        let (public, secret) = kem::MlKem768::generate_keypair()?.into_parts();
        Ok(KemKeyPair {
            public_key: public.to_bytes()?.into(),
            secret_key: KemSecretKey(Arc::new(secret)),
        })
    })
}

#[napi]
pub fn kem_encapsulate(public_key: Uint8Array) -> Result<AsyncTask<Work<Encapsulation>>> {
    use kem::Parameters as _;
    let public = copy_exact(&public_key, kem::MlKem768::PUBLIC_LEN)?;
    Ok(task(move || {
        let (ct, ss) = kem::MlKem768::encapsulate(&kem::PublicKey::from_bytes(&public)?)?;
        Ok(Encapsulation {
            ciphertext: ct.as_bytes().to_vec().into(),
            shared_secret: SharedSecret(ss),
        })
    }))
}

#[napi]
pub fn kem_decapsulate(
    key: &KemSecretKey,
    ciphertext: Uint8Array,
) -> Result<AsyncTask<Work<SharedSecret>>> {
    use kem::Parameters as _;
    let ct = copy_exact(&ciphertext, kem::MlKem768::CIPHERTEXT_LEN)?;
    let private = Arc::clone(&key.0);
    Ok(task(move || {
        kem::MlKem768::decapsulate(&private, &kem::Ciphertext::from_bytes(&ct)?).map(SharedSecret)
    }))
}

#[napi]
pub struct SigningSecretKey(Arc<sign::SecretKey<sign::MlDsa65>>);

#[napi(object, object_from_js = false)]
pub struct SigningKeyPair {
    pub public_key: Uint8Array,
    pub secret_key: SigningSecretKey,
}

#[napi]
pub fn dsa_generate() -> AsyncTask<Work<SigningKeyPair>> {
    task(|| {
        let (public, secret) = sign::MlDsa65::generate_keypair()?.into_parts();
        Ok(SigningKeyPair {
            public_key: public.as_bytes().to_vec().into(),
            secret_key: SigningSecretKey(Arc::new(secret)),
        })
    })
}

#[napi]
pub fn dsa_import_pkcs8(encoded: Uint8Array) -> Result<AsyncTask<Work<SigningSecretKey>>> {
    if encoded.len() > 8192 {
        return Err(error(Error::InvalidLength));
    }
    let encoded = Zeroizing::new(encoded.to_vec());
    Ok(task(move || {
        sign::SecretKey::from_pkcs8(&encoded).map(|key| SigningSecretKey(Arc::new(key)))
    }))
}

#[napi]
pub fn dsa_sign(
    key: &SigningSecretKey,
    message: Uint8Array,
) -> Result<AsyncTask<Work<Uint8Array>>> {
    let message = copy_message(&message)?;
    let private = Arc::clone(&key.0);
    Ok(task(move || {
        let sig = sign::MlDsa65::sign(&private, &message)?;
        Ok(sig.as_bytes().to_vec().into())
    }))
}

#[napi]
pub fn dsa_verify(
    public_key: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
) -> Result<AsyncTask<Work<()>>> {
    use sign::Parameters as _;
    let public = copy_exact(&public_key, sign::MlDsa65::signing().public_key_len())?;
    let signature = copy_exact(&signature, sign::MlDsa65::signing().signature_len())?;
    let message = copy_message(&message)?;
    Ok(task(move || {
        sign::MlDsa65::verify(
            &sign::PublicKey::from_bytes(&public)?,
            &message,
            &sign::Signature::from_bytes(&signature)?,
        )
    }))
}
