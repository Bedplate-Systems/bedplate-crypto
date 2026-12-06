use bedplate_crypto::{Error, SecretBytes, kem, sign};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pyo3::create_exception!(bedplate_crypto, AuthenticationError, PyValueError);

fn error(value: Error) -> PyErr {
    match value {
        Error::Authentication => AuthenticationError::new_err(value.to_string()),
        Error::InvalidLength | Error::InvalidKey => PyValueError::new_err(value.to_string()),
        _ => PyRuntimeError::new_err(value.to_string()),
    }
}

#[pyclass(frozen, module = "bedplate_crypto")]
struct SharedSecret(SecretBytes);

#[pymethods]
impl SharedSecret {
    /// Explicitly copy the shared secret into Python-managed bytes.
    fn export<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.expose_secret())
    }
}

#[pyclass(frozen, module = "bedplate_crypto")]
struct KemSecretKey(kem::SecretKey<kem::MlKem768>);

#[pyclass(frozen, module = "bedplate_crypto")]
struct KemKeyPair {
    public: Vec<u8>,
    secret: Py<KemSecretKey>,
}

#[pymethods]
impl KemKeyPair {
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.public)
    }

    #[getter]
    fn secret_key(&self, py: Python<'_>) -> Py<KemSecretKey> {
        self.secret.clone_ref(py)
    }
}

#[pyclass(frozen, module = "bedplate_crypto")]
struct MlKem768;

#[pymethods]
impl MlKem768 {
    /// Generate a key pair using the native provider's RNG.
    #[staticmethod]
    fn generate_keypair(py: Python<'_>) -> PyResult<KemKeyPair> {
        let (public, secret) = py
            .detach(|| {
                let (public, secret) = kem::MlKem768::generate_keypair()?.into_parts();
                Ok((public.to_bytes()?, secret))
            })
            .map_err(error)?;
        Ok(KemKeyPair {
            public,
            secret: Py::new(py, KemSecretKey(secret))?,
        })
    }

    /// Encapsulate to a raw FIPS 203 public key.
    #[staticmethod]
    fn encapsulate<'py>(
        py: Python<'py>,
        public_key: &Bound<'_, PyBytes>,
    ) -> PyResult<(Bound<'py, PyBytes>, SharedSecret)> {
        let public_key = public_key.as_bytes();
        let (ct, ss) = py
            .detach(|| kem::MlKem768::encapsulate(&kem::PublicKey::from_bytes(public_key)?))
            .map_err(error)?;
        Ok((PyBytes::new(py, ct.as_bytes()), SharedSecret(ss)))
    }

    /// Recover a shared secret. FIPS 203 implicit rejection applies.
    #[staticmethod]
    fn decapsulate(
        py: Python<'_>,
        secret_key: &KemSecretKey,
        ciphertext: &Bound<'_, PyBytes>,
    ) -> PyResult<SharedSecret> {
        let ciphertext = ciphertext.as_bytes();
        py.detach(|| {
            kem::MlKem768::decapsulate(&secret_key.0, &kem::Ciphertext::from_bytes(ciphertext)?)
        })
        .map(SharedSecret)
        .map_err(error)
    }
}

#[pyclass(frozen, module = "bedplate_crypto")]
struct SigningSecretKey(sign::SecretKey<sign::MlDsa65>);

#[pymethods]
impl SigningSecretKey {
    /// Import an unencrypted ML-DSA-65 PKCS#8 private key.
    #[staticmethod]
    fn from_pkcs8(py: Python<'_>, encoded: &Bound<'_, PyBytes>) -> PyResult<Self> {
        let encoded = encoded.as_bytes();
        py.detach(|| sign::SecretKey::from_pkcs8(encoded))
            .map(Self)
            .map_err(error)
    }
}

#[pyclass(frozen, module = "bedplate_crypto")]
struct SigningKeyPair {
    public: Vec<u8>,
    secret: Py<SigningSecretKey>,
}

#[pymethods]
impl SigningKeyPair {
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.public)
    }

    #[getter]
    fn secret_key(&self, py: Python<'_>) -> Py<SigningSecretKey> {
        self.secret.clone_ref(py)
    }
}

#[pyclass(frozen, module = "bedplate_crypto")]
struct MlDsa65;

#[pymethods]
impl MlDsa65 {
    /// Generate a signing key pair using the native provider's RNG.
    #[staticmethod]
    fn generate_keypair(py: Python<'_>) -> PyResult<SigningKeyPair> {
        let (public, secret) = py
            .detach(sign::MlDsa65::generate_keypair)
            .map_err(error)?
            .into_parts();
        Ok(SigningKeyPair {
            public: public.as_bytes().to_vec(),
            secret: Py::new(py, SigningSecretKey(secret))?,
        })
    }

    /// Sign up to 64 MiB with pure ML-DSA-65 and empty context.
    #[staticmethod]
    fn sign<'py>(
        py: Python<'py>,
        secret_key: &SigningSecretKey,
        message: &Bound<'_, PyBytes>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let message = message.as_bytes();
        let sig = py
            .detach(|| sign::MlDsa65::sign(&secret_key.0, message))
            .map_err(error)?;
        Ok(PyBytes::new(py, sig.as_bytes()))
    }

    /// Verify a signature. Raise AuthenticationError for invalid signatures of the correct length.
    #[staticmethod]
    fn verify(
        py: Python<'_>,
        public_key: &Bound<'_, PyBytes>,
        message: &Bound<'_, PyBytes>,
        signature: &Bound<'_, PyBytes>,
    ) -> PyResult<()> {
        let (public_key, message, signature) = (
            public_key.as_bytes(),
            message.as_bytes(),
            signature.as_bytes(),
        );
        py.detach(|| {
            sign::MlDsa65::verify(
                &sign::PublicKey::from_bytes(public_key)?,
                message,
                &sign::Signature::from_bytes(signature)?,
            )
        })
        .map_err(error)
    }
}

#[pymodule(gil_used = true)]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<SharedSecret>()?;
    module.add_class::<KemSecretKey>()?;
    module.add_class::<KemKeyPair>()?;
    module.add_class::<MlKem768>()?;
    module.add_class::<SigningSecretKey>()?;
    module.add_class::<SigningKeyPair>()?;
    module.add_class::<MlDsa65>()?;
    module.add(
        "AuthenticationError",
        module.py().get_type::<AuthenticationError>(),
    )?;
    Ok(())
}
