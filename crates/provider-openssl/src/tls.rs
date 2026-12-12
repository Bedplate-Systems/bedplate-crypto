//! Certificate-verified OpenSSL TLS 1.3 with explicit hybrid groups.

use crate::{Error, Result};
use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    SslAcceptor, SslConnector, SslContextBuilder, SslMethod, SslRef, SslSessionCacheMode,
    SslVerifyMode, SslVersion,
};
use openssl::x509::{
    X509,
    store::{X509Store, X509StoreBuilder},
};
use std::ffi::CStr;

/// Exactly one OpenSSL hybrid key-exchange group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile {
    /// X25519 with ML-KEM-768.
    #[default]
    X25519MlKem768,
    /// NIST P-256 with ML-KEM-768.
    P256MlKem768,
}

impl Profile {
    fn group(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::P256MlKem768 => "SecP256r1MLKEM768",
        }
    }
}

/// A leaf certificate, its private key, and any intermediate certificates in chain order.
pub struct Identity {
    leaf: X509,
    intermediates: Vec<X509>,
    private_key: PKey<Private>,
}

impl Identity {
    /// Takes ownership of certificate and key objects. Configuration checks their correspondence.
    pub fn new(leaf: X509, intermediates: Vec<X509>, private_key: PKey<Private>) -> Self {
        Self {
            leaf,
            intermediates,
            private_key,
        }
    }

    fn install(self, builder: &mut SslContextBuilder) -> Result<()> {
        builder.set_certificate(&self.leaf).map_err(provider)?;
        builder
            .set_private_key(&self.private_key)
            .map_err(provider)?;
        builder.check_private_key().map_err(|_| Error::InvalidKey)?;
        for certificate in self.intermediates {
            builder
                .add_extra_chain_cert(certificate)
                .map_err(provider)?;
        }
        Ok(())
    }
}

fn provider(_: ErrorStack) -> Error {
    Error::Provider
}

fn configure(builder: &mut SslContextBuilder, profile: Profile) -> Result<()> {
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(provider)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(provider)?;
    builder
        .set_groups_list(profile.group())
        .map_err(|_| Error::Unsupported)?;
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.set_num_tickets(0).map_err(provider)?;
    Ok(())
}

fn trust(roots: Vec<X509>) -> Result<X509Store> {
    if roots.is_empty() {
        return Err(Error::InvalidKey);
    }
    let mut store = X509StoreBuilder::new().map_err(provider)?;
    for root in roots {
        store.add_cert(root).map_err(|_| Error::InvalidKey)?;
    }
    Ok(store.build())
}

/// Creates a TLS client that uses the supplied trust roots and verifies the peer hostname.
///
/// Call `SslConnector::connect` with the expected hostname. Supply an identity when
/// the server requires mutual TLS. Empty roots or an unusable identity fail configuration.
pub fn client(
    profile: Profile,
    roots: Vec<X509>,
    identity: Option<Identity>,
) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(provider)?;
    configure(&mut builder, profile)?;
    builder.set_cert_store(trust(roots)?);
    builder.set_verify(SslVerifyMode::PEER);
    if let Some(identity) = identity {
        identity.install(&mut builder)?;
    }
    Ok(builder.build())
}

/// Creates a TLS server. Providing client roots requires a valid client certificate.
///
/// Supply a valid server certificate and apply application authorization to authenticated peers.
pub fn server(
    profile: Profile,
    identity: Identity,
    client_roots: Option<Vec<X509>>,
) -> Result<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).map_err(provider)?;
    configure(&mut builder, profile)?;
    identity.install(&mut builder)?;
    if let Some(roots) = client_roots {
        for root in &roots {
            builder.add_client_ca(root).map_err(provider)?;
        }
        builder.set_cert_store(trust(roots)?);
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    }
    Ok(builder.build())
}

/// Algorithms reported after a completed OpenSSL handshake.
#[derive(Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// OpenSSL TLS version string.
    pub version: &'static str,
    /// Named key exchange group.
    pub group: String,
    /// Negotiated cipher suite.
    pub cipher: &'static str,
}

/// Returns provider-reported algorithms, or none before a completed handshake.
pub fn negotiated(connection: &SslRef) -> Option<Negotiated> {
    if !connection.is_init_finished() {
        return None;
    }
    // OpenSSL owns the NUL-terminated name and the SSL object is borrowed during the copy.
    let name = unsafe {
        let ptr = openssl_sys::SSL_get0_group_name(connection.as_ptr());
        if ptr.is_null() {
            return None;
        }
        CStr::from_ptr(ptr).to_str().ok()?.to_owned()
    };
    Some(Negotiated {
        version: connection.version_str(),
        group: name,
        cipher: connection.current_cipher()?.name(),
    })
}
