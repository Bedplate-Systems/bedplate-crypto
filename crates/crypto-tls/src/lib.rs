//! Certificate-verified TLS 1.3 configurations backed by rustls and AWS-LC.
#![forbid(unsafe_code)]

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CipherSuite, ClientConfig, CommonState, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig,
};
use std::sync::Arc;

/// One named TLS hybrid group. The resulting configuration offers this group alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile {
    /// X25519 + ML-KEM-768.
    #[default]
    X25519MlKem768,
    /// P-256 + ML-KEM-768.
    P256MlKem768,
}

impl Profile {
    fn provider(self) -> Arc<CryptoProvider> {
        let group = match self {
            Self::X25519MlKem768 => kx_group::X25519MLKEM768,
            Self::P256MlKem768 => kx_group::SECP256R1MLKEM768,
        };
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        Arc::new(provider)
    }
}

/// A DER-encoded certificate chain (leaf first) and its private key.
pub struct Identity {
    chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
}

impl Identity {
    /// Takes ownership of the DER material. Configuration validates supported key formats.
    pub fn from_der(
        chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Self {
        Self { chain, private_key }
    }
}

/// An error constructing a TLS configuration.
#[derive(Debug)]
pub enum ConfigError {
    /// A client or mutual TLS server needs a nonempty trust store.
    EmptyTrustStore,
    /// TLS configuration or key material was rejected by the provider.
    Tls(rustls::Error),
    /// The client certificate verifier could not be constructed.
    ClientVerifier(rustls::server::VerifierBuilderError),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyTrustStore => f.write_str("TLS trust store is empty"),
            Self::Tls(error) => write!(f, "TLS configuration failed: {error}"),
            Self::ClientVerifier(error) => write!(f, "TLS client verifier setup failed: {error}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Creates a TLS 1.3 client with normal chain, expiry and hostname verification.
///
/// Install only explicitly trusted roots. Pass an identity when the server
/// requires mutual TLS. The caller must pass the expected DNS name or IP address
/// when creating the connection. Forwards provider and configuration errors.
pub fn client(
    profile: Profile,
    roots: RootCertStore,
    identity: Option<Identity>,
) -> Result<ClientConfig, ConfigError> {
    if roots.is_empty() {
        return Err(ConfigError::EmptyTrustStore);
    }
    let builder = ClientConfig::builder_with_provider(profile.provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(ConfigError::Tls)?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some(id) => builder
            .with_client_auth_cert(id.chain, id.private_key)
            .map_err(ConfigError::Tls)?,
        None => builder.with_no_client_auth(),
    };
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// Creates a TLS 1.3 server. Providing client roots makes client certificates mandatory.
///
/// The certificate chain must start with the leaf certificate corresponding to the
/// supplied key. Run the application authorization policy after certificate verification.
pub fn server(
    profile: Profile,
    identity: Identity,
    client_roots: Option<RootCertStore>,
) -> Result<ServerConfig, ConfigError> {
    let provider = profile.provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(ConfigError::Tls)?;
    let builder = match client_roots {
        Some(roots) => {
            if roots.is_empty() {
                return Err(ConfigError::EmptyTrustStore);
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(ConfigError::ClientVerifier)?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(identity.chain, identity.private_key)
        .map_err(ConfigError::Tls)?;
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// Algorithms negotiated by a completed TLS handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// Negotiated TLS version.
    pub version: ProtocolVersion,
    /// Negotiated named key exchange group.
    pub group: NamedGroup,
    /// Negotiated record-protection cipher suite.
    pub cipher: CipherSuite,
}

/// Reads provider-reported algorithms after a successful handshake.
pub fn negotiated(state: &CommonState) -> Option<Negotiated> {
    if state.is_handshaking() {
        return None;
    }
    Some(Negotiated {
        version: state.protocol_version()?,
        group: state.negotiated_key_exchange_group()?.name(),
        cipher: state.negotiated_cipher_suite()?.suite(),
    })
}
