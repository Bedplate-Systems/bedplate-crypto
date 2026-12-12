#![cfg(feature = "openssl")]

use bedplate_crypto_provider_openssl::tls::{self, Identity, Profile};
use openssl::{pkey::PKey, x509::X509};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn ca(name: &str) -> (CertifiedIssuer<'static, KeyPair>, X509) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let root = X509::from_der(issuer.der()).unwrap();
    (issuer, root)
}

fn identity(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> Identity {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    let certificate = params.signed_by(&key, issuer).unwrap();
    Identity::new(
        X509::from_der(certificate.der()).unwrap(),
        vec![],
        PKey::private_key_from_pkcs8(&key.serialize_der()).unwrap(),
    )
}

fn timeouts(stream: &TcpStream) {
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
}

fn handshake(
    client_group: Profile,
    server_group: Profile,
    hostname: &str,
    client_cert: bool,
) -> Result<tls::Negotiated, String> {
    let (server_ca, server_root) = ca("Bedplate TLS server CA");
    let (client_ca, client_root) = ca("Bedplate TLS client CA");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = tls::server(
        server_group,
        identity(
            &server_ca,
            "bedplate.local",
            ExtendedKeyUsagePurpose::ServerAuth,
        ),
        Some(vec![client_root]),
    )
    .unwrap();
    let client = tls::client(
        client_group,
        vec![server_root],
        client_cert.then(|| {
            identity(
                &client_ca,
                "peer.local",
                ExtendedKeyUsagePurpose::ClientAuth,
            )
        }),
    )
    .unwrap();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        timeouts(&stream);
        let mut stream = server.accept(stream).map_err(|error| error.to_string())?;
        assert!(stream.ssl().peer_certificate().is_some());
        stream.write_all(b"ok").map_err(|error| error.to_string())?;
        tls::negotiated(stream.ssl()).ok_or_else(|| "server group unavailable".to_owned())
    });
    let socket = TcpStream::connect(address).unwrap();
    timeouts(&socket);
    let local_state = client
        .connect(hostname, socket)
        .map_err(|error| error.to_string())
        .and_then(|mut stream| {
            let mut data = [0; 2];
            stream
                .read_exact(&mut data)
                .map_err(|error| error.to_string())?;
            assert_eq!(&data, b"ok");
            tls::negotiated(stream.ssl()).ok_or_else(|| "client group unavailable".to_owned())
        });
    let remote_state = server.join().unwrap();
    match (local_state, remote_state) {
        (Ok(local), Ok(remote)) => {
            assert_eq!(local, remote);
            Ok(local)
        }
        (local, remote) => Err(format!("client: {local:?}, server: {remote:?}")),
    }
}

#[test]
fn mutual_tls_and_hybrid_group_diagnostics() {
    for expected in [Profile::X25519MlKem768, Profile::P256MlKem768] {
        let state = handshake(expected, expected, "bedplate.local", true).unwrap();
        assert_eq!(state.version, "TLSv1.3");
        let name = match expected {
            Profile::X25519MlKem768 => "x25519mlkem768",
            Profile::P256MlKem768 => "secp256r1mlkem768",
        };
        assert_eq!(state.group.to_ascii_lowercase(), name);
    }
}

#[test]
fn rejects_missing_client_cert_wrong_hostname_and_group_mismatch() {
    let p = Profile::X25519MlKem768;
    assert!(handshake(p, p, "bedplate.local", false).is_err());
    assert!(handshake(p, p, "wrong.local", true).is_err());
    assert!(handshake(p, Profile::P256MlKem768, "bedplate.local", true).is_err());
}
