use bedplate_crypto_tls::{Identity, Profile, client, negotiated, server};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, ServerConnection};
use std::io::{Cursor, Read as _, Write as _};
use std::sync::Arc;

fn ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap()
}

fn leaf(
    issuer: &CertifiedIssuer<'_, KeyPair>,
    name: &str,
    usage: ExtendedKeyUsagePurpose,
) -> Identity {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    let cert = params.signed_by(&key, issuer).unwrap();
    Identity::from_der(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
}

fn roots(issuer: &CertifiedIssuer<'_, KeyPair>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    roots
}

fn pair(
    profile: Profile,
    peer: Profile,
    name: &'static str,
    supply_client_cert: bool,
) -> (ClientConnection, ServerConnection) {
    let server_ca = ca();
    let client_ca = ca();
    let client_identity = supply_client_cert.then(|| {
        leaf(
            &client_ca,
            "test-client.local",
            ExtendedKeyUsagePurpose::ClientAuth,
        )
    });
    let client = client(profile, roots(&server_ca), client_identity).unwrap();
    let server = server(
        peer,
        leaf(
            &server_ca,
            "bedplate.local",
            ExtendedKeyUsagePurpose::ServerAuth,
        ),
        Some(roots(&client_ca)),
    )
    .unwrap();
    (
        ClientConnection::new(Arc::new(client), ServerName::try_from(name).unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn transfer(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    if !wire.is_empty() {
        server.read_tls(&mut Cursor::new(&wire)).unwrap();
        server.process_new_packets()?;
    }
    wire.clear();
    server.write_tls(&mut wire).unwrap();
    if !wire.is_empty() {
        client.read_tls(&mut Cursor::new(&wire)).unwrap();
        client.process_new_packets()?;
    }
    Ok(())
}

#[test]
fn mutual_tls_negotiates_only_the_configured_hybrid_group() {
    for (profile, group) in [
        (Profile::X25519MlKem768, NamedGroup::X25519MLKEM768),
        (Profile::P256MlKem768, NamedGroup::secp256r1MLKEM768),
    ] {
        let (mut client, mut server) = pair(profile, profile, "bedplate.local", true);
        assert!(negotiated(&client).is_none());
        for _ in 0..5 {
            transfer(&mut client, &mut server).unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let client_algorithms = negotiated(&client).unwrap();
        let server_algorithms = negotiated(&server).unwrap();
        assert_eq!(client_algorithms.version, ProtocolVersion::TLSv1_3);
        assert_eq!(client_algorithms.group, group);
        assert_eq!(client_algorithms, server_algorithms);
        assert!(server.peer_certificates().is_some());
        client.writer().write_all(b"message").unwrap();
        transfer(&mut client, &mut server).unwrap();
        let mut packet = [0; 7];
        server.reader().read_exact(&mut packet).unwrap();
        assert_eq!(&packet, b"message");
    }
}

#[test]
fn checks_hostname_and_client_identity_and_refuses_group_fallback() {
    let default = Profile::default();
    for (client_profile, server_profile, host, client_cert) in [
        (default, default, "wrong.local", true),
        (default, default, "bedplate.local", false),
        (default, Profile::P256MlKem768, "bedplate.local", true),
    ] {
        let (mut client, mut server) = pair(client_profile, server_profile, host, client_cert);
        assert!((0..5).any(|_| transfer(&mut client, &mut server).is_err()));
    }
}
