use bedplate_crypto_tls::{Profile, client, negotiated};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, RootCertStore};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [address, server_name, ca_path, group] = args.as_slice() else {
        return Err("usage: connect ADDRESS SERVER_NAME CA.der x25519|p256".into());
    };

    let group = match group.as_str() {
        "x25519" => Profile::X25519MlKem768,
        "p256" => Profile::P256MlKem768,
        _ => return Err("unknown hybrid key exchange group".into()),
    };

    let mut trusted_roots = RootCertStore::empty();
    trusted_roots.add(CertificateDer::from(std::fs::read(ca_path)?))?;
    let config = client(group, trusted_roots, None)?;
    let server = ServerName::try_from(server_name.clone())?;
    let mut connection = ClientConnection::new(Arc::new(config), server)?;
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    while connection.is_handshaking() {
        connection.complete_io(&mut stream)?;
    }
    let algorithms = negotiated(&connection).ok_or("TLS algorithms unavailable")?;
    println!(
        "{:?} {:?} {:?}",
        algorithms.version, algorithms.group, algorithms.cipher
    );
    Ok(())
}
