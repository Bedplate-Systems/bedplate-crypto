use bedplate_crypto_provider_rustcrypto::{Error, MlDsa65, MlKem768, hash};

#[test]
fn ml_kem_roundtrip_and_implicit_rejection() {
    let receiver = MlKem768::generate_keypair().unwrap();
    let (mut ciphertext, expected) = MlKem768::encapsulate(&receiver.public_key()).unwrap();
    let received = receiver.decapsulate(&ciphertext).unwrap();
    assert_eq!(expected.expose_secret(), received.expose_secret());
    assert!(matches!(
        receiver.decapsulate(&ciphertext[1..]),
        Err(Error::InvalidLength)
    ));
    ciphertext[0] ^= 1;
    let rejected = receiver.decapsulate(&ciphertext).unwrap();
    assert_ne!(expected.expose_secret(), rejected.expose_secret());
    assert!(matches!(
        MlKem768::encapsulate(&[0xff; 1184]),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn ml_dsa_signs_and_rejects_modified_messages() {
    let key = MlDsa65::generate_keypair().unwrap();
    let public = key.public_key();
    let signature = key.sign(b"Bedplate Crypto").unwrap();
    MlDsa65::verify(&public, b"Bedplate Crypto", &signature).unwrap();
    assert_eq!(
        MlDsa65::verify(&public, b"Bedplate", &signature),
        Err(Error::Authentication)
    );
    assert_eq!(
        MlDsa65::verify(&public, b"Bedplate Crypto", &signature[1..]),
        Err(Error::Authentication)
    );
}

#[test]
fn blake3_stream_matches_known_digest() {
    let data = b"abc";
    let mut hasher = hash::Hasher::new(hash::Algorithm::Blake3);
    hasher.update(&data[..1]);
    hasher.update(&data[1..]);
    assert_eq!(
        hasher.finish(),
        [
            0x64, 0x37, 0xb3, 0xac, 0x38, 0x46, 0x51, 0x33, 0xff, 0xb6, 0x3b, 0x75, 0x27, 0x3a,
            0x8d, 0xb5, 0x48, 0xc5, 0x58, 0x46, 0x5d, 0x79, 0xdb, 0x03, 0xfd, 0x35, 0x9c, 0x6c,
            0xd5, 0xbd, 0x9d, 0x85,
        ]
    );
}
