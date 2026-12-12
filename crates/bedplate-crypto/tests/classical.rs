#![cfg(feature = "aws-lc")]

use bedplate_crypto::{Error, agreement, sign::classical};

#[test]
fn pbkdf2_sha256_compatibility() {
    use bedplate_crypto::kdf::{Sha2, pbkdf2};
    use std::num::NonZeroU32;
    let derived = pbkdf2(Sha2::Sha256, NonZeroU32::MIN, b"salt", b"password", 32).unwrap();
    assert_eq!(
        hex::encode(derived.expose_secret()),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
}

#[cfg(feature = "xchacha20")]
#[test]
fn xchacha_has_distinct_nonces_and_checks_aad_and_tag() {
    use bedplate_crypto::aead::XChaCha20Poly1305;
    let mut sealer = XChaCha20Poly1305::generate().unwrap();
    let key = sealer.export_opening_key();
    let opener = XChaCha20Poly1305::opener(key.expose_secret()).unwrap();
    let mut first = sealer.seal(b"plaintext", b"context").unwrap();
    let second = sealer.seal(b"plaintext", b"context").unwrap();
    assert_ne!(&first[..24], &second[..24]);
    assert_eq!(
        opener.open(&first, b"context").unwrap().expose_secret(),
        b"plaintext"
    );
    assert!(matches!(
        opener.open(&first, b"wrong"),
        Err(Error::Authentication)
    ));
    *first.last_mut().unwrap() ^= 1;
    assert!(matches!(
        opener.open(&first, b"context"),
        Err(Error::Authentication)
    ));
}

#[test]
fn agreement_uses_typed_single_use_keys() {
    fn check<P: agreement::Parameters>() {
        let (a_public, a) = agreement::EphemeralKey::<P>::generate().unwrap();
        let (b_public, b) = agreement::EphemeralKey::<P>::generate().unwrap();
        let recovered = a.agree(&b_public).unwrap();
        let expected = b.agree(&a_public).unwrap();
        assert_eq!(expected.expose_secret(), recovered.expose_secret());
    }
    check::<agreement::X25519>();
    check::<agreement::EcdhP256>();
    check::<agreement::EcdhP384>();
    let peer = agreement::PublicKey::from_bytes(&[0; 32]).unwrap();
    let (_, private) = agreement::X25519::generate().unwrap();
    assert!(matches!(private.agree(&peer), Err(Error::InvalidKey)));
}

#[test]
fn classical_signatures_roundtrip_after_pkcs8_export() {
    macro_rules! check {
        ($algorithm:path) => {{
            let key = <$algorithm>::generate_keypair().unwrap();
            let encoded = key.secret_key().export_pkcs8().unwrap();
            let secret =
                classical::SecretKey::<$algorithm>::from_pkcs8(encoded.expose_secret()).unwrap();
            let sig = <$algorithm>::sign(&secret, b"message").unwrap();
            key.public_key().verify(b"message", &sig).unwrap();
            assert_eq!(
                key.public_key().verify(b"other", &sig),
                Err(Error::Authentication)
            );
        }};
    }
    check!(classical::Ed25519);
    check!(classical::EcdsaP256);
    check!(classical::EcdsaP384);
}
