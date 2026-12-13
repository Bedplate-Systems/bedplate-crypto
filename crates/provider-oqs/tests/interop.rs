#![cfg(feature = "experimental-oqs")]
use bedplate_crypto::{Error as CoreError, kem};
use bedplate_crypto_provider_oqs::{Error, Kem, capabilities};

#[test]
fn standard_parameter_sets_and_aws_lc_interoperability() {
    assert_eq!(
        capabilities(),
        [Kem::MlKem512, Kem::MlKem768, Kem::MlKem1024]
    );

    macro_rules! roundtrip {
        ($oqs:expr, $aws:ty) => {{
            let key = $oqs.generate().unwrap();
            let public = kem::PublicKey::from_bytes(key.public_key()).unwrap();
            let (ciphertext, expected) = <$aws>::encapsulate(&public).unwrap();
            let received = key.decapsulate(ciphertext.as_bytes()).unwrap();
            assert_eq!(&*received, expected.expose_secret());

            let key = <$aws>::generate_keypair().unwrap();
            let bytes = key.public_key().to_bytes().unwrap();
            let (ciphertext, expected) = $oqs.encapsulate(&bytes).unwrap();
            let received = <$aws>::decapsulate(
                key.secret_key(),
                &kem::Ciphertext::from_bytes(&ciphertext).unwrap(),
            )
            .unwrap();
            assert_eq!(&*expected, received.expose_secret());
        }};
    }
    roundtrip!(Kem::MlKem512, kem::MlKem512);
    roundtrip!(Kem::MlKem768, kem::MlKem768);
    roundtrip!(Kem::MlKem1024, kem::MlKem1024);
    assert!(matches!(
        Kem::MlKem768.encapsulate(&[0xff; 1184]),
        Err(Error::InvalidKey)
    ));
    assert!(matches!(
        kem::PublicKey::<kem::MlKem768>::from_bytes(&[0xff; 1184]),
        Err(CoreError::InvalidKey)
    ));
}

#[test]
fn malformed_ciphertext_and_implicit_rejection() {
    let profile = Kem::MlKem768;
    let key = profile.generate().unwrap();
    let (mut ciphertext, original) = profile.encapsulate(key.public_key()).unwrap();
    assert!(matches!(
        key.decapsulate(&ciphertext[..ciphertext.len() - 1]),
        Err(Error::InvalidLength)
    ));
    ciphertext[0] ^= 1;
    let rejected = key.decapsulate(&ciphertext).unwrap();
    assert_ne!(&rejected[..], &original[..]);
    assert_eq!(&rejected[..], &key.decapsulate(&ciphertext).unwrap()[..]);
}
