#![cfg(feature = "openssl")]

use bedplate_crypto::{kem, sign};
use bedplate_crypto_provider_openssl::{Error, Kem, SignatureAlgorithm, capabilities};

#[test]
fn mlkem768_interoperates_with_aws_lc() {
    let openssl = Kem::MlKem768.generate().unwrap();
    let public = openssl.public_key().unwrap();
    let aws_public = kem::PublicKey::from_bytes(&public).unwrap();
    let (ciphertext, expected) = kem::MlKem768::encapsulate(&aws_public).unwrap();
    let recovered = openssl.decapsulate(ciphertext.as_bytes()).unwrap();
    assert_eq!(&*recovered, expected.expose_secret());

    let key = openssl.export_expanded().unwrap();
    let aws_secret = kem::SecretKey::from_bytes(&key).unwrap();
    let (ct, expected) = Kem::MlKem768.encapsulate(&public).unwrap();
    let recovered =
        kem::MlKem768::decapsulate(&aws_secret, &kem::Ciphertext::from_bytes(&ct).unwrap())
            .unwrap();
    assert_eq!(recovered.expose_secret(), &*expected);
    assert!(matches!(
        Kem::MlKem768.encapsulate(&[0xff; 1184]),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn mldsa65_interoperates_with_aws_lc() {
    let message = b"Bedplate Crypto provider interoperability";
    let aws = sign::MlDsa65::generate_keypair().unwrap();
    let expected = sign::MlDsa65::sign(aws.secret_key(), message).unwrap();
    SignatureAlgorithm::MlDsa65
        .import_ml_dsa_raw(aws.public_key().as_bytes())
        .unwrap()
        .verify(message, expected.as_bytes())
        .unwrap();

    let openssl_key = SignatureAlgorithm::MlDsa65.generate().unwrap();
    let signature = openssl_key.sign(message).unwrap();
    let public = openssl_key.public_raw().unwrap();
    let public = sign::PublicKey::from_bytes(&public).unwrap();
    let signature = sign::Signature::from_bytes(&signature).unwrap();
    sign::MlDsa65::verify(&public, message, &signature).unwrap();
}

#[test]
fn slh_dsa_family_roundtrips_and_rejects_wrong_keys_and_messages() {
    let capabilities = capabilities();
    assert_eq!(capabilities.len(), 18);
    for algorithm in [
        SignatureAlgorithm::Sha2128s,
        SignatureAlgorithm::Sha2128f,
        SignatureAlgorithm::Sha2192s,
        SignatureAlgorithm::Sha2192f,
        SignatureAlgorithm::Sha2256s,
        SignatureAlgorithm::Sha2256f,
        SignatureAlgorithm::Shake128s,
        SignatureAlgorithm::Shake128f,
        SignatureAlgorithm::Shake192s,
        SignatureAlgorithm::Shake192f,
        SignatureAlgorithm::Shake256s,
        SignatureAlgorithm::Shake256f,
    ] {
        let generated = algorithm.generate().unwrap();
        let encoded = generated.export_pkcs8().unwrap();
        let private = algorithm.import_private(&encoded).unwrap();
        let mut trailing = zeroize::Zeroizing::new(Vec::with_capacity(encoded.len() + 1));
        trailing.extend_from_slice(&encoded);
        trailing.push(0);
        assert!(matches!(
            algorithm.import_private(&trailing),
            Err(Error::InvalidKey)
        ));
        let der = generated.public_der().unwrap();
        let public = algorithm.import_public(&der).unwrap();
        let signature = private.sign(b"Bedplate Crypto").unwrap();
        public.verify(b"Bedplate Crypto", &signature).unwrap();
        assert_eq!(
            public.verify(b"other", &signature),
            Err(Error::Authentication)
        );
        assert!(matches!(
            SignatureAlgorithm::MlDsa65.import_public(&der),
            Err(Error::InvalidKey)
        ));
    }
}
