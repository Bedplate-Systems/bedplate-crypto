#![cfg(feature = "openssl")]

use bedplate_crypto_provider_openssl::{Error, SignatureAlgorithm};
use std::io::{self, Read};

#[test]
fn acvp_hash_mldsa_sha512_known_answers() {
    // NIST ACVP Server commit c719d09ba78c58c8a2083f0967c23fafb2e088bc,
    // ML-DSA-sigGen-FIPS204, SHA2-512 cases 54 (empty ctx) and 240 (nonempty ctx).
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("vectors/acvp-hash-mldsa65.json")).unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let bytes = |name| hex::decode(case[name].as_str().unwrap()).unwrap();
        let key = SignatureAlgorithm::MlDsa65
            .import_ml_dsa_raw(&bytes("pk"))
            .unwrap();
        let message = bytes("message");
        let ctx = bytes("context");
        let signature = bytes("signature");
        key.verify_read_sha512(message.as_slice(), &ctx, &signature)
            .unwrap();
    }
}

#[test]
fn context_and_mode_are_separate_for_ml_dsa_and_slh_dsa() {
    for profile in [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::Shake128f] {
        let signing = profile.generate().unwrap();
        let public = profile
            .import_public(&signing.public_der().unwrap())
            .unwrap();
        let data = b"example document";
        let context = b"bedplate.test";
        let pure = signing.sign_with_context(data, context).unwrap();
        public.verify_with_context(data, context, &pure).unwrap();
        assert_eq!(public.verify(data, &pure), Err(Error::Authentication));

        let input = || io::repeat(b'x').take(150_000);
        let signature = signing.sign_read_sha512(input(), context).unwrap();
        public
            .verify_read_sha512(input(), context, &signature)
            .unwrap();
        assert_eq!(
            public.verify_read_sha512(input(), b"other", &signature),
            Err(Error::Authentication)
        );
        assert_eq!(
            public.verify_with_context(data, context, &signature),
            Err(Error::Authentication)
        );
        assert!(matches!(
            signing.sign_read_sha512(input(), &[0; 256]),
            Err(Error::InvalidLength)
        ));

        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("test failure"))
            }
        }
        assert!(matches!(
            signing.sign_read_sha512(FailingReader, context),
            Err(Error::Io)
        ));
    }
}
