use bedplate_crypto::{Error, hash, kdf, provider};

#[test]
fn streaming_digest_known_answers() -> bedplate_crypto::Result<()> {
    let digest = hash::reader(hash::Algorithm::Blake3, b"abc".as_slice())?;
    assert_eq!(
        hex::encode(digest),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
    let digest = hash::reader(hash::Algorithm::Sha3_256, b"abc".as_slice())?;
    assert_eq!(
        hex::encode(digest),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    let bytes = hash::shake(true, b"", 32)?;
    assert_eq!(
        hex::encode(bytes),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    );
    Ok(())
}

#[test]
fn provider_lookup_is_exact() {
    assert!(matches!(
        provider::select("unavailable"),
        Err(Error::Unsupported)
    ));
    assert!(
        provider::select("rustcrypto")
            .unwrap()
            .algorithms
            .contains(&"argon2id")
    );
}

#[test]
fn argon2id_v1_is_salted() -> bedplate_crypto::Result<()> {
    let salt = [1; 16];
    let a = kdf::argon2id_v1(b"password", &salt)?;
    let b = kdf::argon2id_v1(b"password", &[2; 16])?;
    assert_eq!(32, a.expose_secret().len());
    assert_ne!(a.expose_secret(), b.expose_secret());
    Ok(())
}

#[cfg(feature = "aws-lc")]
mod aws {
    use super::*;
    use bedplate_crypto::{aead, kem, sign};

    #[test]
    fn rfc5869_case_one() -> bedplate_crypto::Result<()> {
        let ikm = [0x0b; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let result = kdf::hkdf(kdf::Sha2::Sha256, &salt, &ikm, &info, 42)?;
        assert_eq!(
            hex::encode(result.expose_secret()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        let tag = kdf::hmac(kdf::Sha2::Sha256, &[0x0b; 20], b"Hi There");
        assert_eq!(
            hex::encode(&tag),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            kdf::verify_hmac(kdf::Sha2::Sha256, &[0x0b; 20], b"Hi there", &tag),
            Err(Error::Authentication)
        );
        Ok(())
    }

    #[test]
    fn fips203_roundtrip_and_implicit_rejection() -> bedplate_crypto::Result<()> {
        macro_rules! check {
            ($algorithm:ty) => {{
                let keys = <$algorithm>::generate_keypair()?;
                let public = kem::PublicKey::from_bytes(&keys.public_key().to_bytes()?)?;
                let exported = keys.secret_key().export()?;
                let private = kem::SecretKey::from_bytes(exported.expose_secret())?;
                let (ct, expected) = <$algorithm>::encapsulate(&public)?;
                let actual = <$algorithm>::decapsulate(&private, &ct)?;
                assert_eq!(expected.expose_secret(), actual.expose_secret());
                let mut changed = ct.as_bytes().to_vec();
                changed[0] ^= 1;
                let changed = kem::Ciphertext::from_bytes(&changed)?;
                let rejected = <$algorithm>::decapsulate(&private, &changed)?;
                assert_ne!(actual.expose_secret(), rejected.expose_secret());
                assert!(matches!(
                    kem::Ciphertext::<$algorithm>::from_bytes(&[]),
                    Err(Error::InvalidLength)
                ));
            }};
        }
        check!(kem::MlKem512);
        check!(kem::MlKem768);
        check!(kem::MlKem1024);
        assert!(matches!(
            kem::PublicKey::<kem::MlKem768>::from_bytes(&[255; 1184]),
            Err(Error::InvalidKey)
        ));
        Ok(())
    }

    #[test]
    fn fips204_roundtrip_and_rejection() -> bedplate_crypto::Result<()> {
        macro_rules! check {
            ($algorithm:ty) => {{
                let keys = <$algorithm>::generate_keypair()?;
                let exported = keys.secret_key().export_pkcs8()?;
                let private = sign::SecretKey::from_pkcs8(exported.expose_secret())?;
                let signature = <$algorithm>::sign(&private, b"message")?;
                <$algorithm>::verify(keys.public_key(), b"message", &signature)?;
                assert_eq!(
                    <$algorithm>::verify(keys.public_key(), b"changed", &signature),
                    Err(Error::Authentication)
                );
            }};
        }
        check!(sign::MlDsa44);
        check!(sign::MlDsa65);
        check!(sign::MlDsa87);
        Ok(())
    }

    #[test]
    fn authenticated_encryption_checks_aad_tag_and_nonce() -> bedplate_crypto::Result<()> {
        let mut key = aead::Aes256Gcm::generate()?;
        let exported = key.export_opening_key();
        let opener = aead::Aes256Gcm::opener(exported.expose_secret())?;
        let mut first = key.seal(b"data", b"metadata")?;
        let second = key.seal(b"data", b"metadata")?;
        assert_ne!(&first[..12], &second[..12]);
        assert_eq!(opener.open(&first, b"metadata")?.expose_secret(), b"data");
        assert!(matches!(
            opener.open(&first, b"other"),
            Err(Error::Authentication)
        ));
        first[14] ^= 1;
        assert!(matches!(
            opener.open(&first, b"metadata"),
            Err(Error::Authentication)
        ));
        Ok(())
    }

    #[test]
    fn immutable_keys_can_be_shared_across_threads() {
        let keys = sign::MlDsa65::generate_keypair().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let sig = sign::MlDsa65::sign(keys.secret_key(), b"test").unwrap();
                    sign::MlDsa65::verify(keys.public_key(), b"test", &sig).unwrap();
                });
            }
        });
    }
}
