#![cfg(feature = "aws-lc")]

use bedplate_crypto::{Error, kem, sign};
use serde_json::Value;

fn fixtures(data: &str) -> Vec<Value> {
    serde_json::from_str(data).expect("checked-in ACVP fixture array")
}

fn bytes(case: &Value, key: &str) -> Vec<u8> {
    hex::decode(case[key].as_str().expect("hex field")).expect("valid hex fixture")
}

#[test]
fn acvp_ml_kem_decapsulation_and_key_checks() {
    macro_rules! run {
        ($algorithm:ty, $case:expr) => {{
            let case = $case;
            let accepted = case["accepted"].as_bool().unwrap();
            let id = &case["tc_id"];
            match case["operation"].as_str().unwrap() {
                "decapsulation" => {
                    let key = kem::SecretKey::<$algorithm>::from_bytes(&bytes(case, "dk")).unwrap();
                    let ciphertext = kem::Ciphertext::from_bytes(&bytes(case, "c")).unwrap();
                    let actual = <$algorithm>::decapsulate(&key, &ciphertext).unwrap();
                    assert_eq!(actual.expose_secret(), bytes(case, "k"), "ACVP case {id}");
                }
                "decapsulationKeyCheck" => {
                    let key = kem::SecretKey::<$algorithm>::from_bytes(&bytes(case, "dk"));
                    assert_eq!(key.is_ok(), accepted, "ACVP case {id}");
                    if !accepted {
                        assert!(matches!(key, Err(Error::InvalidKey)));
                    }
                }
                "encapsulationKeyCheck" => {
                    let key = kem::PublicKey::<$algorithm>::from_bytes(&bytes(case, "ek"));
                    assert_eq!(key.is_ok(), accepted, "ACVP case {id}");
                    if !accepted {
                        assert!(matches!(key, Err(Error::InvalidKey)));
                    }
                }
                op => panic!("unexpected ACVP operation {op}"),
            }
        }};
    }
    let cases = fixtures(include_str!("vectors/acvp-mlkem.json"));
    assert_eq!(cases.len(), 18);
    for case in &cases {
        match case["parameter_set"].as_str().unwrap() {
            "ML-KEM-512" => run!(kem::MlKem512, case),
            "ML-KEM-768" => run!(kem::MlKem768, case),
            "ML-KEM-1024" => run!(kem::MlKem1024, case),
            scheme => panic!("unexpected ACVP parameter set {scheme}"),
        }
    }
}

#[test]
fn acvp_ml_dsa_pure_verification() {
    macro_rules! run {
        ($algorithm:ty, $case:expr) => {{
            let case = $case;
            let accepted = case["accepted"].as_bool().unwrap();
            let public = sign::PublicKey::<$algorithm>::from_bytes(&bytes(case, "pk")).unwrap();
            let signature = sign::Signature::from_bytes(&bytes(case, "signature")).unwrap();
            let actual = <$algorithm>::verify(&public, &bytes(case, "message"), &signature);
            assert_eq!(
                actual,
                if accepted {
                    Ok(())
                } else {
                    Err(Error::Authentication)
                },
                "ACVP case {}",
                case["tc_id"]
            );
        }};
    }
    let cases = fixtures(include_str!("vectors/acvp-mldsa.json"));
    assert_eq!(cases.len(), 6);
    for case in &cases {
        match case["parameter_set"].as_str().unwrap() {
            "ML-DSA-44" => run!(sign::MlDsa44, case),
            "ML-DSA-65" => run!(sign::MlDsa65, case),
            "ML-DSA-87" => run!(sign::MlDsa87, case),
            scheme => panic!("unexpected ACVP parameter set {scheme}"),
        }
    }
}
