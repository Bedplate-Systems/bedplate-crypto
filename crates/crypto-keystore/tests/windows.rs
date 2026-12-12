#![cfg(windows)]

use bedplate_crypto::sign::MlDsa65;
use bedplate_crypto_keystore::windows::{DpapiKeyStore, KeyId};
use std::io::ErrorKind;

#[test]
fn stores_and_reloads_an_mldsa_key_and_rejects_replacement() {
    let root = tempfile::tempdir().unwrap();
    let store = DpapiKeyStore::open(root.path()).unwrap();
    let id: KeyId = "release-signing".parse().unwrap();
    let key = MlDsa65::generate_keypair().unwrap();
    let private = key.secret_key().export_pkcs8().unwrap();
    store.insert(&id, private.expose_secret(), None).unwrap();
    assert_eq!(
        store
            .insert(&id, b"different key", None)
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );

    let reopened = DpapiKeyStore::open(root.path()).unwrap();
    let stored = reopened.load(&id).unwrap();
    let secret = bedplate_crypto::sign::SecretKey::from_pkcs8(stored.expose_secret()).unwrap();
    let signature = MlDsa65::sign(&secret, b"example").unwrap();
    MlDsa65::verify(key.public_key(), b"example", &signature).unwrap();

    reopened.remove(&id).unwrap();
    assert!(matches!(store.load(&id), Err(e) if e.kind() == ErrorKind::NotFound));
}

#[test]
fn rejects_expired_tampered_and_relabelled_records() {
    assert!("../escape".parse::<KeyId>().is_err());
    let root = tempfile::tempdir().unwrap();
    let store = DpapiKeyStore::open(root.path()).unwrap();
    let expired: KeyId = "expired".parse().unwrap();
    store.insert(&expired, b"test key", Some(1)).unwrap();
    assert!(matches!(store.load(&expired), Err(e) if e.kind() == ErrorKind::PermissionDenied));

    let a: KeyId = "a".parse().unwrap();
    let b: KeyId = "b".parse().unwrap();
    store.insert(&a, b"test key", None).unwrap();
    let a_path = root.path().join("bp-a.bpk");
    std::fs::copy(&a_path, root.path().join("bp-b.bpk")).unwrap();
    assert!(store.load(&b).is_err());
    let mut damaged = std::fs::read(&a_path).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&a_path, damaged).unwrap();
    assert!(matches!(store.load(&a), Err(e) if e.kind() == ErrorKind::InvalidData));
}
