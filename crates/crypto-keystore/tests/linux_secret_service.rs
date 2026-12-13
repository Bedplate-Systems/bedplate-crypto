#![cfg(all(target_os = "linux", feature = "secret-service"))]

use bedplate_crypto_keystore::linux::{KeyId, SecretServiceKeyStore};
use secret_service::EncryptionType;
use secret_service::blocking::SecretService;
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Barrier;

#[test]
#[ignore = "requires an isolated, unlocked real Secret Service collection"]
fn gnome_keyring_lifecycle() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        SecretServiceKeyStore::open("com.example.test", directory.path()),
        Err(error) if error.kind() == ErrorKind::PermissionDenied
    ));
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = SecretServiceKeyStore::open("com.example.test", directory.path()).unwrap();
    let other = SecretServiceKeyStore::open("com.example.other", directory.path()).unwrap();
    let id: KeyId = "signing-key".parse().unwrap();
    let expired: KeyId = "previous-key".parse().unwrap();
    let content = b"\0private key fixture\xff";

    assert!(matches!(store.load(&id), Err(error) if error.kind() == ErrorKind::NotFound));
    assert_eq!(
        store.insert(&id, &[], None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            barrier.wait();
            store.insert(&id, content, None)
        });
        barrier.wait();
        let second = store.insert(&id, content, None);
        match (first.join().unwrap(), second) {
            (Ok(()), Err(error)) | (Err(error), Ok(())) => {
                assert_eq!(error.kind(), ErrorKind::AlreadyExists);
            }
            _ => panic!("a single concurrent insert must succeed"),
        }
    });

    let reopened = SecretServiceKeyStore::open("com.example.test", directory.path()).unwrap();
    assert_eq!(reopened.load(&id).unwrap().expose_secret(), content);
    assert!(matches!(other.load(&id), Err(error) if error.kind() == ErrorKind::NotFound));
    store.insert(&expired, content, Some(1)).unwrap();
    assert!(
        matches!(store.load(&expired), Err(error) if error.kind() == ErrorKind::PermissionDenied)
    );
    store.remove(&expired).unwrap();

    // Introduce a conflicting item via the service, bypassing Bedplate's coordination.
    let service = SecretService::connect(EncryptionType::Dh).unwrap();
    let collection = service.get_default_collection().unwrap();
    let attributes = HashMap::from([
        ("schema", "org.bedplate.crypto.keystore"),
        ("application", "com.example.test"),
        ("key-id", "signing-key"),
    ]);
    let duplicate = collection
        .create_item(
            "Conflicting fixture",
            attributes,
            b"wrong record",
            false,
            "application/octet-stream",
        )
        .unwrap();
    assert!(matches!(store.load(&id), Err(error) if error.kind() == ErrorKind::InvalidData));
    assert_eq!(
        store.remove(&id).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    duplicate.delete().unwrap();
    assert_eq!(store.load(&id).unwrap().expose_secret(), content);
    store.remove(&id).unwrap();
    assert_eq!(store.remove(&id).unwrap_err().kind(), ErrorKind::NotFound);
    assert!(matches!(store.load(&id), Err(error) if error.kind() == ErrorKind::NotFound));
}

const RESTART_FIXTURE: &[u8] = b"\0private key across GNOME Keyring restart\xff";

fn restart_store() -> (SecretServiceKeyStore, KeyId) {
    let path = PathBuf::from(std::env::var_os("BP_KEYSTORE_TEST_LOCK").unwrap());
    let store = SecretServiceKeyStore::open("com.example.persistence", &path).unwrap();
    (store, "persistent-key".parse().unwrap())
}

#[test]
#[ignore = "first phase of the isolated GNOME Keyring restart test"]
fn gnome_keyring_write_before_restart() {
    let (store, id) = restart_store();
    store.insert(&id, RESTART_FIXTURE, None).unwrap();
}

#[test]
#[ignore = "second phase of the isolated GNOME Keyring restart test"]
fn gnome_keyring_reopen_after_restart_and_reject_locked_access() {
    let (store, id) = restart_store();
    assert_eq!(store.load(&id).unwrap().expose_secret(), RESTART_FIXTURE);

    let service = SecretService::connect(EncryptionType::Dh).unwrap();
    let collection = service.get_default_collection().unwrap();
    collection.lock().unwrap();
    assert!(matches!(store.load(&id), Err(error) if error.kind() == ErrorKind::PermissionDenied));
    assert_eq!(
        store.remove(&id).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}
