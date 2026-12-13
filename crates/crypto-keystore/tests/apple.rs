#![cfg(any(target_os = "macos", target_os = "ios"))]

use bedplate_crypto_keystore::apple::{KeyId, KeychainStore};
use std::io::ErrorKind;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn create_reopen_isolate_expire_and_remove() {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let namespace = format!("test-{}-{}", std::process::id(), stamp.as_nanos());
    let store = KeychainStore::new(&namespace).unwrap();
    let other = KeychainStore::new(&format!("{namespace}.other")).unwrap();
    let id: KeyId = "signing-key".parse().unwrap();
    let expired: KeyId = "previous-key".parse().unwrap();
    let content = b"\0private key fixture\xff";

    assert!(matches!(store.load(&id), Err(error) if error.kind() == ErrorKind::NotFound));
    assert_eq!(
        store.insert(&id, &[], None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    store.insert(&id, content, None).unwrap();
    assert_eq!(
        store.insert(&id, b"second", None).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    let reopened = KeychainStore::new(&namespace).unwrap();
    assert_eq!(reopened.load(&id).unwrap().expose_secret(), content);
    assert!(matches!(other.load(&id), Err(error) if error.kind() == ErrorKind::NotFound));

    store.insert(&expired, content, Some(1)).unwrap();
    assert!(
        matches!(store.load(&expired), Err(error) if error.kind() == ErrorKind::PermissionDenied)
    );
    store.remove(&expired).unwrap();
    store.remove(&id).unwrap();
    assert_eq!(store.remove(&id).unwrap_err().kind(), ErrorKind::NotFound);
    assert!(matches!(store.load(&id), Err(error) if error.kind() == ErrorKind::NotFound));
}
