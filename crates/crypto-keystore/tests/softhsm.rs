#![cfg(all(target_os = "linux", feature = "pkcs11"))]

use bedplate_crypto_keystore::pkcs11::{KeyId, TokenStore, provision};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, AttributeType};
use cryptoki::session::UserType;
use cryptoki::types::AuthPin;
use std::{fs, io::ErrorKind};

#[test]
#[ignore = "requires an isolated empty SoftHSM directory"]
fn token_lifecycle() {
    let config = fs::read_to_string(std::env::var("SOFTHSM2_CONF").unwrap()).unwrap();
    let tokens = config
        .trim()
        .strip_prefix("directories.tokendir = ")
        .unwrap();
    assert!(fs::read_dir(tokens).unwrap().next().is_none());
    let module = Pkcs11::new("/usr/lib/softhsm/libsofthsm2.so").unwrap();
    module
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    let slot = module.get_slots_with_token().unwrap()[0];
    assert!(!module.get_token_info(slot).unwrap().token_initialized());
    let admin = AuthPin::new("temporary-admin".into());
    let user = AuthPin::new("temporary-user".into());
    module.init_token(slot, &admin, "Bedplate test").unwrap();
    {
        let session = module.open_rw_session(slot).unwrap();
        session.login(UserType::So, Some(&admin)).unwrap();
        session.init_pin(&user).unwrap();
        session.logout().unwrap();
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let id: KeyId = "signing".parse().unwrap();
    let secret = b"\0private key material\xff";
    let key_id = {
        let session = module.open_rw_session(slot).unwrap();
        assert!(session.login(UserType::User, Some(&admin)).is_err());
        session.login(UserType::User, Some(&user)).unwrap();
        let key_id = provision(&session).unwrap();
        let handles = session
            .find_objects(&[Attribute::Id(key_id.to_vec())])
            .unwrap();
        assert_eq!(handles.len(), 1);
        let attributes = session
            .get_attributes(
                handles[0],
                &[AttributeType::Sensitive, AttributeType::Extractable],
            )
            .unwrap();
        assert!(attributes.contains(&Attribute::Sensitive(true)));
        assert!(attributes.contains(&Attribute::Extractable(false)));
        let store = TokenStore::open(&session, path, key_id).unwrap();
        store.insert(&id, secret, None).unwrap();
        assert_eq!(
            store.insert(&id, b"replacement", None).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        session.logout().unwrap();
        key_id
    };

    let session = module.open_rw_session(slot).unwrap();
    assert!(TokenStore::open(&session, path, key_id).is_err());
    session.login(UserType::User, Some(&user)).unwrap();
    let store = TokenStore::open(&session, path, key_id).unwrap();
    assert_eq!(store.load(&id).unwrap().expose_secret(), secret);
    let expired = "expired".parse().unwrap();
    store.insert(&expired, secret, Some(1)).unwrap();
    assert!(matches!(store.load(&expired), Err(e) if e.kind() == ErrorKind::PermissionDenied));
    let file = path.join("bp-signing.bph");
    let mut bytes = fs::read(&file).unwrap();
    assert!(!bytes.windows(secret.len()).any(|window| window == secret));
    fs::write(path.join("bp-expired.bph"), &bytes).unwrap();
    assert!(matches!(store.load(&expired), Err(e) if e.kind() == ErrorKind::InvalidData));
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(matches!(store.load(&id), Err(e) if e.kind() == ErrorKind::InvalidData));
    store.remove(&id).unwrap();
    assert!(matches!(store.load(&id), Err(e) if e.kind() == ErrorKind::NotFound));
}
