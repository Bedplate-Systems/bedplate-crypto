# Platform key management

The [Android SDK](../bindings/android/README.md) provides app-private storage backed by Android Keystore.

## PKCS#11

Enable the `pkcs11` feature and use `cryptoki` 0.12.1. The application loads a trusted module, chooses the token by its identity and authenticates a dedicated read/write session. Keep the PIN out of command arguments and logs. See the [Cryptoki session API](https://docs.rs/cryptoki/0.12.1/cryptoki/session/struct.Session.html).

```rust
use bedplate_crypto_keystore::pkcs11::{provision, TokenStore};
use cryptoki::session::Session;
use std::path::Path;

fn initialize(session: &Session, directory: &Path, private: &[u8]) -> std::io::Result<[u8; 32]> {
    let key_id = provision(session)?;
    let store = TokenStore::open(session, directory, key_id)?;
    let id = "release-v1".parse()?;
    store.insert(&id, private, None)?;
    let record = store.load(&id)?;
    assert!(record.expose_secret() == private);
    Ok(key_id)
}
```

Provision once per private directory. Save the returned public token key ID in trusted configuration immediately after provisioning. Reopen with this ID after login. The token must implement AES key generation, secure random generation and AES-GCM with 96-bit IVs, AAD and 128-bit tags. The module encrypts the serialized software key and expiration together. The version, token key ID and record ID are authenticated. Protect the directory against rollback and unauthorized deletion. Restrict access to the module and token login because authorized clients can decrypt the records.

Existing records return `AlreadyExists` on insert. Missing records return `NotFound`, record validation failures return `InvalidData` and expired keys return `PermissionDenied`. Rotate before 2^32 encryption attempts under one token key across all writers, including failed writes. Provision a new key and directory, copy and verify each record, then switch configuration. The application manages token key backup and retirement. Removing a record deletes its encrypted file.

## Windows DPAPI

The `bedplate-crypto-keystore` crate provides `windows::DpapiKeyStore` on Windows. The caller creates an application-owned directory with a private ACL. DPAPI uses the current Windows user profile to protect a fresh AES-256-GCM key for each record. The record's version and ID are authenticated with the encrypted key material. The store rejects corrupted records, existing IDs and expired keys.

```rust
use bedplate_crypto::sign::MlDsa65;
use bedplate_crypto_keystore::windows::{DpapiKeyStore, KeyId};
use std::path::Path;

let store = DpapiKeyStore::open(Path::new("private-keys"))?;
let id: KeyId = "release-signing-2026".parse()?;
let keys = MlDsa65::generate_keypair()?;
let private = keys.secret_key().export_pkcs8()?;
store.insert(&id, private.expose_secret(), None)?;
let record = store.load(&id)?;
let signing_key = bedplate_crypto::sign::SecretKey::from_pkcs8(record.expose_secret())?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

For rotation, create a separate ID and update consumers after verifying that the new key works. Then remove the retired ID if appropriate. Stored IDs are public filenames. Expiration uses the host clock and cannot defend against clock rollback. Keep application-level metadata and the expected key algorithm in your application and parse retrieved key bytes using the matching SDK method. Removing a record does not erase backups or guarantee physical deletion.

The store encrypts private keys before writing them to disk. A process using the same logged-in Windows profile with access to the directory can request decryption. Retain the ACL, host and account protections required by your threat model. [Microsoft Data Protection API](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

## Apple Keychain

Use the `apple::KeychainStore` from Rust on Apple targets. Use your app's reverse-DNS bundle identifier as the namespace. The store uses the user's current default file-based Keychain on macOS and the application Keychain on iOS. The iOS policy uses non-synchronizable items that are accessible when the device is unlocked and stay on that device. The host app must provide any signing and entitlements its Keychain environment requires. [Apple Keychain implementations](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)

```rust
use bedplate_crypto::aead::Aes256Gcm;
use bedplate_crypto_keystore::apple::{KeyId, KeychainStore};

let store = KeychainStore::new("com.example.editor")?;
let id: KeyId = "document-key-v1".parse()?;
let encryption = Aes256Gcm::generate()?;
let key = encryption.export_opening_key();
store.insert(&id, key.expose_secret(), None)?;
let record = store.load(&id)?;
let opener = Aes256Gcm::opener(record.expose_secret())?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Inserting an existing ID returns `AlreadyExists`. Use a new ID to rotate a key. The Keychain protects the record containing the bytes and expiration. Returned bytes use a wiping Rust allocation. Additional copies may be held by system frameworks. The OS can prompt for access on macOS or reject access if the Keychain is locked. The device clock controls expiration.

## Linux Secret Service

Enable the `secret-service` feature of `bedplate-crypto-keystore`. The crate requires Rust 1.89 or newer. The process needs a user D-Bus session and a Secret Service provider with an unlocked default collection. Use the same application namespace and an existing owner-only directory across cooperating processes. The directory coordinates concurrent writes and contains no key bytes.

```rust
use bedplate_crypto::aead::Aes256Gcm;
use bedplate_crypto_keystore::linux::{KeyId, SecretServiceKeyStore};
use std::path::Path;

let store = SecretServiceKeyStore::open("com.example.editor", Path::new("private-state"))?;
let id: KeyId = "document-key-v1".parse()?;
let encryption = Aes256Gcm::generate()?;
let key = encryption.export_opening_key();
store.insert(&id, key.expose_secret(), None)?;
let record = store.load(&id)?;
let opener = Aes256Gcm::opener(record.expose_secret())?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The backend negotiates the Secret Service encrypted session and selects the default collection. Configure the provider's default collection to use persistent encrypted storage. The Secret Service provider controls access, locking and encryption at rest. The namespace and key ID are searchable metadata, so keep them public. The backend checks both identifiers inside the stored record and rejects ambiguous matches. Put the coordination directory on a local filesystem and keep it in place while callers use the store. Initialize an unlocked collection before use. Choose a new ID to rotate a key, then remove the retired entry. The API is blocking and should run on a worker thread in asynchronous applications. [Secret Service specification](https://specifications.freedesktop.org/secret-service/latest/)

The Linux CI job uses a real GNOME login keyring. It writes a key and reads it back after starting a new daemon in a separate D-Bus session. It also checks that a locked collection denies reads and deletion. [Integration test run](https://github.com/Bedplate-Systems/bedplate-crypto/actions/runs/49106291131/job/151055561002)
