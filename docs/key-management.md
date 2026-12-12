# Windows key management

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
