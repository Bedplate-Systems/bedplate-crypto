# Android key storage

Build the AAR in this directory with JDK 17, Gradle 8.11.1 and Android SDK 35. The minimum runtime is API 23.

```sh
gradle assembleRelease
gradle connectedDebugAndroidTest
```

Add the AAR under the app's `libs` directory and reference it with `implementation(files("libs/bedplate-crypto-android-release.aar"))`. Call the synchronous API on a worker thread.

```java
try (AndroidKeyStore store = new AndroidKeyStore(context, "com.example.editor")) {
    store.insert("signing-v1", serializedKey, 0);
    byte[] recovered = store.load("signing-v1");
    try {
        importSigningKey(recovered);
    } finally {
        java.util.Arrays.fill(recovered, (byte) 0);
    }
}
```

The store creates one AES-256-GCM key per namespace in Android Keystore. SQLite stores versioned ciphertexts under the app's no-backup directory. The provider creates each IV. Authentication binds the version, namespace, ID and expiration. Hardware backing depends on the device. Protect the app process, clock and database against compromise and rollback. Key loss or app removal can make records unrecoverable. Managed runtimes can retain additional copies of secrets.

Use a new ID for rotation. Missing IDs raise `NoSuchElementException`, duplicates raise `SQLiteConstraintException`, and failed authentication or expired records raise `GeneralSecurityException`. Database and Keystore access can fail at open or during operations. The two services have separate transactions. An interrupted initial creation can leave an unused Keystore alias. Removal deletes the encrypted record. The namespace key persists for other records. [Android Keystore](https://developer.android.com/privacy-and-security/keystore)
