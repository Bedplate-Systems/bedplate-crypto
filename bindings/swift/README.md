# Bedplate Crypto for Swift

Build the matching [C SDK](../../docs/native-sdk.md), then add this package and its `BedplateCrypto` product to the application. Provide the installed header directory to Clang and the matching library to the linker.

```sh
swift test --package-path bindings/swift -Xcc -I"$PWD/install/include" \
  -Xlinker "-L$PWD/install/lib" -Xlinker -rpath -Xlinker "$PWD/install/lib"
```

For interoperability tests set `BPCRYPTO_BIN` to the absolute Rust CLI path. The package is designed for native Swift on Apple platforms. Check the [compatibility matrix](../../docs/compatibility.md) for verified devices and runners.

```swift
import BedplateCrypto

let key = try MlKem768.generateKeyPair()
defer { key.close() }
let (ciphertext, sent) = try MlKem768.encapsulate(publicKey: key.publicKey())
defer { sent.close() }
let received = try key.decapsulate(ciphertext: ciphertext)
defer { received.close() }
```

Native keys release at deinitialization or explicit close. Use `SharedSecret.close()` after the final use. The API wipes its own buffer. Swift-managed copies may survive. The caller authenticates peers and provides protocol-level confirmation for ML-KEM. Pure ML-DSA uses empty context and bounded inputs. Signature verification returns false for an authentication failure and throws `BedplateError` on invalid calls.
