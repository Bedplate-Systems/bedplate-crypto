# Bedplate Crypto for Zig

Use Zig 0.15.2 and a matching installed [C SDK](../../docs/native-sdk.md). The package exports the `bedplate_crypto` module. Configure it with the native header directory and the actual import or shared library.

```sh
zig build test -Dnative-include=/path/to/install/include \
  -Dnative-library=/path/to/install/lib/libbedplate_crypto_ffi.so
```

On Windows use `bedplate_crypto_ffi.dll.lib` and add the installed DLL directory to `PATH`. Set `BPCRYPTO_BIN` to an absolute path for the Rust CLI interoperability test.

```zig
const bp = @import("bedplate_crypto");

var key = try bp.KemKeyPair.generate();
defer key.deinit();
const public = try key.publicKey();
var secret: bp.SharedSecret = .{};
defer secret.deinit();
const ciphertext = try bp.encapsulate(&public, &secret);
```

Keep one owning value for each key handle and secret. References may borrow that owner. Do not copy owning structs or call operations concurrently with `deinit`. The crypto error set exposes invalid argument and key errors, authentication failure, platform failure and ABI mismatch. The API uses the raw FIPS 203 and FIPS 204 encodings. Apply protocol-level confirmation to ML-KEM outputs.
