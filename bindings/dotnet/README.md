# Bedplate Crypto for .NET

Build the [matching C SDK](../../docs/native-sdk.md), then run `dotnet pack Bedplate.Crypto -c Release` from this directory. Install the package from the local NuGet directory and install the matching native library beside the application or in its loader search path. The managed package targets .NET 8+. The integration harness targets .NET 10.

```csharp
using Bedplate.Crypto;

using var receiver = MlKem768.GenerateKeyPair();
var (ciphertext, secret) = MlKem768.Encapsulate(receiver.ExportPublicKey());
using var original = secret;
using var recovered = receiver.Decapsulate(ciphertext);
```

Dispose keys and shared secrets as soon as possible. Wipe managed copies from `SharedSecret.Export()` after use. `SafeHandle` keeps private keys live while native calls are active. Keep input spans unchanged during calls. Authenticate the peer and confirm the shared secret in the enclosing protocol.

`MlDsa65.Verify` returns false for a signature that fails authentication. Invalid lengths and provider errors raise `BedplateCryptoException` with the native status. An incompatible ABI raises `NotSupportedException`. Run `dotnet run --project tests` with the native library on the loader path and `BPCRYPTO_BIN` set to the absolute Rust CLI path for interoperability.
