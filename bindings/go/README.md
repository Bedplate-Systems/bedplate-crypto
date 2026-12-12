# Bedplate Crypto for Go

This Go SDK uses cgo and [C ABI v1](../../docs/native-sdk.md). Build and install the native SDK using matching target architecture and bitness. Point `CGO_CFLAGS` at its include directory and `CGO_LDFLAGS` at the native library directory. Use a GCC-compatible C compiler with cgo. On Windows link against the DLL in the installed `bin` directory and include that directory in `PATH`. On Linux and macOS configure the dynamic loader to find the native library.

```go
import "github.com/Bedplate-Systems/bedplate-crypto/bindings/go"

func signRelease(message []byte) (bedplatecrypto.SigningPublicKey, bedplatecrypto.Signature, error) {
    keys, err := bedplatecrypto.GenerateSigningKeyPair()
    if err != nil {
        return bedplatecrypto.SigningPublicKey{}, bedplatecrypto.Signature{}, err
    }
    defer keys.Close()
    public, err := keys.PublicKey()
    if err != nil {
        return public, bedplatecrypto.Signature{}, err
    }
    signature, err := keys.Sign(message)
    return public, signature, err
}
```

Generate a signing key through `GenerateSigningKeyPair`. `Sign` and `Verify` share the raw FIPS 204 signature format and use pure ML-DSA-65 with empty context. Inspect `Status` errors using `errors.Is`; verify failures return `AuthenticationFailure`. Keep input slices unchanged while a call is active.

Private keys use opaque handles. Copies of a wrapper alias the same handle. Closing one invalidates all copies, including during concurrent operations. `SharedSecret.Export` copies into Go-managed memory. Clear that copy after use and apply protocol-level key confirmation with ML-KEM.

Run `go test ./...` with the native library available. Set `BPCRYPTO_BIN` to an absolute path for the Rust CLI interoperability test.
