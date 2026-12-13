# Bedplate Crypto

Bedplate Crypto is a Rust cryptographic toolkit with a C ABI, a C++17 SDK and the `bpcrypto` command line. The development branch contains the Foundation implementation. See the [compatibility matrix](docs/compatibility.md) for verified configurations.

## Build and try it

Install Rust, a native C toolchain and NASM on Windows x64. C and C++ packaging also requires CMake 3.21+.

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo run -p bedplate-crypto --example foundation
cargo run -p bpcrypto -- self-test
cargo run -p bpcrypto -- capabilities --json
```

On Windows x64, `AWS_LC_SYS_PREBUILT_NASM=1` selects AWS-LC's published prebuilt assembly objects. On Windows set it with `$env:AWS_LC_SYS_PREBUILT_NASM = '1'` before invoking Cargo or CMake.

Use ML-KEM-768 for key establishment inside a protocol that authenticates its transcript, confirms the shared secret and derives traffic keys. Use ML-DSA-65 for pure post-quantum signatures, AES-256-GCM for generated session keys, BLAKE3 for general-purpose hashing and Argon2id for password derivation. Use SHA-2 or SHA-3 when your protocol specifies it.

- [Rust example](crates/bedplate-crypto/examples/foundation.rs)
- [Algorithm support and selection](docs/algorithms.md)
- [C and C++ installation and usage](docs/native-sdk.md)
- [Go SDK](bindings/go/README.md)
- [.NET SDK](bindings/dotnet/README.md)
- [Java and Kotlin SDKs](bindings/java/README.md)
- [Swift SDK](bindings/swift/README.md)
- [Zig SDK](bindings/zig/README.md)
- [Python SDK](bindings/python/README.md)
- [Node.js and TypeScript SDK](bindings/typescript/README.md)
- [Browser and Node.js WASM SDK](bindings/wasm/README.md)
- [CLI reference](docs/cli.md)
- [File encryption and key rotation](docs/file-encryption.md)
- [DPAPI key management](docs/key-management.md)
- [Hybrid TLS and mutual authentication](docs/tls.md)
- [OpenSSL provider](docs/openssl.md)
- [Experimental liboqs provider](docs/liboqs.md)
- [Performance measurement](docs/performance.md)
- [Ecosystem integration](docs/ecosystem.md)
- [Release candidate builds](docs/release.md)
- [Architecture and providers](ARCHITECTURE.md)
- [Threat model](docs/threat-model.md)
- [Roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md)

Licensed under MIT OR Apache-2.0.
