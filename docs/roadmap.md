# Implementation plan

1. Foundation — typed Rust API, compile-time provider selection, ML-KEM, ML-DSA, AES-GCM, streaming hash, HKDF, C ABI, C++ SDK, CLI and interoperability.
2. Multi-language — napi-rs, PyO3, WASM and artifact packaging.
3. Secure Storage — standardized encrypted file format, rotation and OS key stores.
4. Networking — rustls and OpenSSL TLS 1.3, explicit hybrid groups, mutual TLS and provider expansion.
5. Ecosystem — Go, .NET, JVM, Swift, Zig and Bedplate Language.
6. Stable — full platform evidence, independent security audit and release provenance.

Track verified functionality in the compatibility matrix as stages are built.

## Implementation status

| Area | Available | Remaining |
| --- | --- | --- |
| Foundation | Rust, C ABI v1, C++17, CLI, AWS-LC, OpenSSL and experimental liboqs | Extend C ABI and SDK coverage beyond the initial ML-KEM-768 and ML-DSA-65 interfaces |
| Multi-language | Node.js, Python, experimental browser WASM and local package builds | WASI runtime checks and registry publishing |
| Secure Storage | Hybrid age file encryption, recipient rotation, Windows DPAPI and Apple Keychain | Linux Secret Service, Android Keystore, PKCS#11 and iOS device tests |
| Networking | TLS 1.3, hybrid X25519 and P-256 groups, certificate validation and mTLS | Standalone hybrid KEM and composite signatures backed by mature, interoperable specifications |
| Ecosystem | Go, .NET, Java, Kotlin, Swift and Zig SDKs, plus CMake, Conan and vcpkg distribution | Bedplate Language runtime integration, SDK packaging for registries and mobile platform tests |
| Stable | Security policy, threat model, cross-language tests, signed Linux x64 build candidate and provenance | Independent audit and stable API/ABI release gates |

Use the [compatibility matrix](compatibility.md) for verified platform and toolchain coverage. [Release candidate instructions](release.md) describe the checks to run against a signed archive.
