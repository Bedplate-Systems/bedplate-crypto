# Changelog

## Unreleased — Foundation

- Android library for storing versioned software key records with Android Keystore.

- Optional PKCS#11 storage for serialized keys protected by token-resident AES-256-GCM keys.

- AWS-LC-backed typed ML-KEM, ML-DSA and AEAD, streaming hashes, SHAKE, HKDF, HMAC and a fixed Argon2id parameter profile.
- Native C ABI v1 and move-only C++17 wrappers for ML-KEM-768 and ML-DSA-65.
- CLI hashing, discovery, key generation, signing, verification, completions and self-tests.
- Python abi3 and Node.js native SDKs for ML-KEM-768 and ML-DSA-65.
- Experimental portable RustCrypto PQ SDK for WASM, with streaming BLAKE3.
- Hybrid age v1 file encryption, atomic authenticated destination writes and recipient rotation.
- Strict rustls hybrid TLS 1.3 profiles with certificate validation and mTLS, and selected NIST ACVP tests for the six lattice parameter sets.
- Typed X25519, Ed25519, NIST P-256/P-384 agreement and signatures, XChaCha20-Poly1305 and PBKDF2 compatibility.
- User-scoped Windows DPAPI key storage and an opt-in OpenSSL provider for FIPS 203/204/205 and hybrid TLS.
- Go and .NET SDKs via the native C ABI.
- Java JNI, Kotlin JVM, Swift Package and Zig wrappers for the native ABI.
- Runtime CLI measurements, Criterion benchmarks, property tests, and a public-input fuzz target.
- Standardized SHA-512 HashML-DSA and HashSLH-DSA with context and bounded-memory streaming. Optional CLI commands for streaming HashML-DSA-65.
- Opt-in liboqs ML-KEM interoperability and comparison benchmarks.
- Conan 2 recipe and vcpkg overlay for installing the C and C++ SDK.
- Apple Keychain backend for versioned private-key records with expiry and create-only insertion.
- Optional Linux Secret Service backend for versioned private-key records with expiry and create-only insertion.
- Experimental portable RustCrypto provider shared by the browser SDK and Rust applications targeting WASI Preview 1.
