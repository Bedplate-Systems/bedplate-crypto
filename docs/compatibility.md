# Compatibility matrix

The Foundation source is under active development. The table records the checks exercised on each target.

| Target | Toolchain | Coverage |
| --- | --- | --- |
| Windows x64 | Rust 1.97.1, MSVC 19.51, CMake 4.5 | Rust and NIST ACVP integration tests, C and C++17 shared and static consumers, CLI self-test, DPAPI, and hybrid file encryption with age 1.4.0 |
| Windows x64 | OpenSSL 3.5.10 | ML-KEM-768 and ML-DSA-65 interoperability with AWS-LC, SLH-DSA, TLS 1.3, both hybrid groups and mTLS |
| Windows x64 | Experimental liboqs 0.17.0, MSVC 19.51 | Bidirectional AWS-LC interoperability for all three ML-KEM parameter sets and implicit rejection of modified ciphertext |
| Windows x64 | Conan 2.35, MSVC 19.51 | C and C++ consumer tests from packages with either static or shared linkage |
| Windows x64 | vcpkg overlay, MSVC 19.51 | C and C++ consumer tests from packages with either static or shared linkage |
| Windows x64 | Go 1.27, .NET 10, JDK 25, Kotlin 2.5 and Zig 0.15.2 | Native SDK tests. Rust CLI signature interoperability tested from Go, .NET, Java and Zig |
| Windows x64 | CPython 3.14 and Node.js 24 | Native wheel and addon tests, including ML-DSA-65 Rust CLI interoperability |
| WASM on Windows x64 | Node.js 24 and headless Chrome | ML-KEM-768, ML-DSA-65, BLAKE3, and Node-hosted cross-provider ML-DSA interoperability |
| Linux x64 and macOS ARM64 | GitHub-hosted CI | Rust, C, C++, Python and Node.js pipelines passed at `d6ac46c` |
| Linux x64 | GitHub-hosted CI | Go, .NET, Java/JNI, Kotlin, Zig, OpenSSL, Miri, ASan/UBSan and ASan-assisted fuzzing passed at `d6ac46c` |
| Linux x64 | Experimental liboqs 0.17.0 | All three ML-KEM parameter sets and AWS-LC interoperability passed at `a8a11a2` |
| Linux x64 | Conan and vcpkg in GitHub-hosted CI | Installed C and C++ consumers passed with both Conan linkages and the static vcpkg package at `53dbb2b` |
| Linux x64 | GNOME Keyring and isolated D-Bus sessions in GitHub-hosted CI | Secret Service lifecycle, concurrent inserts, namespace isolation, duplicates, expiration, persistence after daemon restart and locked-collection rejection passed at `2e0ac88` |
| Linux x64 | SoftHSM 2 in GitHub-hosted CI | PKCS#11 login, token key attributes, reopening, no-clobber, expiration, substitution and tampering passed at `c5a8fbe` |
| macOS ARM64 | GitHub-hosted CI | Swift Package tests and Rust CLI interoperability passed at `d6ac46c` |
| macOS ARM64 and x64 | Isolated Apple Keychain in GitHub-hosted CI | Create, reopen, duplicate protection, namespace isolation, expiration and deletion passed at `216d641` |
| Linux ARM64, Windows ARM64 and macOS x64 | GitHub-hosted CI | Native Rust, C, C++, and CLI checks passed at `53dbb2b` |
| iOS ARM64 | Rust cross-check | Keychain module type-checked. In-app Keychain runtime verification pending |
| WASI Preview 1 on Windows x64 and Linux x64 | Wasmtime 48.0.11 | Experimental ML-KEM-768, ML-DSA-65 and streaming BLAKE3 integration tests passed at `2e0ac88` |
| Android | — | Platform verification pending |

The [roadmap](roadmap.md) tracks the remaining platform key stores, provider expansion and release gates.
