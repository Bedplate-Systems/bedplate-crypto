# Compatibility matrix

The Foundation source is under active development. The table records the checks exercised on each target.

| Target | Toolchain | Coverage |
| --- | --- | --- |
| Windows x64 | Rust 1.97.1, MSVC 19.51, CMake 4.5 | Rust integration tests; C and C++17 shared and static consumers; CLI self-test; ML-DSA-65 interoperability with OpenSSL 3.5.7 |
| Windows x64 | CPython 3.14 and Node.js 24 | Native wheel and addon tests, including ML-DSA-65 Rust CLI interoperability |
| WASM on Windows x64 | Node.js 24 and headless Chrome | ML-KEM-768, ML-DSA-65, BLAKE3, and Node-hosted cross-provider ML-DSA interoperability |
| Linux x64 and macOS ARM64 | GitHub-hosted CI | Rust, C and C++ passed at `30d20d1`; language packages require separate CI evidence |
| Windows ARM64, Linux ARM64, macOS x64, Android, iOS and WASI | — | Platform verification pending |

Additional SDKs, file envelopes, platform key stores, TLS integration and alternate PQ providers are tracked in the [roadmap](roadmap.md).
