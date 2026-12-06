# Compatibility matrix

The Foundation source is under active development. The table records the checks exercised on each target.

| Target | Toolchain | Coverage |
| --- | --- | --- |
| Windows x64 | Rust 1.97.1, MSVC 19.51, CMake 4.5 | Rust integration tests; C and C++17 shared and static consumers; CLI self-test; ML-DSA-65 interoperability with OpenSSL 3.5.7 |
| Linux x64 and macOS ARM64 | CI runners | Configured for Rust and native SDK CI; results pending |
| Windows ARM64, Linux ARM64, macOS x64, Android, iOS, WebAssembly and WASI | — | Platform verification pending |

Additional SDKs, file envelopes, platform key stores, TLS integration and alternate PQ providers are tracked in the [roadmap](roadmap.md).
