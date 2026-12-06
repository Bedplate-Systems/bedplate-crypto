# Contributing

Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked`. Validate C and C++ changes with CMake and CTest. Commit regenerated C headers when modifying the ABI. Report evidence for the targets and providers you exercised. For security reports follow the private channel in [SECURITY.md](SECURITY.md).
