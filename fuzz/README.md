# Fuzzing

Install nightly Rust and cargo-fuzz on a supported host. From the repository root run `cargo +nightly fuzz run public_inputs -- -max_total_time=60`. The target exercises public key, ciphertext and signature decoding and the C ABI with caller-owned buffers. Longer runs can persist corpus entries locally. Preserve a minimal input as a regression test when it exposes a bug.
