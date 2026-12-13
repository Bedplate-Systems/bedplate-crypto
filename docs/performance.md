# Performance measurement

Build optimized Criterion benchmarks on the host you intend to measure.

```sh
cargo bench --locked -p bedplate-crypto-benchmarks --bench operations
bpcrypto benchmark --iterations 1000 --json
```

Criterion measures key generation, ML-KEM encapsulation and decapsulation, ML-DSA signing and verification, AES-256-GCM throughput and a C ABI call baseline. The latency runs include provider work, wrapper allocations and the cleanup of returned objects. The C ABI baseline measures an indirect call in the same process, excluding foreign runtime overhead.

Enable `experimental-oqs` on the benchmark crate to include a second ML-KEM-768 implementation in the same Criterion run. Record the compiler and optimization flags used to build liboqs with the measurements. [Experimental liboqs provider](liboqs.md)

The CLI reports mean operation time in nanoseconds for the selected iteration count and the observed sizes of encoded artifacts. The data depends on the CPU, OS, compiler, provider and build profile. Use optimized builds, record these variables with measurements and compare runs on equivalent systems. Criterion does not measure process startup or memory usage.
