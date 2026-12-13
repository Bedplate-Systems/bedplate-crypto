# Experimental liboqs provider

The `bedplate-crypto-provider-oqs` crate provides FIPS 203 ML-KEM-512, ML-KEM-768 and ML-KEM-1024 for interoperability research and benchmarks. It requires the `experimental-oqs` feature and an explicit static liboqs installation selected by `OQS_DIR`. The current test baseline is liboqs 0.17.0. See the [liboqs security policy](https://openquantumsafe.org/liboqs/security.html) for the upstream scope and review status.

Build a minimal provider from the upstream liboqs source directory.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON -DCMAKE_INSTALL_LIBDIR=lib \
  '-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024'
cmake --build build --config Release
cmake --install build --config Release --prefix /path/to/oqs
```

Set `OQS_DIR` to that prefix before running Bedplate commands. The provider expects the standard headers under `include/oqs` and the archive under `lib`. Use a matching architecture and toolchain.

On MSVC, liboqs 0.17.0 forces the static C runtime with `add_compile_options(/MT)` in `.CMake/compiler_opts.cmake`. Remove that directive from the liboqs source before configuring and pass `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL` for a Release build that matches the default Rust MSVC toolchain.

```sh
cargo test --locked -p bedplate-crypto-provider-oqs --features experimental-oqs
cargo bench --locked -p bedplate-crypto-benchmarks --features experimental-oqs --bench operations
```

```rust
use bedplate_crypto_provider_oqs::Kem;

let profile = Kem::MlKem768;
let receiver = profile.generate()?;
let (ciphertext, sent) = profile.encapsulate(receiver.public_key())?;
let received = receiver.decapsulate(&ciphertext)?;
# Ok::<(), bedplate_crypto_provider_oqs::Error>(())
```

Select the parameter set explicitly. `capabilities()` reports the named algorithms enabled in the linked library. Public key encoding is checked before encapsulation. Decapsulation implements FIPS 203 implicit rejection. Its output needs authenticated key confirmation in the caller's protocol. Private keys and shared secrets use wiping buffers.
