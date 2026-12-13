# Bedplate Crypto for WebAssembly

This SDK uses RustCrypto ML-KEM and ML-DSA and the browser's Web Crypto random source. Current target: `wasm32-unknown-unknown`. WASM and native SDKs share the same raw public keys, ciphertexts and signatures.

Build from the repository root with Rust 1.87+ and wasm-bindgen-cli 0.2.129.

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked --release -p bedplate-crypto-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir target/wasm-browser target/wasm32-unknown-unknown/release/bedplate_crypto_wasm.wasm
wasm-bindgen --target nodejs --out-dir target/wasm-node target/wasm32-unknown-unknown/release/bedplate_crypto_wasm.wasm
node --test bindings/wasm/test.cjs
```

Serve the browser output over HTTPS or localhost with WebAssembly MIME support. Use a Worker to keep cryptographic operations off the UI thread.

```js
import init, { MlKem768 } from './wasm-browser/bedplate_crypto_wasm.js';

await init();
const receiver = MlKem768.generateKeypair();
const result = MlKem768.encapsulate(receiver.publicKey);
const recovered = receiver.decapsulate(result.ciphertext);
const original = result.takeSharedSecret();
// Use the native secret objects and explicitly export only when required.
original.free();
recovered.free();
result.free();
receiver.free();
```

ML-DSA-65 supports pure mode and an empty context. Failed verification or malformed encoding throws an Error. A valid-length ML-KEM ciphertext has implicit rejection semantics and still requires protocol-level key confirmation. Release WASM-managed keys and secrets explicitly. Shared secret exports make ordinary JavaScript byte arrays. Runtime copies and memory inspection are outside the SDK's cleanup guarantees.

The portable PQ path enables zeroization in RustCrypto and uses the same provider as the WASI target. The WASM PQ SDK is experimental. Constant-time behavior of the compiled WASM and host JIT requires separate review.

To run the browser smoke test with an installed Chromium, install `playwright-core` into `target/browser` using `npm install --prefix target/browser playwright-core`. Set `BP_CHROMIUM` to the browser executable and run `node bindings/wasm/browser-smoke.cjs` after generating the web output.

## Rust on WASI Preview 1

Use the `bedplate-crypto-provider-rustcrypto` crate in Rust applications targeting `wasm32-wasip1`. Its `MlKem768` and `MlDsa65` types provide key generation, ML-KEM encapsulation and decapsulation, and ML-DSA signing and verification. The `hash` module provides streaming BLAKE3 and SHA-3. Use a WASI runtime that provides a secure implementation of the random host call.

```rust
use bedplate_crypto_provider_rustcrypto::{MlKem768, Result};

fn main() -> Result<()> {
    let receiver = MlKem768::generate_keypair()?;
    let (ciphertext, sent) = MlKem768::encapsulate(&receiver.public_key())?;
    let received = receiver.decapsulate(&ciphertext)?;
    // Use the two secrets through the protocol's authenticated key confirmation.
    Ok(())
}
```

```sh
rustup target add wasm32-wasip1
CARGO_TARGET_WASM32_WASIP1_RUNNER=wasmtime \
  cargo test --locked --release -p bedplate-crypto-provider-rustcrypto --target wasm32-wasip1
```

WASI coverage applies to this experimental Rust provider. Windows and Linux platform stores, TLS providers and native-language SDKs use their respective host interfaces. [Wasmtime WASI tutorial](https://github.com/bytecodealliance/wasmtime/blob/main/docs/WASI-tutorial.md)
