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

The portable PQ path uses hardened releases with zeroization enabled. Constant-time behavior of the compiled WASM and host JIT requires separate review; the WASM PQ SDK is experimental pending that review.

To run the browser smoke test with an installed Chromium, install `playwright-core` into `target/browser` using `npm install --prefix target/browser playwright-core`. Set `BP_CHROMIUM` to the browser executable and run `node bindings/wasm/browser-smoke.cjs` after generating the web output.
