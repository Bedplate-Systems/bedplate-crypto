# Bedplate Crypto for Node.js

From this directory, run `npm run build` and `npm test` with Rust and the AWS-LC native toolchain. `npm pack` produces a tarball for the build host. Install the local tarball with `npm install ./bedplate-crypto-0.1.0.tgz`.

```js
import { MlKem768 } from '@bedplate/crypto';
const keys = await MlKem768.generateKeypair();
const { ciphertext, sharedSecret } = await MlKem768.encapsulate(keys.publicKey);
const recovered = await MlKem768.decapsulate(keys.secretKey, ciphertext);
```

The same package provides `MlDsa65` for pure, empty-context signatures and supports CommonJS. Methods accept Buffer and Uint8Array, returning Promises. The native addon snapshots input buffers and invokes cryptographic operations on libuv workers. ML-DSA messages are bounded to 64 MiB. Invalid input, verification failure and provider failure reject the Promise with an Error. Use FIPS 203 key confirmation in the calling protocol.

Keys and shared secrets are opaque native objects. Explicit shared secret export returns a runtime-managed copy. JavaScript and Node.js may retain copies that the native module cannot wipe.

Set `BPCRYPTO_BIN` to an absolute executable path before `npm test` to exercise Rust/Node interoperability.
