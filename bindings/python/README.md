# Bedplate Crypto for Python

Build a wheel with `maturin build --release --locked` in this directory, or install from checkout with `python -m pip install ./bindings/python`. The wheel targets CPython 3.10+ with the GIL-enabled ABI. Building requires Rust and the same AWS-LC toolchain as the Rust SDK.

```python
from hmac import compare_digest
from bedplate_crypto import MlKem768, MlDsa65

keys = MlKem768.generate_keypair()
ciphertext, shared = MlKem768.encapsulate(keys.public_key)
received = MlKem768.decapsulate(keys.secret_key, ciphertext)
assert compare_digest(shared.export(), received.export())

signing = MlDsa65.generate_keypair()
signature = MlDsa65.sign(signing.secret_key, b"example")
MlDsa65.verify(signing.public_key, b"example", signature)
```

Secrets live in opaque native objects. Key-pair properties return a Python reference to the same native key. Explicit shared secret exports and PKCS#8 input are ordinary Python bytes and cannot be reliably wiped by the extension. Use an authenticated protocol and key confirmation around ML-KEM. ML-DSA uses pure mode, empty context and up to 64 MiB per message.

Malformed lengths or keys raise `ValueError`. Failed signature verification raises `AuthenticationError`. Provider failures raise `RuntimeError`. Run the integration tests with `python -m unittest discover -s bindings/python/tests` after installing the wheel. The CLI interoperability test runs when `BPCRYPTO_BIN` points at a built executable.
