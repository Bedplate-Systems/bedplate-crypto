# OpenSSL provider

The optional `bedplate-crypto-provider-openssl` crate uses OpenSSL's EVP APIs. Build it with `--features openssl` and install a maintained OpenSSL 3.5+ development build. Set `OPENSSL_DIR` to select an installation explicitly. Use the latest security-patched release in the installed branch. The current CI test uses the OpenSSL 3.5 LTS branch. [OpenSSL downloads and release lifecycle](https://www.openssl-library.org/source/)

Choose `Kem` or `SignatureAlgorithm` directly to use this backend. `capabilities()` reports availability from the active provider's key management implementations. Each algorithm uses its explicit name and returns an error when unavailable. The supported algorithm families are ML-KEM, ML-DSA, and all twelve SLH-DSA SHA2/SHAKE parameter sets.

```rust
use bedplate_crypto_provider_openssl::{Kem, SignatureAlgorithm};

let receiver = Kem::MlKem768.generate()?;
let (ciphertext, secret) = Kem::MlKem768.encapsulate(&receiver.public_key()?)?;
let recovered = receiver.decapsulate(&ciphertext)?;
let signing = SignatureAlgorithm::MlDsa65.generate()?;
let signature = signing.sign(b"Bedplate Crypto")?;
let public = SignatureAlgorithm::MlDsa65.import_public(&signing.public_der()?)?;
public.verify(b"Bedplate Crypto", &signature)?;
# Ok::<(), bedplate_crypto_provider_openssl::Error>(())
```

ML-KEM uses raw FIPS 203 public keys and ciphertexts. It accepts a typed 64-byte private seed and explicitly exports expanded private keys for interoperability. Apply key confirmation to recover from implicit rejection. Signatures accept SPKI and PKCS#8 keys. ML-DSA also accepts raw public keys. Imports bound inputs and check the suite.

`sign_with_context` and `verify_with_context` support pure one-shot messages up to 64 MiB with contexts up to 255 bytes. `sign_read_sha512` and `verify_read_sha512` process streams in standardized HashML-DSA or HashSLH-DSA mode with SHA-512. Both sides must select the same mode, parameter set, and context. The streaming API encodes the prehash profile according to the standards and validates against selected NIST ACVP signatures. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

The `tls` module supplies certificate-verified TLS 1.3 client/server constructors for either strict hybrid group, with optional client identity and mandatory client certificates when a server receives client roots. Call `negotiated` after the handshake for group and cipher diagnostics.
