# ADR 0001 — Foundation provider

Start with AWS-LC through aws-lc-rs for native ML-KEM, ML-DSA, AES-GCM, SHA-2 and HKDF. Its safe Rust interfaces already provide native FIPS 203 and FIPS 204 primitives, opaque native keys, system entropy and CPU feature dispatch. Foundation binds each supported algorithm explicitly. Cargo features control whether this provider is built.

OpenSSL 3.5 LTS supports FIPS 203, 204 and 205 as well as hybrid TLS groups. It remains a candidate for SLH-DSA and additional native capabilities. The openssl Rust wrapper exposes ML-DSA key operations, while the KEM integration needs validation of the EVP binding surface. RustCrypto offers portable/WASM-friendly crates. PQ candidates require release-specific advisory, audit and constant-time review, including the compiler-sensitive findings tracked by RustSec. liboqs is a candidate for opt-in experiments.

- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- [AWS-LC Rust API](https://docs.rs/aws-lc-rs/)
- [OpenSSL PQ support](https://www.openssl-corporation.org/post-quantum.html)
- [RustCrypto ML-DSA advisory](https://github.com/RustCrypto/signatures/security/advisories/GHSA-5x2r-hc65-25f9)

Algorithm conformance, Bedplate security review and cryptographic module validation are separate claims. Deployment assurance requires verification for the exact provider, version, compiler and platform.
