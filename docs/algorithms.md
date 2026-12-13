# Algorithm support and selection

| Task | Recommended API | Available implementations |
| --- | --- | --- |
| Post-quantum establishment | ML-KEM-768 in an authenticated protocol | AWS-LC and OpenSSL for 512/768/1024, RustCrypto ML-KEM-768 in WASM, and optional experimental liboqs for 512/768/1024 |
| Post-quantum signature | ML-DSA-65 | AWS-LC and OpenSSL for 44/65/87, plus RustCrypto ML-DSA-65 in WASM |
| Hash-based signature | Choose the SLH-DSA parameter set required by the protocol | OpenSSL SHA2 and SHAKE suites with standard s/f profiles |
| Classical signatures | Ed25519, or P-256/P-384 if required by the application | AWS-LC |
| Ephemeral classical establishment | X25519 or an approved P-256/P-384 profile | AWS-LC |
| Authenticated records | AES-256-GCM for generated session keys or XChaCha20-Poly1305 | AWS-LC and RustCrypto |
| Large-file encryption | Hybrid age v1 | Separate streaming envelope crate and CLI |
| General digest | BLAKE3 or the digest specified by the application protocol | BLAKE3, SHA-2, SHA-3 and SHAKE |
| Derived keys | HKDF with protocol-specific context | AWS-LC HKDF with SHA-256/384/512 |
| Password derivation | Argon2id v19 with the documented v1 parameters and a unique random salt | RustCrypto Argon2id. PBKDF2-HMAC-SHA-2 is available for compatibility |
| TLS key exchange | X25519 + ML-KEM-768 | rustls and OpenSSL. P-256 + ML-KEM-768 is an explicit alternate profile |

Import APIs check the explicit algorithm and supported encoding. Use a verifying key configured for the protocol's expected algorithm. KEM and ECDH require peer authentication, key confirmation, and a protocol-bound KDF on the shared secret. AWS-LC PQ signatures use pure mode with an empty context. OpenSSL also exposes FIPS contexts and streaming SHA-512 prehash signatures. The high-level AEAD sealing API generates new keys and owns its nonce sequence.

Native C ABI v1 and its SDK wrappers currently export ML-KEM-768 and ML-DSA-65 key generation and core operations. Browser WASM uses a separate pure-Rust backend with its own API and remains experimental for PQ use.

[ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
