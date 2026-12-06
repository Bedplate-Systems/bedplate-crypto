# ADR 0002 — age file envelopes

Bedplate uses the C2SP age v1 format and the upstream age crate's mlkem768x25519 recipient stanza. The recipient construction uses HPKE and X-Wing. Age authenticates the header and the sequence of payload chunks. Bedplate bounds the header before processing, writes decrypted output to a temporary file in the destination directory and commits it only after successful end-of-stream authentication.

Account-level identity and document authenticity are separate from recipient encryption. Applications that need sender authentication must verify a signature under a trusted signing key. File rotation decrypts into a new encryptor in a bounded-memory pipeline and persists a new file only after the input validates. Previously distributed ciphertext remains accessible to its original recipient set.

[age specification](https://c2sp.org/age) · [Rust age documentation](https://docs.rs/age/0.13.0/age/)
