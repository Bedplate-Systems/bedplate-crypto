# CLI reference

```sh
bpcrypto version
bpcrypto algorithms list
bpcrypto providers list
bpcrypto capabilities --provider aws-lc --json
bpcrypto hash archive.tar --algorithm blake3
bpcrypto hash - --algorithm sha256
bpcrypto key generate --algorithm ml-dsa-65 --public-out verification.raw --secret-out signing.der
bpcrypto sign message.txt --key signing.der --output message.sig
bpcrypto verify message.txt --key verification.raw --signature message.sig
bpcrypto key generate --algorithm age-pq --public-out recipient.txt --secret-out identity.txt
bpcrypto encrypt archive.tar --recipient recipient.txt --output archive.tar.age
bpcrypto decrypt archive.tar.age --identity identity.txt --output restored.tar
bpcrypto doctor
bpcrypto self-test
bpcrypto benchmark --iterations 1000 --json
bpcrypto completions bash
```

Use a private directory for key generation. On Windows the directory ACL protects temporary and final key files through inheritance. Both outputs are explicit. ML-DSA exports unencrypted PKCS#8 private keys and raw FIPS public keys. ML-KEM exports raw expanded private keys and raw FIPS public keys. Existing files are preserved. If the private destination fails after committing the public output, the public file can remain. The CLI has no format for storing encrypted key material yet.

Sign and verify support content of up to 64 MiB. Only one input per command may use stdin (`-`). Signatures can be written as binary to stdout with `--output -`. `--json` produces machine-readable operation results or errors. Exit codes are 0 for success, 1 for I/O or library errors, 2 for CLI usage errors, and 3 for signature authentication failure. `--color never` disables color in text errors.

See [file encryption and rotation](file-encryption.md) for age recipient keys, identity handling and streaming file behavior.
