# File encryption and key rotation

Use the age v1 hybrid X25519 + ML-KEM-768 profile for large files, backups and encryption to named recipients. Share the public recipient file through an authenticated channel. The private identity file must be kept encrypted at rest or stored in an access-controlled directory.

```sh
bpcrypto key generate --algorithm age-pq --public-out recipient.txt --secret-out identity.txt
bpcrypto encrypt document.pdf --recipient recipient.txt --output document.pdf.age
bpcrypto decrypt document.pdf.age --identity identity.txt --output document.restored.pdf
bpcrypto rotate document.pdf.age --identity identity.txt --recipient updated-recipient.txt --output document.rotated.age
```

The recipient flag can be repeated up to 128 times. Encryption accepts stdin and can emit ciphertext to stdout. Decryption and rotation accept ciphertext via stdin, with a path required for their outputs. Use a directory with private permissions or ACLs for decrypted output, including temporary files. Same-directory staging helps preserve existing destinations and ensures incomplete plaintext is never committed. The staging file may contain authenticated prefix plaintext while decryption is running. Local process compromise, file-system recovery and process termination can expose or leave that temporary data.

The Rust `bedplate-crypto-envelope` crate provides `Identity`, `Recipient`, `encrypt`, `encrypt_file`, `decrypt_file` and `rotate_file`. Errors cover malformed input, I/O, recipient mismatch, provider setup failure and authentication failure. `rotate_file` requires access to the old identity and creates a fresh encrypted file for the new recipients. Distribute the rotated version separately and maintain your own revocation policy for retained copies.

Age authenticates its envelope header and chunk sequence. Sender authenticity and application metadata belong in signed content or another authenticated application layer. The age profile and version are documented in the C2SP specification. [age v1 and hybrid recipients](https://c2sp.org/age)
