# Threat model

Treat wire bytes, public keys, signatures, ciphertext, files and foreign callers as untrusted. Check input sizes before allocation and select an explicit algorithm before parsing. Failed AEAD authentication returns no plaintext. Valid-length ML-KEM ciphertexts use implicit rejection, so possession of the expected shared secret must be established by the enclosing protocol.

Provider implementations own constant-time primitives and hardware dispatch. Timing claims depend on the target, compiler and configured provider. Power analysis, cache sharing and faults need deployment-specific review. Key bytes and shared secrets are excluded from debug output. Native cleanup and zeroizing buffers reduce residual secrets. Process compromise, swap, dumps, debugger access and copies controlled by foreign runtimes require separate controls. WASM and managed-language consumers must account for copies and garbage-collector behavior.

Opaque C handles enforce ownership boundaries for cooperative callers. The ABI checks null pointers and lengths. Native callers guarantee valid addresses, lifetimes, aliasing and synchronization with free. In-process memory corruption can bypass this boundary.

Platform key stores rely on the current Windows user profile, Apple Keychain context or Linux Secret Service provider. Callers must protect the store's coordination directory and the account or application identity authorized to access each service. Linux relies on the user's D-Bus session and on its provider to protect keys at rest. A process that obtains the same access can request private key bytes. Expiration uses the host clock, and retained backups or system copies can outlive deletion.

Protocol callers bind algorithm, version, roles and context to authenticated data or the protocol transcript. Pin dependency resolution and check dependencies for advisories. A successful test vector or CI run provides functional evidence. Independent audit and supply-chain verification are release gates for stable deployment assurance.
