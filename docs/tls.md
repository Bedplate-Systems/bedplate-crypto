# TLS integration

The `bedplate-crypto-tls` crate builds rustls client and server configurations using AWS-LC and TLS 1.3. Choose `Profile::X25519MlKem768` (the default) or `Profile::P256MlKem768`. The chosen profile advertises its single hybrid group and fails the handshake if a peer supports no matching group. Session resumption is disabled by the configuration helpers.

Use `client(profile, roots, identity)` with your expected trust roots. When constructing the connection, pass the DNS name or IP address that the server certificate must authenticate. Use `server(profile, identity, Some(client_roots))` to require mutual TLS. The verifier checks client certificates against the supplied roots. Apply your application's authorization policy to the authenticated peer certificate. Use Rustls configuration fields for ALPN as appropriate.

`Identity::from_der` takes ownership of a leaf-first DER certificate chain and its private key. The Rustls provider validates the formats during configuration. The returned `ConfigError` distinguishes trust, certificate and configuration failures. Call `negotiated` after the handshake for the reported named group, TLS version and cipher suite.

See the [connecting example](../crates/crypto-tls/examples/connect.rs) and [mutual TLS tests](../crates/crypto-tls/tests/handshake.rs). Bedplate checks interoperability with OpenSSL's provider-supported TLS groups through its [OpenSSL peer test](../tests/interoperability/openssl_tls.py). TLS handshake authentication uses the algorithms in the supplied certificates. A hybrid key exchange does not make an otherwise classical certificate post-quantum secure. [OpenSSL TLS group configuration](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)
