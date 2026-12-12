package org.bedplate.crypto

/** Scoped JVM key ownership. The native key is closed even when [block] throws. */
inline fun <R> withKemKeyPair(block: (BedplateCrypto.KemKeyPair) -> R): R =
    BedplateCrypto.generateKemKeyPair().use(block)

/** Scoped JVM signing-key ownership. */
inline fun <R> withSigningKeyPair(block: (BedplateCrypto.SigningKeyPair) -> R): R =
    BedplateCrypto.generateSigningKeyPair().use(block)

/** Verifies a pure, empty-context ML-DSA-65 signature, preserving provider errors. */
fun ByteArray.verifyMlDsa65(publicKey: ByteArray, signature: ByteArray): Boolean =
    BedplateCrypto.verify(publicKey, this, signature)
