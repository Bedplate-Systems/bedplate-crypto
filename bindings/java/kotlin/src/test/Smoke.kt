import java.security.MessageDigest
import org.bedplate.crypto.BedplateCrypto
import org.bedplate.crypto.verifyMlDsa65
import org.bedplate.crypto.withKemKeyPair
import org.bedplate.crypto.withSigningKeyPair

fun main() {
    withKemKeyPair { key ->
        val encrypted = BedplateCrypto.encapsulate(key.publicKey())
        encrypted.sharedSecret().use { original ->
            key.decapsulate(encrypted.ciphertext()).use { recovered ->
                val expected = original.export()
                val actual = recovered.export()
                try {
                    check(MessageDigest.isEqual(expected, actual))
                } finally {
                    expected.fill(0)
                    actual.fill(0)
                }
            }
        }
    }
    withSigningKeyPair { key ->
        val message = "Kotlin for Bedplate Crypto".encodeToByteArray()
        val signature = key.sign(message)
        check(message.verifyMlDsa65(key.publicKey(), signature))
        check(!byteArrayOf().verifyMlDsa65(key.publicKey(), signature))
    }
    println("Bedplate Kotlin JVM tests passed.")
}
