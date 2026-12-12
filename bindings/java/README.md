# Bedplate Crypto for Java and Kotlin

Install the native C SDK, then configure the JNI bridge with JDK 17+ and CMake.

```sh
cmake -S bindings/java -B build/jvm -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$PWD/install"
cmake --build build/jvm --config Release
ctest --test-dir build/jvm -C Release --output-on-failure
```

Add the generated JAR to your JVM classpath and install the matching JNI library and C ABI library on the JVM and OS loader paths. On Windows the CMake build puts both DLLs in the generated configuration directory. The Java/JNI API uses checked `CryptoException` errors with stable ABI status codes and `AutoCloseable` keys. Signature authentication failure returns false.

```java
try (var keys = org.bedplate.crypto.BedplateCrypto.generateSigningKeyPair()) {
    byte[] signature = keys.sign(message);
    boolean ok = org.bedplate.crypto.BedplateCrypto.verify(keys.publicKey(), message, signature);
}
```

Keep input arrays unchanged while a call is active. Close private keys and shared secrets after use. Exported shared secrets are ordinary JVM arrays. Wipe them after use and account for JVM-managed copies. ML-KEM calls require protocol-level key confirmation.

The Kotlin JVM package adds scoped key helpers. Build it with Kotlin 2.x and JDK 17+.

```sh
kotlinc -classpath build/jvm/bedplate-crypto-0.1.0.jar \
  bindings/java/kotlin/src/main/kotlin -d build/jvm/bedplate-crypto-kotlin.jar
kotlinc -classpath 'build/jvm/bedplate-crypto-0.1.0.jar:build/jvm/bedplate-crypto-kotlin.jar' \
  bindings/java/kotlin/src/test/Smoke.kt -include-runtime -d build/jvm/kotlin-tests.jar
java -Djava.library.path=build/jvm \
  -cp 'build/jvm/bedplate-crypto-0.1.0.jar:build/jvm/bedplate-crypto-kotlin.jar:build/jvm/kotlin-tests.jar' SmokeKt
```

Use the platform's classpath separator (`;` on Windows). Set `BPCRYPTO_BIN` to an absolute path for Java/Rust interoperability.
