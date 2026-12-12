package org.bedplate.crypto;

final class Native {
    static {
        System.loadLibrary("bedplate_crypto_jni");
        if (abiVersion() != 1) throw new LinkageError("Bedplate Crypto C ABI v1 is required.");
    }

    private Native() {}

    static native int abiVersion();
    static native int kemGenerate(long[] output);
    static native void kemFree(long key);
    static native int kemPublic(long key, byte[] output);
    static native int kemEncapsulate(byte[] key, byte[] ciphertext, byte[] secret);
    static native int kemDecapsulate(long key, byte[] ciphertext, byte[] secret);
    static native int signGenerate(long[] output);
    static native void signFree(long key);
    static native int signPublic(long key, byte[] output);
    static native int sign(long key, byte[] message, byte[] signature);
    static native int verify(byte[] key, byte[] message, byte[] signature);
}
