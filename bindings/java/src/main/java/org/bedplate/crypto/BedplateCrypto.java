package org.bedplate.crypto;

import java.lang.ref.Cleaner;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.function.LongConsumer;

public final class BedplateCrypto {
    private static final Cleaner CLEANER = Cleaner.create();
    private BedplateCrypto() {}

    /** A native failure with a stable C ABI status code. */
    public static final class CryptoException extends GeneralSecurityException {
        private final int status;
        CryptoException(int status) {
            super("Bedplate Crypto native status " + status);
            this.status = status;
        }
        public int status() { return status; }
    }

    private static void check(int status) throws CryptoException {
        if (status != 0) throw new CryptoException(status);
    }

    private static final class NativeKey implements Runnable {
        private long handle;
        private final LongConsumer free;

        NativeKey(long handle, LongConsumer free) {
            this.handle = handle;
            this.free = free;
        }

        long handle() {
            if (handle == 0) throw new IllegalStateException("Key is closed");
            return handle;
        }

        @Override public synchronized void run() {
            if (handle != 0) {
                free.accept(handle);
                handle = 0;
            }
        }
    }

    /** Managed shared-secret bytes. Close upon final use. */
    public static final class SharedSecret implements AutoCloseable {
        private byte[] bytes;

        private SharedSecret(byte[] bytes) { this.bytes = bytes; }

        /** Makes an explicit copy of the secret. Wipe that copy after its final use. */
        public synchronized byte[] export() {
            if (bytes == null) throw new IllegalStateException("Shared secret is closed");
            return bytes.clone();
        }

        @Override public synchronized void close() {
            if (bytes != null) {
                Arrays.fill(bytes, (byte) 0);
                bytes = null;
            }
        }
    }

    /** Raw ciphertext and its shared secret. Close the shared secret after using it. */
    public record Encapsulation(byte[] ciphertext, SharedSecret sharedSecret) {}

    /** Generates a native ML-KEM-768 key pair. */
    public static KemKeyPair generateKemKeyPair() throws CryptoException {
        long[] output = new long[1];
        check(Native.kemGenerate(output));
        return new KemKeyPair(output[0]);
    }

    /** Encapsulates a fresh secret to a raw, validated FIPS 203 public key. */
    public static Encapsulation encapsulate(byte[] publicKey) throws CryptoException {
        byte[] ciphertext = new byte[1088];
        byte[] secret = new byte[32];
        check(Native.kemEncapsulate(publicKey, ciphertext, secret));
        return new Encapsulation(ciphertext, new SharedSecret(secret));
    }

    /** An opaque ML-KEM-768 key pair, owned by this object. */
    public static final class KemKeyPair implements AutoCloseable {
        private final NativeKey state;
        private final Cleaner.Cleanable cleanable;

        private KemKeyPair(long handle) {
            state = new NativeKey(handle, Native::kemFree);
            cleanable = CLEANER.register(this, state);
        }

        /** Exports the standardized raw FIPS 203 public key. */
        public byte[] publicKey() throws CryptoException {
            byte[] output = new byte[1184];
            synchronized (state) { check(Native.kemPublic(state.handle(), output)); }
            return output;
        }

        /** Recovers a secret. The protocol must perform key confirmation. */
        public SharedSecret decapsulate(byte[] ciphertext) throws CryptoException {
            byte[] output = new byte[32];
            synchronized (state) { check(Native.kemDecapsulate(state.handle(), ciphertext, output)); }
            return new SharedSecret(output);
        }

        @Override public void close() { cleanable.clean(); }
    }

    /** Generates a native ML-DSA-65 key pair. */
    public static SigningKeyPair generateSigningKeyPair() throws CryptoException {
        long[] output = new long[1];
        check(Native.signGenerate(output));
        return new SigningKeyPair(output[0]);
    }

    /** Verifies pure ML-DSA-65 using empty context. */
    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) throws CryptoException {
        int status = Native.verify(publicKey, message, signature);
        if (status == 3) return false;
        check(status);
        return true;
    }

    /** An opaque ML-DSA-65 key pair, owned by this object. */
    public static final class SigningKeyPair implements AutoCloseable {
        private final NativeKey state;
        private final Cleaner.Cleanable cleanable;

        private SigningKeyPair(long handle) {
            state = new NativeKey(handle, Native::signFree);
            cleanable = CLEANER.register(this, state);
        }

        /** Exports the standardized raw FIPS 204 public key. */
        public byte[] publicKey() throws CryptoException {
            byte[] output = new byte[1952];
            synchronized (state) { check(Native.signPublic(state.handle(), output)); }
            return output;
        }

        /** Signs up to 64 MiB with pure ML-DSA-65 and empty context. */
        public byte[] sign(byte[] message) throws CryptoException {
            byte[] output = new byte[3309];
            synchronized (state) { check(Native.sign(state.handle(), message, output)); }
            return output;
        }

        @Override public void close() { cleanable.clean(); }
    }
}
