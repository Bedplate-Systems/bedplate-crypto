package org.bedplate.crypto.android;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.NoSuchElementException;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** App-private, create-only software key records protected by Android Keystore. */
public final class AndroidKeyStore implements AutoCloseable {
    private static final String PROVIDER = "AndroidKeyStore";
    private static final String CIPHER = "AES/GCM/NoPadding";
    private static final int LIMIT = 1024 * 1024;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private final SQLiteDatabase database;
    private final SecretKey key;
    private final String namespace;

    /** Opens the app's local store. Run on a worker thread. */
    public AndroidKeyStore(Context context, String namespace)
            throws GeneralSecurityException, IOException {
        if (!namespace.matches("[a-z0-9.-]{1,128}")) {
            throw new IllegalArgumentException("Invalid namespace");
        }
        this.namespace = namespace;
        File file = new File(context.getNoBackupFilesDir(), "bedplate-crypto.db");
        database = SQLiteDatabase.openOrCreateDatabase(file, null);
        try {
            key = openKey();
        } catch (GeneralSecurityException | IOException | RuntimeException error) {
            database.close();
            throw error;
        }
    }

    private SecretKey openKey() throws GeneralSecurityException, IOException {
        KeyStore keys = KeyStore.getInstance(PROVIDER);
        keys.load(null);
        database.beginTransaction();
        try {
            database.execSQL("CREATE TABLE IF NOT EXISTS stores (ns TEXT PRIMARY KEY, alias TEXT NOT NULL)");
            database.execSQL("CREATE TABLE IF NOT EXISTS records (ns TEXT, id TEXT, body BLOB NOT NULL, PRIMARY KEY(ns,id))");
            SecretKey result;
            try (Cursor cursor = database.rawQuery("SELECT alias FROM stores WHERE ns=?",
                    new String[]{namespace})) {
                if (cursor.moveToFirst()) {
                    result = (SecretKey) keys.getKey(cursor.getString(0), null);
                    if (result == null) {
                        throw new GeneralSecurityException("Store key unavailable");
                    }
                } else {
                    String alias = "org.bedplate.crypto." + UUID.randomUUID();
                    KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
                    generator.init(new KeyGenParameterSpec.Builder(alias,
                            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setRandomizedEncryptionRequired(true)
                            .setKeySize(256).build());
                    result = generator.generateKey();
                    database.execSQL("INSERT INTO stores(ns,alias) VALUES(?,?)", new Object[]{namespace, alias});
                }
            }
            database.setTransactionSuccessful();
            return result;
        } finally {
            database.endTransaction();
        }
    }

    private byte[] context(String id) {
        if (!id.matches("[a-z0-9-]{1,64}")) {
            throw new IllegalArgumentException("Invalid key ID");
        }
        return ("Bedplate Android v1/" + namespace + "/" + id).getBytes(StandardCharsets.US_ASCII);
    }

    /** Inserts once. Zero expiration means no expiry. Duplicate IDs raise SQLiteConstraintException. */
    public void insert(String id, byte[] secret, long expiresAtSeconds) throws GeneralSecurityException {
        if (secret.length == 0 || secret.length > LIMIT || expiresAtSeconds < 0) {
            throw new IllegalArgumentException("Invalid key size or expiration");
        }
        byte[] aad = context(id);
        Cipher cipher = Cipher.getInstance(CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.updateAAD(aad);
        byte[] iv = cipher.getIV();
        if (iv.length != IV_BYTES) {
            throw new GeneralSecurityException("Unexpected GCM IV length");
        }
        byte[] clear = ByteBuffer.allocate(8 + secret.length).putLong(expiresAtSeconds).put(secret).array();
        byte[] encrypted;
        try {
            encrypted = cipher.doFinal(clear);
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
        ContentValues values = new ContentValues();
        values.put("ns", namespace);
        values.put("id", id);
        values.put("body", ByteBuffer.allocate(1 + iv.length + encrypted.length)
                .put((byte) 1).put(iv).put(encrypted).array());
        database.insertOrThrow("records", null, values);
    }

    /** Returns authenticated bytes owned by the caller. Wipe them after use. */
    public byte[] load(String id) throws GeneralSecurityException {
        byte[] aad = context(id);
        byte[] body;
        try (Cursor cursor = database.rawQuery(
                "SELECT CASE WHEN length(body) <= CAST(? AS INTEGER) THEN body END FROM records WHERE ns=? AND id=?",
                new String[]{Integer.toString(LIMIT + 37), namespace, id})) {
            if (!cursor.moveToFirst()) {
                throw new NoSuchElementException("Missing key");
            }
            body = cursor.getBlob(0);
        }
        if (body == null || body.length < 38 || body[0] != 1) {
            throw new GeneralSecurityException("Invalid record");
        }
        Cipher cipher = Cipher.getInstance(CIPHER);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, body, 1, IV_BYTES));
        cipher.updateAAD(aad);
        byte[] clear = cipher.doFinal(body, 1 + IV_BYTES, body.length - 1 - IV_BYTES);
        try {
            long expiry = ByteBuffer.wrap(clear).getLong();
            if (expiry != 0 && expiry <= System.currentTimeMillis() / 1000) {
                throw new GeneralSecurityException("Key expired");
            }
            return Arrays.copyOfRange(clear, 8, clear.length);
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    /** Deletes one record. Returns false if the ID was absent. */
    public boolean remove(String id) {
        context(id);
        return database.delete("records", "ns=? AND id=?", new String[]{namespace, id}) == 1;
    }

    /** Releases the database handle. The Keystore key persists across opens. */
    @Override public void close() {
        database.close();
    }
}
