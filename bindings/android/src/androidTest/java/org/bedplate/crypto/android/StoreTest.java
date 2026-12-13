package org.bedplate.crypto.android;

import android.content.Context;
import android.database.sqlite.SQLiteConstraintException;
import android.database.sqlite.SQLiteDatabase;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import java.io.File;
import java.security.GeneralSecurityException;
import java.util.NoSuchElementException;
import java.util.UUID;
import static org.junit.Assert.*;

public class StoreTest {
    @Test public void lifecycle() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String namespace = UUID.randomUUID().toString();
        byte[] fixture = {0, 1, 2, -1};
        try (AndroidKeyStore store = new AndroidKeyStore(context, namespace)) {
            store.insert("first", fixture, 0);
            store.insert("second", fixture, 0);
            store.insert("old", fixture, 1);
            assertThrows(SQLiteConstraintException.class, () -> store.insert("first", new byte[]{3}, 0));
            assertThrows(GeneralSecurityException.class, () -> store.load("old"));
            assertThrows(IllegalArgumentException.class, () -> store.insert("bad/id", fixture, 0));
        }
        try (AndroidKeyStore store = new AndroidKeyStore(context, namespace);
             AndroidKeyStore other = new AndroidKeyStore(context, namespace + ".other")) {
            assertArrayEquals(fixture, store.load("first"));
            assertThrows(NoSuchElementException.class, () -> other.load("first"));
            File file = new File(context.getNoBackupFilesDir(), "bedplate-crypto.db");
            try (SQLiteDatabase db = SQLiteDatabase.openOrCreateDatabase(file, null)) {
                db.execSQL("UPDATE records SET body=(SELECT body FROM records WHERE ns=? AND id='first') WHERE ns=? AND id='second'",
                        new Object[]{namespace, namespace});
            }
            assertThrows(GeneralSecurityException.class, () -> store.load("second"));
            assertTrue(store.remove("first"));
            assertFalse(store.remove("first"));
            assertThrows(NoSuchElementException.class, () -> store.load("first"));
        }
    }
}
