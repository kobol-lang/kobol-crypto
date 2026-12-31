package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FileHybridKeyStoreTest {
    @Test
    void persistsAndAuthenticatesRotatedKeys() throws Exception {
        Path file = Files.createTempFile("kobol-keys-", ".dat");
        Files.delete(file);
        char[] password = "long test master password".toCharArray();
        FileHybridKeyStore first = new FileHybridKeyStore(file, password);
        first.create("orders", new HybridKeyPair("public-1", "private-1"));
        first.rotate("orders", new HybridKeyPair("public-2", "private-2"));

        FileHybridKeyStore reopened = new FileHybridKeyStore(file, password);

        assertEquals("public-2", reopened.find("orders").publicKey());
        assertEquals("public-1", reopened.find("orders", "1").publicKey());
        assertEquals("2", reopened.currentVersion("orders"));
    }

    @Test
    void wrongMasterPasswordFailsClosed() throws Exception {
        Path file = Files.createTempFile("kobol-keys-", ".dat");
        Files.delete(file);
        new FileHybridKeyStore(
            file,
            "correct password".toCharArray()
        ).create("orders", new HybridKeyPair("public", "private"));

        assertThrows(
            CryptoException.class,
            () -> new FileHybridKeyStore(file, "wrong password".toCharArray())
        );
    }

    @Test
    void missingKeyReturnsNull() throws Exception {
        FileHybridKeyStore store = new FileHybridKeyStore(
            Files.createTempDirectory("kobol-keys").resolve("keys.dat"),
            "master password".toCharArray()
        );

        assertNull(store.find("missing"));
    }
}
