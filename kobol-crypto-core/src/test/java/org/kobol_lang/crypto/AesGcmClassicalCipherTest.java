package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AesGcmClassicalCipherTest {
    @Test
    void roundsTripTextBytesAndStreams() throws Exception {
        AesGcmClassicalCipher cipher = new AesGcmClassicalCipher();
        HybridKeyPair keys = cipher.generateKeyPair();
        byte[] plaintext = new byte[] {0, 1, 2, 127};
        String contextText = "orders:classic";
        byte[] context = contextText.getBytes("UTF-8");

        String envelope = cipher.encrypt(
            keys.publicKey(),
            plaintext,
            context
        );
        assertArrayEquals(
            plaintext,
            cipher.decrypt(keys.privateKey(), envelope, context)
        );

        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        cipher.encrypt(
            keys.publicKey(),
            new ByteArrayInputStream(plaintext),
            encrypted,
            context
        );
        ByteArrayOutputStream opened = new ByteArrayOutputStream();
        cipher.decrypt(
            keys.privateKey(),
            new ByteArrayInputStream(encrypted.toByteArray()),
            opened,
            context
        );
        assertArrayEquals(plaintext, opened.toByteArray());
    }

    @Test
    void worksWithManagedFileStore() throws Exception {
        Path file = Files.createTempDirectory("kobol-classical")
            .resolve("keys.dat");
        char[] password = "long classical master password".toCharArray();
        KobolCrypto crypto = KobolClassical.create(
            new FileHybridKeyStore(file, password)
        );
        crypto.createKey("classic-key");

        String envelope = crypto.protect(
            CryptoMechanism.CLASSICAL,
            CryptoPolicy.REQUIRE_CLASSICAL,
            "classic-key",
            "value",
            "orders:classic"
        );
        KobolClassical.create(new FileHybridKeyStore(file, password));

        assertEquals(
            "value",
            KobolCryptoRuntime.open(
                CryptoMechanism.CLASSICAL,
                CryptoPolicy.REQUIRE_CLASSICAL,
                "classic-key",
                envelope,
                "orders:classic"
            )
        );
    }

    @Test
    void rejectsTampering() throws Exception {
        AesGcmClassicalCipher cipher = new AesGcmClassicalCipher();
        HybridKeyPair keys = cipher.generateKeyPair();
        byte[] context = "ctx".getBytes("UTF-8");
        byte[] envelope = java.util.Base64.getDecoder().decode(
            cipher.encrypt(keys.publicKey(), "secret".getBytes("UTF-8"), context)
        );
        envelope[envelope.length - 1] ^= 1;

        assertThrows(
            CryptoException.class,
            () -> cipher.decrypt(
                keys.privateKey(),
                java.util.Base64.getEncoder().encodeToString(envelope),
                context
            )
        );
    }
}
