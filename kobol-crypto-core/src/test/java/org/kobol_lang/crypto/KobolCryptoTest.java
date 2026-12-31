package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class KobolCryptoTest {
    @Test
    void protectsTextByKeyName() {
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        crypto.createKey("customer-key");

        String envelope = crypto.protect(
            "hybrid-required",
            "customer-key",
            "customer-42",
            "orders:customer"
        );

        assertEquals(
            "customer-42",
            crypto.open("hybrid-required", "customer-key", envelope, "orders:customer")
        );
    }

    @Test
    void runtimeScopesAreNestedAndRestoreTheProcessDefault() {
        KobolCrypto processDefault = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        KobolCrypto scoped = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        processDefault.createKey("default-key");
        scoped.createKey("scoped-key");
        KobolCryptoRuntime.configure(processDefault);

        try (KobolCryptoRuntime.Scope scope = KobolCryptoRuntime.openScope(scoped)) {
            org.junit.jupiter.api.Assertions.assertTrue(scope != null);
            String envelope = KobolCryptoRuntime.protect(
                CryptoMechanism.HYBRID_PQC,
                CryptoPolicy.REQUIRE_HYBRID,
                "scoped-key",
                "scoped",
                "scope:test"
            );
            assertEquals(
                "scoped",
                KobolCryptoRuntime.open(
                    CryptoMechanism.HYBRID_PQC,
                    CryptoPolicy.REQUIRE_HYBRID,
                    "scoped-key",
                    envelope,
                    "scope:test"
                )
            );
        }

        assertThrows(
            CryptoException.class,
            () -> KobolCryptoRuntime.protect(
                CryptoMechanism.HYBRID_PQC,
                CryptoPolicy.REQUIRE_HYBRID,
                "scoped-key",
                "must fail",
                "scope:test"
            )
        );
    }

    @Test
    void rejectsMissingKeyWithoutCreatingOne() {
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> crypto.protect(
                "hybrid-required",
                "missing-key",
                "value",
                "purpose"
            )
        );

        assertEquals(CryptoCodes.KEY_NOT_FOUND, failure.code());
    }

    @Test
    void rejectsUnsupportedPolicy() {
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        crypto.createKey("key");

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> crypto.protect(
                "classical-only",
                "key",
                "value",
                "purpose"
            )
        );

        assertEquals(CryptoCodes.POLICY_UNSUPPORTED, failure.code());
    }

    @Test
    void rotatedKeyStillOpensOldEnvelope() {
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        crypto.createKey("customer-key");
        String oldEnvelope = crypto.protect(
            "hybrid-required",
            "customer-key",
            "old",
            "orders:customer"
        );

        assertEquals("2", crypto.rotateKey("customer-key"));
        assertEquals(
            "old",
            crypto.open(
                "hybrid-required",
                "customer-key",
                oldEnvelope,
                "orders:customer"
            )
        );
    }

    @Test
    void recordsSafeLifecycleAuditEvents() {
        List<CryptoAuditEvent> events = new ArrayList<>();
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID,
            events::add
        );
        crypto.createKey("customer-key");
        String envelope = crypto.protect(
            "hybrid-required",
            "customer-key",
            "secret",
            "orders:customer"
        );
        crypto.open(
            "hybrid-required",
            "customer-key",
            envelope,
            "orders:customer"
        );

        assertEquals(3, events.size());
        assertEquals("CREATE_KEY", events.get(0).operation());
        assertEquals("PROTECT", events.get(1).operation());
        assertEquals("OPEN", events.get(2).operation());
        assertEquals("customer-key", events.get(1).keyName());
        assertEquals("1", events.get(1).keyVersion());
    }

    @Test
    void rejectsMechanismPolicyMismatchAgainstEnvelope() {
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        crypto.createKey("customer-key");
        String envelope = crypto.protect(
            CryptoMechanism.HYBRID_PQC,
            CryptoPolicy.REQUIRE_HYBRID,
            "customer-key",
            "secret",
            "orders:customer"
        );

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> crypto.open(
                CryptoMechanism.PQC_ONLY,
                CryptoPolicy.REQUIRE_PQC,
                "customer-key",
                envelope,
                "orders:customer"
            )
        );

        assertEquals(CryptoCodes.POLICY_UNSUPPORTED, failure.code());
    }

    @Test
    void bytesAndStreamFacadesRoundTrip() throws Exception {
        KobolCrypto crypto = new KobolCrypto(
            new TestCipher(),
            new MemoryHybridKeyStore(),
            CryptoPolicy.REQUIRE_HYBRID
        );
        crypto.createKey("binary-key");
        byte[] bytes = new byte[] {0, 1, 2, 127};
        byte[] protectedBytes = crypto.protectBytes(
            CryptoMechanism.HYBRID_PQC,
            CryptoPolicy.REQUIRE_HYBRID,
            "binary-key",
            bytes,
            "binary"
        );
        org.junit.jupiter.api.Assertions.assertArrayEquals(
            bytes,
            crypto.openBytes(
                CryptoMechanism.HYBRID_PQC,
                CryptoPolicy.REQUIRE_HYBRID,
                "binary-key",
                protectedBytes,
                "binary"
            )
        );

        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        crypto.protect(
            CryptoMechanism.HYBRID_PQC,
            CryptoPolicy.REQUIRE_HYBRID,
            "binary-key",
            new ByteArrayInputStream(bytes),
            encrypted,
            "stream"
        );
        ByteArrayOutputStream opened = new ByteArrayOutputStream();
        crypto.open(
            CryptoMechanism.HYBRID_PQC,
            CryptoPolicy.REQUIRE_HYBRID,
            "binary-key",
            new ByteArrayInputStream(encrypted.toByteArray()),
            opened,
            "stream"
        );
        org.junit.jupiter.api.Assertions.assertArrayEquals(
            bytes,
            opened.toByteArray()
        );
    }

    private static final class TestCipher implements HybridCipher {
        @Override
        public CryptoMechanism mechanism() {
            return CryptoMechanism.HYBRID_PQC;
        }

        @Override
        public CryptoPolicy policy() {
            return CryptoPolicy.REQUIRE_HYBRID;
        }

        @Override
        public HybridKeyPair generateKeyPair() {
            return new HybridKeyPair("public", "private");
        }

        @Override
        public String encrypt(String publicKey, byte[] plaintext, byte[] context) {
            return Base64.getEncoder().encodeToString(plaintext);
        }

        @Override
        public byte[] decrypt(String privateKey, String envelope, byte[] context) {
            return Base64.getDecoder().decode(envelope);
        }

        @Override
        public void encrypt(
            String publicKey,
            InputStream plaintext,
            OutputStream ciphertext,
            byte[] context
        ) {
            try {
                copy(plaintext, ciphertext);
            } catch (Exception failure) {
                throw new RuntimeException(failure);
            }
        }

        @Override
        public void decrypt(
            String privateKey,
            InputStream ciphertext,
            OutputStream plaintext,
            byte[] context
        ) {
            try {
                copy(ciphertext, plaintext);
            } catch (Exception failure) {
                throw new RuntimeException(failure);
            }
        }

        private void copy(InputStream input, OutputStream output) throws Exception {
            byte[] buffer = new byte[32];
            int read;
            while ((read = input.read(buffer)) != -1) {
                output.write(buffer, 0, read);
            }
        }
    }
}
