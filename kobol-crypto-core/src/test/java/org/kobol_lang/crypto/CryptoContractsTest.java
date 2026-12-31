package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CryptoContractsTest {
    @Test
    void keyPairRejectsBlankMaterial() {
        assertThrows(IllegalArgumentException.class, () -> new HybridKeyPair("", "private"));
    }

    @Test
    void exceptionKeepsStableCode() {
        CryptoException failure = new CryptoException(
            CryptoCodes.DECRYPTION_FAILED,
            "Envelope could not be opened."
        );

        assertEquals(CryptoCodes.DECRYPTION_FAILED, failure.code());
    }

    @Test
    void signingRuntimeScopeRestoresProcessDefault() {
        KobolSigning processDefault = signing();
        KobolSigning scoped = signing();
        processDefault.createKey("default-key");
        scoped.createKey("scoped-key");
        KobolSigningRuntime.configure(processDefault);

        try (KobolSigningRuntime.Scope scope = KobolSigningRuntime.openScope(scoped)) {
            assertTrue(scope != null);
            String signature = KobolSigningRuntime.sign(
                "scoped-key",
                "document",
                "contracts:sign"
            );
            assertTrue(KobolSigningRuntime.verify(
                "scoped-key",
                "document",
                signature,
                "contracts:sign"
            ));
        }

        assertThrows(
            CryptoException.class,
            () -> KobolSigningRuntime.sign("scoped-key", "document", "contracts:sign")
        );
    }

    private static KobolSigning signing() {
        return new KobolSigning(
            new HybridSigner() {
                @Override
                public SigningKeyPair generateKeyPair() {
                    return new SigningKeyPair("public", "private");
                }

                @Override
                public String sign(String privateKey, byte[] content, byte[] context) {
                    return privateKey + ":" + new String(content, java.nio.charset.StandardCharsets.UTF_8);
                }

                @Override
                public boolean verify(
                    String publicKey,
                    byte[] content,
                    String signature,
                    byte[] context
                ) {
                    return ("private:" + new String(content, java.nio.charset.StandardCharsets.UTF_8))
                        .equals(signature);
                }
            },
            new MemorySigningKeyStore()
        );
    }
}
