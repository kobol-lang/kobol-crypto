package org.kobol_lang.crypto.pqc.bc;

import org.junit.jupiter.api.Test;
import org.kobol_lang.crypto.CryptoMechanism;
import org.kobol_lang.crypto.CryptoPolicy;
import org.kobol_lang.crypto.KobolCrypto;
import org.kobol_lang.crypto.KobolCryptoRuntime;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PqcOnlyTest {
    @Test
    void roundsTripThroughNativeMechanism() {
        KobolCrypto crypto = KobolPqcOnly.memory();
        crypto.createKey("pqc-key");
        String envelope = KobolCryptoRuntime.protect(
            CryptoMechanism.PQC_ONLY,
            CryptoPolicy.REQUIRE_PQC,
            "pqc-key",
            "customer-42",
            "pqc:only"
        );

        assertEquals(
            "customer-42",
            KobolCryptoRuntime.open(
                CryptoMechanism.PQC_ONLY,
                CryptoPolicy.REQUIRE_PQC,
                "pqc-key",
                envelope,
                "pqc:only"
            )
        );
    }
}
