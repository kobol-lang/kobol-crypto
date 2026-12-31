package org.kobol_lang.crypto.pqc.bc;

import org.kobol_lang.crypto.CryptoPolicy;
import org.kobol_lang.crypto.HybridKeyStore;
import org.kobol_lang.crypto.KobolCrypto;
import org.kobol_lang.crypto.KobolCryptoRuntime;
import org.kobol_lang.crypto.MemoryHybridKeyStore;

public final class KobolPqcOnly {
    private static final BouncyCastlePqcOnlyCipher CIPHER =
        new BouncyCastlePqcOnlyCipher();

    private KobolPqcOnly() {
    }

    public static KobolCrypto memory() {
        return create(new MemoryHybridKeyStore());
    }

    public static KobolCrypto create(HybridKeyStore store) {
        KobolCrypto crypto = new KobolCrypto(
            CIPHER,
            store,
            CryptoPolicy.REQUIRE_PQC
        );
        KobolCryptoRuntime.configure(crypto);
        return crypto;
    }
}
