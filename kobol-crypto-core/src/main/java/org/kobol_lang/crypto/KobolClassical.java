package org.kobol_lang.crypto;

public final class KobolClassical {
    private static final AesGcmClassicalCipher CIPHER =
        new AesGcmClassicalCipher();

    private KobolClassical() {
    }

    public static KobolCrypto memory() {
        return create(new MemoryHybridKeyStore());
    }

    public static KobolCrypto create(HybridKeyStore keyStore) {
        KobolCrypto crypto = new KobolCrypto(
            CIPHER,
            keyStore,
            CryptoPolicy.REQUIRE_CLASSICAL
        );
        KobolCryptoRuntime.configure(crypto);
        return crypto;
    }
}
