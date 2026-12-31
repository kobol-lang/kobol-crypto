package org.kobol_lang.crypto;

public enum CryptoPolicy {
    REQUIRE_CLASSICAL(1),
    REQUIRE_HYBRID(2),
    ALLOW_CLASSICAL_FALLBACK(3),
    REQUIRE_PQC(4);

    private final int wireId;

    CryptoPolicy(int wireId) {
        this.wireId = wireId;
    }

    public int wireId() {
        return wireId;
    }

    public static CryptoPolicy fromWireId(int wireId) {
        for (CryptoPolicy policy : values()) {
            if (policy.wireId == wireId) {
                return policy;
            }
        }
        throw new CryptoException(
            CryptoCodes.INVALID_ARGUMENT,
            "Crypto policy ID is not supported: " + wireId
        );
    }
}
