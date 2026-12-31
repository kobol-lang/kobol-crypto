package org.kobol_lang.crypto;

public enum CryptoMechanism {
    CLASSICAL(1),
    HYBRID_PQC(2),
    PQC_ONLY(3);

    private final int wireId;

    CryptoMechanism(int wireId) {
        this.wireId = wireId;
    }

    public int wireId() {
        return wireId;
    }

    public static CryptoMechanism fromWireId(int wireId) {
        for (CryptoMechanism mechanism : values()) {
            if (mechanism.wireId == wireId) {
                return mechanism;
            }
        }
        throw new CryptoException(
            CryptoCodes.INVALID_ARGUMENT,
            "Crypto mechanism ID is not supported: " + wireId
        );
    }
}
