package org.kobol_lang.crypto;

import java.util.Objects;

public final class SigningKeyPair {
    private final String publicKey;
    private final String privateKey;

    public SigningKeyPair(String publicKey, String privateKey) {
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey is required");
        this.privateKey = Objects.requireNonNull(privateKey, "privateKey is required");
        if (publicKey.isEmpty() || privateKey.isEmpty()) {
            throw new IllegalArgumentException("Signing keys are required");
        }
    }

    public String publicKey() {
        return publicKey;
    }

    public String privateKey() {
        return privateKey;
    }
}
