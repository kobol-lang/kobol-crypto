package org.kobol_lang.crypto;

import java.util.Objects;

public final class HybridKeyPair {
    private final String publicKey;
    private final String privateKey;

    public HybridKeyPair(String publicKey, String privateKey) {
        this.publicKey = requireText(publicKey, "publicKey");
        this.privateKey = requireText(privateKey, "privateKey");
    }

    public String publicKey() {
        return publicKey;
    }

    public String privateKey() {
        return privateKey;
    }

    private static String requireText(String value, String name) {
        Objects.requireNonNull(value, name + " is required");
        if (value.trim().isEmpty()) {
            throw new IllegalArgumentException(name + " is blank");
        }
        return value;
    }
}
