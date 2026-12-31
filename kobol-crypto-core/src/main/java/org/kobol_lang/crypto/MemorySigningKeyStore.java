package org.kobol_lang.crypto;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

public final class MemorySigningKeyStore implements SigningKeyStore {
    private final Map<String, SigningKeyPair> keys =
        new HashMap<String, SigningKeyPair>();

    @Override
    public synchronized SigningKeyPair find(String keyName) {
        requireName(keyName);
        return keys.get(keyName);
    }

    @Override
    public synchronized boolean create(
        String keyName,
        SigningKeyPair keyPair
    ) {
        requireName(keyName);
        Objects.requireNonNull(keyPair, "keyPair is required");
        if (keys.containsKey(keyName)) {
            return false;
        }
        keys.put(keyName, keyPair);
        return true;
    }

    private static void requireName(String name) {
        if (name == null || name.trim().isEmpty()) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Signing key name is required."
            );
        }
    }
}
