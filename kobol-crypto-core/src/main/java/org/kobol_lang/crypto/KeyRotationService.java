package org.kobol_lang.crypto;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

public final class KeyRotationService {
    private final HybridKeyStore store;
    private final HybridCipher cipher;
    private final Clock clock;

    public KeyRotationService(
        HybridKeyStore store,
        HybridCipher cipher,
        Clock clock
    ) {
        this.store = Objects.requireNonNull(store, "store is required");
        this.cipher = Objects.requireNonNull(cipher, "cipher is required");
        this.clock = Objects.requireNonNull(clock, "clock is required");
    }

    public boolean rotateIfDue(
        String keyName,
        Instant generatedAt,
        RotationPolicy policy
    ) {
        Objects.requireNonNull(policy, "policy is required");
        if (!policy.isDue(generatedAt, clock.instant())) {
            return false;
        }
        store.rotate(keyName, cipher.generateKeyPair());
        return true;
    }
}
