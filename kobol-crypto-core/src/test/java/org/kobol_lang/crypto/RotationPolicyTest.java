package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RotationPolicyTest {
    @Test
    void rotatesAtMaximumAge() {
        Instant now = Instant.parse("2026-12-30T00:00:00Z");
        HybridKeyStore store = new MemoryHybridKeyStore();
        HybridCipher cipher = new AesGcmClassicalCipher();
        store.create("key", cipher.generateKeyPair());
        KeyRotationService service = new KeyRotationService(
            store,
            cipher,
            Clock.fixed(now, ZoneOffset.UTC)
        );
        RotationPolicy policy = new RotationPolicy(Duration.ofDays(30));

        assertFalse(service.rotateIfDue(
            "key",
            now.minus(Duration.ofDays(29)),
            policy
        ));
        assertTrue(service.rotateIfDue(
            "key",
            now.minus(Duration.ofDays(30)),
            policy
        ));
    }
}
