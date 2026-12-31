package org.kobol_lang.crypto;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

public final class RotationPolicy {
    private final Duration maximumAge;

    public RotationPolicy(Duration maximumAge) {
        this.maximumAge = Objects.requireNonNull(maximumAge, "maximumAge is required");
        if (maximumAge.isZero() || maximumAge.isNegative()) {
            throw new IllegalArgumentException("maximumAge must be positive");
        }
    }

    public boolean isDue(Instant generatedAt, Instant now) {
        Objects.requireNonNull(generatedAt, "generatedAt is required");
        Objects.requireNonNull(now, "now is required");
        return generatedAt.plus(maximumAge).isBefore(now)
            || generatedAt.plus(maximumAge).equals(now);
    }
}
