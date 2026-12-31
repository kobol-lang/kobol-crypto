package org.kobol_lang.crypto;

import java.util.Objects;

public final class CryptoAuditEvent {
    private final String operation;
    private final String keyName;
    private final String keyVersion;
    private final String policy;
    private final String outcome;

    public CryptoAuditEvent(
        String operation,
        String keyName,
        String keyVersion,
        String policy,
        String outcome
    ) {
        this.operation = Objects.requireNonNull(operation, "operation is required");
        this.keyName = Objects.requireNonNull(keyName, "keyName is required");
        this.keyVersion = Objects.requireNonNull(keyVersion, "keyVersion is required");
        this.policy = Objects.requireNonNull(policy, "policy is required");
        this.outcome = Objects.requireNonNull(outcome, "outcome is required");
    }

    public String operation() {
        return operation;
    }

    public String keyName() {
        return keyName;
    }

    public String keyVersion() {
        return keyVersion;
    }

    public String policy() {
        return policy;
    }

    public String outcome() {
        return outcome;
    }
}
