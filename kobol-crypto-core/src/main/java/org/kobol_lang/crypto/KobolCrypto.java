package org.kobol_lang.crypto;

import java.nio.charset.StandardCharsets;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Objects;

/**
 * Plain-language facade that hides key material and byte-oriented crypto APIs.
 */
public final class KobolCrypto {
    private final HybridCipher cipher;
    private final HybridKeyStore keyStore;
    private final CryptoPolicy policy;
    private final CryptoAuditSink audit;

    public KobolCrypto(
        HybridCipher cipher,
        HybridKeyStore keyStore,
        CryptoPolicy policy
    ) {
        this(cipher, keyStore, policy, CryptoAuditSink.NONE);
    }

    public KobolCrypto(
        HybridCipher cipher,
        HybridKeyStore keyStore,
        CryptoPolicy policy,
        CryptoAuditSink audit
    ) {
        this.cipher = Objects.requireNonNull(cipher, "cipher is required");
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore is required");
        this.policy = Objects.requireNonNull(policy, "policy is required");
        this.audit = Objects.requireNonNull(audit, "audit is required");
        if (cipher.policy() != policy) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                "Crypto provider does not support policy " + policy + "."
            );
        }
    }

    public CryptoPolicy policy() {
        return policy;
    }

    public CryptoMechanism mechanism() {
        return cipher.mechanism();
    }

    public void createKey(String keyName) {
        requireText(keyName, "keyName");
        if (keyStore.find(keyName) != null) {
            throw new CryptoException(
                CryptoCodes.KEY_ALREADY_EXISTS,
                "Key already exists: " + keyName
            );
        }
        if (!keyStore.create(keyName, cipher.generateKeyPair())) {
            throw new CryptoException(
                CryptoCodes.KEY_ALREADY_EXISTS,
                "Key already exists: " + keyName
            );
        }
        audit.record(new CryptoAuditEvent(
            "CREATE_KEY",
            keyName,
            keyStore.currentVersion(keyName),
            policy.name(),
            "SUCCESS"
        ));
    }

    public String rotateKey(String keyName) {
        requireText(keyName, "keyName");
        String version = keyStore.rotate(keyName, cipher.generateKeyPair());
        audit.record(new CryptoAuditEvent(
            "ROTATE_KEY",
            keyName,
            version,
            policy.name(),
            "SUCCESS"
        ));
        return version;
    }

    public String protect(
        String policyName,
        String keyName,
        String plaintext,
        String purpose
    ) {
        return protect(
            CryptoMechanism.HYBRID_PQC,
            requirePolicy(policyName),
            keyName,
            plaintext,
            purpose
        );
    }

    public String protect(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String keyName,
        String plaintext,
        String purpose
    ) {
        requireSelection(mechanism, requestedPolicy);
        String version = keyStore.currentVersion(keyName);
        HybridKeyPair pair = findKey(keyName, version);
        requireText(plaintext, "plaintext");
        String encrypted = cipher.encrypt(
            pair.publicKey(),
            plaintext.getBytes(StandardCharsets.UTF_8),
            authenticatedContext(mechanism, requestedPolicy, purpose, keyName, version)
        );
        String envelope = NamedCryptoEnvelope.encode(
            keyName,
            version,
            mechanism,
            requestedPolicy,
            encrypted
        );
        audit.record(new CryptoAuditEvent(
            "PROTECT",
            keyName,
            version,
            policy.name(),
            "SUCCESS"
        ));
        return envelope;
    }

    public String open(
        String policyName,
        String keyName,
        String envelope,
        String purpose
    ) {
        return open(
            CryptoMechanism.HYBRID_PQC,
            requirePolicy(policyName),
            keyName,
            envelope,
            purpose
        );
    }

    public String open(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String keyName,
        String envelope,
        String purpose
    ) {
        requireSelection(mechanism, requestedPolicy);
        NamedCryptoEnvelope.Decoded decoded = NamedCryptoEnvelope.decode(envelope);
        requireExpectedKey(keyName, decoded.keyName());
        requireExpectedMechanism(mechanism, decoded.mechanism());
        requireExpectedPolicy(requestedPolicy, decoded.policy());
        HybridKeyPair pair = findKey(keyName, decoded.keyVersion());
        byte[] plaintext = cipher.decrypt(
            pair.privateKey(),
            decoded.encrypted(),
            authenticatedContext(
                mechanism,
                requestedPolicy,
                purpose,
                keyName,
                decoded.keyVersion()
            )
        );
        try {
            String value = new String(plaintext, StandardCharsets.UTF_8);
            audit.record(new CryptoAuditEvent(
                "OPEN",
                keyName,
                decoded.keyVersion(),
                policy.name(),
                "SUCCESS"
            ));
            return value;
        } finally {
            java.util.Arrays.fill(plaintext, (byte) 0);
        }
    }

    public byte[] protectBytes(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String keyName,
        byte[] plaintext,
        String purpose
    ) {
        requireSelection(mechanism, requestedPolicy);
        if (plaintext == null || plaintext.length == 0) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "plaintext is required."
            );
        }
        String version = keyStore.currentVersion(keyName);
        HybridKeyPair pair = findKey(keyName, version);
        String encrypted = cipher.encrypt(
            pair.publicKey(),
            plaintext,
            authenticatedContext(mechanism, requestedPolicy, purpose, keyName, version)
        );
        return NamedCryptoEnvelope.encode(
            keyName,
            version,
            mechanism,
            requestedPolicy,
            encrypted
        ).getBytes(StandardCharsets.US_ASCII);
    }

    public byte[] openBytes(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String keyName,
        byte[] envelope,
        String purpose
    ) {
        requireSelection(mechanism, requestedPolicy);
        if (envelope == null || envelope.length == 0) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "envelope is required."
            );
        }
        NamedCryptoEnvelope.Decoded decoded = NamedCryptoEnvelope.decode(
            new String(envelope, StandardCharsets.US_ASCII)
        );
        requireExpectedKey(keyName, decoded.keyName());
        requireExpectedMechanism(mechanism, decoded.mechanism());
        requireExpectedPolicy(requestedPolicy, decoded.policy());
        HybridKeyPair pair = findKey(keyName, decoded.keyVersion());
        return cipher.decrypt(
            pair.privateKey(),
            decoded.encrypted(),
            authenticatedContext(
                mechanism,
                requestedPolicy,
                purpose,
                keyName,
                decoded.keyVersion()
            )
        );
    }

    public void protect(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String keyName,
        InputStream plaintext,
        OutputStream ciphertext,
        String purpose
    ) {
        requireSelection(mechanism, requestedPolicy);
        Objects.requireNonNull(plaintext, "plaintext is required");
        Objects.requireNonNull(ciphertext, "ciphertext is required");
        String version = keyStore.currentVersion(keyName);
        HybridKeyPair pair = findKey(keyName, version);
        NamedCryptoEnvelope.writeHeader(
            ciphertext,
            keyName,
            version,
            mechanism,
            requestedPolicy
        );
        cipher.encrypt(
            pair.publicKey(),
            plaintext,
            ciphertext,
            authenticatedContext(
                mechanism,
                requestedPolicy,
                purpose,
                keyName,
                version
            )
        );
        audit.record(new CryptoAuditEvent(
            "PROTECT_STREAM",
            keyName,
            version,
            requestedPolicy.name(),
            "SUCCESS"
        ));
    }

    public void open(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String keyName,
        InputStream ciphertext,
        OutputStream plaintext,
        String purpose
    ) {
        requireSelection(mechanism, requestedPolicy);
        Objects.requireNonNull(ciphertext, "ciphertext is required");
        Objects.requireNonNull(plaintext, "plaintext is required");
        NamedCryptoEnvelope.Decoded header = NamedCryptoEnvelope.readHeader(ciphertext);
        requireExpectedKey(keyName, header.keyName());
        requireExpectedMechanism(mechanism, header.mechanism());
        requireExpectedPolicy(requestedPolicy, header.policy());
        HybridKeyPair pair = findKey(keyName, header.keyVersion());
        cipher.decrypt(
            pair.privateKey(),
            ciphertext,
            plaintext,
            authenticatedContext(
                mechanism,
                requestedPolicy,
                purpose,
                keyName,
                header.keyVersion()
            )
        );
        audit.record(new CryptoAuditEvent(
            "OPEN_STREAM",
            keyName,
            header.keyVersion(),
            requestedPolicy.name(),
            "SUCCESS"
        ));
    }

    private HybridKeyPair findKey(String keyName, String version) {
        requireText(keyName, "keyName");
        HybridKeyPair pair = version == null
            ? keyStore.find(keyName)
            : keyStore.find(keyName, version);
        if (pair == null) {
            throw new CryptoException(
                CryptoCodes.KEY_NOT_FOUND,
                "Key was not found: " + keyName
            );
        }
        return pair;
    }

    private static byte[] authenticatedContext(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy,
        String purpose,
        String keyName,
        String keyVersion
    ) {
        String text = mechanism.wireId()
            + "\n"
            + requestedPolicy.wireId()
            + "\n"
            + requireText(purpose, "purpose")
            + '\n'
            + requireText(keyName, "keyName")
            + '\n'
            + requireText(keyVersion, "keyVersion");
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static void requireExpectedKey(String expected, String actual) {
        requireText(expected, "keyName");
        if (!expected.equals(actual)) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Envelope key name does not match the requested key."
            );
        }
    }

    private CryptoPolicy requirePolicy(String policyName) {
        String required = requireText(policyName, "policyName")
            .trim()
            .toUpperCase(java.util.Locale.ROOT)
            .replace('-', '_')
            .replace("HYBRID_REQUIRED", "REQUIRE_HYBRID");
        try {
            CryptoPolicy requested = CryptoPolicy.valueOf(required);
            if (requested != policy) {
                throw new CryptoException(
                    CryptoCodes.POLICY_UNSUPPORTED,
                    "Policy is not supported: " + policyName
                );
            }
            return requested;
        } catch (IllegalArgumentException failure) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                "Policy is not supported: " + policyName,
                failure
            );
        }
    }

    private void requireSelection(
        CryptoMechanism mechanism,
        CryptoPolicy requestedPolicy
    ) {
        if (mechanism == null || requestedPolicy == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Mechanism and policy are required."
            );
        }
        if (mechanism != cipher.mechanism() || requestedPolicy != policy) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                "Unsupported crypto selection: "
                    + mechanism + " / " + requestedPolicy
            );
        }
    }

    private static void requireExpectedMechanism(
        CryptoMechanism expected,
        CryptoMechanism actual
    ) {
        if (expected != actual) {
            throw new CryptoException(
                CryptoCodes.ENVELOPE_MISMATCH,
                "Envelope mechanism does not match the requested mechanism."
            );
        }
    }

    private static void requireExpectedPolicy(
        CryptoPolicy expected,
        CryptoPolicy actual
    ) {
        if (expected != actual) {
            throw new CryptoException(
                CryptoCodes.ENVELOPE_MISMATCH,
                "Envelope policy does not match the requested policy."
            );
        }
    }

    private static String requireText(String value, String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                name + " is required."
            );
        }
        return value;
    }
}
