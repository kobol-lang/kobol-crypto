package org.kobol_lang.crypto;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Process-local key store for tests and local examples.
 *
 * <p>Use a managed secret store in production. This implementation loses keys
 * when the process exits and does not protect memory from inspection.</p>
 */
public final class MemoryHybridKeyStore implements HybridKeyStore {
    private final Map<String, Integer> currentVersions = new HashMap<>();
    private final Map<String, HybridKeyPair> keys = new HashMap<>();

    @Override
    public synchronized HybridKeyPair find(String keyName) {
        requireKeyName(keyName);
        Integer version = currentVersions.get(keyName);
        return version == null ? null : keys.get(storageKey(keyName, version.toString()));
    }

    @Override
    public synchronized boolean create(String keyName, HybridKeyPair keyPair) {
        requireKeyName(keyName);
        Objects.requireNonNull(keyPair, "keyPair is required");
        if (currentVersions.containsKey(keyName)) {
            return false;
        }
        currentVersions.put(keyName, 1);
        keys.put(storageKey(keyName, "1"), keyPair);
        return true;
    }

    @Override
    public synchronized String currentVersion(String keyName) {
        requireKeyName(keyName);
        Integer version = currentVersions.get(keyName);
        return version == null ? null : version.toString();
    }

    @Override
    public synchronized HybridKeyPair find(String keyName, String version) {
        requireKeyName(keyName);
        requireVersion(version);
        return keys.get(storageKey(keyName, version));
    }

    @Override
    public synchronized String rotate(String keyName, HybridKeyPair keyPair) {
        requireKeyName(keyName);
        Objects.requireNonNull(keyPair, "keyPair is required");
        Integer current = currentVersions.get(keyName);
        if (current == null) {
            throw new CryptoException(
                CryptoCodes.KEY_NOT_FOUND,
                "Key was not found: " + keyName
            );
        }
        if (current == Integer.MAX_VALUE) {
            throw new CryptoException(
                CryptoCodes.KEY_ROTATION_FAILED,
                "Key version limit reached: " + keyName
            );
        }
        String next = Integer.toString(current + 1);
        keys.put(storageKey(keyName, next), keyPair);
        currentVersions.put(keyName, current + 1);
        return next;
    }

    synchronized byte[] snapshot() {
        try {
            java.io.ByteArrayOutputStream bytes =
                new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream output =
                new java.io.DataOutputStream(bytes);
            output.writeInt(currentVersions.size());
            for (Map.Entry<String, Integer> entry :
                currentVersions.entrySet()) {
                writeText(output, entry.getKey());
                output.writeInt(entry.getValue());
                for (int version = 1; version <= entry.getValue(); version++) {
                    HybridKeyPair pair = keys.get(
                        storageKey(entry.getKey(), Integer.toString(version))
                    );
                    writeText(output, pair.publicKey());
                    writeText(output, pair.privateKey());
                }
            }
            return bytes.toByteArray();
        } catch (java.io.IOException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_STORE_FAILED,
                "Key store snapshot could not be encoded.",
                failure
            );
        }
    }

    synchronized void restore(byte[] snapshot) {
        try {
            java.io.DataInputStream input = new java.io.DataInputStream(
                new java.io.ByteArrayInputStream(snapshot)
            );
            int count = input.readInt();
            if (count < 0 || count > 10_000) {
                throw new java.io.IOException("Invalid key count.");
            }
            currentVersions.clear();
            keys.clear();
            for (int index = 0; index < count; index++) {
                String name = readText(input);
                int current = input.readInt();
                if (current < 1 || current > 1_000_000) {
                    throw new java.io.IOException("Invalid key version.");
                }
                currentVersions.put(name, current);
                for (int version = 1; version <= current; version++) {
                    keys.put(
                        storageKey(name, Integer.toString(version)),
                        new HybridKeyPair(readText(input), readText(input))
                    );
                }
            }
            if (input.read() != -1) {
                throw new java.io.IOException("Trailing key store data.");
            }
        } catch (java.io.IOException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_STORE_FAILED,
                "Key store snapshot could not be decoded.",
                failure
            );
        }
    }

    private static void writeText(
        java.io.DataOutputStream output,
        String text
    ) throws java.io.IOException {
        byte[] bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        output.writeInt(bytes.length);
        output.write(bytes);
    }

    private static String readText(java.io.DataInputStream input)
        throws java.io.IOException {
        int length = input.readInt();
        if (length <= 0 || length > 65_536) {
            throw new java.io.IOException("Invalid key store text length.");
        }
        byte[] bytes = new byte[length];
        input.readFully(bytes);
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    }

    private static void requireKeyName(String keyName) {
        if (keyName == null || !keyName.matches("[A-Za-z0-9._:-]{1,128}")) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Key name must contain 1 to 128 letters, digits, dots, underscores, colons, or hyphens."
            );
        }
    }

    private static void requireVersion(String version) {
        if (version == null || !version.matches("[1-9][0-9]*")) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Key version is invalid."
            );
        }
    }

    private static String storageKey(String keyName, String version) {
        return keyName + '\n' + version;
    }
}
