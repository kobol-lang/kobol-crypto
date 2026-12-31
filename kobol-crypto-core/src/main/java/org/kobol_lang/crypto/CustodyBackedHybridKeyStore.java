package org.kobol_lang.crypto;

import java.util.Objects;

/**
 * Adapter seam for Vault, HSM, cloud KMS, database, or remote custody services.
 *
 * <p>The custody port stores an already authenticated key-store payload. It
 * never receives the plaintext master password.</p>
 */
public final class CustodyBackedHybridKeyStore implements HybridKeyStore {
    private final KeyCustodyPort custody;
    private final MemoryHybridKeyStore current;
    private final String resourceName;
    private final KeyStoreSnapshotCipher cipher;

    public CustodyBackedHybridKeyStore(
        KeyCustodyPort custody,
        String resourceName,
        KeyStoreSnapshotCipher cipher
    ) {
        this.custody = Objects.requireNonNull(custody, "custody is required");
        this.current = new MemoryHybridKeyStore();
        if (resourceName == null || resourceName.trim().isEmpty()) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Custody resource name is required."
            );
        }
        this.resourceName = resourceName;
        this.cipher = Objects.requireNonNull(cipher, "cipher is required");
        byte[] encrypted = custody.load(resourceName);
        if (encrypted != null) {
            current.restore(cipher.open(encrypted));
        }
    }

    @Override
    public synchronized HybridKeyPair find(String keyName) {
        return current.find(keyName);
    }

    @Override
    public synchronized boolean create(String keyName, HybridKeyPair keyPair) {
        if (!current.create(keyName, keyPair)) {
            return false;
        }
        persist();
        return true;
    }

    @Override
    public synchronized String currentVersion(String keyName) {
        return current.currentVersion(keyName);
    }

    @Override
    public synchronized HybridKeyPair find(
        String keyName,
        String version
    ) {
        return current.find(keyName, version);
    }

    @Override
    public synchronized String rotate(
        String keyName,
        HybridKeyPair keyPair
    ) {
        String version = current.rotate(keyName, keyPair);
        persist();
        return version;
    }

    private void persist() {
        custody.save(resourceName, cipher.seal(current.snapshot()));
    }
}
