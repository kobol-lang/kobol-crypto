package org.kobol_lang.crypto;

public interface KeyStoreSnapshotCipher {
    byte[] seal(byte[] snapshot);

    byte[] open(byte[] encryptedSnapshot);
}
