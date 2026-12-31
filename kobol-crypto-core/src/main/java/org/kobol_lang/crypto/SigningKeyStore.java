package org.kobol_lang.crypto;

public interface SigningKeyStore {
    SigningKeyPair find(String keyName);

    boolean create(String keyName, SigningKeyPair keyPair);
}
