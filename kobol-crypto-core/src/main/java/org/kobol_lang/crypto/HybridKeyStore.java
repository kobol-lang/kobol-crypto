package org.kobol_lang.crypto;

public interface HybridKeyStore {
    HybridKeyPair find(String keyName);

    boolean create(String keyName, HybridKeyPair keyPair);

    String currentVersion(String keyName);

    HybridKeyPair find(String keyName, String version);

    String rotate(String keyName, HybridKeyPair keyPair);
}
