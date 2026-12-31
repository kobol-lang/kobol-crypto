package org.kobol_lang.crypto;

public interface KeyCustodyPort {
    byte[] load(String resourceName);

    void save(String resourceName, byte[] authenticatedPayload);
}
