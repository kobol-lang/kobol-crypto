package org.kobol_lang.crypto;

public interface TlsCapability {
    boolean supportsHybridTls();

    String selectedGroup(String peerIdentifier, TransportPolicy policy);
}
