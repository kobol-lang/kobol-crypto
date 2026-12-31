package org.kobol_lang.crypto;

public interface ProviderCapabilities {
    String providerName();

    boolean supports(CryptoMechanism mechanism);

    boolean supports(FipsProfile profile);

    boolean supports(TransportPolicy policy);
}
