package org.kobol_lang.crypto;

public final class CryptoProfileGuard {
    private final ProviderCapabilities capabilities;

    public CryptoProfileGuard(ProviderCapabilities capabilities) {
        if (capabilities == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Provider capabilities are required."
            );
        }
        this.capabilities = capabilities;
    }

    public void require(CryptoMechanism mechanism, FipsProfile profile) {
        if (!capabilities.supports(mechanism)) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                capabilities.providerName()
                    + " does not support " + mechanism + "."
            );
        }
        if (!capabilities.supports(profile)) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                capabilities.providerName()
                    + " does not satisfy " + profile + "."
            );
        }
    }
}
