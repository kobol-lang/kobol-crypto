package org.kobol_lang.crypto;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

public final class TlsPolicyGuard {
    private static final Set<String> HYBRID_GROUPS = new HashSet<String>(
        Arrays.asList(
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024"
        )
    );
    private final TlsCapability capability;

    public TlsPolicyGuard(TlsCapability capability) {
        if (capability == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "TLS capability is required."
            );
        }
        this.capability = capability;
    }

    public String select(
        String peerIdentifier,
        TransportPolicy policy
    ) {
        if (policy == TransportPolicy.REQUIRE_HYBRID_TLS
            && !capability.supportsHybridTls()) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                "Provider does not support required hybrid TLS."
            );
        }
        String selected = capability.selectedGroup(peerIdentifier, policy);
        if (policy == TransportPolicy.REQUIRE_HYBRID_TLS
            && !HYBRID_GROUPS.contains(selected)) {
            throw new CryptoException(
                CryptoCodes.POLICY_UNSUPPORTED,
                "TLS negotiated a non-hybrid group: " + selected
            );
        }
        return selected;
    }
}
