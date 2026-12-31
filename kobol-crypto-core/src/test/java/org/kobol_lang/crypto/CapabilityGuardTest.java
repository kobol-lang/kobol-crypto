package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CapabilityGuardTest {
    @Test
    void requiresHybridTlsCapability() {
        TlsCapability classical = new TlsCapability() {
            @Override
            public boolean supportsHybridTls() {
                return false;
            }

            @Override
            public String selectedGroup(
                String peerIdentifier,
                TransportPolicy policy
            ) {
                return "x25519";
            }
        };

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> new TlsPolicyGuard(classical).select(
                "peer",
                TransportPolicy.REQUIRE_HYBRID_TLS
            )
        );
        assertEquals(CryptoCodes.POLICY_UNSUPPORTED, failure.code());
    }

    @Test
    void rejectsClassicalGroupDespiteHybridCapabilityClaim() {
        TlsCapability misleading = new TlsCapability() {
            @Override
            public boolean supportsHybridTls() {
                return true;
            }

            @Override
            public String selectedGroup(
                String peerIdentifier,
                TransportPolicy policy
            ) {
                return "x25519";
            }
        };

        assertThrows(
            CryptoException.class,
            () -> new TlsPolicyGuard(misleading).select(
                "peer",
                TransportPolicy.REQUIRE_HYBRID_TLS
            )
        );
    }

    @Test
    void requiresRealFipsCapability() {
        ProviderCapabilities capabilities = new ProviderCapabilities() {
            @Override
            public String providerName() {
                return "test";
            }

            @Override
            public boolean supports(CryptoMechanism mechanism) {
                return true;
            }

            @Override
            public boolean supports(FipsProfile profile) {
                return profile == FipsProfile.STANDARD;
            }

            @Override
            public boolean supports(TransportPolicy policy) {
                return true;
            }
        };

        assertThrows(
            CryptoException.class,
            () -> new CryptoProfileGuard(capabilities).require(
                CryptoMechanism.HYBRID_PQC,
                FipsProfile.FIPS_140_3
            )
        );
    }
}
