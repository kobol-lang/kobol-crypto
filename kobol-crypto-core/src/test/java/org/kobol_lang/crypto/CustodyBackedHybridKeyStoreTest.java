package org.kobol_lang.crypto;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CustodyBackedHybridKeyStoreTest {
    @Test
    void roundTripsThroughExternalCustodyAdapter() {
        TestCustody custody = new TestCustody();
        KeyStoreSnapshotCipher cipher = new KeyStoreSnapshotCipher() {
            @Override
            public byte[] seal(byte[] snapshot) {
                byte[] sealed = snapshot.clone();
                for (int i = 0; i < sealed.length; i++) {
                    sealed[i] ^= 0x5a;
                }
                return sealed;
            }

            @Override
            public byte[] open(byte[] encryptedSnapshot) {
                return seal(encryptedSnapshot);
            }
        };
        CustodyBackedHybridKeyStore first =
            new CustodyBackedHybridKeyStore(custody, "keys", cipher);
        first.create("orders", new HybridKeyPair("public-1", "private-1"));
        first.rotate("orders", new HybridKeyPair("public-2", "private-2"));

        CustodyBackedHybridKeyStore reopened =
            new CustodyBackedHybridKeyStore(custody, "keys", cipher);

        assertEquals("public-2", reopened.find("orders").publicKey());
        assertEquals("public-1", reopened.find("orders", "1").publicKey());
    }

    private static final class TestCustody implements KeyCustodyPort {
        private final Map<String, byte[]> values =
            new HashMap<String, byte[]>();

        @Override
        public byte[] load(String resourceName) {
            byte[] value = values.get(resourceName);
            return value == null ? null : value.clone();
        }

        @Override
        public void save(String resourceName, byte[] authenticatedPayload) {
            values.put(resourceName, authenticatedPayload.clone());
        }
    }
}
