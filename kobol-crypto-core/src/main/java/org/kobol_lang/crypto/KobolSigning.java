package org.kobol_lang.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

public final class KobolSigning {
    private final HybridSigner signer;
    private final SigningKeyStore store;

    public KobolSigning(HybridSigner signer, SigningKeyStore store) {
        this.signer = Objects.requireNonNull(signer, "signer is required");
        this.store = Objects.requireNonNull(store, "store is required");
    }

    public void createKey(String keyName) {
        if (!store.create(keyName, signer.generateKeyPair())) {
            throw new CryptoException(
                CryptoCodes.KEY_ALREADY_EXISTS,
                "Signing key already exists: " + keyName
            );
        }
    }

    public String sign(String keyName, String content, String purpose) {
        SigningKeyPair pair = key(keyName);
        return signer.sign(
            pair.privateKey(),
            content.getBytes(StandardCharsets.UTF_8),
            purpose.getBytes(StandardCharsets.UTF_8)
        );
    }

    public boolean verify(
        String keyName,
        String content,
        String signature,
        String purpose
    ) {
        SigningKeyPair pair = key(keyName);
        return signer.verify(
            pair.publicKey(),
            content.getBytes(StandardCharsets.UTF_8),
            signature,
            purpose.getBytes(StandardCharsets.UTF_8)
        );
    }

    private SigningKeyPair key(String keyName) {
        SigningKeyPair pair = store.find(keyName);
        if (pair == null) {
            throw new CryptoException(
                CryptoCodes.KEY_NOT_FOUND,
                "Signing key was not found: " + keyName
            );
        }
        return pair;
    }
}
