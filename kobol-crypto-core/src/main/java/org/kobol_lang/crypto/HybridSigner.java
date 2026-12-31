package org.kobol_lang.crypto;

public interface HybridSigner {
    SigningKeyPair generateKeyPair();

    String sign(String privateKey, byte[] content, byte[] context);

    boolean verify(
        String publicKey,
        byte[] content,
        String signature,
        byte[] context
    );
}
