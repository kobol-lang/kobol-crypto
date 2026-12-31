package org.kobol_lang.crypto;

import java.io.InputStream;
import java.io.OutputStream;

public interface HybridCipher {
    CryptoMechanism mechanism();

    CryptoPolicy policy();

    HybridKeyPair generateKeyPair();

    String encrypt(String publicKey, byte[] plaintext, byte[] context);

    byte[] decrypt(String privateKey, String envelope, byte[] context);

    void encrypt(
        String publicKey,
        InputStream plaintext,
        OutputStream ciphertext,
        byte[] context
    );

    void decrypt(
        String privateKey,
        InputStream ciphertext,
        OutputStream plaintext,
        byte[] context
    );
}
