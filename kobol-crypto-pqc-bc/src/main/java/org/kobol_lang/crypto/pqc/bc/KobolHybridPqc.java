package org.kobol_lang.crypto.pqc.bc;

import org.kobol_lang.crypto.CryptoCodes;
import org.kobol_lang.crypto.CryptoException;
import org.kobol_lang.crypto.HybridKeyPair;
import org.kobol_lang.crypto.HybridKeyStore;
import org.kobol_lang.crypto.CryptoPolicy;
import org.kobol_lang.crypto.KobolCrypto;
import org.kobol_lang.crypto.MemoryHybridKeyStore;
import org.kobol_lang.crypto.SigningKeyPair;
import org.kobol_lang.crypto.KobolSigning;
import org.kobol_lang.crypto.KobolSigningRuntime;
import org.kobol_lang.crypto.MemorySigningKeyStore;

import java.nio.charset.StandardCharsets;

public final class KobolHybridPqc {
    private static final BouncyCastleHybridCipher CIPHER = new BouncyCastleHybridCipher();
    private static final BouncyCastleHybridSigner SIGNER = new BouncyCastleHybridSigner();

    private KobolHybridPqc() {
    }

    public static HybridKeyPair generateKeyPair() {
        return CIPHER.generateKeyPair();
    }

    public static KobolCrypto memory() {
        return create(new MemoryHybridKeyStore());
    }

    public static KobolCrypto create(HybridKeyStore keyStore) {
        KobolCrypto crypto = new KobolCrypto(
            CIPHER,
            keyStore,
            CryptoPolicy.REQUIRE_HYBRID
        );
        org.kobol_lang.crypto.KobolCryptoRuntime.configure(crypto);
        return crypto;
    }

    public static SigningKeyPair generateSigningKeyPair() {
        return SIGNER.generateKeyPair();
    }

    public static String sign(
        String privateKey,
        String content,
        String context
    ) {
        return SIGNER.sign(
            privateKey,
            requireTextBytes(content, "content"),
            context.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static boolean verify(
        String publicKey,
        String content,
        String signature,
        String context
    ) {
        return SIGNER.verify(
            publicKey,
            requireTextBytes(content, "content"),
            signature,
            context.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static KobolSigning signing() {
        KobolSigning signing = new KobolSigning(
            SIGNER,
            new MemorySigningKeyStore()
        );
        KobolSigningRuntime.configure(signing);
        return signing;
    }

    public static String encrypt(
        String publicKey,
        String plaintext,
        String context
    ) {
        requireText(context, "context");
        return CIPHER.encrypt(
            publicKey,
            requireTextBytes(plaintext, "plaintext"),
            context.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static String decrypt(
        String privateKey,
        String envelope,
        String context
    ) {
        requireText(context, "context");
        byte[] plaintext = CIPHER.decrypt(
            privateKey,
            envelope,
            context.getBytes(StandardCharsets.UTF_8)
        );
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            wipe(plaintext);
        }
    }

    private static byte[] requireTextBytes(String value, String name) {
        requireText(value, name);
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static String requireText(String value, String name) {
        if (value == null || value.isEmpty()) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                name + " is required."
            );
        }
        return value;
    }

    private static void wipe(byte[] value) {
        java.util.Arrays.fill(value, (byte) 0);
    }
}
