package org.kobol_lang.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Arrays;

public final class AesGcmClassicalCipher implements HybridCipher {
    private static final byte[] FORMAT = new byte[] {'K', 'C', 'G', '1'};
    private static final int KEY_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private final SecureRandom random = new SecureRandom();

    @Override
    public CryptoMechanism mechanism() {
        return CryptoMechanism.CLASSICAL;
    }

    @Override
    public CryptoPolicy policy() {
        return CryptoPolicy.REQUIRE_CLASSICAL;
    }

    @Override
    public HybridKeyPair generateKeyPair() {
        byte[] key = new byte[KEY_BYTES];
        random.nextBytes(key);
        String encoded = Base64.getEncoder().encodeToString(key);
        Arrays.fill(key, (byte) 0);
        return new HybridKeyPair(encoded, encoded);
    }

    @Override
    public String encrypt(String publicKey, byte[] plaintext, byte[] context) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        encrypt(
            publicKey,
            new ByteArrayInputStream(plaintext),
            output,
            context
        );
        return Base64.getEncoder().encodeToString(output.toByteArray());
    }

    @Override
    public byte[] decrypt(String privateKey, String envelope, byte[] context) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        decrypt(
            privateKey,
            new ByteArrayInputStream(Base64.getDecoder().decode(envelope)),
            output,
            context
        );
        return output.toByteArray();
    }

    @Override
    public void encrypt(
        String publicKey,
        InputStream plaintext,
        OutputStream ciphertext,
        byte[] context
    ) {
        byte[] key = decodeKey(publicKey);
        byte[] nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);
        try {
            ciphertext.write(FORMAT);
            ciphertext.write(nonce);
            Cipher cipher = gcm(Cipher.ENCRYPT_MODE, key, nonce, context);
            stream(cipher, plaintext, ciphertext);
        } catch (IOException | GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Classical AES-GCM encryption failed.",
                failure
            );
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    @Override
    public void decrypt(
        String privateKey,
        InputStream ciphertext,
        OutputStream plaintext,
        byte[] context
    ) {
        byte[] key = decodeKey(privateKey);
        Path temp = null;
        try {
            byte[] format = new byte[FORMAT.length];
            readFully(ciphertext, format);
            if (!Arrays.equals(FORMAT, format)) {
                throw new CryptoException(
                    CryptoCodes.DECRYPTION_FAILED,
                    "Classical envelope format is invalid."
                );
            }
            byte[] nonce = new byte[NONCE_BYTES];
            readFully(ciphertext, nonce);
            Cipher cipher = gcm(Cipher.DECRYPT_MODE, key, nonce, context);
            temp = Files.createTempFile("kobol-classical-", ".plain");
            try (OutputStream tempOutput = Files.newOutputStream(temp)) {
                stream(cipher, ciphertext, tempOutput);
            }
            try (InputStream tempInput = Files.newInputStream(temp)) {
                copy(tempInput, plaintext);
            }
        } catch (IOException | GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.DECRYPTION_FAILED,
                "Classical AES-GCM envelope could not be opened.",
                failure
            );
        } finally {
            Arrays.fill(key, (byte) 0);
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static Cipher gcm(
        int mode,
        byte[] key,
        byte[] nonce,
        byte[] context
    ) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
            mode,
            new SecretKeySpec(key, "AES"),
            new GCMParameterSpec(TAG_BITS, nonce)
        );
        cipher.updateAAD(context);
        return cipher;
    }

    private static byte[] decodeKey(String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Managed classical key is required."
            );
        }
        byte[] key = Base64.getDecoder().decode(encoded);
        if (key.length != KEY_BYTES) {
            Arrays.fill(key, (byte) 0);
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Managed classical key must contain 32 bytes."
            );
        }
        return key;
    }

    private static void stream(
        Cipher cipher,
        InputStream input,
        OutputStream output
    ) throws IOException, GeneralSecurityException {
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = input.read(buffer)) != -1) {
            byte[] update = cipher.update(buffer, 0, read);
            if (update != null && update.length > 0) {
                output.write(update);
            }
        }
        output.write(cipher.doFinal());
        output.flush();
    }

    private static void copy(InputStream input, OutputStream output)
        throws IOException {
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
        }
        output.flush();
    }

    private static void readFully(InputStream input, byte[] value)
        throws IOException {
        int offset = 0;
        while (offset < value.length) {
            int read = input.read(value, offset, value.length - offset);
            if (read < 0) {
                throw new IOException("Truncated classical envelope.");
            }
            offset += read;
        }
    }
}
