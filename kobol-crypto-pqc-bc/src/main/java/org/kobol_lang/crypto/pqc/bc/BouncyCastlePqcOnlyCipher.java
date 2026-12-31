package org.kobol_lang.crypto.pqc.bc;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.kobol_lang.crypto.CryptoCodes;
import org.kobol_lang.crypto.CryptoException;
import org.kobol_lang.crypto.CryptoMechanism;
import org.kobol_lang.crypto.CryptoPolicy;
import org.kobol_lang.crypto.HybridCipher;
import org.kobol_lang.crypto.HybridKeyPair;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

public final class BouncyCastlePqcOnlyCipher implements HybridCipher {
    private static final byte[] FORMAT = new byte[] {'K', 'P', 'Q', '1'};
    private static final byte[] HKDF_INFO =
        "kobol-pqc-only-mlkem768-v1".getBytes(
            java.nio.charset.StandardCharsets.US_ASCII
        );
    private static final int KEY_BYTES = 32;
    private static final int SALT_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int MAX_FIELD = 64 * 1024;
    private final SecureRandom random = new SecureRandom();

    @Override
    public CryptoMechanism mechanism() {
        return CryptoMechanism.PQC_ONLY;
    }

    @Override
    public CryptoPolicy policy() {
        return CryptoPolicy.REQUIRE_PQC;
    }

    @Override
    public HybridKeyPair generateKeyPair() {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(
            random,
            MLKEMParameters.ml_kem_768
        ));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        MLKEMPublicKeyParameters publicKey =
            (MLKEMPublicKeyParameters) pair.getPublic();
        MLKEMPrivateKeyParameters privateKey =
            (MLKEMPrivateKeyParameters) pair.getPrivate();
        String encodedPublic = CryptoEncoding.encodeKeyBundle(
            publicKey.getEncoded(),
            new byte[0]
        );
        String encodedPrivate = CryptoEncoding.encodePrivateKeyBundle(
            privateKey.getEncoded(),
            new byte[0]
        );
        return new HybridKeyPair(encodedPublic, encodedPrivate);
    }

    @Override
    public String encrypt(String publicKey, byte[] plaintext, byte[] context) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        encrypt(
            publicKey,
            new java.io.ByteArrayInputStream(plaintext),
            output,
            context
        );
        return java.util.Base64.getEncoder().encodeToString(output.toByteArray());
    }

    @Override
    public byte[] decrypt(String privateKey, String envelope, byte[] context) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        decrypt(
            privateKey,
            new java.io.ByteArrayInputStream(
                java.util.Base64.getDecoder().decode(envelope)
            ),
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
        byte[] secret = null;
        byte[] key = null;
        try {
            CryptoEncoding.KeyBundle recipient = CryptoEncoding.decodeKeyBundle(
                publicKey,
                true,
                MAX_FIELD
            );
            MLKEMPublicKeyParameters mlKemPublic =
                new MLKEMPublicKeyParameters(
                    MLKEMParameters.ml_kem_768,
                    recipient.first()
                );
            SecretWithEncapsulation encapsulated =
                new MLKEMGenerator(random).generateEncapsulated(mlKemPublic);
            secret = encapsulated.getSecret();
            byte[] salt = randomBytes(SALT_BYTES);
            byte[] nonce = randomBytes(NONCE_BYTES);
            key = derive(secret, salt, context);

            DataOutputStream output = new DataOutputStream(ciphertext);
            output.write(FORMAT);
            writeField(output, encapsulated.getEncapsulation());
            writeField(output, salt);
            writeField(output, nonce);
            output.flush();
            stream(
                gcm(Cipher.ENCRYPT_MODE, key, nonce, context),
                plaintext,
                ciphertext
            );
        } catch (GeneralSecurityException | IOException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "PQC-only encryption failed.",
                failure
            );
        } finally {
            wipe(secret);
            wipe(key);
        }
    }

    @Override
    public void decrypt(
        String privateKey,
        InputStream ciphertext,
        OutputStream plaintext,
        byte[] context
    ) {
        byte[] secret = null;
        byte[] key = null;
        Path temp = null;
        try {
            CryptoEncoding.KeyBundle recipient = CryptoEncoding.decodeKeyBundle(
                privateKey,
                false,
                MAX_FIELD
            );
            MLKEMPrivateKeyParameters mlKemPrivate =
                new MLKEMPrivateKeyParameters(
                    MLKEMParameters.ml_kem_768,
                    recipient.first()
                );
            DataInputStream input = new DataInputStream(ciphertext);
            byte[] format = read(input, FORMAT.length);
            if (!Arrays.equals(FORMAT, format)) {
                throw new CryptoException(
                    CryptoCodes.DECRYPTION_FAILED,
                    "PQC-only envelope format is invalid."
                );
            }
            byte[] encapsulation = readField(input);
            byte[] salt = readField(input);
            byte[] nonce = readField(input);
            requireLength(
                encapsulation,
                MLKEMParameters.ml_kem_768.getEncapsulationLength(),
                "ML-KEM encapsulation"
            );
            requireLength(salt, SALT_BYTES, "HKDF salt");
            requireLength(nonce, NONCE_BYTES, "AES-GCM nonce");
            secret = new MLKEMExtractor(mlKemPrivate)
                .extractSecret(encapsulation);
            key = derive(secret, salt, context);

            temp = Files.createTempFile("kobol-pqc-only-", ".plain");
            try (FileOutputStream output = new FileOutputStream(temp.toFile())) {
                stream(
                    gcm(Cipher.DECRYPT_MODE, key, nonce, context),
                    ciphertext,
                    output
                );
            }
            try (FileInputStream inputFile = new FileInputStream(temp.toFile())) {
                copy(inputFile, plaintext);
            }
        } catch (GeneralSecurityException | IOException failure) {
            throw new CryptoException(
                CryptoCodes.DECRYPTION_FAILED,
                "PQC-only envelope could not be opened.",
                failure
            );
        } finally {
            wipe(secret);
            wipe(key);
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

    private static byte[] derive(
        byte[] secret,
        byte[] salt,
        byte[] context
    ) throws GeneralSecurityException {
        Mac extract = Mac.getInstance("HmacSHA256");
        extract.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = extract.doFinal(secret);
        Mac expand = Mac.getInstance("HmacSHA256");
        expand.init(new SecretKeySpec(prk, "HmacSHA256"));
        expand.update(HKDF_INFO);
        expand.update(context);
        expand.update(new byte[] {1});
        byte[] output = expand.doFinal();
        byte[] key = Arrays.copyOf(output, KEY_BYTES);
        Arrays.fill(prk, (byte) 0);
        Arrays.fill(output, (byte) 0);
        return key;
    }

    private byte[] randomBytes(int length) {
        byte[] value = new byte[length];
        random.nextBytes(value);
        return value;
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

    private static void writeField(DataOutputStream output, byte[] value)
        throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static byte[] readField(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length <= 0 || length > MAX_FIELD) {
            throw new IOException("Invalid PQC field length.");
        }
        return read(input, length);
    }

    private static byte[] read(InputStream input, int length)
        throws IOException {
        byte[] value = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = input.read(value, offset, length - offset);
            if (read < 0) {
                throw new IOException("Truncated PQC envelope.");
            }
            offset += read;
        }
        return value;
    }

    private static void requireLength(byte[] value, int expected, String name) {
        if (value.length != expected) {
            throw new CryptoException(
                CryptoCodes.DECRYPTION_FAILED,
                name + " has an invalid length."
            );
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }
}
