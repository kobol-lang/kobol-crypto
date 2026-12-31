package org.kobol_lang.crypto.pqc.bc;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.kobol_lang.crypto.CryptoCodes;
import org.kobol_lang.crypto.CryptoException;
import org.kobol_lang.crypto.HybridCipher;
import org.kobol_lang.crypto.HybridKeyPair;
import org.kobol_lang.crypto.CryptoMechanism;
import org.kobol_lang.crypto.CryptoPolicy;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;

public final class BouncyCastleHybridCipher implements HybridCipher {
    private static final byte[] FORMAT_MAGIC = new byte[] {'K', 'H', 'E', '1'};
    private static final byte[] HKDF_INFO = "kobol-hybrid-mlkem768-x25519-v1".getBytes(
        StandardCharsets.US_ASCII
    );
    private static final int AES_KEY_BYTES = 32;
    private static final int SALT_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int MAX_ENVELOPE_BYTES = 16 * 1024 * 1024;
    private static final int MAX_KEY_BYTES = 32 * 1024;
    private final SecureRandom random = new SecureRandom();

    @Override
    public CryptoMechanism mechanism() {
        return CryptoMechanism.HYBRID_PQC;
    }

    @Override
    public CryptoPolicy policy() {
        return CryptoPolicy.REQUIRE_HYBRID;
    }

    @Override
    public HybridKeyPair generateKeyPair() {
        try {
            MLKEMKeyPairGenerator mlKemGenerator = new MLKEMKeyPairGenerator();
            mlKemGenerator.init(new MLKEMKeyGenerationParameters(
                random,
                MLKEMParameters.ml_kem_768
            ));
            AsymmetricCipherKeyPair mlKem = mlKemGenerator.generateKeyPair();

            X25519KeyPairGenerator x25519Generator = new X25519KeyPairGenerator();
            x25519Generator.init(new X25519KeyGenerationParameters(random));
            AsymmetricCipherKeyPair x25519 = x25519Generator.generateKeyPair();

            MLKEMPublicKeyParameters mlKemPublic =
                (MLKEMPublicKeyParameters) mlKem.getPublic();
            MLKEMPrivateKeyParameters mlKemPrivate =
                (MLKEMPrivateKeyParameters) mlKem.getPrivate();
            X25519PublicKeyParameters x25519Public =
                (X25519PublicKeyParameters) x25519.getPublic();
            X25519PrivateKeyParameters x25519Private =
                (X25519PrivateKeyParameters) x25519.getPrivate();

            return new HybridKeyPair(
                CryptoEncoding.encodeKeyBundle(
                    mlKemPublic.getEncoded(),
                    x25519Public.getEncoded()
                ),
                CryptoEncoding.encodePrivateKeyBundle(
                    mlKemPrivate.getEncoded(),
                    x25519Private.getEncoded()
                )
            );
        } catch (RuntimeException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_GENERATION_FAILED,
                "Hybrid key generation failed.",
                failure
            );
        }
    }

    @Override
    public String encrypt(String publicKey, byte[] plaintext, byte[] context) {
        requireBytes(plaintext, "plaintext", true);
        requireBytes(context, "context", false);
        byte[] mlKemSecret = null;
        byte[] x25519Secret = null;
        byte[] aesKey = null;
        SecretWithEncapsulation encapsulated = null;
        try {
            CryptoEncoding.KeyBundle recipient = CryptoEncoding.decodeKeyBundle(
                publicKey,
                true,
                MAX_KEY_BYTES
            );
            MLKEMPublicKeyParameters mlKemPublic = new MLKEMPublicKeyParameters(
                MLKEMParameters.ml_kem_768,
                recipient.first()
            );
            X25519PublicKeyParameters x25519Public = new X25519PublicKeyParameters(
                recipient.second()
            );

            encapsulated = new MLKEMGenerator(random).generateEncapsulated(mlKemPublic);
            mlKemSecret = encapsulated.getSecret();

            X25519KeyPairGenerator ephemeralGenerator = new X25519KeyPairGenerator();
            ephemeralGenerator.init(new X25519KeyGenerationParameters(random));
            AsymmetricCipherKeyPair ephemeral = ephemeralGenerator.generateKeyPair();
            X25519PrivateKeyParameters ephemeralPrivate =
                (X25519PrivateKeyParameters) ephemeral.getPrivate();
            X25519PublicKeyParameters ephemeralPublic =
                (X25519PublicKeyParameters) ephemeral.getPublic();
            x25519Secret = agreement(ephemeralPrivate, x25519Public);

            byte[] salt = randomBytes(SALT_BYTES);
            aesKey = deriveAesKey(mlKemSecret, x25519Secret, salt, context);
            byte[] nonce = randomBytes(NONCE_BYTES);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce)
            );
            cipher.updateAAD(context);
            byte[] ciphertext = cipher.doFinal(plaintext);

            return CryptoEncoding.encodeEnvelope(
                FORMAT_MAGIC,
                encapsulated.getEncapsulation(),
                ephemeralPublic.getEncoded(),
                salt,
                nonce,
                ciphertext
            );
        } catch (GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Hybrid encryption failed.",
                failure
            );
        } catch (CryptoException failure) {
            throw failure;
        } catch (RuntimeException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Hybrid encryption failed.",
                failure
            );
        } finally {
            wipe(mlKemSecret);
            wipe(x25519Secret);
            wipe(aesKey);
        }
    }

    @Override
    public byte[] decrypt(String privateKey, String envelope, byte[] context) {
        requireBytes(context, "context", false);
        byte[] mlKemSecret = null;
        byte[] x25519Secret = null;
        byte[] aesKey = null;
        try {
            CryptoEncoding.KeyBundle recipient = CryptoEncoding.decodeKeyBundle(
                privateKey,
                false,
                MAX_KEY_BYTES
            );
            MLKEMPrivateKeyParameters mlKemPrivate = new MLKEMPrivateKeyParameters(
                MLKEMParameters.ml_kem_768,
                recipient.first()
            );
            X25519PrivateKeyParameters x25519Private = new X25519PrivateKeyParameters(
                recipient.second()
            );
            CryptoEncoding.Envelope encoded = CryptoEncoding.decodeEnvelope(
                envelope,
                FORMAT_MAGIC,
                MAX_ENVELOPE_BYTES
            );
            requireLength(
                encoded.encapsulation(),
                MLKEMParameters.ml_kem_768.getEncapsulationLength(),
                "ML-KEM encapsulation"
            );
            requireLength(
                encoded.ephemeralPublic(),
                X25519PublicKeyParameters.KEY_SIZE,
                "X25519 ephemeral public key"
            );
            requireLength(encoded.salt(), SALT_BYTES, "HKDF salt");
            requireLength(encoded.nonce(), NONCE_BYTES, "AES-GCM nonce");
            if (encoded.ciphertext().length < GCM_TAG_BITS / Byte.SIZE) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "AES-GCM ciphertext is too short."
                );
            }

            mlKemSecret = new MLKEMExtractor(mlKemPrivate)
                .extractSecret(encoded.encapsulation());
            X25519PublicKeyParameters ephemeralPublic =
                new X25519PublicKeyParameters(encoded.ephemeralPublic());
            x25519Secret = agreement(x25519Private, ephemeralPublic);

            aesKey = deriveAesKey(
                mlKemSecret,
                x25519Secret,
                encoded.salt(),
                context
            );
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, encoded.nonce())
            );
            cipher.updateAAD(context);
            return cipher.doFinal(encoded.ciphertext());
        } catch (GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.DECRYPTION_FAILED,
                "Hybrid envelope could not be opened. Verify the key and context.",
                failure
            );
        } catch (CryptoException failure) {
            throw failure;
        } catch (RuntimeException failure) {
            throw new CryptoException(
                CryptoCodes.DECRYPTION_FAILED,
                "Hybrid envelope could not be opened. Verify the key and context.",
                failure
            );
        } finally {
            wipe(mlKemSecret);
            wipe(x25519Secret);
            wipe(aesKey);
        }
    }

    @Override
    public void encrypt(
        String publicKey,
        InputStream plaintext,
        OutputStream ciphertext,
        byte[] context
    ) {
        requireBytes(context, "context", false);
        byte[] mlKemSecret = null;
        byte[] x25519Secret = null;
        byte[] aesKey = null;
        SecretWithEncapsulation encapsulated = null;
        try {
            CryptoEncoding.KeyBundle recipient = CryptoEncoding.decodeKeyBundle(
                publicKey,
                true,
                MAX_KEY_BYTES
            );
            MLKEMPublicKeyParameters mlKemPublic = new MLKEMPublicKeyParameters(
                MLKEMParameters.ml_kem_768,
                recipient.first()
            );
            encapsulated = new MLKEMGenerator(random).generateEncapsulated(mlKemPublic);
            mlKemSecret = encapsulated.getSecret();

            X25519PublicKeyParameters x25519Public =
                new X25519PublicKeyParameters(recipient.second());
            X25519KeyPairGenerator ephemeralGenerator = new X25519KeyPairGenerator();
            ephemeralGenerator.init(new X25519KeyGenerationParameters(random));
            AsymmetricCipherKeyPair ephemeral = ephemeralGenerator.generateKeyPair();
            X25519PrivateKeyParameters ephemeralPrivate =
                (X25519PrivateKeyParameters) ephemeral.getPrivate();
            X25519PublicKeyParameters ephemeralPublic =
                (X25519PublicKeyParameters) ephemeral.getPublic();
            x25519Secret = agreement(ephemeralPrivate, x25519Public);

            byte[] salt = randomBytes(SALT_BYTES);
            byte[] nonce = randomBytes(NONCE_BYTES);
            aesKey = deriveAesKey(mlKemSecret, x25519Secret, salt, context);

            DataOutputStream output = new DataOutputStream(ciphertext);
            output.write(FORMAT_MAGIC);
            writeField(output, encapsulated.getEncapsulation());
            writeField(output, ephemeralPublic.getEncoded());
            writeField(output, salt);
            writeField(output, nonce);
            output.flush();

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce)
            );
            cipher.updateAAD(context);
            streamCipher(plaintext, ciphertext, cipher, new byte[64 * 1024]);
        } catch (GeneralSecurityException | IOException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Hybrid stream encryption failed.",
                failure
            );
        } finally {
            wipe(mlKemSecret);
            wipe(x25519Secret);
            wipe(aesKey);
        }
    }

    @Override
    public void decrypt(
        String privateKey,
        InputStream ciphertext,
        OutputStream plaintext,
        byte[] context
    ) {
        requireBytes(context, "context", false);
        Path temp = null;
        byte[] mlKemSecret = null;
        byte[] x25519Secret = null;
        byte[] aesKey = null;
        try {
            CryptoEncoding.KeyBundle recipient = CryptoEncoding.decodeKeyBundle(
                privateKey,
                false,
                MAX_KEY_BYTES
            );
            MLKEMPrivateKeyParameters mlKemPrivate =
                new MLKEMPrivateKeyParameters(
                    MLKEMParameters.ml_kem_768,
                    recipient.first()
                );
            X25519PrivateKeyParameters x25519Private =
                new X25519PrivateKeyParameters(recipient.second());
            DataInputStream input = new DataInputStream(ciphertext);
            byte[] magic = readFixed(input, FORMAT_MAGIC.length);
            requireMagic(magic, FORMAT_MAGIC);
            byte[] encapsulation = readField(input);
            byte[] ephemeral = readField(input);
            byte[] salt = readField(input);
            byte[] nonce = readField(input);
            requireLength(
                encapsulation,
                MLKEMParameters.ml_kem_768.getEncapsulationLength(),
                "ML-KEM encapsulation"
            );
            requireLength(ephemeral, X25519PublicKeyParameters.KEY_SIZE, "X25519 key");
            requireLength(salt, SALT_BYTES, "HKDF salt");
            requireLength(nonce, NONCE_BYTES, "AES-GCM nonce");

            mlKemSecret = new MLKEMExtractor(mlKemPrivate).extractSecret(encapsulation);
            x25519Secret = agreement(
                x25519Private,
                new X25519PublicKeyParameters(ephemeral)
            );
            aesKey = deriveAesKey(mlKemSecret, x25519Secret, salt, context);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, nonce)
            );
            cipher.updateAAD(context);

            temp = Files.createTempFile("kobol-crypto-", ".plain");
            try (FileOutputStream tempOutput = new FileOutputStream(temp.toFile())) {
                streamCipher(ciphertext, tempOutput, cipher, new byte[64 * 1024]);
            }
            try (FileInputStream tempInput = new FileInputStream(temp.toFile())) {
                copy(tempInput, plaintext, new byte[64 * 1024]);
            }
        } catch (GeneralSecurityException | IOException failure) {
            throw new CryptoException(
                CryptoCodes.DECRYPTION_FAILED,
                "Hybrid stream could not be opened. Verify the key and context.",
                failure
            );
        } finally {
            wipe(mlKemSecret);
            wipe(x25519Secret);
            wipe(aesKey);
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // Best-effort cleanup; authenticated plaintext is no longer exposed.
                }
            }
        }
    }

    private static byte[] agreement(
        X25519PrivateKeyParameters privateKey,
        X25519PublicKeyParameters publicKey
    ) {
        X25519Agreement agreement = new X25519Agreement();
        agreement.init(privateKey);
        byte[] secret = new byte[agreement.getAgreementSize()];
        agreement.calculateAgreement(publicKey, secret, 0);
        return secret;
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static byte[] deriveAesKey(
        byte[] mlKemSecret,
        byte[] x25519Secret,
        byte[] salt,
        byte[] context
    ) throws GeneralSecurityException {
        Mac extract = Mac.getInstance("HmacSHA256");
        extract.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] combined = Arrays.copyOf(mlKemSecret, mlKemSecret.length + x25519Secret.length);
        System.arraycopy(
            x25519Secret,
            0,
            combined,
            mlKemSecret.length,
            x25519Secret.length
        );
        byte[] pseudorandomKey = extract.doFinal(combined);
        wipe(combined);

        Mac expand = Mac.getInstance("HmacSHA256");
        expand.init(new SecretKeySpec(pseudorandomKey, "HmacSHA256"));
        expand.update(HKDF_INFO);
        expand.update(context);
        expand.update(new byte[] {1});
        byte[] expanded = expand.doFinal();
        byte[] key = Arrays.copyOf(expanded, AES_KEY_BYTES);
        wipe(pseudorandomKey);
        wipe(expanded);
        return key;
    }

    private static void requireBytes(byte[] value, String name, boolean requireContent) {
        if (value == null || (requireContent && value.length == 0)) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                name + " is required."
            );
        }
    }

    private static void requireLength(byte[] value, int expected, String name) {
        if (value.length != expected) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                name + " has an invalid length."
            );
        }
    }

    private static void writeField(DataOutputStream output, byte[] value)
        throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static byte[] readField(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length <= 0 || length > MAX_KEY_BYTES) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Encrypted stream field is invalid."
            );
        }
        return readFixed(input, length);
    }

    private static byte[] readFixed(DataInputStream input, int length)
        throws IOException {
        byte[] value = new byte[length];
        input.readFully(value);
        return value;
    }

    private static void requireMagic(byte[] actual, byte[] expected) {
        if (!Arrays.equals(actual, expected)) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Encrypted stream format is invalid."
            );
        }
    }

    private static void streamCipher(
        InputStream input,
        OutputStream output,
        Cipher cipher,
        byte[] buffer
    ) throws IOException, GeneralSecurityException {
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

    private static void copy(
        InputStream input,
        OutputStream output,
        byte[] buffer
    ) throws IOException {
        int read;
        while ((read = input.read(buffer)) != -1) {
            output.write(buffer, 0, read);
        }
        output.flush();
    }

    private static void wipe(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }
}
