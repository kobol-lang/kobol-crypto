package org.kobol_lang.crypto.pqc.bc;

import org.junit.jupiter.api.Test;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.kobol_lang.crypto.CryptoCodes;
import org.kobol_lang.crypto.CryptoException;
import org.kobol_lang.crypto.HybridKeyPair;
import org.kobol_lang.crypto.CryptoPolicy;
import org.kobol_lang.crypto.CryptoMechanism;
import org.kobol_lang.crypto.KobolCryptoFiles;
import org.kobol_lang.crypto.SigningKeyPair;

import java.util.Base64;
import java.security.SecureRandom;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class HybridPqcTest {
    @Test
    void roundTripsTextThroughHybridEnvelope() {
        HybridKeyPair keys = KobolHybridPqc.generateKeyPair();

        String envelope = KobolHybridPqc.encrypt(
            keys.publicKey(),
            "customer-123",
            "order:42"
        );

        assertEquals(
            "customer-123",
            KobolHybridPqc.decrypt(keys.privateKey(), envelope, "order:42")
        );
    }

    @Test
    void encryptionUsesFreshRandomness() {
        HybridKeyPair keys = KobolHybridPqc.generateKeyPair();

        String first = KobolHybridPqc.encrypt(keys.publicKey(), "same", "ctx");
        String second = KobolHybridPqc.encrypt(keys.publicKey(), "same", "ctx");

        assertNotEquals(first, second);
    }

    @Test
    void wrongContextFailsAuthentication() {
        HybridKeyPair keys = KobolHybridPqc.generateKeyPair();
        String envelope = KobolHybridPqc.encrypt(keys.publicKey(), "secret", "right");

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> KobolHybridPqc.decrypt(keys.privateKey(), envelope, "wrong")
        );

        assertEquals(CryptoCodes.DECRYPTION_FAILED, failure.code());
    }

    @Test
    void wrongPrivateKeyFailsAuthentication() {
        HybridKeyPair recipient = KobolHybridPqc.generateKeyPair();
        HybridKeyPair other = KobolHybridPqc.generateKeyPair();
        String envelope = KobolHybridPqc.encrypt(
            recipient.publicKey(),
            "secret",
            "context"
        );

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> KobolHybridPqc.decrypt(other.privateKey(), envelope, "context")
        );

        assertEquals(CryptoCodes.DECRYPTION_FAILED, failure.code());
    }

    @Test
    void tamperedEnvelopeFailsAuthentication() {
        HybridKeyPair keys = KobolHybridPqc.generateKeyPair();
        String envelope = KobolHybridPqc.encrypt(keys.publicKey(), "secret", "context");
        byte[] bytes = Base64.getDecoder().decode(envelope);
        bytes[bytes.length - 1] ^= 1;
        String tampered = Base64.getEncoder().encodeToString(bytes);

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> KobolHybridPqc.decrypt(keys.privateKey(), tampered, "context")
        );

        assertEquals(CryptoCodes.DECRYPTION_FAILED, failure.code());
    }

    @Test
    void rejectsMalformedKeysAndEnvelopes() {
        assertEquals(
            CryptoCodes.INVALID_ARGUMENT,
            assertThrows(
                CryptoException.class,
                () -> KobolHybridPqc.encrypt("not-base64!", "value", "context")
            ).code()
        );
        assertEquals(
            CryptoCodes.INVALID_ARGUMENT,
            assertThrows(
                CryptoException.class,
                () -> KobolHybridPqc.decrypt("not-base64!", "not-base64!", "context")
            ).code()
        );
    }

    @Test
    void rejectsMlKem512PublicKeyDowngrade() {
        HybridKeyPair valid = KobolHybridPqc.generateKeyPair();
        CryptoEncoding.KeyBundle validBundle = CryptoEncoding.decodeKeyBundle(
            valid.publicKey(),
            true,
            32 * 1024
        );
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(
            new SecureRandom(),
            MLKEMParameters.ml_kem_512
        ));
        AsymmetricCipherKeyPair weak = generator.generateKeyPair();
        MLKEMPublicKeyParameters weakPublic =
            (MLKEMPublicKeyParameters) weak.getPublic();
        String downgradedPublic = CryptoEncoding.encodeKeyBundle(
            weakPublic.getEncoded(),
            validBundle.second()
        );

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> KobolHybridPqc.encrypt(downgradedPublic, "value", "context")
        );

        assertEquals(CryptoCodes.ENCRYPTION_FAILED, failure.code());
    }

    @Test
    void rejectsMlKem512PrivateKeyDowngrade() {
        HybridKeyPair valid = KobolHybridPqc.generateKeyPair();
        String envelope = KobolHybridPqc.encrypt(valid.publicKey(), "value", "context");
        CryptoEncoding.KeyBundle validPrivate = CryptoEncoding.decodeKeyBundle(
            valid.privateKey(),
            false,
            32 * 1024
        );
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(
            new SecureRandom(),
            MLKEMParameters.ml_kem_512
        ));
        AsymmetricCipherKeyPair weak = generator.generateKeyPair();
        MLKEMPrivateKeyParameters weakPrivate =
            (MLKEMPrivateKeyParameters) weak.getPrivate();
        String downgradedPrivate = CryptoEncoding.encodePrivateKeyBundle(
            weakPrivate.getEncoded(),
            validPrivate.second()
        );

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> KobolHybridPqc.decrypt(downgradedPrivate, envelope, "context")
        );

        assertEquals(CryptoCodes.DECRYPTION_FAILED, failure.code());
    }

    @Test
    void streamsAuthenticatedHybridContent() {
        HybridKeyPair keys = KobolHybridPqc.generateKeyPair();
        BouncyCastleHybridCipher cipher = new BouncyCastleHybridCipher();
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        byte[] input = new byte[200_000];
        new SecureRandom().nextBytes(input);

        cipher.encrypt(
            keys.publicKey(),
            new ByteArrayInputStream(input),
            encrypted,
            "stream-purpose".getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
        ByteArrayOutputStream opened = new ByteArrayOutputStream();
        cipher.decrypt(
            keys.privateKey(),
            new ByteArrayInputStream(encrypted.toByteArray()),
            opened,
            "stream-purpose".getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );

        org.junit.jupiter.api.Assertions.assertArrayEquals(input, opened.toByteArray());
    }

    @Test
    void streamTamperReleasesNoPlaintext() {
        HybridKeyPair keys = KobolHybridPqc.generateKeyPair();
        BouncyCastleHybridCipher cipher = new BouncyCastleHybridCipher();
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        cipher.encrypt(
            keys.publicKey(),
            new ByteArrayInputStream(new byte[] {1, 2, 3, 4}),
            encrypted,
            "stream-purpose".getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
        byte[] tampered = encrypted.toByteArray();
        tampered[tampered.length - 1] ^= 1;
        ByteArrayOutputStream opened = new ByteArrayOutputStream();

        CryptoException failure = assertThrows(
            CryptoException.class,
            () -> cipher.decrypt(
                keys.privateKey(),
                new ByteArrayInputStream(tampered),
                opened,
                "stream-purpose".getBytes(java.nio.charset.StandardCharsets.UTF_8)
            )
        );

        assertEquals(CryptoCodes.DECRYPTION_FAILED, failure.code());
        assertEquals(0, opened.size());
    }

    @Test
    void atomicallyEncryptsAndDecryptsFiles() throws Exception {
        org.kobol_lang.crypto.KobolCrypto crypto = KobolHybridPqc.memory();
        crypto.createKey("file-key");
        Path directory = Files.createTempDirectory("kobol-crypto-file-");
        Path source = directory.resolve("source.bin");
        Path encrypted = directory.resolve("source.bin.kenc");
        Path opened = directory.resolve("opened.bin");
        byte[] input = new byte[150_000];
        new SecureRandom().nextBytes(input);
        Files.write(source, input);

        KobolCryptoFiles files = new KobolCryptoFiles(crypto);
        files.encrypt(
            CryptoMechanism.HYBRID_PQC,
            CryptoPolicy.REQUIRE_HYBRID,
            "file-key",
            source.toString(),
            encrypted.toString(),
            "file:test"
        );
        files.decrypt(
            CryptoMechanism.HYBRID_PQC,
            CryptoPolicy.REQUIRE_HYBRID,
            "file-key",
            encrypted.toString(),
            opened.toString(),
            "file:test"
        );

        org.junit.jupiter.api.Assertions.assertArrayEquals(
            input,
            Files.readAllBytes(opened)
        );
    }

    @Test
    void hybridSignerRequiresBothSignatures() {
        SigningKeyPair keys = KobolHybridPqc.generateSigningKeyPair();
        String signature = KobolHybridPqc.sign(
            keys.privateKey(),
            "document",
            "orders:contract"
        );

        org.junit.jupiter.api.Assertions.assertTrue(
            KobolHybridPqc.verify(
                keys.publicKey(),
                "document",
                signature,
                "orders:contract"
            )
        );
        org.junit.jupiter.api.Assertions.assertFalse(
            KobolHybridPqc.verify(
                keys.publicKey(),
                "changed",
                signature,
                "orders:contract"
            )
        );
        org.junit.jupiter.api.Assertions.assertFalse(
            KobolHybridPqc.verify(
                keys.publicKey(),
                "document",
                signature,
                "orders:other"
            )
        );
        BouncyCastleHybridSigner signer = new BouncyCastleHybridSigner();
        String ambiguous = signer.sign(
            keys.privateKey(),
            "b\0c".getBytes(java.nio.charset.StandardCharsets.UTF_8),
            "a".getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
        org.junit.jupiter.api.Assertions.assertFalse(signer.verify(
            keys.publicKey(),
            "c".getBytes(java.nio.charset.StandardCharsets.UTF_8),
            ambiguous,
            "a\0b".getBytes(java.nio.charset.StandardCharsets.UTF_8)
        ));
    }
}
