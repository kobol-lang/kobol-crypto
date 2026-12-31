package org.kobol_lang.crypto.pqc.bc;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.kobol_lang.crypto.CryptoCodes;
import org.kobol_lang.crypto.CryptoException;
import org.kobol_lang.crypto.HybridSigner;
import org.kobol_lang.crypto.SigningKeyPair;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Arrays;

/**
 * Dual-signature envelope: SHA256withECDSA(P-256) plus ML-DSA-65.
 *
 * <p>Both signatures must verify. This is a Kobol wire format, not a claim of
 * RFC 10073 composite-certificate interoperability.</p>
 */
public final class BouncyCastleHybridSigner implements HybridSigner {
    private static final byte[] FORMAT = new byte[] {'K', 'S', 'I', '1'};
    private static final byte[] KEY_FORMAT = new byte[] {'K', 'S', 'K', '1'};
    private static final int MAX_FIELD = 64 * 1024;
    private static final BouncyCastleProvider PROVIDER =
        new BouncyCastleProvider();
    private final SecureRandom random = new SecureRandom();

    @Override
    public SigningKeyPair generateKeyPair() {
        try {
            KeyPairGenerator ecdsa = KeyPairGenerator.getInstance("EC", PROVIDER);
            ecdsa.initialize(new ECGenParameterSpec("secp256r1"), random);
            KeyPair classical = ecdsa.generateKeyPair();

            KeyPairGenerator mlDsa = KeyPairGenerator.getInstance("ML-DSA", PROVIDER);
            mlDsa.initialize(MLDSAParameterSpec.ml_dsa_65, random);
            KeyPair quantum = mlDsa.generateKeyPair();

            return new SigningKeyPair(
                encodeBundle(
                    classical.getPublic().getEncoded(),
                    quantum.getPublic().getEncoded()
                ),
                encodeBundle(
                    classical.getPrivate().getEncoded(),
                    quantum.getPrivate().getEncoded()
                )
            );
        } catch (GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_GENERATION_FAILED,
                "Hybrid signing keys could not be generated.",
                failure
            );
        }
    }

    @Override
    public String sign(String privateKey, byte[] content, byte[] context) {
        byte[] input = input(content, context);
        try {
            Bundle keys = decodeBundle(privateKey);
            PrivateKey classical = KeyFactory.getInstance("EC", PROVIDER)
                .generatePrivate(new PKCS8EncodedKeySpec(keys.classical()));
            PrivateKey quantum = KeyFactory.getInstance("ML-DSA", PROVIDER)
                .generatePrivate(new PKCS8EncodedKeySpec(keys.pqc()));

            byte[] classicalSignature = sign("SHA256withECDSA", classical, input);
            byte[] pqSignature = sign("ML-DSA", quantum, input);
            return Base64.getEncoder().encodeToString(
                encodeSignature(classicalSignature, pqSignature)
            );
        } catch (GeneralSecurityException | IOException failure) {
            throw new CryptoException(
                CryptoCodes.SIGNING_FAILED,
                "Hybrid signing failed.",
                failure
            );
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    @Override
    public boolean verify(
        String publicKey,
        byte[] content,
        String signature,
        byte[] context
    ) {
        byte[] input = input(content, context);
        try {
            Bundle keys = decodeBundle(publicKey);
            SignatureBundle values = decodeSignature(
                Base64.getDecoder().decode(signature)
            );
            PublicKey classical = KeyFactory.getInstance("EC", PROVIDER)
                .generatePublic(new X509EncodedKeySpec(keys.classical()));
            PublicKey quantum = KeyFactory.getInstance("ML-DSA", PROVIDER)
                .generatePublic(new X509EncodedKeySpec(keys.pqc()));
            return verify(
                "SHA256withECDSA",
                classical,
                values.classical(),
                input
            ) && verify("ML-DSA", quantum, values.pqc(), input);
        } catch (GeneralSecurityException | IOException | IllegalArgumentException failure) {
            return false;
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    private static byte[] sign(
        String algorithm,
        PrivateKey key,
        byte[] input
    ) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(algorithm, PROVIDER);
        signature.initSign(key);
        signature.update(input);
        return signature.sign();
    }

    private static boolean verify(
        String algorithm,
        PublicKey key,
        byte[] signatureBytes,
        byte[] input
    ) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(algorithm, PROVIDER);
        signature.initVerify(key);
        signature.update(input);
        return signature.verify(signatureBytes);
    }

    private static byte[] input(byte[] content, byte[] context) {
        if (content == null || context == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Signature content and context are required."
            );
        }
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            DataOutputStream data = new DataOutputStream(output);
            data.writeInt(FORMAT.length);
            data.write(FORMAT);
            data.writeInt(context.length);
            data.write(context);
            data.writeInt(content.length);
            data.write(content);
            return output.toByteArray();
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.SIGNING_FAILED,
                "Signing input could not be encoded.",
                failure
            );
        }
    }

    private static String encodeBundle(byte[] classical, byte[] pqc) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream output = new DataOutputStream(bytes);
            output.write(KEY_FORMAT);
            writeField(output, classical);
            writeField(output, pqc);
            return Base64.getEncoder().encodeToString(bytes.toByteArray());
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_GENERATION_FAILED,
                "Signing key bundle encoding failed.",
                failure
            );
        }
    }

    private static Bundle decodeBundle(String encoded) throws IOException {
        DataInputStream input = new DataInputStream(
            new ByteArrayInputStream(Base64.getDecoder().decode(encoded))
        );
        requireFormat(input, KEY_FORMAT);
        Bundle bundle = new Bundle(readField(input), readField(input));
        if (input.read() != -1) {
            throw new IOException("Trailing signing key data.");
        }
        return bundle;
    }

    private static byte[] encodeSignature(byte[] classical, byte[] pqc)
        throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        output.write(FORMAT);
        writeField(output, classical);
        writeField(output, pqc);
        return bytes.toByteArray();
    }

    private static SignatureBundle decodeSignature(byte[] value)
        throws IOException {
        DataInputStream input = new DataInputStream(
            new ByteArrayInputStream(value)
        );
        requireFormat(input, FORMAT);
        SignatureBundle signature = new SignatureBundle(
            readField(input),
            readField(input)
        );
        if (input.read() != -1) {
            throw new IOException("Trailing signature data.");
        }
        return signature;
    }

    private static void writeField(DataOutputStream output, byte[] value)
        throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static byte[] readField(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length <= 0 || length > MAX_FIELD) {
            throw new IOException("Invalid signing field length.");
        }
        byte[] value = new byte[length];
        input.readFully(value);
        return value;
    }

    private static void requireFormat(DataInputStream input, byte[] expected)
        throws IOException {
        byte[] actual = new byte[expected.length];
        input.readFully(actual);
        if (!Arrays.equals(actual, expected)) {
            throw new IOException("Unsupported signing format.");
        }
    }

    private static final class Bundle {
        private final byte[] classical;
        private final byte[] pqc;

        private Bundle(byte[] classical, byte[] pqc) {
            this.classical = classical;
            this.pqc = pqc;
        }

        private byte[] classical() {
            return classical;
        }

        private byte[] pqc() {
            return pqc;
        }
    }

    private static final class SignatureBundle {
        private final byte[] classical;
        private final byte[] pqc;

        private SignatureBundle(byte[] classical, byte[] pqc) {
            this.classical = classical;
            this.pqc = pqc;
        }

        private byte[] classical() {
            return classical;
        }

        private byte[] pqc() {
            return pqc;
        }
    }
}
