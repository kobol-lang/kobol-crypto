package org.kobol_lang.crypto.pqc.bc;

import org.kobol_lang.crypto.CryptoCodes;
import org.kobol_lang.crypto.CryptoException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Base64;

final class CryptoEncoding {
    private static final byte[] PUBLIC_KEY_MAGIC = new byte[] {'K', 'P', 'K', '1'};
    private static final byte[] PRIVATE_KEY_MAGIC = new byte[] {'K', 'S', 'K', '1'};

    private CryptoEncoding() {
    }

    static String encodeKeyBundle(byte[] mlKem, byte[] x25519) {
        return Base64.getEncoder().encodeToString(writeBundle(PUBLIC_KEY_MAGIC, mlKem, x25519));
    }

    static String encodePrivateKeyBundle(byte[] mlKem, byte[] x25519) {
        return Base64.getEncoder().encodeToString(writeBundle(PRIVATE_KEY_MAGIC, mlKem, x25519));
    }

    static KeyBundle decodeKeyBundle(String encoded, boolean publicKey, int maxBytes) {
        byte[] expected = publicKey ? PUBLIC_KEY_MAGIC : PRIVATE_KEY_MAGIC;
        byte[] decoded = decodeBase64(encoded, maxBytes, "key bundle");
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(decoded))) {
            byte[] magic = readFixed(input, expected.length);
            if (!constantTimeEquals(magic, expected)) {
                throw invalid("Unexpected key bundle format.");
            }
            byte[] mlKem = readBytes(input, maxBytes);
            byte[] x25519 = readBytes(input, maxBytes);
            ensureEnd(input);
            return new KeyBundle(mlKem, x25519);
        } catch (IOException failure) {
            throw invalid("Key bundle is malformed.", failure);
        }
    }

    static String encodeEnvelope(
        byte[] magic,
        byte[] encapsulation,
        byte[] ephemeralPublic,
        byte[] salt,
        byte[] nonce,
        byte[] ciphertext
    ) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream output = new DataOutputStream(bytes)) {
                output.write(magic);
                writeBytes(output, encapsulation);
                writeBytes(output, ephemeralPublic);
                writeBytes(output, salt);
                writeBytes(output, nonce);
                writeBytes(output, ciphertext);
            }
            return Base64.getEncoder().encodeToString(bytes.toByteArray());
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Envelope encoding failed.",
                failure
            );
        }
    }

    static Envelope decodeEnvelope(String encoded, byte[] expectedMagic, int maxBytes) {
        byte[] decoded = decodeBase64(encoded, maxBytes, "envelope");
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(decoded))) {
            byte[] magic = readFixed(input, expectedMagic.length);
            if (!constantTimeEquals(magic, expectedMagic)) {
                throw invalid("Unsupported envelope version.");
            }
            Envelope envelope = new Envelope(
                readBytes(input, maxBytes),
                readBytes(input, maxBytes),
                readBytes(input, maxBytes),
                readBytes(input, maxBytes),
                readBytes(input, maxBytes)
            );
            ensureEnd(input);
            return envelope;
        } catch (IOException failure) {
            throw invalid("Envelope is malformed.", failure);
        }
    }

    private static byte[] writeBundle(byte[] magic, byte[] first, byte[] second) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream output = new DataOutputStream(bytes)) {
                output.write(magic);
                writeBytes(output, first);
                writeBytes(output, second);
            }
            return bytes.toByteArray();
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Key bundle encoding failed.",
                failure
            );
        }
    }

    private static byte[] decodeBase64(String encoded, int maxBytes, String type) {
        if (encoded == null || encoded.isEmpty()) {
            throw invalid(type + " is required.");
        }
        if (encoded.length() > ((maxBytes + 2) / 3) * 4) {
            throw invalid(type + " exceeds the allowed size.");
        }
        try {
            return Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException failure) {
            throw invalid(type + " is not valid Base64.", failure);
        }
    }

    private static void writeBytes(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }

    private static byte[] readBytes(DataInputStream input, int maxBytes) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > maxBytes || length > input.available()) {
            throw invalid("Encoded byte field is malformed.");
        }
        return readFixed(input, length);
    }

    private static byte[] readFixed(DataInputStream input, int length) throws IOException {
        byte[] value = new byte[length];
        input.readFully(value);
        return value;
    }

    private static void ensureEnd(DataInputStream input) throws IOException {
        if (input.available() != 0) {
            throw invalid("Encoded value has trailing data.");
        }
    }

    private static boolean constantTimeEquals(byte[] left, byte[] right) {
        if (left.length != right.length) {
            return false;
        }
        int difference = 0;
        for (int index = 0; index < left.length; index++) {
            difference |= left[index] ^ right[index];
        }
        return difference == 0;
    }

    private static CryptoException invalid(String message) {
        return new CryptoException(CryptoCodes.INVALID_ARGUMENT, message);
    }

    private static CryptoException invalid(String message, Throwable cause) {
        return new CryptoException(CryptoCodes.INVALID_ARGUMENT, message, cause);
    }

    static final class KeyBundle {
        private final byte[] first;
        private final byte[] second;

        KeyBundle(byte[] first, byte[] second) {
            this.first = first;
            this.second = second;
        }

        byte[] first() {
            return first;
        }

        byte[] second() {
            return second;
        }
    }

    static final class Envelope {
        private final byte[] encapsulation;
        private final byte[] ephemeralPublic;
        private final byte[] salt;
        private final byte[] nonce;
        private final byte[] ciphertext;

        Envelope(
            byte[] encapsulation,
            byte[] ephemeralPublic,
            byte[] salt,
            byte[] nonce,
            byte[] ciphertext
        ) {
            this.encapsulation = encapsulation;
            this.ephemeralPublic = ephemeralPublic;
            this.salt = salt;
            this.nonce = nonce;
            this.ciphertext = ciphertext;
        }

        byte[] encapsulation() {
            return encapsulation;
        }

        byte[] ephemeralPublic() {
            return ephemeralPublic;
        }

        byte[] salt() {
            return salt;
        }

        byte[] nonce() {
            return nonce;
        }

        byte[] ciphertext() {
            return ciphertext;
        }
    }
}
