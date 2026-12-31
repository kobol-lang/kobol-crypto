package org.kobol_lang.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

final class NamedCryptoEnvelope {
    private static final String PREFIX = "KCN1:";
    private static final byte[] STREAM_MAGIC = new byte[] {'K', 'C', 'N', '2'};

    private NamedCryptoEnvelope() {
    }

    static String encode(
        String keyName,
        String keyVersion,
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String encrypted
    ) {
        String metadata = keyName
            + '\n'
            + keyVersion
            + '\n'
            + mechanism.wireId()
            + '\n'
            + policy.wireId();
        return PREFIX
            + Base64.getEncoder().encodeToString(
                metadata.getBytes(StandardCharsets.UTF_8)
            )
            + ':'
            + encrypted;
    }

    static Decoded decode(String value) {
        if (value == null || !value.startsWith(PREFIX)) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Named crypto envelope is invalid."
            );
        }
        int separator = value.indexOf(':', PREFIX.length());
        if (separator < 0) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Named crypto envelope is malformed."
            );
        }
        try {
            String metadata = new String(
                Base64.getDecoder().decode(value.substring(PREFIX.length(), separator)),
                StandardCharsets.UTF_8
            );
            String[] fields = metadata.split("\n", -1);
            if (fields.length != 4 || fields[0].isEmpty()
                || fields[1].isEmpty() || fields[2].isEmpty()
                || fields[3].isEmpty()) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "Named crypto envelope metadata is malformed."
                );
            }
            String keyVersion = fields[1];
            if (!keyVersion.matches("[1-9][0-9]*")) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "Named crypto envelope key version is invalid."
                );
            }
            String encrypted = value.substring(separator + 1);
            if (encrypted.isEmpty()) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "Named crypto envelope payload is missing."
                );
            }
            return new Decoded(
                fields[0],
                keyVersion,
                CryptoMechanism.fromWireId(Integer.parseInt(fields[2])),
                CryptoPolicy.fromWireId(Integer.parseInt(fields[3])),
                encrypted
            );
        } catch (IllegalArgumentException failure) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Named crypto envelope metadata is malformed.",
                failure
            );
        }
    }

    static void writeHeader(
        OutputStream output,
        String keyName,
        String keyVersion,
        CryptoMechanism mechanism,
        CryptoPolicy policy
    ) {
        byte[] metadata = (keyName + '\n' + keyVersion
            + '\n' + mechanism.wireId()
            + '\n' + policy.wireId()).getBytes(StandardCharsets.UTF_8);
        try {
            DataOutputStream data = new DataOutputStream(output);
            data.write(STREAM_MAGIC);
            data.writeInt(metadata.length);
            data.write(metadata);
            data.flush();
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.ENCRYPTION_FAILED,
                "Named crypto stream header could not be written.",
                failure
            );
        }
    }

    static Decoded readHeader(InputStream input) {
        try {
            DataInputStream data = new DataInputStream(input);
            byte[] magic = new byte[STREAM_MAGIC.length];
            data.readFully(magic);
            if (!equalsBytes(magic, STREAM_MAGIC)) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "Named crypto stream format is invalid."
                );
            }
            int length = data.readInt();
            if (length <= 0 || length > 4096) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "Named crypto stream metadata is invalid."
                );
            }
            byte[] metadataBytes = new byte[length];
            data.readFully(metadataBytes);
            String[] fields = new String(
                metadataBytes,
                StandardCharsets.UTF_8
            ).split("\n", -1);
            if (fields.length != 4) {
                throw new CryptoException(
                    CryptoCodes.INVALID_ARGUMENT,
                    "Named crypto stream metadata is malformed."
                );
            }
            return new Decoded(
                fields[0],
                fields[1],
                CryptoMechanism.fromWireId(Integer.parseInt(fields[2])),
                CryptoPolicy.fromWireId(Integer.parseInt(fields[3])),
                ""
            );
        } catch (IOException | NumberFormatException failure) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Named crypto stream metadata is malformed.",
                failure
            );
        }
    }

    private static boolean equalsBytes(byte[] left, byte[] right) {
        if (left.length != right.length) {
            return false;
        }
        int difference = 0;
        for (int index = 0; index < left.length; index++) {
            difference |= left[index] ^ right[index];
        }
        return difference == 0;
    }

    static final class Decoded {
        private final String keyName;
        private final String keyVersion;
        private final CryptoMechanism mechanism;
        private final CryptoPolicy policy;
        private final String encrypted;

        Decoded(
            String keyName,
            String keyVersion,
            CryptoMechanism mechanism,
            CryptoPolicy policy,
            String encrypted
        ) {
            this.keyName = keyName;
            this.keyVersion = keyVersion;
            this.mechanism = mechanism;
            this.policy = policy;
            this.encrypted = encrypted;
        }

        String keyName() {
            return keyName;
        }

        String keyVersion() {
            return keyVersion;
        }

        CryptoMechanism mechanism() {
            return mechanism;
        }

        CryptoPolicy policy() {
            return policy;
        }

        String encrypted() {
            return encrypted;
        }
    }
}
