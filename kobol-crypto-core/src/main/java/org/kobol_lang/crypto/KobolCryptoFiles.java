package org.kobol_lang.crypto;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * Atomic file facade. Decryption writes to a temporary file and moves it only
 * after authentication succeeds.
 */
public final class KobolCryptoFiles {
    private final KobolCrypto crypto;

    public KobolCryptoFiles(KobolCrypto crypto) {
        if (crypto == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "crypto is required."
            );
        }
        this.crypto = crypto;
    }

    public void encrypt(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String inputPath,
        String outputPath,
        String purpose
    ) {
        transform(
            mechanism,
            policy,
            keyName,
            inputPath,
            outputPath,
            purpose,
            true
        );
    }

    public void decrypt(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String inputPath,
        String outputPath,
        String purpose
    ) {
        transform(
            mechanism,
            policy,
            keyName,
            inputPath,
            outputPath,
            purpose,
            false
        );
    }

    private void transform(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String inputPath,
        String outputPath,
        String purpose,
        boolean encrypt
    ) {
        Path input = path(inputPath, "inputPath");
        Path output = path(outputPath, "outputPath");
        if (input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize())) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Input and output paths must differ."
            );
        }
        Path parent = output.toAbsolutePath().getParent();
        if (parent == null) {
            throw new CryptoException(
                CryptoCodes.FILE_OPERATION_FAILED,
                "Output path has no parent directory."
            );
        }
        Path temp = null;
        try {
            Files.createDirectories(parent);
            temp = Files.createTempFile(parent, output.getFileName().toString(), ".tmp");
            try (
                InputStream source = new BufferedInputStream(
                    Files.newInputStream(input)
                );
                OutputStream target = new BufferedOutputStream(
                    Files.newOutputStream(
                        temp,
                        StandardOpenOption.TRUNCATE_EXISTING,
                        StandardOpenOption.WRITE
                    )
                )
            ) {
                if (encrypt) {
                    crypto.protect(
                        mechanism,
                        policy,
                        keyName,
                        source,
                        target,
                        purpose
                    );
                } else {
                    crypto.open(
                        mechanism,
                        policy,
                        keyName,
                        source,
                        target,
                        purpose
                    );
                }
            }
            moveReplacing(temp, output);
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.FILE_OPERATION_FAILED,
                "Crypto file operation failed.",
                failure
            );
        } finally {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                    // Best effort after the authenticated output has moved.
                }
            }
        }
    }

    private static Path path(String value, String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                name + " is required."
            );
        }
        return java.nio.file.Paths.get(value);
    }

    private static void moveReplacing(Path source, Path target) throws IOException {
        try {
            Files.move(
                source,
                target,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            );
        } catch (AtomicMoveNotSupportedException ignored) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
