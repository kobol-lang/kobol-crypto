package org.kobol_lang.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Local encrypted key store backed by one versioned atomic file.
 *
 * <p>The master password protects key bundles at rest. A vault or HSM adapter
 * should replace this store for environments that require external custody.</p>
 */
public final class FileHybridKeyStore implements HybridKeyStore {
    private static final String PREFIX = "KKS1:";
    private static final int SALT_BYTES = 16;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int ITERATIONS = 600_000;
    private static final int MAX_FILE_BYTES = 8 * 1024 * 1024;

    private final Path path;
    private final char[] masterPassword;
    private final SecureRandom random = new SecureRandom();
    private Map<String, Integer> versions = new LinkedHashMap<String, Integer>();
    private Map<String, HybridKeyPair> pairs = new LinkedHashMap<String, HybridKeyPair>();

    public FileHybridKeyStore(Path path, char[] masterPassword) {
        this.path = Objects.requireNonNull(path, "path is required").toAbsolutePath();
        Objects.requireNonNull(masterPassword, "masterPassword is required");
        if (masterPassword.length == 0) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Master password is required."
            );
        }
        this.masterPassword = masterPassword.clone();
        load();
    }

    @Override
    public synchronized HybridKeyPair find(String keyName) {
        requireName(keyName);
        Integer version = versions.get(keyName);
        return version == null ? null : pairs.get(storageKey(keyName, version));
    }

    @Override
    public synchronized boolean create(String keyName, HybridKeyPair keyPair) {
        requireName(keyName);
        Objects.requireNonNull(keyPair, "keyPair is required");
        if (versions.containsKey(keyName)) {
            return false;
        }
        Map<String, Integer> previousVersions = new LinkedHashMap<String, Integer>(
            versions
        );
        Map<String, HybridKeyPair> previousPairs =
            new LinkedHashMap<String, HybridKeyPair>(pairs);
        versions.put(keyName, 1);
        pairs.put(storageKey(keyName, 1), keyPair);
        try {
            persist();
        } catch (RuntimeException failure) {
            versions = previousVersions;
            pairs = previousPairs;
            throw failure;
        }
        return true;
    }

    @Override
    public synchronized String currentVersion(String keyName) {
        requireName(keyName);
        Integer version = versions.get(keyName);
        return version == null ? null : version.toString();
    }

    @Override
    public synchronized HybridKeyPair find(String keyName, String version) {
        requireName(keyName);
        requireVersion(version);
        return pairs.get(storageKey(keyName, Integer.parseInt(version)));
    }

    @Override
    public synchronized String rotate(String keyName, HybridKeyPair keyPair) {
        requireName(keyName);
        Objects.requireNonNull(keyPair, "keyPair is required");
        Integer current = versions.get(keyName);
        if (current == null) {
            throw new CryptoException(
                CryptoCodes.KEY_NOT_FOUND,
                "Key was not found: " + keyName
            );
        }
        if (current == Integer.MAX_VALUE) {
            throw new CryptoException(
                CryptoCodes.KEY_ROTATION_FAILED,
                "Key version limit reached: " + keyName
            );
        }
        int next = current + 1;
        Map<String, Integer> previousVersions = new LinkedHashMap<String, Integer>(
            versions
        );
        Map<String, HybridKeyPair> previousPairs =
            new LinkedHashMap<String, HybridKeyPair>(pairs);
        pairs.put(storageKey(keyName, next), keyPair);
        versions.put(keyName, next);
        try {
            persist();
        } catch (RuntimeException failure) {
            versions = previousVersions;
            pairs = previousPairs;
            throw failure;
        }
        return Integer.toString(next);
    }

    private void load() {
        if (!Files.exists(path)) {
            return;
        }
        try {
            if (Files.size(path) > MAX_FILE_BYTES) {
                throw new CryptoException(
                    CryptoCodes.KEY_STORE_FAILED,
                    "Key store exceeds the allowed size."
                );
            }
            String encoded = new String(
                Files.readAllBytes(path),
                StandardCharsets.US_ASCII
            );
            if (!encoded.startsWith(PREFIX)) {
                throw new CryptoException(
                    CryptoCodes.KEY_STORE_FAILED,
                    "Key store format is invalid."
                );
            }
            byte[] envelope = Base64.getDecoder().decode(
                encoded.substring(PREFIX.length())
            );
            byte[] plaintext = decrypt(envelope);
            decode(plaintext);
        } catch (IOException | IllegalArgumentException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_STORE_FAILED,
                "Key store could not be loaded.",
                failure
            );
        }
    }

    private void persist() {
        Path temp = null;
        try {
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            temp = Files.createTempFile(
                parent == null ? path.toAbsolutePath().getParent() : parent,
                path.getFileName().toString(),
                ".tmp"
            );
            byte[] envelope = encrypt(encode());
            Files.write(
                temp,
                (PREFIX + Base64.getEncoder().encodeToString(envelope))
                    .getBytes(StandardCharsets.US_ASCII)
            );
            restrictToOwner(temp);
            move(temp, path);
        } catch (IOException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_STORE_FAILED,
                "Key store could not be persisted.",
                failure
            );
        } finally {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException ignored) {
                }
            }
        }
    }

    private byte[] encode() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(versions.size());
        for (Map.Entry<String, Integer> entry : versions.entrySet()) {
            writeText(out, entry.getKey());
            out.writeInt(entry.getValue());
            for (int version = 1; version <= entry.getValue(); version++) {
                HybridKeyPair pair = pairs.get(storageKey(entry.getKey(), version));
                if (pair == null) {
                    throw new IOException("Missing key version.");
                }
                writeText(out, pair.publicKey());
                writeText(out, pair.privateKey());
            }
        }
        return bytes.toByteArray();
    }

    private void decode(byte[] bytes) throws IOException {
        Map<String, Integer> loadedVersions =
            new LinkedHashMap<String, Integer>();
        Map<String, HybridKeyPair> loadedPairs =
            new LinkedHashMap<String, HybridKeyPair>();
        DataInputStream input = new DataInputStream(
            new ByteArrayInputStream(bytes)
        );
        int count = input.readInt();
        if (count < 0 || count > 10_000) {
            throw new IOException("Invalid key count.");
        }
        for (int index = 0; index < count; index++) {
            String name = readText(input);
            int current = input.readInt();
            if (current < 1 || current > 1_000_000) {
                throw new IOException("Invalid key version.");
            }
            loadedVersions.put(name, current);
            for (int version = 1; version <= current; version++) {
                loadedPairs.put(
                    storageKey(name, version),
                    new HybridKeyPair(readText(input), readText(input))
                );
            }
        }
        if (input.read() != -1) {
            throw new IOException("Trailing key store data.");
        }
        versions = loadedVersions;
        pairs = loadedPairs;
    }

    private byte[] encrypt(byte[] plaintext) {
        try {
            byte[] salt = new byte[SALT_BYTES];
            byte[] nonce = new byte[NONCE_BYTES];
            random.nextBytes(salt);
            random.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.ENCRYPT_MODE,
                derive(salt),
                new GCMParameterSpec(TAG_BITS, nonce)
            );
            byte[] body = cipher.doFinal(plaintext);
            return concat(salt, nonce, body);
        } catch (GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_STORE_FAILED,
                "Key store encryption failed.",
                failure
            );
        }
    }

    private byte[] decrypt(byte[] envelope) {
        try {
            if (envelope.length <= SALT_BYTES + NONCE_BYTES + TAG_BITS / 8) {
                throw new CryptoException(
                    CryptoCodes.KEY_STORE_FAILED,
                    "Key store ciphertext is invalid."
                );
            }
            byte[] salt = java.util.Arrays.copyOfRange(
                envelope,
                0,
                SALT_BYTES
            );
            byte[] nonce = java.util.Arrays.copyOfRange(
                envelope,
                SALT_BYTES,
                SALT_BYTES + NONCE_BYTES
            );
            byte[] body = java.util.Arrays.copyOfRange(
                envelope,
                SALT_BYTES + NONCE_BYTES,
                envelope.length
            );
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                Cipher.DECRYPT_MODE,
                derive(salt),
                new GCMParameterSpec(TAG_BITS, nonce)
            );
            return cipher.doFinal(body);
        } catch (GeneralSecurityException failure) {
            throw new CryptoException(
                CryptoCodes.KEY_STORE_FAILED,
                "Key store could not be authenticated.",
                failure
            );
        }
    }

    private SecretKeySpec derive(byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(masterPassword, salt, ITERATIONS, 256);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(
                "PBKDF2WithHmacSHA256"
            );
            return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private static void writeText(DataOutputStream out, String text)
        throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static String readText(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length <= 0 || length > 65_536) {
            throw new IOException("Invalid key store text length.");
        }
        byte[] bytes = new byte[length];
        input.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static String storageKey(String name, int version) {
        return name + '\n' + version;
    }

    private static void requireName(String name) {
        if (name == null || !name.matches("[A-Za-z0-9._:-]{1,128}")) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Key name must contain 1 to 128 letters, digits, dots, underscores, colons, or hyphens."
            );
        }
    }

    private static void requireVersion(String version) {
        if (version == null || !version.matches("[1-9][0-9]*")) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Key version is invalid."
            );
        }
    }

    private static byte[] concat(byte[] first, byte[] second, byte[] third) {
        byte[] result = new byte[first.length + second.length + third.length];
        System.arraycopy(first, 0, result, 0, first.length);
        System.arraycopy(second, 0, result, first.length, second.length);
        System.arraycopy(third, 0, result, first.length + second.length, third.length);
        return result;
    }

    private static void move(Path source, Path target) throws IOException {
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

    private static void restrictToOwner(Path file) {
        try {
            Files.setPosixFilePermissions(
                file,
                PosixFilePermissions.fromString("rw-------")
            );
        } catch (UnsupportedOperationException | IOException ignored) {
        }
    }
}
