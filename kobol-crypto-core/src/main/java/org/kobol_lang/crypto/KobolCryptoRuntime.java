package org.kobol_lang.crypto;

import java.util.EnumMap;

public final class KobolCryptoRuntime {
    private static volatile EnumMap<CryptoMechanism, KobolCrypto> configured =
        new EnumMap<CryptoMechanism, KobolCrypto>(CryptoMechanism.class);
    private static final ThreadLocal<EnumMap<CryptoMechanism, KobolCrypto>> scoped =
        new ThreadLocal<EnumMap<CryptoMechanism, KobolCrypto>>();

    private KobolCryptoRuntime() {
    }

    public static synchronized void configure(KobolCrypto crypto) {
        if (crypto == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Crypto runtime configuration is required."
            );
        }
        EnumMap<CryptoMechanism, KobolCrypto> next =
            new EnumMap<CryptoMechanism, KobolCrypto>(configured);
        next.put(crypto.mechanism(), crypto);
        configured = next;
    }

    public static Scope openScope(KobolCrypto crypto) {
        if (crypto == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Scoped crypto runtime configuration is required."
            );
        }
        EnumMap<CryptoMechanism, KobolCrypto> previous = scoped.get();
        EnumMap<CryptoMechanism, KobolCrypto> next = previous == null
            ? new EnumMap<CryptoMechanism, KobolCrypto>(CryptoMechanism.class)
            : new EnumMap<CryptoMechanism, KobolCrypto>(previous);
        next.put(crypto.mechanism(), crypto);
        scoped.set(next);
        return new Scope(previous);
    }

    public static String protect(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String plaintext,
        String purpose
    ) {
        return requireConfigured(mechanism).protect(
            mechanism,
            policy,
            keyName,
            plaintext,
            purpose
        );
    }

    public static String open(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String envelope,
        String purpose
    ) {
        return requireConfigured(mechanism).open(
            mechanism,
            policy,
            keyName,
            envelope,
            purpose
        );
    }

    public static byte[] protectBytes(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        byte[] plaintext,
        String purpose
    ) {
        return requireConfigured(mechanism).protectBytes(
            mechanism,
            policy,
            keyName,
            plaintext,
            purpose
        );
    }

    public static byte[] openBytes(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        byte[] envelope,
        String purpose
    ) {
        return requireConfigured(mechanism).openBytes(
            mechanism,
            policy,
            keyName,
            envelope,
            purpose
        );
    }

    public static void encryptFile(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String inputPath,
        String outputPath,
        String purpose
    ) {
        new KobolCryptoFiles(requireConfigured(mechanism)).encrypt(
            mechanism,
            policy,
            keyName,
            inputPath,
            outputPath,
            purpose
        );
    }

    public static void decryptFile(
        CryptoMechanism mechanism,
        CryptoPolicy policy,
        String keyName,
        String inputPath,
        String outputPath,
        String purpose
    ) {
        new KobolCryptoFiles(requireConfigured(mechanism)).decrypt(
            mechanism,
            policy,
            keyName,
            inputPath,
            outputPath,
            purpose
        );
    }

    private static KobolCrypto requireConfigured(CryptoMechanism mechanism) {
        EnumMap<CryptoMechanism, KobolCrypto> local = scoped.get();
        KobolCrypto current = local == null ? null : local.get(mechanism);
        if (current == null) {
            current = configured.get(mechanism);
        }
        if (current == null) {
            throw new CryptoException(
                CryptoCodes.CRYPTO_NOT_CONFIGURED,
                "Crypto runtime is not configured."
            );
        }
        return current;
    }

    public static final class Scope implements AutoCloseable {
        private final EnumMap<CryptoMechanism, KobolCrypto> previous;
        private boolean closed;

        private Scope(EnumMap<CryptoMechanism, KobolCrypto> previous) {
            this.previous = previous;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (previous == null) {
                scoped.remove();
            } else {
                scoped.set(previous);
            }
        }
    }
}
