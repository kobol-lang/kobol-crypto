package org.kobol_lang.crypto;

public final class KobolSigningRuntime {
    private static volatile KobolSigning configured;
    private static final ThreadLocal<KobolSigning> scoped =
        new ThreadLocal<KobolSigning>();

    private KobolSigningRuntime() {
    }

    public static synchronized void configure(KobolSigning signing) {
        configured = signing;
    }

    public static Scope openScope(KobolSigning signing) {
        if (signing == null) {
            throw new CryptoException(
                CryptoCodes.INVALID_ARGUMENT,
                "Scoped signing runtime configuration is required."
            );
        }
        KobolSigning previous = scoped.get();
        scoped.set(signing);
        return new Scope(previous);
    }

    public static String sign(String keyName, String content, String purpose) {
        return requireConfigured().sign(keyName, content, purpose);
    }

    public static boolean verify(
        String keyName,
        String content,
        String signature,
        String purpose
    ) {
        return requireConfigured().verify(
            keyName,
            content,
            signature,
            purpose
        );
    }

    private static KobolSigning requireConfigured() {
        KobolSigning signing = scoped.get();
        if (signing == null) {
            signing = configured;
        }
        if (signing == null) {
            throw new CryptoException(
                CryptoCodes.CRYPTO_NOT_CONFIGURED,
                "Signing runtime is not configured."
            );
        }
        return signing;
    }

    public static final class Scope implements AutoCloseable {
        private final KobolSigning previous;
        private boolean closed;

        private Scope(KobolSigning previous) {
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
