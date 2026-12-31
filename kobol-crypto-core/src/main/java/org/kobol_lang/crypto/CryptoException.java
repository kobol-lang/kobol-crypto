package org.kobol_lang.crypto;

public final class CryptoException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final String code;

    public CryptoException(String code, String message) {
        super(message);
        this.code = requireText(code, "code");
    }

    public CryptoException(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = requireText(code, "code");
    }

    public String code() {
        return code;
    }

    private static String requireText(String value, String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException(name + " is blank");
        }
        return value;
    }
}
