package org.kobol_lang.crypto;

public interface CryptoAuditSink {
    CryptoAuditSink NONE = new CryptoAuditSink() {
        @Override
        public void record(CryptoAuditEvent event) {
        }
    };

    void record(CryptoAuditEvent event);
}
