# Kobol Crypto

## Scope

The implementation protects text, bytes, streams, and files:

1. ML-KEM-768 provides the post-quantum shared secret.
2. X25519 provides the classical shared secret.
3. HKDF-SHA-256 combines both secrets.
4. AES-256-GCM encrypts application bytes.

File decryption authenticates into a temporary file before copying plaintext to
the requested output. Files are published with an atomic replace when supported.

This is application-level envelope encryption. It is not a TLS implementation.

## Public shape

`kobol-crypto-core` exposes Java 8 contracts:

- `HybridCipher`
- `HybridKeyPair`
- `CryptoMechanism`
- `CryptoPolicy`
- `CryptoException`

The Bouncy Castle adapter exposes `KobolHybridPqc`, a text-oriented facade for
Kobol `IMPORT` and `CALL`.

```kobol
IMPORT org.kobol_lang.crypto.pqc.bc.KobolHybridPqc
IMPORT org.kobol_lang.crypto.KobolCrypto

DATA:
  crypto     : KobolCrypto
  envelope   : TEXT
  cleartext  : TEXT = "customer-42"
  opened     : TEXT

CALL KobolHybridPqc.memory GIVING crypto
CALL crypto.createKey USING "orders-customer-key"
CALL crypto.protect USING "hybrid-required", "orders-customer-key", cleartext, "orders:customer-id" GIVING envelope
CALL crypto.open USING "hybrid-required", "orders-customer-key", envelope, "orders:customer-id" GIVING opened
```

## Policy

Implemented pairs are:

- `CLASSICAL` + `REQUIRE-CLASSICAL`
- `HYBRID-PQC` + `REQUIRE-HYBRID`
- `PQC-ONLY` + `REQUIRE-PQC`

`ALLOW-CLASSICAL-FALLBACK` remains reserved because implicit downgrade is
unsafe.

Keys use stable names such as `orders-customer-key`. `createKey` creates version
1; `rotateKey` creates the next version and makes it current for new `protect`
calls. Each envelope records the key version, so `open` can still read values
created before rotation.

`CryptoAuditSink` can record `CREATE_KEY`, `ROTATE_KEY`, `PROTECT`, and `OPEN`.
Events contain only operation, key name, key version, policy, and outcome. They
never contain key material, plaintext, ciphertext, purpose, or application
identifiers.

The raw `KobolHybridPqc.generateKeyPair`, `encrypt`, and `decrypt` methods stay
available as a low-level escape hatch for Java adapters. Normal Kobol code uses
named keys through `KobolCrypto`.

`KobolHybridPqc.signing()` provides named ECDSA P-256 plus ML-DSA-65 signatures.
Both signatures must verify. This is a dual-signature Kobol envelope, not X.509
composite interoperability.

## Transport and compliance gates

`TlsCapability`, `TlsPolicyGuard`, `ProviderCapabilities`, and
`CryptoProfileGuard` are fail-closed contracts. A real provider adapter must
report actual hybrid TLS groups and validated FIPS status. Kobol never assumes
that a provider name implies certification.

## Wire format

The encoded envelope contains:

- format identifier and version;
- ML-KEM-768 encapsulation;
- X25519 ephemeral public key;
- HKDF salt;
- AES-GCM nonce;
- AES-GCM ciphertext and authentication tag.

The caller-supplied context is authenticated as AES-GCM associated data. The
same context must be supplied during decryption.

## Key handling

Public and private key bundles are Base64-encoded, length-delimited binary
values. Application code must store private keys in a managed secret store.
Kobol examples use short-lived test keys only.

The implementation wipes temporary shared secrets where Java permits. Java
cannot guarantee physical memory erasure.

## Non-goals

- Custom cryptographic primitives.
- TLS hybrid negotiation.
- Certificate issuance or validation.
- Password hashing and password storage.
- Automatic key rotation scheduling or remote key management.

The adapter compiles to Java 8 bytecode and runs its Java tests on Java 8, 17,
and 21. Standard Kobol and Compact examples prove full compilation and interop.

`KobolHybridPqc.memory` is for tests and local examples. Production applications
can use `FileHybridKeyStore` for encrypted local custody, or implement the
`HybridKeyStore` contract with a vault or HSM. The file store encrypts its
complete key-version payload at rest, updates atomically, and authenticates on load.

Sensitive field declarations carry typed crypto metadata. Kobol file persistence
automatically opens and protects fields for supported mechanisms.

## Native Kobol expressions and files

```kobol
RETURN ENCRYPT plaintext USING KEY key-name MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE purpose
RETURN DECRYPT envelope USING KEY key-name MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE purpose
ENCRYPT FILE "invoice.pdf" USING KEY "document-key" MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE "invoice:archive" TO "invoice.pdf.kenc"
DECRYPT FILE "invoice.pdf.kenc" USING KEY "document-key" MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE "invoice:archive" TO "invoice.pdf"
```

Mechanism and policy are parser-owned tokens, not free text. The type checker
rejects unsupported combinations and requires `TEXT` or `BYTES` values before
code generation. Expressions lower to `KobolCryptoRuntime`, which uses the
configured `KobolCrypto` facade.

Use an established TLS stack for transport security. Use a provider-validated
module when a deployment has FIPS requirements.
