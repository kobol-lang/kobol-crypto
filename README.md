<p align="center">
  <a href="https://kobol-lang.org/">
    <img src="https://raw.githubusercontent.com/kobol-lang/kobol/main/assets/logo.svg" alt="Kobol logo" width="96">
    <br>
    <img src="https://raw.githubusercontent.com/kobol-lang/kobol/main/assets/wordmark.svg" alt="Kobol" width="240">
  </a>
</p>

# kobol-crypto

**Official Kobol capability** — part of the [Kobol language](https://github.com/kobol-lang/kobol) and the [Kobol project](https://kobol-lang.org/).

Provider-neutral cryptography contracts and post-quantum-capable adapters for
Kobol.

| Module | JVM floor | Responsibility |
|---|---:|---|
| `kobol-crypto-core` | Java 8 | Provider-neutral hybrid cryptography contracts |
| `kobol-crypto-pqc-bc` | Java 8 | Bouncy Castle ML-KEM-768 + X25519 hybrid envelope |

The first release implements one end-to-end path: named-key creation, hybrid
key encapsulation, and authenticated text, byte, stream, and file protection.
Kobol native `ENCRYPT` / `DECRYPT` expressions handle `TEXT` and `BYTES`.

Kobol application code uses native expressions:

```kobol
RETURN ENCRYPT plaintext USING KEY key-name MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE purpose
RETURN DECRYPT envelope USING KEY key-name MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE purpose
```

Adapter construction and operator key lifecycle stay explicit:

```kobol
IMPORT org.kobol_lang.crypto.pqc.bc.KobolHybridPqc
IMPORT org.kobol_lang.crypto.KobolCrypto

CALL KobolHybridPqc.memory GIVING crypto
CALL crypto.createKey USING "orders-customer-key"
CALL crypto.rotateKey USING "orders-customer-key" GIVING version
```

`CALL` is setup syntax here. Ordinary encrypt/decrypt business flow should not
bury policy, key name, or purpose inside adapter calls.

Files use a statement form and atomic output:

```kobol
ENCRYPT FILE "invoice.pdf" USING KEY "document-key" MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE "invoice:archive" TO "invoice.pdf.kenc"
DECRYPT FILE "invoice.pdf.kenc" USING KEY "document-key" MECHANISM HYBRID-PQC POLICY REQUIRE-HYBRID PURPOSE "invoice:archive" TO "invoice.pdf"
```

`HYBRID-PQC`, `CLASSICAL`, and their policies are standardized language tokens.
The parser and type checker reject unknown or incompatible selections.

`CLASSICAL` and `REQUIRE-CLASSICAL` use managed AES-256-GCM keys:

```kobol
RETURN ENCRYPT plaintext USING KEY key-name MECHANISM CLASSICAL POLICY REQUIRE-CLASSICAL PURPOSE purpose
```

Managed stores include in-memory test storage and `FileHybridKeyStore`, which
encrypts key versions at rest with authenticated AES-256-GCM.

Process defaults support normal native Kobol execution without a runtime object:

```java
KobolCryptoRuntime.configure(crypto);
KobolSigningRuntime.configure(signing);
```

Embedded applications and concurrent tests can avoid shared process state with
explicit thread scopes:

```java
try (KobolCryptoRuntime.Scope scope = KobolCryptoRuntime.openScope(crypto)) {
    // Native ENCRYPT/DECRYPT uses this thread's crypto configuration.
}
```

Scopes nest and restore the previous configuration on close. Default lookups use
immutable snapshots, so normal native calls do not take a configuration lock.

Additional capability surfaces:

- `PQC-ONLY` + `REQUIRE-PQC`: ML-KEM-768 key establishment.
- `SIGN DOCUMENT` / `VERIFY DOCUMENT`: ECDSA P-256 plus ML-DSA-65.
- `RotationPolicy` + `KeyRotationService`.
- `KeyCustodyPort` for Vault, HSM, and cloud adapters.
- Fail-closed `TlsPolicyGuard` and `CryptoProfileGuard`.

Kobol application code handles a key name, policy, purpose, and text. It does
not receive provider objects, public/private key bytes, or Base64 encoding.
Old envelopes continue to open after rotation because each envelope carries its
authenticated key version.

## Build

```powershell
.\gradlew.bat clean build verifyBytecode --console=plain
```

## Maven Central

Version `0.1.7` is published on Maven Central.
The core coordinate is
`org.kobol-lang.crypto:kobol-crypto-core:0.1.7`.
The Bouncy Castle adapter is
`org.kobol-lang.crypto:kobol-crypto-pqc-bc:0.1.7`.
Release tags publish through `.github/workflows/publish-central.yml`.

Provider implementations remain behind the `HybridCipher` contract. Do not
depend on Bouncy Castle types from Kobol application code.

## Developer checklist

1. Use a stable key name; do not derive it from the encrypted value.
2. Use a narrow, authenticated purpose such as `orders:customer-id`.
3. Select one explicit mechanism and policy; never add silent fallback.
4. Treat key creation and rotation as operator lifecycle work.
5. Use `SIGN DOCUMENT` for artifact signatures, not a hash.
6. Use a managed vault, HSM, or `FileHybridKeyStore` for private key custody.
7. Never place plaintext, key bytes, envelopes, or purposes in logs.

See Kobol's `docs/SECURITY.md` for operation selection, MD5 compatibility rules,
secret handling, and ownership boundaries.

See [docs/CRYPTO.md](docs/CRYPTO.md) for the wire format, compatibility policy,
and security boundaries.
