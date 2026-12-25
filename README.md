# Dart JWK Duo

Type-safe key pairs (ML-DSA-65-ES256 signing and HPKE-8 encryption, both post-quantum hybrids), JWE wrapping and AES-256-GCM keys with a service-based API. All cryptography runs in [rust_jwk_duo](../rust_jwk_duo) through flutter_rust_bridge; secret key material stays in native handles (on the web: in wasm memory, see [Web](#web)). Platforms: macOS, Linux, iOS, Android, web (tested in Chrome).

## Key Types

1. **SigningKeyPair** (ML-DSA-65 + ECDSA P-256, JWK `kty` `AKP`, `alg` `ML-DSA-65-ES256`) - for identity, authentication, and digital signatures
2. **EncryptionKeyPair** (ML-KEM-768 + P-256, JWK `kty` `AKP`, `alg` `HPKE-8`) - for wrapping data to a recipient
3. **SymmetricKey** (AES-256-GCM) - for data encryption

Wrapping produces a standard **JWE compact** string (JOSE HPKE, draft-ietf-jose-hpke-encrypt, Integrated
Encryption) with the post-quantum hybrid suite HPKE-8 (draft-ietf-jose-hpke-pq-pqt: KEM MLKEM768-P256, KDF
SHAKE256, AEAD AES-256-GCM). Other JOSE libraries that support HPKE-8 can open it, and the conformance vectors
include the draft's own example. The shared engine and format are documented in [rust_jwk_duo](../rust_jwk_duo).

Signing is the JOSE composite `ML-DSA-65-ES256` (draft-ietf-jose-pq-composite-sigs, profiling RFC 10073): an
ML-DSA-65 signature and an ECDSA P-256 signature over the same message representative, valid only if both verify.
A signature is at most 3381 bytes (`CryptoSizes.mlDsa65Es256SignatureMaxLength`); the public key `pub` is 2017
bytes. The conformance vectors include the draft's own example JWS. Two signatures of the same data differ (the
ML-DSA half is hedged with fresh randomness).

## Features

- **Type Safety**: Separate types for signing vs encryption keys and public keys
- **Standards only**: JWK (RFC 7517, RFC 9964 for `AKP`), JWK thumbprints (RFC 7638), JWE compact (RFC 7516)
- **Native Crypto**: No cryptography in Dart; every call forwards to rust_jwk_duo
- **Dynamic Key IDs**: Uses RFC 7638 JWK thumbprints for collision-free key rotation
- **Service Architecture**: Clean separation between generation, validation, verification, and crypto operations

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         dart_jwk_duo                            │
├─────────────────────────────────────────────────────────────────┤
│  KeyDuo                                                         │
│  ├── SigningKeyPair (ML-DSA-65-ES256) .publicKey: SigningPublicKey│
│  │   ├── signBytes(data) → signature                           │
│  │   └── verifyBytes(signature, data) → bool                   │
│  └── EncryptionKeyPair (HPKE-8)   .publicKey: EncryptionPublicKey│
│                                                                 │
│  Both pair types: importPublicKey(typed key) [static]          │
├─────────────────────────────────────────────────────────────────┤
│  Services                                                       │
│  ├── GenerationService - Generate new key pairs                │
│  ├── ValidationService - Structural JWK format checks          │
│  ├── VerificationService - Cryptographic roundtrip tests       │
│  │   └── verifySignatureWithPublicKey()                        │
│  └── CryptoService - Sign, verify, wrap, unwrap, symmetric     │
├─────────────────────────────────────────────────────────────────┤
│  Public keys and encoding                                       │
│  ├── SigningPublicKey, EncryptionPublicKey - canonical JWKs     │
│  └── PublicKeyDuo   - both, with the purpose in the JSON names  │
├─────────────────────────────────────────────────────────────────┤
│  Serialization                                                  │
│  └── KeyDuoSerializer - Import/export JWK Set JSON             │
└─────────────────────────────────────────────────────────────────┘
```

## Public keys

A public key is a **JWK**, held in canonical form: the RFC 7638 thumbprint members plus `alg`, sorted, no
whitespace, no `kid` or `use`. The same key always gives the same string, so string equality is key equality,
and its identity is its thumbprint.

```dart
final SigningPublicKey signing = keyDuo.signingKeyPair.publicKey;
final EncryptionPublicKey encryption = keyDuo.encryptionKeyPair.publicKey;

signing.jwk;         // {"alg":"ML-DSA-65-ES256","kty":"AKP","pub":"..."}   (about 2.7 KB)
encryption.jwk;      // {"alg":"HPKE-8","kty":"AKP","pub":"..."}   (about 1.7 KB)
encryption.thumbprint;  // 43-char base64url SHA-256: store and index this

await SigningKeyPair.importPublicKey(encryption);  // compile error
```

Coming back from storage, parse once, stating the purpose:

```dart
final key = await EncryptionPublicKey.parse(row['encryption_public_key'] as String);
```

`parse` checks the key itself (the point is on the curve; the ML-KEM key is well formed), canonicalises it, and
refuses private members and the other kind of key: each key names its algorithm, so an encryption key cannot
be read as a signing key or the other way round.

For both keys at once, use `PublicKeyDuo` rather than two loose values. Its slots are typed, and across the
wire the member names carry the purpose:

```dart
final duo = await keyDuo.exportPublicKeyDuo();
duo.toJson();  // {"signingPublicKey": {...JWK...}, "encryptionPublicKey": {...JWK...}}
final back = await PublicKeyDuo.fromJson(json);
```

## Usage

### Generate and Export Keys

```dart
import 'package:dart_jwk_duo/dart_jwk_duo.dart';

// Generate key pair duo
final keyDuo = await GenerationService.generateKeyDuo();

// Export as JWK Set JSON (includes private keys)
final serializer = KeyDuoSerializer();
final jwkSetJson = await serializer.exportKeyDuoJwk(keyDuo);

// Export public keys only
final publicJwkSetJson = await serializer.exportPublicKeyDuoJwk(keyDuo);
```

### Import Keys

```dart
// Import from JWK Set JSON
final serializer = KeyDuoSerializer();
final keyDuo = await serializer.importKeyDuoJwk(jwkSetJson);

// Import public-only KeyDuo
final publicKeyDuo = await serializer.importPublicKeyDuoJwk(publicJwkSetJson);
```

### Sign and Verify

```dart
final signature = await keyDuo.signingKeyPair.signBytes(data);
final isValid = await keyDuo.signingKeyPair.verifyBytes(signature, data);

// With only the signer's public key
final isValid = await VerificationService.verifySignatureWithPublicKey(
  publicKey: signingPublicKey,
  signature: signature,
  data: data,
);

// Signature text: unpadded base64url over the UTF-8 bytes, at most 4508 characters
final String text = await keyDuo.signString('hello');
final bool ok = await keyDuo.verifySignatureString('hello', text);
```

`verifyBytes` returns `false` for any malformed signature. `verifySignatureString` throws `FormatException` for
text that is not unpadded base64url or is longer than any signature can be, and otherwise returns whether it
verifies.

### Wrap to a Recipient's Public Key

Wrapping needs only the recipient's public key, exactly as verifying needs only the signer's public key.

```dart
// Sender holds nothing but the recipient's public key
final recipient = await EncryptionPublicKey.parse(storedJwk);
final String jwe = await CryptoService.wrap(dataKey, recipient, info: info);

// Only the holder of the private key can open it
final Uint8List dataKey = await CryptoService.unwrap(jwe, myKeyDuo.encryptionKeyPair, info: info);
```

- The JWE header is `{"alg":"HPKE-8","kid":<recipient thumbprint>}`. `kid` is only a hint: unwrapping with the
  wrong key fails authentication.
- `info` is bound into the encryption but not sent: `unwrap` must pass the same bytes. Use it to tie a JWE to its
  purpose (say, which note or vault key it carries). Other JOSE libraries use an empty `info`. At most
  `CryptoService.maxInfoLength` bytes (60 KiB); longer throws `ArgumentError`.
- A wrong key or `info`, a tampered JWE, or a malformed one throws `FormatException`. Unwrapping with a
  public-only pair throws `StateError`.
- Unknown header members are ignored, as RFC 7516 requires. `enc`, `ek`, `psk_id`, `zip` and `crit` are refused:
  Integrated Encryption has no `enc`, and this library supports no extensions.
- HPKE-8 suits small payloads such as data keys: encrypt bulk data with a `SymmetricKey` and wrap the key.

### Validation and Verification

```dart
// Structural validation (format checks only)
await ValidationService.validateKeyDuoJwk(jwkSetJson);

// Cryptographic verification (roundtrip tests)
final isValid = await VerificationService.verifyKeyDuo(keyDuo);

// Combined import + verification
final verifiedKeyDuo = await VerificationService.verifyKeyDuoJwk(jwkSetJson);
```

### Symmetric Key Operations

```dart
// Generate symmetric key
final symmetricKey = await GenerationService.generateSymmetricKey();

// Export as JWK
final jwk = await symmetricKey.toJwk();

// Import from JWK
final imported = await SymmetricKey.fromJwk(jwk);

// Encrypt/decrypt, optionally binding associated data
final encrypted = await CryptoService.encryptSymmetric(data, symmetricKey, aad: aad);
final decrypted = await CryptoService.decryptSymmetric(encrypted, symmetricKey, aad: aad);
```

## Web

The app needs two files, `pkg/dart_jwk_duo_bridge.js` and `pkg/dart_jwk_duo_bridge_bg.wasm`, next to its
`index.html`. From the app's root, before `flutter build web` (or `flutter run -d chrome`), locally or in CI,
with a path or a git dependency:

```bash
rustup target add wasm32-unknown-unknown
dart run dart_jwk_duo:build_web --install-wasm-bindgen
```

It writes to `web/pkg` (`--output` changes that; gitignore it) and builds under the app's `.dart_tool`. The
wasm-bindgen CLI must equal the version in `rust/Cargo.lock`: the command checks that, and
`--install-wasm-bindgen` installs the right one under `.dart_tool`. Re-run it whenever the dart_jwk_duo version
changes. `dart run` also runs the package's build hook, so it builds the host's native library too.

- **Toolchain and headers**: stable Rust. No nightly, SharedArrayBuffer, COOP/COEP headers or web workers: every
  bridge call is synchronous, so a call blocks the page's main thread while it runs. flutter_rust_bridge's own
  `build-web` command (nightly, shared memory) is not used.
- **CSP**: `script-src 'self' 'wasm-unsafe-eval'` is enough for this package; `unsafe-eval` is not needed.
- **Randomness** is `crypto.getRandomValues` only. If it fails, the operation fails.
- **Secrets**: keys live in the wasm module's linear memory, not in a native process heap. Any script running in the
  page (XSS, a compromised dependency, an extension) can read that memory or call the library. The Rust code zeroizes
  as on native, but the browser makes no promise about copies it or its JIT made, and memory cannot be locked or
  excluded from crash dumps. Nothing uses non-extractable WebCrypto keys.
- **A Rust panic** surfaces as `StateError`, as on native, but wasm does not unwind: values live at that moment are
  not dropped or zeroized. Reload the page after one.
- **One bridge per page**: flutter_rust_bridge calls through the fixed global `window.wasm_bindgen`, so loading fails
  with a `StateError` if another such library already owns it. A library loaded afterwards could take it over.
- dart2js builds (`flutter build web`) only. `flutter build web --wasm` is untested, and Flutter's wasm dry run
  reports an incompatibility inside flutter_rust_bridge 2.11.1.
- The built wasm contains panic-location paths from the build machine's cargo home.

## Security Notes

- **AES-GCM nonce limit**: Symmetric encryption uses random 96-bit IVs. Per NIST guidelines, do not exceed ~2^32 encryptions per key to keep collision probability negligible. Rotate keys before this limit.
- **Exported key strings**: Dart strings are immutable and cannot be zeroed from memory. Minimize the lifetime of strings returned by `exportKeyDuoJwk()` and `SymmetricKey.toJwk()`.

## Requirements

- Dart SDK ^3.11.0 (see `pubspec.yaml`; tested on 3.13.2) and, for apps, Flutter
- A Rust toolchain (`rustup`, stable, 1.87 or newer); `hook/build.dart` builds the engine with cargo

`await ensureInitialized()` loads the native library once; every facade method also calls it, so
calling it yourself is only needed to surface load errors early. Key objects hold native handles:
call `dispose()` on `SigningKeyPair`, `EncryptionKeyPair`, `SymmetricKey` and `KeyDuo` when done.

`rust/Cargo.toml` pins `rust_jwk_duo` by git rev; cargo fetches it, so consumers need no sibling checkout
(only network access on the first build). Only the conformance tests need a sibling checkout (see Tests below).

## Migrating from 3.x

4.0 replaces both keys, the encryption format, the signature format and the public key encoding. Nothing from
3.x is read: there is no migration path for 3.x keys, ciphertexts or signatures (regenerate them).

| 3.x | 4.0 | Rust |
|---|---|---|
| Encryption key P-256, `alg` `HPKE-7`, `kty` `EC` | ML-KEM-768 + P-256, `alg` `HPKE-8`, `kty` `AKP` (RFC 9964) | `jwk_algorithm::HPKE8` |
| `CryptoService.encrypt/decrypt/encryptString/decryptString`, same on `KeyDuo` | removed: `CryptoService.wrap(plaintext, EncryptionPublicKey, {info})` → JWE compact `String`, `CryptoService.unwrap(jwe, EncryptionKeyPair, {info})`; `KeyDuo.wrap/unwrap`. No `aad`: the JWE header is the AAD | `CryptoService::wrap/unwrap` |
| `Sec1PublicKey`, `SigningPublicKeyHex`, `EncryptionPublicKeyHex` | removed: `SigningPublicKey`, `EncryptionPublicKey` (canonical JWK, `thumbprint`, `parse`) | `SigningPublicKey`, `EncryptionPublicKey` |
| `IKeyPair.exportPublicKeyRaw/exportPublicKeySec1Hex`, `importPublicKeyRaw/importPublicKeySec1Hex` | removed: `.publicKey` and `importPublicKey(typed key)` on each pair type | `public_key()`, `import_public_key` |
| `PublicKeyDuo(...)` with hex, JSON `signingPublicKeyHex`/`encryptionPublicKeyHex` | typed keys; JSON `signingPublicKey`/`encryptionPublicKey` hold JWK objects; `fromJson` is now `static Future` | `PublicKeyDuo` |
| `KeyDuoSerializer.extract*PublicKeySec1Hex` | `extractSigningPublicKey`, `extractEncryptionPublicKey` | `extract_*_public_key` |
| Signing key P-256, `alg` `ES256`, `kty` `EC` | ML-DSA-65 + P-256, `alg` `ML-DSA-65-ES256`, `kty` `AKP` | `jwk_algorithm::ML_DSA_65_ES256` |
| `signBytes` → 64-byte P1363 `r \|\| s` | at most 3381 bytes: ML-DSA-65 signature (3309) then DER ECDSA | `sign_bytes` |
| `signString` / `verifySignatureString` with hex | unpadded base64url; also on `SigningKeyPair` | `sign_string` / `verify_signature_string` |
| `HexCodec` | removed: nothing uses hex | removed |
| `calculateJwkThumbprint` on an EC JWK | `ArgumentError`: only AKP keys (`alg`, `kty`, `pub`) | `calculate_jwk_thumbprint` |
| `ValidationService.extractPublicKeyFields` keeps `crv`, `x`, `y` | keeps `kty`, `pub`, `alg`, `use`, `kid` only | `extract_public_key_fields` |
| `JwkKeyType.ec`, `JwkAlgorithm.es256`, `JwkCurve`, `CryptoSizes.ecdsaP256SignatureLength` | `JwkAlgorithm.mlDsa65Es256`, `CryptoSizes.mlDsa65Es256*` | `constants` |
| `ValidationService.validateEcdsaKey` | `validateSigningKey` | `validate_signing_key` |
| `ValidationService.validateEcdhKey` | `validateEncryptionKey` (HPKE-8 is not ECDH) | `validate_encryption_key` |
| `ValidationService.extractPublicKeyFields` (synchronous) | a `Future`; it keeps `pub` (AKP) | `extract_public_key_fields` |
| `VerificationService.verifySignatureWithPublicKeySec1Hex` | `verifySignatureWithPublicKey(publicKey: SigningPublicKey, ...)` | `verify_signature_with_public_key` |
| `KeyDuo(...)` throws if both halves share a public key | no check: the key types differ, so they cannot | `KeyDuo::new` (infallible) |
| `JwkAlgorithm.hpke7`, `CryptoSizes.sec1UncompressedTag`, `ecP256Sec1PublicKey(Hex)Length` | `JwkAlgorithm.hpke8`, `JwkKeyType.akp`, `CryptoSizes.hpke8PublicKeyLength` and friends | `constants` |

## Migrating from 2.x

Migrate to 3.x first with this table, then to 4.0 with the one above.

Everything not listed as removed keeps its 2.x name. "Rust" names are in the
[rust_jwk_duo README](../rust_jwk_duo/README.md#parity-table-dart_jwk_duo-200-to-rust_jwk_duo).

| 2.x | 3.0 | Rust |
|---|---|---|
| `JwkAlgorithm.ecdhEs256` (`ECDH-ES+A256KW`) | removed: replaced by `JwkAlgorithm.hpke7` (`HPKE-7`) | `jwk_algorithm::HPKE7` |
| `CryptoSizes.hkdfSaltLength`, `hybridHeaderLength` | removed: the old recipe had a salt and IV header; HPKE has neither | none |
| `DefaultKeyIds`, `KeyIdFormatting` | removed: no callers | none |
| `IKeyPair<T>` (generic), `.privateKey`, `.publicKey` | `IKeyPair` (not generic, + `dispose()`); the WebCrypto getters are removed: no WebCrypto | `KeyPair` trait |
| `IKeyDuo` | unchanged | `KeyDuo` (no trait) |
| `SigningKeyPair(...)`, `.publicOnly(...)`, `EncryptionKeyPair(...)`, `.publicOnly(...)` | removed: constructors took WebCrypto keys. Use `GenerationService`, `KeyDuoSerializer`, `importPublicKeySec1Hex` or `importPublicKeyRaw` | `generate`, `import_public_key_*` |
| `SigningKeyPair.importPublicKeySec1Hex/Raw`, `signBytes`, `verifyBytes`, `export*`, `calculateKeyId` | unchanged | `import_public_key_*`, `sign_bytes`, `verify_bytes`, `KeyPair` trait |
| `EncryptionKeyPair.importPublicKeySec1Hex/Raw`, `export*` | unchanged | same |
| `KeyDuo(signing:, encryption:)` | no longer `const`; throws `ArgumentError` if both halves share a public key | `KeyDuo::new` |
| `KeyDuo.encrypt/decrypt/encryptString/decryptString` | unchanged, plus named `info`, `aad` | `encrypt(data, info, aad)` ... |
| `KeyDuo.sign/verifySignature/signString/verifySignatureString`, `exportPublicKeyDuo` | unchanged | `sign`, `verify_signature`, ... |
| `SymmetricKey.fromJwk/toJwk` | unchanged; 256-bit keys only; + `dispose()` | `SymmetricKey::from_jwk/to_jwk` |
| `SymmetricKey.fromAesKey`, `.internal` | removed: WebCrypto types | none |
| `ExportedJwk(...)` constructor | removed: build one by exporting a key; `toJson`, `toPublicOnly`, `keyId`, `alg`, `use` stay | `ExportedJwk` |
| `CryptoService.encrypt/decrypt/encryptString/decryptString` | unchanged, plus named `info`, `aad` | `CryptoService::encrypt/decrypt/...` |
| `CryptoService.encryptSymmetric/decryptSymmetric` | unchanged, plus named `aad` | `encrypt_symmetric/decrypt_symmetric` |
| `CryptoService.sign/verifySignature/signString/verifySignatureString` | unchanged | same |
| `GenerationService.*` | unchanged | `GenerationService::*` |
| `ValidationService.*` | unchanged names; every method except `extractPublicKeyFields` is now a `Future` (await it) | `ValidationService::*` |
| `VerificationService.*` | unchanged | `VerificationService::*` |
| `KeyDuoSerializer.export*/import*/extract*` | unchanged; 2.x JWK Sets are rejected | `KeyDuoSerializer::*` |
| `KeyDuoSerializer.verifyJwk` | removed: duplicate of `VerificationService.verifyKeyDuoJwk` | removed |
| `calculateJwkThumbprint`, `HexCodec`, `Sec1PublicKey`, `*PublicKeyHex`, `PublicKeyDuo` | unchanged | same names in snake_case |

## Native build and toolchain setup

The crypto lives in `rust/` (bridge crate over `rust_jwk_duo`, pinned by git rev); `hook/build.dart` builds it with
cargo for macOS, Linux, iOS and Android. Toolchain setup:

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk        # Android only; also set ANDROID_NDK_HOME
cargo install flutter_rust_bridge_codegen --version 2.11.1 --locked
```

Regenerate the bridge with `flutter_rust_bridge_codegen generate` (`lib/src/bridge/` is generated;
`analysis_options.yaml` excludes it, which must stay in place or codegen's formatter rewrites it into
code that does not compile). `rust/Cargo.lock` pins `libc` to 0.2.180: 0.2.190 breaks the
`backtrace` crate on iOS targets.

Tests: `dart test` runs the whole suite, including `test/conformance_test.dart`, which reads the shared
vectors from a sibling `rust_jwk_duo` checkout (`JWK_DUO_CONFORMANCE_DIR`, default `../rust_jwk_duo/conformance`); consumers of the package do not need it. Some of
those vectors are frozen Rust outputs rather than independent known-answer tests; see
`../rust_jwk_duo/conformance/README.md`.

### Verifying platforms

`tool/verify.sh host|ios|android|linux|web|all` re-runs the platform checks below from a clean state and exits
non-zero if any fails (`all` runs each platform and reports every result). Logs go to `.verify-logs/`
(override with `VERIFY_LOG_DIR`). It is a local script, not CI.

- `host`: `dart analyze && dart test`.
- `ios`: boots a headless simulator (`IOS_SIM_ID`, else the first available iPhone), runs the conformance app's
  `integration_test`, shuts the simulator down. Needs Xcode, Flutter and the rustup targets
  `aarch64-apple-ios-sim`, `x86_64-apple-ios`, `aarch64-apple-ios` (the script adds them).
- `android`: boots a headless emulator (`ANDROID_AVD`, else the first AVD), runs the same test, kills the emulator.
  Needs the Android SDK (`ANDROID_HOME`, default `~/Library/Android/sdk`), an NDK (`ANDROID_NDK_HOME`, else the
  newest under `$ANDROID_HOME/ndk`), an AVD, and `cargo install cargo-ndk`.
- `linux`: needs Docker and rsync. Copies both repos to a temp directory and runs, on `dart:3.11` (linux/amd64),
  `apt-get install build-essential`, rustup, `dart pub get`, `dart test`. The copy matters: mounting the real
  checkout leaves Linux hook output in `.dart_tool` and `rust/target`, which breaks the next macOS `dart test`.
- `web`: runs `build_web`, makes a release web build of the conformance app and drives it in headless Chrome
  (`CHROME` overrides the binary, `WASM_BINDGEN` the CLI). Besides the conformance cases it checks interop with the
  host in both directions, load failure and retry, and that key generation fails without the browser's RNG.

A missing prerequisite fails the platform with a message; nothing is skipped silently.

**4.0 (HPKE-8 and ML-DSA-65-ES256), 2026-12-13**: host `dart test` 67 passed, with the conformance run asserting
173 cases run and 13 skipped; web (`tool/verify.sh web`, headless Chrome): passed, interop 23 checks each way. iOS, Android and Linux were not re-run for 4.0.

**3.0, verified 2026-10-12** with `tool/verify.sh all`: host `dart test` 96 passed; the conformance run asserts 384 cases
run and 8 skipped. Linux (Docker, `dart:3.11`, linux/amd64, run from an x86_64 macOS host): 96 passed.
Not run: linux/arm64 or a non-Docker Linux host, Android arm64-v8a and armeabi-v7a, any physical device.

### Platform loading

`ensureInitialized()` (`lib/src/init.dart`; loaders in `init_io.dart` and `init_web.dart`) picks the library as follows: the `DART_JWK_DUO_NATIVE_LIB`
environment variable if set (a path to the library); on macOS and Linux, `lib/` beside the executable's `bin/` folder
(the layout `dart build cli` writes; tested on macOS only), then the hook's output: the build for the running machine's own architecture under
`rust/target/native-assets/`, else a library in `.dart_tool/`; on iOS and Android, `JwkDuoRust.init()` with no argument
(flutter_rust_bridge's default loading).

- **macOS: tested** (`dart test`).
- **iOS: verified on the simulator only.** A throwaway Flutter app depending on this package by path called
  `ensureInitialized()`, `generateKeyDuo()` and `formatVersion()` from `main()`. Built with
  `flutter build ios --simulator` (Flutter 3.47.2, Xcode 26.3; needs the rustup targets
  `aarch64-apple-ios-sim` and `x86_64-apple-ios`, since Flutter builds both simulator archs), installed
  with `xcrun simctl install` and launched with `xcrun simctl launch` on the iPhone 17 Pro simulator. The library
  was bundled as `Runner.app/Frameworks/dart_jwk_duo_bridge.framework/dart_jwk_duo_bridge` and the no-argument
  `init()` found it. Not tested on a physical device or on the `aarch64-apple-ios` (iPhoneOS) target.
- **Android emulator: verified 2026-10-12** (Pixel_8 AVD, x86_64, API 34; NDK 28.2.13676358, cargo-ndk, rustup targets
  `x86_64-linux-android`, `aarch64-linux-android`, `armv7-linux-androideabi`). The conformance app's `integration_test`
  ran the hook's Android branch and `JwkDuoRust.init()` found `libdart_jwk_duo_bridge.so`. Only the x86_64 ABI was built
  and run; arm64-v8a and armeabi-v7a were not built or run, and no physical device was tested.
- **Linux: verified in Docker** (see "Verifying platforms" above).

### Conformance on mobile (`example/conformance_app`)

A Flutter app whose `integration_test` runs the same vector files as `test/conformance_test.dart`
through `runConformance`, loading them from the asset bundle, and asserts the same per-file and total
counts (a truncated asset set fails). `tool/verify.sh` runs `example/conformance_app/tool/copy_conformance.sh` first: it copies
the vectors from `../rust_jwk_duo/conformance` (or `JWK_DUO_CONFORMANCE_DIR`) into the gitignored
`assets/conformance/` and exits non-zero if the source is missing or too few files were copied. Then it runs
`flutter test integration_test -d <device id>` in `example/conformance_app` (do the same by hand to run on a physical device).

- **iOS simulator: passed, re-verified 2026-10-12 after the HPKE string bridge functions were added** (iPhone 17 Pro, Flutter 3.47.2, Xcode 26.3): 384 cases ran and passed, 8 were
  skipped (`exported_jwk.check`, Rust-only), zero failures.
- **Android emulator: passed 2026-10-12** (Pixel_8 AVD, x86_64, API 34, Flutter integration_test, `flutter test integration_test -d emulator-5554`): all tests passed, including the 384-case conformance run (8 skipped, as on iOS). x86_64 only; no physical device, no arm64.

## License

MIT License
