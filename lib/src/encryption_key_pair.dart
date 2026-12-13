/// Type-safe wrapper for HPKE-8 encryption key pairs.
library;

import 'bridge/api.dart' as r;
import 'errors.dart';
import 'exported_jwk.dart';
import 'init.dart';
import 'interfaces.dart';
import 'public_key.dart';

/// Type-safe wrapper for HPKE-8 encryption key pairs (ML-KEM-768 + P-256,
/// JWK `kty` `AKP`).
///
/// Wraps a native handle; the private seed never enters Dart.
class EncryptionKeyPair implements IKeyPair {
  EncryptionKeyPair._(this._r, this.publicKey);
  final r.REncryptionKeyPair _r;

  /// The public key, as a canonical JWK.
  final EncryptionPublicKey publicKey;

  /// Import a public-only EncryptionKeyPair from a [EncryptionPublicKey].
  static Future<EncryptionKeyPair> importPublicKey(EncryptionPublicKey key) async {
    await ensureInitialized();
    return encryptionKeyPairFromHandle(rethrowAsDart(() => r.encryptionImportPublicKey(jwk: key.jwk)));
  }

  @override
  bool get hasPrivateKey => rethrowAsDart(() => r.encryptionHasPrivateKey(kp: _r));

  @override
  Future<ExportedJwk> exportPrivateKey() async {
    await ensureInitialized();
    return exportedJwkFromJson(rethrowAsDart(() => r.encryptionExportPrivateJwk(kp: _r)));
  }

  @override
  Future<ExportedJwk> exportPublicKey() async {
    await ensureInitialized();
    return exportedJwkFromJson(rethrowAsDart(() => r.encryptionExportPublicJwk(kp: _r)));
  }

  @override
  Future<String> calculateKeyId() async {
    await ensureInitialized();
    return rethrowAsDart(() => r.encryptionKeyId(kp: _r));
  }

  @override
  void dispose() => _r.dispose();
}

/// Internal (the barrel exports only [EncryptionKeyPair]): the native handle.
r.REncryptionKeyPair encryptionHandleOf(EncryptionKeyPair k) => k._r;

/// Internal: wraps a native encryption handle.
EncryptionKeyPair encryptionKeyPairFromHandle(r.REncryptionKeyPair h) =>
    EncryptionKeyPair._(h, encryptionPublicKeyFrom(r.encryptionPublicKey(kp: h)));
