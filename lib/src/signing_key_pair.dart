/// Type-safe wrapper for ECDSA P-256 signing key pairs.
library;

import 'dart:typed_data';
import 'bridge/api.dart' as r;
import 'errors.dart';
import 'exported_jwk.dart';
import 'init.dart';
import 'interfaces.dart';
import 'public_key.dart';

/// Type-safe wrapper for ECDSA P-256 signing key pairs (ES256).
///
/// Wraps a native handle; the private scalar never enters Dart.
class SigningKeyPair implements IKeyPair {
  SigningKeyPair._(this._r, this.publicKey);
  final r.RSigningKeyPair _r;

  /// The public key, as a canonical JWK.
  final SigningPublicKey publicKey;

  /// Import a public-only SigningKeyPair from a [SigningPublicKey].
  static Future<SigningKeyPair> importPublicKey(SigningPublicKey key) async {
    await ensureInitialized();
    return signingKeyPairFromHandle(rethrowAsDart(() => r.signingImportPublicKey(jwk: key.jwk)));
  }

  @override
  bool get hasPrivateKey => rethrowAsDart(() => r.signingHasPrivateKey(kp: _r));

  /// Sign bytes with the private key. Returns a 64-byte P1363 `r || s`.
  ///
  /// Throws [StateError] on a public-only key pair.
  Future<Uint8List> signBytes(Uint8List data) async {
    await ensureInitialized();
    return Uint8List.fromList(rethrowAsDart(() => r.signBytes(kp: _r, data: data)));
  }

  /// Verify a signature against the original data. Returns `false` for a
  /// malformed signature.
  Future<bool> verifyBytes(Uint8List signature, Uint8List data) async {
    await ensureInitialized();
    return rethrowAsDart(() => r.verifyBytes(kp: _r, signature: signature, data: data));
  }

  @override
  Future<ExportedJwk> exportPrivateKey() async {
    await ensureInitialized();
    return exportedJwkFromJson(rethrowAsDart(() => r.signingExportPrivateJwk(kp: _r)));
  }

  @override
  Future<ExportedJwk> exportPublicKey() async {
    await ensureInitialized();
    return exportedJwkFromJson(rethrowAsDart(() => r.signingExportPublicJwk(kp: _r)));
  }

  @override
  Future<String> calculateKeyId() async {
    await ensureInitialized();
    return rethrowAsDart(() => r.signingKeyId(kp: _r));
  }

  @override
  void dispose() => _r.dispose();
}

/// Internal (the barrel exports only [SigningKeyPair]): the native handle.
r.RSigningKeyPair signingHandleOf(SigningKeyPair k) => k._r;

/// Internal: wraps a native signing handle.
SigningKeyPair signingKeyPairFromHandle(r.RSigningKeyPair h) =>
    SigningKeyPair._(h, signingPublicKeyFrom(r.signingPublicKey(kp: h)));
