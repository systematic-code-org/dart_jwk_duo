/// Purpose-typed public keys, held as canonical JWK strings.
library;

import 'dart:convert';
import 'bridge/api.dart' as r;
import 'constants.dart';
import 'errors.dart';
import 'init.dart';

/// An ES256 (ECDSA P-256) public key: a **signing** key.
///
/// Held as its canonical public JWK: the RFC 7638 thumbprint members plus
/// `alg`, sorted, no whitespace, no `kid`, `use` or private members. The same
/// key always gives the same string, so `==` on two keys is key equality. Its
/// identity is [thumbprint].
///
/// A signing key and an encryption key cannot be confused: each names its
/// algorithm, and [parse] refuses any other.
///
/// ```dart
/// final key = await SigningPublicKey.parse(row['signing_public_key'] as String);
/// ```
final class SigningPublicKey {
  const SigningPublicKey._(this.jwk, this.thumbprint);

  /// Parses a public JWK (`kty` `EC`, `crv` `P-256`, `alg` `ES256`), checks the
  /// point, and canonicalises it. `kid` and `use` are dropped.
  ///
  /// Throws [FormatException] for anything else, including private members.
  static Future<SigningPublicKey> parse(String jwkJson) async {
    await ensureInitialized();
    return signingPublicKeyFrom(rethrowAsDart(() => r.signingPublicKeyParse(jwk: jwkJson)));
  }

  /// The canonical public JWK string.
  final String jwk;

  /// RFC 7638 thumbprint: SHA-256, base64url, 43 characters.
  final String thumbprint;

  /// The JOSE algorithm this key is for.
  String get alg => JwkAlgorithm.es256;

  /// The canonical JWK as a JSON object.
  Map<String, dynamic> toJson() => jsonDecode(jwk) as Map<String, dynamic>;

  @override
  bool operator ==(Object other) => other is SigningPublicKey && other.jwk == jwk;

  @override
  int get hashCode => jwk.hashCode;

  @override
  String toString() => 'SigningPublicKey($thumbprint)';
}

/// An HPKE-8 (ML-KEM-768 + P-256) public key: an **encryption** key.
///
/// Held as its canonical public JWK (`alg`, `kty` `AKP`, `pub`, sorted, no
/// whitespace); see [SigningPublicKey] for what canonical means here.
///
/// ```dart
/// final key = await EncryptionPublicKey.parse(row['encryption_public_key'] as String);
/// final jwe = await CryptoService.wrap(dataKey, key);
/// ```
final class EncryptionPublicKey {
  const EncryptionPublicKey._(this.jwk, this.thumbprint);

  /// Parses a public JWK (`kty` `AKP`, `alg` `HPKE-8`), checks the key, and
  /// canonicalises it. `kid` and `use` are dropped.
  ///
  /// Throws [FormatException] for anything else, including private members.
  static Future<EncryptionPublicKey> parse(String jwkJson) async {
    await ensureInitialized();
    return encryptionPublicKeyFrom(rethrowAsDart(() => r.encryptionPublicKeyParse(jwk: jwkJson)));
  }

  /// The canonical public JWK string.
  final String jwk;

  /// RFC 7638 thumbprint: SHA-256, base64url, 43 characters.
  final String thumbprint;

  /// The JOSE algorithm this key is for.
  String get alg => JwkAlgorithm.hpke8;

  /// The canonical JWK as a JSON object.
  Map<String, dynamic> toJson() => jsonDecode(jwk) as Map<String, dynamic>;

  @override
  bool operator ==(Object other) => other is EncryptionPublicKey && other.jwk == jwk;

  @override
  int get hashCode => jwk.hashCode;

  @override
  String toString() => 'EncryptionPublicKey($thumbprint)';
}

/// A signing and an encryption public key travelling together.
///
/// Across the wire the purpose is carried by the JSON member names
/// `signingPublicKey` and `encryptionPublicKey`, each holding a canonical JWK
/// object.
final class PublicKeyDuo {
  /// Creates a public key duo. The slots are typed, so they cannot be swapped.
  const PublicKeyDuo({required this.signing, required this.encryption});

  /// Reconstructs a duo from its JSON form, checking both keys.
  ///
  /// Throws [FormatException] if either member is missing, is not a JSON
  /// object, or is not a valid key of its kind.
  static Future<PublicKeyDuo> fromJson(Map<String, dynamic> json) async {
    final Object? signing = json[signingJsonKey];
    final Object? encryption = json[encryptionJsonKey];
    if (signing is! Map) {
      throw const FormatException('Missing or non-object "$signingJsonKey"');
    }
    if (encryption is! Map) {
      throw const FormatException('Missing or non-object "$encryptionJsonKey"');
    }
    return PublicKeyDuo(
      signing: await SigningPublicKey.parse(jsonEncode(signing)),
      encryption: await EncryptionPublicKey.parse(jsonEncode(encryption)),
    );
  }

  /// JSON member name for the signing public key.
  static const String signingJsonKey = 'signingPublicKey';

  /// JSON member name for the encryption public key.
  static const String encryptionJsonKey = 'encryptionPublicKey';

  /// The signing (ES256) public key.
  final SigningPublicKey signing;

  /// The encryption (HPKE-8) public key.
  final EncryptionPublicKey encryption;

  /// The JSON form, with purpose stated in the member names.
  Map<String, dynamic> toJson() => <String, dynamic>{
        signingJsonKey: signing.toJson(),
        encryptionJsonKey: encryption.toJson(),
      };

  @override
  bool operator ==(Object other) =>
      other is PublicKeyDuo && other.signing == signing && other.encryption == encryption;

  @override
  int get hashCode => Object.hash(signing, encryption);

  @override
  String toString() => 'PublicKeyDuo(signing: ${signing.thumbprint}, encryption: ${encryption.thumbprint})';
}

/// Internal: wraps a bridge public key as a signing key.
SigningPublicKey signingPublicKeyFrom(r.RPublicKey k) => SigningPublicKey._(k.jwk, k.thumbprint);

/// Internal: wraps a bridge public key as an encryption key.
EncryptionPublicKey encryptionPublicKeyFrom(r.RPublicKey k) => EncryptionPublicKey._(k.jwk, k.thumbprint);
