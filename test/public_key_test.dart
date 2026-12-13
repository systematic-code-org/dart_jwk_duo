/// Purpose-typed public keys: canonical JWK strings, parsing, the duo JSON,
/// and the key pair, serializer and verification surfaces that use them.
library;

import 'dart:convert';
import 'dart:typed_data';
import 'package:dart_jwk_duo/dart_jwk_duo.dart';
import 'package:test/test.dart';

void main() {
  late KeyDuo duo;
  setUp(() async => duo = await GenerationService.generateKeyDuo());
  tearDown(() => duo.dispose());

  group('SigningPublicKey', () {
    test('is the canonical JWK: sorted members, no whitespace, no kid or use', () async {
      final SigningPublicKey key = duo.signingKeyPair.publicKey;
      expect(key.jwk, isNot(contains(' ')));
      expect(key.toJson().keys.toList(), <String>['alg', 'kty', 'pub']);
      expect(key.toJson()['alg'], 'ML-DSA-65-ES256');
      expect(base64Url.decode(base64Url.normalize(key.toJson()['pub'] as String)).length,
          CryptoSizes.mlDsa65Es256PublicKeyLength);
      expect(key.thumbprint, await duo.signingKeyPair.calculateKeyId());
      expect(key.thumbprint.length, 43);
    });

    test('parse canonicalises: reordered members, kid and use give the same key', () async {
      final SigningPublicKey key = duo.signingKeyPair.publicKey;
      final Map<String, dynamic> m = key.toJson();
      final String messy = jsonEncode(<String, dynamic>{
        'pub': m['pub'],
        'use': 'sig',
        'kid': 'anything',
        'kty': 'AKP',
        'alg': 'ML-DSA-65-ES256',
      });
      final SigningPublicKey parsed = await SigningPublicKey.parse(messy);
      expect(parsed, equals(key));
      expect(parsed.jwk, key.jwk);
      expect(parsed.hashCode, key.hashCode);
    });

    test('parse refuses private members, the encryption key, and garbage', () async {
      final String privateJwk = jsonEncode((await duo.signingKeyPair.exportPrivateKey()).toJson());
      await expectLater(SigningPublicKey.parse(privateJwk), throwsFormatException);
      await expectLater(SigningPublicKey.parse(duo.encryptionKeyPair.publicKey.jwk), throwsFormatException);
      await expectLater(SigningPublicKey.parse('{'), throwsFormatException);
      await expectLater(SigningPublicKey.parse('[]'), throwsFormatException);
      final Map<String, dynamic> noAlg = duo.signingKeyPair.publicKey.toJson()..remove('alg');
      await expectLater(SigningPublicKey.parse(jsonEncode(noAlg)), throwsFormatException);
    });
  });

  group('EncryptionPublicKey', () {
    test('is the canonical AKP JWK with a 1249-byte pub', () async {
      final EncryptionPublicKey key = duo.encryptionKeyPair.publicKey;
      expect(key.toJson().keys.toList(), <String>['alg', 'kty', 'pub']);
      expect(key.alg, 'HPKE-8');
      expect(key.toJson()['kty'], 'AKP');
      expect(base64Url.decode(base64Url.normalize(key.toJson()['pub'] as String)).length,
          CryptoSizes.hpke8PublicKeyLength);
      expect(key.thumbprint, await duo.encryptionKeyPair.calculateKeyId());
    });

    test('parse round trips the export and refuses the signing key and private members', () async {
      final EncryptionPublicKey key = duo.encryptionKeyPair.publicKey;
      final String exported = jsonEncode((await duo.encryptionKeyPair.exportPublicKey()).toJson());
      expect(await EncryptionPublicKey.parse(exported), equals(key));
      final String privateJwk = jsonEncode((await duo.encryptionKeyPair.exportPrivateKey()).toJson());
      await expectLater(EncryptionPublicKey.parse(privateJwk), throwsFormatException);
      await expectLater(EncryptionPublicKey.parse(duo.signingKeyPair.publicKey.jwk), throwsFormatException);
      final Map<String, dynamic> short = key.toJson()..['pub'] = 'AAAA';
      await expectLater(EncryptionPublicKey.parse(jsonEncode(short)), throwsFormatException);
    });

    test('a signing key and an encryption key are never equal', () {
      expect(duo.signingKeyPair.publicKey == duo.encryptionKeyPair.publicKey as Object, isFalse);
    });
  });

  group('PublicKeyDuo', () {
    test('JSON names the purpose of each key and round trips', () async {
      final PublicKeyDuo pub = await duo.exportPublicKeyDuo();
      final Map<String, dynamic> json = pub.toJson();
      expect(json.keys.toSet(), <String>{'signingPublicKey', 'encryptionPublicKey'});
      expect(json['signingPublicKey'], isA<Map<String, dynamic>>());
      final PublicKeyDuo back = await PublicKeyDuo.fromJson(jsonDecode(jsonEncode(json)) as Map<String, dynamic>);
      expect(back, equals(pub));
      expect(back.signing, duo.signingKeyPair.publicKey);
      expect(back.encryption, duo.encryptionKeyPair.publicKey);
    });

    test('fromJson refuses missing, non-object and swapped members', () async {
      final Map<String, dynamic> json = (await duo.exportPublicKeyDuo()).toJson();
      await expectLater(PublicKeyDuo.fromJson(<String, dynamic>{}), throwsFormatException);
      await expectLater(
          PublicKeyDuo.fromJson(<String, dynamic>{...json, 'signingPublicKey': 'x'}), throwsFormatException);
      await expectLater(
          PublicKeyDuo.fromJson(<String, dynamic>{
            'signingPublicKey': json['encryptionPublicKey'],
            'encryptionPublicKey': json['signingPublicKey'],
          }),
          throwsFormatException);
    });
  });

  group('Using public keys', () {
    test('importPublicKey gives a public-only pair with the same key', () async {
      final SigningKeyPair s = await SigningKeyPair.importPublicKey(duo.signingKeyPair.publicKey);
      final EncryptionKeyPair e = await EncryptionKeyPair.importPublicKey(duo.encryptionKeyPair.publicKey);
      expect(s.hasPrivateKey, isFalse);
      expect(e.hasPrivateKey, isFalse);
      expect(s.publicKey, duo.signingKeyPair.publicKey);
      expect(e.publicKey, duo.encryptionKeyPair.publicKey);
      s.dispose();
      e.dispose();
    });

    test('the serializer extracts both typed keys from a JWK Set', () async {
      final String set = await const KeyDuoSerializer().exportPublicKeyDuoJwk(duo);
      expect(await KeyDuoSerializer.extractSigningPublicKey(set), duo.signingKeyPair.publicKey);
      expect(await KeyDuoSerializer.extractEncryptionPublicKey(set), duo.encryptionKeyPair.publicKey);
    });

    test('verifySignatureWithPublicKey accepts a genuine signature only', () async {
      final Uint8List data = Uint8List.fromList(utf8.encode('signed'));
      final Uint8List sig = await duo.sign(data);
      final SigningPublicKey key = duo.signingKeyPair.publicKey;
      expect(await VerificationService.verifySignatureWithPublicKey(publicKey: key, signature: sig, data: data),
          isTrue);
      expect(
          await VerificationService.verifySignatureWithPublicKey(
              publicKey: key, signature: sig, data: Uint8List.fromList(utf8.encode('other'))),
          isFalse);
    });
  });
}
