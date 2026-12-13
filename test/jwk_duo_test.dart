import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:dart_jwk_duo/src/jwk_thumbprint.dart';
import 'package:dart_jwk_duo/src/exported_jwk.dart';
import 'package:dart_jwk_duo/src/constants.dart';
import 'package:dart_jwk_duo/src/signing_key_pair.dart';
import 'package:dart_jwk_duo/src/encryption_key_pair.dart';
import 'package:dart_jwk_duo/src/key_duo.dart';
import 'package:dart_jwk_duo/src/generation_service.dart';
import 'package:dart_jwk_duo/src/verification_service.dart';
import 'package:dart_jwk_duo/src/key_duo_serializer.dart';
import 'package:dart_jwk_duo/src/interfaces.dart';
import 'package:dart_jwk_duo/src/public_key.dart';
import 'package:dart_jwk_duo/src/crypto_service.dart';

// Property-based test iteration counts
const int lightweightIterations = 3; // For fast operations (hashing, object creation)
const int expensiveIterations = 1;   // For slow operations (key generation) - keep minimal

/// Members a private/public JWK may carry (both keys are AKP). No `key_ops`, no `ext`.
const Set<String> _privateMembers = <String>{'kty', 'pub', 'priv', 'kid', 'alg', 'use'};
const Set<String> _publicMembers = <String>{'kty', 'pub', 'kid', 'alg', 'use'};

void main() {
  group('JWK Thumbprint (AKP only)', () {
    test('property test - JWK thumbprint consistency', () async {
      final Random random = Random();

      for (int i = 0; i < lightweightIterations; i++) {
        final Map<String, dynamic> jwk = _generateRandomAkpJwk(random);

        final String thumbprint1 = await calculateJwkThumbprint(jwk);
        final String thumbprint2 = await calculateJwkThumbprint(jwk);

        expect(thumbprint1, equals(thumbprint2),
               reason: 'Thumbprint should be consistent for the same JWK');
        expect(thumbprint1, matches(RegExp(r'^[A-Za-z0-9_-]+$')),
               reason: 'Thumbprint should be valid base64url without padding');
        expect(thumbprint1.length, equals(43),
               reason: 'SHA-256 thumbprint should be 43 characters');
      }
    });

    test('JWK thumbprint validation errors', () async {
      await expectLater(
        calculateJwkThumbprint(<String, dynamic>{'kty': 'AKP', 'alg': 'ML-DSA-65-ES256'}),
        throwsA(isA<ArgumentError>()),
        reason: 'Should throw when missing required field "pub"',
      );
      await expectLater(
        calculateJwkThumbprint(<String, dynamic>{'kty': 'EC', 'crv': 'P-256', 'x': 'x', 'y': 'y'}),
        throwsA(isA<ArgumentError>()),
        reason: 'EC keys are no longer supported',
      );
    });
  });

  group('ExportedJwk DTO (obtained from key pair exports)', () {
    late KeyDuo keyDuo;
    setUp(() async => keyDuo = await GenerationService.generateKeyDuo());
    tearDown(() => keyDuo.dispose());

    test('signing key DTO carries kid, ML-DSA-65-ES256 and sig', () async {
      final ExportedJwk export = await keyDuo.signing.exportPrivateKey();
      expect(export.keyId, equals(await keyDuo.signing.calculateKeyId()));
      expect(export.alg, equals(JwkAlgorithm.mlDsa65Es256));
      expect(export.use, equals(JwkUse.signature));

      final Map<String, dynamic> json = export.toJson();
      expect(json['kid'], equals(export.keyId));
      expect(json['alg'], equals(JwkAlgorithm.mlDsa65Es256));
      expect(json['use'], equals(JwkUse.signature));
      expect(json['kty'], equals(JwkKeyType.akp));
      expect(json.keys.toSet(), equals(_privateMembers),
          reason: 'exactly kty, pub, priv, kid, alg, use');
    });

    test('encryption key DTO carries kid, HPKE-8 and enc', () async {
      final ExportedJwk export = await keyDuo.encryption.exportPrivateKey();
      expect(export.keyId, equals(await keyDuo.encryption.calculateKeyId()));
      expect(export.alg, equals('HPKE-8'));
      expect(export.alg, equals(JwkAlgorithm.hpke8));
      expect(export.use, equals(JwkUse.encryption));

      final Map<String, dynamic> json = export.toJson();
      expect(json['alg'], equals('HPKE-8'));
      expect(json['use'], equals('enc'));
      expect(json['kty'], equals(JwkKeyType.akp));
      expect(json.keys.toSet(), equals(_privateMembers));
      expect(export.toPublicOnly().toJson().keys.toSet(), equals(_publicMembers));
      expect(json.containsKey('key_ops'), isFalse);
      expect(json.containsKey('ext'), isFalse);
    });

    test('toPublicOnly strips priv and keeps the public members', () async {
      final ExportedJwk privateExport = await keyDuo.signing.exportPrivateKey();
      final Map<String, dynamic> privateJson = privateExport.toJson();

      final ExportedJwk publicExport = privateExport.toPublicOnly();
      final Map<String, dynamic> publicJson = publicExport.toJson();

      expect(publicJson.keys.toSet(), equals(_publicMembers));
      expect(publicJson.containsKey('priv'), isFalse);
      for (final String m in <String>['kty', 'pub', 'kid', 'alg', 'use']) {
        expect(publicJson[m], equals(privateJson[m]), reason: 'member $m preserved');
      }
    });

    test('exportPublicKey equals the private export without priv', () async {
      for (final IKeyPair pair in <IKeyPair>[keyDuo.signing, keyDuo.encryption]) {
        final Map<String, dynamic> expected = (await pair.exportPrivateKey()).toJson()
          ..remove('priv');
        final Map<String, dynamic> actual = (await pair.exportPublicKey()).toJson();
        expect(actual, equals(expected));
      }
    });
  });

  group('SigningKeyPair (ML-DSA-65-ES256)', () {
    test('export includes correct metadata', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final SigningKeyPair signingKeyPair = keyDuo.signingKeyPair;

      final ExportedJwk privateExport = await signingKeyPair.exportPrivateKey();
      expect(privateExport.alg, equals(JwkAlgorithm.mlDsa65Es256));
      expect(privateExport.use, equals(JwkUse.signature));
      expect(privateExport.keyId, matches(RegExp(r'^[A-Za-z0-9_-]+$')),
             reason: 'Key ID should be valid base64url format');

      final String keyId1 = await signingKeyPair.calculateKeyId();
      final String keyId2 = await signingKeyPair.calculateKeyId();
      expect(keyId1, equals(keyId2));
      expect(privateExport.keyId, equals(keyId1));

      final ExportedJwk publicExport = await signingKeyPair.exportPublicKey();
      expect(publicExport.alg, equals(JwkAlgorithm.mlDsa65Es256));
      expect(publicExport.use, equals(JwkUse.signature));
      expect(publicExport.keyId, equals(privateExport.keyId));

      final Map<String, dynamic> privateJson = privateExport.toJson();
      expect(privateJson['kty'], equals(JwkKeyType.akp));
      expect(privateJson.containsKey('priv'), isTrue);
      final Map<String, dynamic> publicJson = publicExport.toJson();
      expect(publicJson.containsKey('priv'), isFalse,
             reason: 'Public key export must not contain private component');
      keyDuo.dispose();
    });

    test('key pair validation, and public-only throws StateError', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      expect(await VerificationService.verifySigningKeyPair(keyDuo.signingKeyPair), isTrue);

      final SigningKeyPair publicOnly = await SigningKeyPair.importPublicKey(keyDuo.signingKeyPair.publicKey);
      expect(publicOnly.hasPrivateKey, isFalse);
      await expectLater(
        VerificationService.verifySigningKeyPair(publicOnly),
        throwsA(isA<StateError>()),
        reason: 'Public-only key pair should throw StateError on validation',
      );
      publicOnly.dispose();
      keyDuo.dispose();
    });

    test('sign and verify operations', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final SigningKeyPair signingKeyPair = keyDuo.signingKeyPair;

      final Uint8List message = Uint8List.fromList('test message'.codeUnits);
      final Uint8List signature = await signingKeyPair.signBytes(message);
      expect(signature.length, lessThanOrEqualTo(CryptoSizes.mlDsa65Es256SignatureMaxLength));
      expect(signature.length, greaterThan(3309), reason: 'ML-DSA-65 half (3309) plus a DER ECDSA half');
      expect(await signingKeyPair.verifyBytes(signature, message), isTrue);
      expect(await signingKeyPair.signBytes(message), isNot(equals(signature)),
          reason: 'the ML-DSA half is hedged, so two signatures differ');

      // Either half altered: false. The ML-DSA half is first, the ECDSA half last.
      for (final int i in <int>[0, signature.length - 1]) {
        final Uint8List bad = Uint8List.fromList(signature)..[i] ^= 1;
        expect(await signingKeyPair.verifyBytes(bad, message), isFalse, reason: 'byte $i flipped');
      }

      final Uint8List wrongMessage = Uint8List.fromList('wrong message'.codeUnits);
      expect(await signingKeyPair.verifyBytes(signature, wrongMessage), isFalse);

      // A malformed signature is false, never an error.
      expect(await signingKeyPair.verifyBytes(Uint8List(10), message), isFalse);
      keyDuo.dispose();
    });

    test('a public-only key pair verifies but cannot sign', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final Uint8List message = Uint8List.fromList('m'.codeUnits);
      final Uint8List signature = await keyDuo.signingKeyPair.signBytes(message);

      final SigningKeyPair publicOnly = await SigningKeyPair.importPublicKey(keyDuo.signingKeyPair.publicKey);
      expect(await publicOnly.verifyBytes(signature, message), isTrue);
      await expectLater(publicOnly.signBytes(message), throwsA(isA<StateError>()));
      await expectLater(publicOnly.signString('m'), throwsA(isA<StateError>()));
      publicOnly.dispose();
      keyDuo.dispose();
    });

    test('signString gives base64url and verifySignatureString checks it', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final String sig = await keyDuo.signString('héllo');
      expect(sig, matches(RegExp(r'^[A-Za-z0-9_-]+$')));
      expect(sig.length, lessThanOrEqualTo(CryptoSizes.mlDsa65Es256SignatureMaxBase64UrlLength));
      expect(await keyDuo.verifySignatureString('héllo', sig), isTrue);
      expect(await CryptoService.verifySignatureString('héllo', sig, keyDuo.signingKeyPair), isTrue);
      final String viaService = await CryptoService.signString('héllo', keyDuo.signingKeyPair);
      expect(await keyDuo.verifySignatureString('héllo', viaService), isTrue);
      expect(await keyDuo.verifySignatureString('hello', sig), isFalse);
      await expectLater(keyDuo.verifySignatureString('héllo', '$sig='), throwsA(isA<FormatException>()),
          reason: 'padding is not unpadded base64url');
      await expectLater(keyDuo.verifySignatureString('héllo', 'A' * 4509), throwsA(isA<FormatException>()),
          reason: 'longer than any signature');
      keyDuo.dispose();
    });

    test('public key is the canonical ML-DSA-65-ES256 JWK', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final SigningPublicKey key = keyDuo.signingKeyPair.publicKey;
      expect(key.toJson().keys.toList(), equals(<String>['alg', 'kty', 'pub']));
      expect(key.alg, equals(JwkAlgorithm.mlDsa65Es256));
      expect(key.thumbprint, equals(await keyDuo.signingKeyPair.calculateKeyId()));
      keyDuo.dispose();
    });
  });

  group('EncryptionKeyPair (HPKE-8)', () {
    test('export includes correct metadata', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final EncryptionKeyPair encryptionKeyPair = keyDuo.encryptionKeyPair;

      final ExportedJwk privateExport = await encryptionKeyPair.exportPrivateKey();
      expect(privateExport.alg, equals('HPKE-8'));
      expect(privateExport.use, equals(JwkUse.encryption));
      expect(privateExport.keyId, isNotEmpty);

      expect(await encryptionKeyPair.calculateKeyId(), equals(privateExport.keyId));

      final ExportedJwk publicExport = await encryptionKeyPair.exportPublicKey();
      expect(publicExport.alg, equals('HPKE-8'));
      expect(publicExport.use, equals(JwkUse.encryption));
      expect(publicExport.keyId, equals(privateExport.keyId));

      expect(privateExport.toJson().containsKey('priv'), isTrue);
      expect(publicExport.toJson().containsKey('priv'), isFalse);
      keyDuo.dispose();
    });

    test('key pair validation, and public-only throws StateError', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      expect(await VerificationService.verifyEncryptionKeyPair(keyDuo.encryptionKeyPair), isTrue);

      final EncryptionKeyPair publicOnly = await EncryptionKeyPair.importPublicKey(keyDuo.encryptionKeyPair.publicKey);
      expect(publicOnly.hasPrivateKey, isFalse);
      await expectLater(
        VerificationService.verifyEncryptionKeyPair(publicOnly),
        throwsA(isA<StateError>()),
        reason: 'Public-only key pair should throw StateError on validation',
      );
      publicOnly.dispose();
      keyDuo.dispose();
    });
  });

  group('KeyDuo and GenerationService', () {
    test('generation produces correct key metadata and distinct keys', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();

      expect(keyDuo.signing.hasPrivateKey, isTrue);
      expect(keyDuo.encryption.hasPrivateKey, isTrue);

      final ExportedJwk signingExport = await keyDuo.signing.exportPrivateKey();
      expect(signingExport.alg, equals(JwkAlgorithm.mlDsa65Es256));
      expect(signingExport.use, equals(JwkUse.signature));

      final ExportedJwk encryptionExport = await keyDuo.encryption.exportPrivateKey();
      expect(encryptionExport.alg, equals('HPKE-8'));
      expect(encryptionExport.use, equals(JwkUse.encryption));

      expect(signingExport.keyId, isNot(equals(encryptionExport.keyId)),
             reason: 'Signing and encryption keys must have different key IDs');
      keyDuo.dispose();
    });

    test('generation uses an ML-DSA-65-ES256 AKP signing key and an HPKE-8 AKP encryption key', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final Map<String, dynamic> sig = (await keyDuo.signing.exportPrivateKey()).toJson();
      expect(sig['kty'], equals(JwkKeyType.akp));
      expect(base64Url.decode(base64Url.normalize(sig['pub'] as String)).length,
          equals(CryptoSizes.mlDsa65Es256PublicKeyLength));
      expect(base64Url.decode(base64Url.normalize(sig['priv'] as String)).length,
          equals(CryptoSizes.mlDsa65Es256PrivateKeyLength));
      final Map<String, dynamic> enc = (await keyDuo.encryption.exportPrivateKey()).toJson();
      expect(enc['kty'], equals(JwkKeyType.akp));
      expect(base64Url.decode(base64Url.normalize(enc['pub'] as String)).length,
          equals(CryptoSizes.hpke8PublicKeyLength));
      expect(base64Url.decode(base64Url.normalize(enc['priv'] as String)).length,
          equals(CryptoSizes.hpke8PrivateKeyLength));
      keyDuo.dispose();
    });

    test('exports are consistent between private and public', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      for (final IKeyPair pair in <IKeyPair>[keyDuo.signing, keyDuo.encryption]) {
        expect((await pair.exportPrivateKey()).keyId, equals((await pair.exportPublicKey()).keyId));
      }
      expect(identical(keyDuo.signing, keyDuo.encryption), isFalse);
      keyDuo.dispose();
    });

    test('signingKeyPair accessor signs', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final SigningKeyPair signingKeyPair = keyDuo.signingKeyPair;

      final Uint8List signature = await signingKeyPair.signBytes(Uint8List.fromList('test'.codeUnits));
      expect(signature.length, lessThanOrEqualTo(CryptoSizes.mlDsa65Es256SignatureMaxLength));
      keyDuo.dispose();
    });
  });

  group('KeyDuoSerializer', () {
    const KeyDuoSerializer serializer = KeyDuoSerializer();

    test('JWK Set export structure', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final Map<String, dynamic> jwkSetData =
          jsonDecode(await serializer.exportKeyDuoJwk(keyDuo)) as Map<String, dynamic>;

      expect(jwkSetData.keys.toSet(), equals(<String>{'keys'}));
      final List<dynamic> keys = jwkSetData['keys'] as List<dynamic>;
      expect(keys.length, equals(2));

      for (final dynamic key in keys) {
        final Map<String, dynamic> keyMap = key as Map<String, dynamic>;
        expect(keyMap.keys.toSet(), equals(_privateMembers),
            reason: 'no key_ops, no ext');
      }

      final Set<String> uses = keys.map((dynamic k) => (k as Map<String, dynamic>)['use'] as String).toSet();
      expect(uses, equals(<String>{'sig', 'enc'}));
      keyDuo.dispose();
    });

    test('private key export completeness and algorithms', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final Map<String, dynamic> jwkSetData =
          jsonDecode(await serializer.exportKeyDuoJwk(keyDuo)) as Map<String, dynamic>;

      for (final dynamic key in jwkSetData['keys'] as List<dynamic>) {
        final Map<String, dynamic> keyMap = key as Map<String, dynamic>;
        final bool sig = keyMap['use'] == 'sig';
        expect(keyMap['kty'], equals('AKP'));
        expect(keyMap.containsKey('priv'), isTrue);
        expect(keyMap['alg'], equals(sig ? 'ML-DSA-65-ES256' : 'HPKE-8'));
      }
      keyDuo.dispose();
    });

    test('JWK Set import returns usable functional keys', () async {
      final KeyDuo original = await GenerationService.generateKeyDuo();
      final KeyDuo imported =
          await serializer.importKeyDuoJwk(await serializer.exportKeyDuoJwk(original));

      expect(imported.signing.hasPrivateKey, isTrue);
      expect(imported.encryption.hasPrivateKey, isTrue);
      expect(await VerificationService.verifyKeyDuo(imported), isTrue);
      expect(await imported.exportPublicKeyDuo(), equals(await original.exportPublicKeyDuo()));
      original.dispose();
      imported.dispose();
    });

    test('import validation errors', () async {
      final List<String> invalidJwkSets = <String>[
        '{}', // Missing keys array
        '{"keys": []}', // Empty keys array
        '{"keys": [{}]}', // Single key (need 2)
        '{"keys": [{}, {}, {}]}', // Too many keys
        'invalid json',
      ];

      for (final String invalidJwkSet in invalidJwkSets) {
        await expectLater(
          serializer.importKeyDuoJwk(invalidJwkSet),
          throwsA(isA<FormatException>()),
          reason: 'Invalid JWK Set should throw FormatException: $invalidJwkSet',
        );
      }
    });

    test('a 2.x JWK Set (alg ECDH-ES+A256KW) is rejected', () async {
      final KeyDuo keyDuo = await GenerationService.generateKeyDuo();
      final Map<String, dynamic> set =
          jsonDecode(await serializer.exportKeyDuoJwk(keyDuo)) as Map<String, dynamic>;
      for (final dynamic k in set['keys'] as List<dynamic>) {
        final Map<String, dynamic> m = k as Map<String, dynamic>;
        if (m['use'] == 'enc') m['alg'] = 'ECDH-ES+A256KW';
      }
      await expectLater(
        serializer.importKeyDuoJwk(jsonEncode(set)),
        throwsA(isA<FormatException>()),
      );
      keyDuo.dispose();
    });

    test('import-export round trip preserves key identifiers', () async {
      final KeyDuo original = await GenerationService.generateKeyDuo();
      final String jwkSetJson = await serializer.exportKeyDuoJwk(original);
      final KeyDuo imported = await serializer.importKeyDuoJwk(jwkSetJson);
      final String reExportedJson = await serializer.exportKeyDuoJwk(imported);

      final List<dynamic> originalKeys =
          (jsonDecode(jwkSetJson) as Map<String, dynamic>)['keys'] as List<dynamic>;
      final List<dynamic> reExportedKeys =
          (jsonDecode(reExportedJson) as Map<String, dynamic>)['keys'] as List<dynamic>;
      expect(reExportedKeys.length, equals(originalKeys.length));

      Set<String> kids(List<dynamic> ks) =>
          ks.map((dynamic k) => (k as Map<String, dynamic>)['kid'] as String).toSet();
      expect(kids(reExportedKeys), equals(kids(originalKeys)));

      expect((await imported.signing.exportPrivateKey()).alg, equals('ML-DSA-65-ES256'));
      expect((await imported.encryption.exportPrivateKey()).alg, equals('HPKE-8'));
      original.dispose();
      imported.dispose();
    });

    test('public key export and import', () async {
      final KeyDuo original = await GenerationService.generateKeyDuo();
      final String publicJwkSetJson = await serializer.exportPublicKeyDuoJwk(original);
      final List<dynamic> publicKeys =
          (jsonDecode(publicJwkSetJson) as Map<String, dynamic>)['keys'] as List<dynamic>;

      for (final dynamic key in publicKeys) {
        final Map<String, dynamic> k = key as Map<String, dynamic>;
        expect(k.keys.toSet(), equals(_publicMembers),
            reason: 'public export carries no private members, key_ops or ext');
      }

      final IKeyDuo importedPublic = await serializer.importPublicKeyDuoJwk(publicJwkSetJson);
      expect(importedPublic.signing.hasPrivateKey, isFalse);
      expect(importedPublic.encryption.hasPrivateKey, isFalse);
      original.dispose();
      (importedPublic as KeyDuo).dispose();
    });
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// Helper Functions
// ═══════════════════════════════════════════════════════════════════════════

/// Generates a random AKP JWK for thumbprint testing
Map<String, dynamic> _generateRandomAkpJwk(Random random) {
  return <String, dynamic>{
    'kty': 'AKP',
    'alg': 'ML-DSA-65-ES256',
    'pub': _generateRandomBase64Url(random, 32),
  };
}

/// Generates a random base64url string of specified byte length
String _generateRandomBase64Url(Random random, int byteLength) {
  final List<int> bytes = List<int>.generate(byteLength, (_) => random.nextInt(256));
  return base64Encode(bytes).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
