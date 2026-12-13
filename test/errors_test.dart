import 'dart:convert';
import 'dart:typed_data';
import 'package:dart_jwk_duo/dart_jwk_duo.dart';
import 'package:test/test.dart';

void main() {
  test('a JWK Set with "use": 5 throws FormatException', () async {
    final KeyDuo duo = await GenerationService.generateKeyDuo();
    final String json = await const KeyDuoSerializer().exportKeyDuoJwk(duo);
    final Map<String, dynamic> set = jsonDecode(json) as Map<String, dynamic>;
    ((set['keys'] as List<dynamic>)[0] as Map<String, dynamic>)['use'] = 5;
    await expectLater(
        const KeyDuoSerializer().importKeyDuoJwk(jsonEncode(set)), throwsFormatException);
  });

  test('non-object JSON throws FormatException, not TypeError', () async {
    await expectLater(const KeyDuoSerializer().importKeyDuoJwk('[1]'), throwsFormatException);
    await expectLater(const KeyDuoSerializer().importKeyDuoJwk('"x"'), throwsFormatException);
  });

  test('unwrap with a public-only pair throws StateError', () async {
    final KeyDuo duo = await GenerationService.generateKeyDuo();
    final EncryptionKeyPair pub = await EncryptionKeyPair.importPublicKey(duo.encryptionKeyPair.publicKey);
    final String jwe = await CryptoService.wrap(Uint8List.fromList(<int>[1, 2, 3]), pub.publicKey);
    await expectLater(CryptoService.unwrap(jwe, pub), throwsStateError);
  });

  test('a Rust-originated argument error maps to ArgumentError', () async {
    await expectLater(
        calculateJwkThumbprint(<String, dynamic>{'crv': 'P-256'}),
        throwsA(isA<ArgumentError>().having(
            (e) => e.message, 'message', contains('kty is required'))));
  });
}
