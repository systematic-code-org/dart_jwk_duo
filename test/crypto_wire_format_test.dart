/// Tests for the symmetric wire format and encryption round trips.
///
/// JWE wrapping is tested in jwe_test.dart.
library;

import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:dart_jwk_duo/src/constants.dart';
import 'package:dart_jwk_duo/src/crypto_service.dart';
import 'package:dart_jwk_duo/src/generation_service.dart';
import 'package:dart_jwk_duo/src/symmetric_key.dart';

void main() {
  group('Symmetric wire format', () {
    test('layout is IV + ciphertext + tag and truncation is rejected',
        () async {
      final SymmetricKey key = await GenerationService.generateSymmetricKey();
      final Uint8List plaintext = Uint8List.fromList('symmetric data'.codeUnits);

      final Uint8List blob =
          await CryptoService.encryptSymmetric(plaintext, key);
      expect(
          blob.length,
          equals(CryptoSizes.aesGcmIvLength +
              plaintext.length +
              CryptoSizes.aesGcmTagLength),
          reason: 'Symmetric blobs are IV followed by ciphertext and tag');
      expect(await CryptoService.decryptSymmetric(blob, key), equals(plaintext));

      await expectLater(
          CryptoService.decryptSymmetric(Uint8List(4), key),
          throwsA(isA<FormatException>()),
          reason:
              'Too-short input is a malformed encoding, reported like every '
              'other malformed encoding in this library');
    });
  });

  group('Round trip', () {
    test('symmetric aad is bound', () async {
      final SymmetricKey key = await GenerationService.generateSymmetricKey();
      final Uint8List plaintext = Uint8List.fromList('sym'.codeUnits);
      final Uint8List aad = Uint8List.fromList('a'.codeUnits);
      final Uint8List blob =
          await CryptoService.encryptSymmetric(plaintext, key, aad: aad);
      expect(await CryptoService.decryptSymmetric(blob, key, aad: aad),
          equals(plaintext));
      await expectLater(CryptoService.decryptSymmetric(blob, key),
          throwsA(isA<FormatException>()));
    });
  });
}
