/// JWE compact wrapping with HPKE-8. Interop with other JOSE implementations
/// and the header rules are pinned by the shared conformance vectors
/// (`jwe_unwrap.json`, run in conformance_test.dart); these tests cover the
/// Dart surface.
library;

import 'dart:convert';
import 'dart:typed_data';
import 'package:dart_jwk_duo/dart_jwk_duo.dart';
import 'package:test/test.dart';

Uint8List _b64u(String s) => base64Url.decode(base64Url.normalize(s));

void main() {
  late KeyDuo duo;
  setUp(() async => duo = await GenerationService.generateKeyDuo());
  tearDown(() => duo.dispose());

  test('compact layout: header with alg and kid, encapsulated key, no IV or tag', () async {
    final String jwe = await CryptoService.wrap(Uint8List.fromList(<int>[1, 2, 3]), duo.encryptionKeyPair.publicKey);
    final List<String> parts = jwe.split('.');
    expect(parts.length, 5);
    expect(jsonDecode(utf8.decode(_b64u(parts[0]))),
        <String, dynamic>{'alg': 'HPKE-8', 'kid': duo.encryptionKeyPair.publicKey.thumbprint});
    expect(_b64u(parts[1]).length, CryptoSizes.hpke8EncapsulatedKeyLength);
    expect(parts[2], isEmpty);
    expect(parts[4], isEmpty);
    expect(_b64u(parts[3]).length, 3 + CryptoSizes.aesGcmTagLength);
  });

  test('round trips empty, small and large payloads; each wrap is fresh', () async {
    for (final int n in <int>[0, 1, 16, 70000]) {
      final Uint8List pt = Uint8List.fromList(List<int>.generate(n, (int i) => i % 256));
      final String a = await duo.wrap(pt);
      final String b = await duo.wrap(pt);
      expect(a, isNot(b));
      expect(await duo.unwrap(a), pt);
      expect(await CryptoService.unwrap(b, duo.encryptionKeyPair), pt);
    }
  });

  test('info is bound: the same info opens, a different or missing one fails', () async {
    final Uint8List info = Uint8List.fromList(utf8.encode('note-key v1'));
    final String jwe =
        await CryptoService.wrap(Uint8List.fromList(<int>[7]), duo.encryptionKeyPair.publicKey, info: info);
    expect(await CryptoService.unwrap(jwe, duo.encryptionKeyPair, info: info), <int>[7]);
    await expectLater(CryptoService.unwrap(jwe, duo.encryptionKeyPair), throwsFormatException);
    await expectLater(
        CryptoService.unwrap(jwe, duo.encryptionKeyPair, info: Uint8List.fromList(<int>[1])), throwsFormatException);
  });

  test('a public key from storage can be wrapped to', () async {
    final EncryptionPublicKey stored = await EncryptionPublicKey.parse(duo.encryptionKeyPair.publicKey.jwk);
    final String jwe = await CryptoService.wrap(Uint8List.fromList(<int>[9]), stored);
    expect(await duo.unwrap(jwe), <int>[9]);
  });

  test('a different recipient, a tampered JWE, or garbage fails with FormatException', () async {
    final KeyDuo other = await GenerationService.generateKeyDuo();
    addTearDown(other.dispose);
    final String jwe = await duo.wrap(Uint8List.fromList(<int>[1]));
    await expectLater(CryptoService.unwrap(jwe, other.encryptionKeyPair), throwsFormatException);
    final List<String> parts = jwe.split('.');
    final Uint8List ct = _b64u(parts[3])..[0] ^= 1;
    parts[3] = base64Url.encode(ct).replaceAll('=', '');
    await expectLater(duo.unwrap(parts.join('.')), throwsFormatException);
    await expectLater(duo.unwrap('a.b.c'), throwsFormatException);
    await expectLater(duo.unwrap(''), throwsFormatException);
  });

  test('unwrapping with a public-only pair throws StateError', () async {
    final EncryptionKeyPair pub = await EncryptionKeyPair.importPublicKey(duo.encryptionKeyPair.publicKey);
    final String jwe = await CryptoService.wrap(Uint8List.fromList(<int>[1]), pub.publicKey);
    await expectLater(CryptoService.unwrap(jwe, pub), throwsStateError);
    pub.dispose();
  });

  test('info up to maxInfoLength works; longer is an ArgumentError, not a crash', () async {
    final Uint8List maxInfo = Uint8List(CryptoService.maxInfoLength);
    final String jwe =
        await CryptoService.wrap(Uint8List.fromList(<int>[5]), duo.encryptionKeyPair.publicKey, info: maxInfo);
    expect(await CryptoService.unwrap(jwe, duo.encryptionKeyPair, info: maxInfo), <int>[5]);
    final Uint8List tooLong = Uint8List(CryptoService.maxInfoLength + 1);
    await expectLater(
        CryptoService.wrap(Uint8List(1), duo.encryptionKeyPair.publicKey, info: tooLong), throwsArgumentError);
    await expectLater(CryptoService.unwrap(jwe, duo.encryptionKeyPair, info: tooLong), throwsArgumentError);
  });
}
