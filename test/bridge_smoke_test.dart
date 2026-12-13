import 'dart:convert';
import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:dart_jwk_duo/src/constants.dart';
import 'package:dart_jwk_duo/src/crypto_service.dart';
import 'package:dart_jwk_duo/src/init.dart';
import 'package:dart_jwk_duo/src/bridge/api.dart' as r;

void main() {
  setUpAll(ensureInitialized);
  test('JWE round trip through the bridge, and info binding holds', () {
    final r.RDuoParts duo = r.generateKeyDuo();
    final Uint8List pt = Uint8List.fromList(utf8.encode('bridge'));
    final Uint8List info = Uint8List.fromList(utf8.encode('i'));
    final String jwk = r.encryptionPublicKey(kp: duo.encryption).jwk;
    final String jwe = r.jweWrap(plaintext: pt, recipientJwk: jwk, info: info);
    expect(r.jweUnwrap(jwe: jwe, recipient: duo.encryption, info: info), pt);
    expect(() => r.jweUnwrap(jwe: jwe, recipient: duo.encryption, info: Uint8List(0)), throwsA(isA<r.RError>()));
    expect(r.formatVersion(), 2);
  });

  test('Dart constants match the native library, which owns them', () {
    expect(CryptoService.maxInfoLength, r.maxInfoLength().toInt());
    expect(CryptoSizes.mlDsa65Es256SignatureMaxLength, r.signatureMaxLength().toInt());
    expect(CryptoSizes.mlDsa65Es256SignatureMaxBase64UrlLength, r.signatureMaxBase64UrlLength().toInt());
    final r.RDuoParts duo = r.generateKeyDuo();
    final Map<String, dynamic> enc = jsonDecode(r.encryptionPublicKey(kp: duo.encryption).jwk) as Map<String, dynamic>;
    expect(base64Url.decode(base64Url.normalize(enc['pub'] as String)).length, CryptoSizes.hpke8PublicKeyLength);
    final String jwe = r.jweWrap(plaintext: Uint8List(0), recipientJwk: jsonEncode(enc), info: Uint8List(0));
    expect(base64Url.decode(base64Url.normalize(jwe.split('.')[1])).length, CryptoSizes.hpke8EncapsulatedKeyLength);
    final Map<String, dynamic> sig = jsonDecode(r.signingExportPrivateJwk(kp: duo.signing)) as Map<String, dynamic>;
    expect(base64Url.decode(base64Url.normalize(sig['pub'] as String)).length, CryptoSizes.mlDsa65Es256PublicKeyLength);
    expect(base64Url.decode(base64Url.normalize(sig['priv'] as String)).length, CryptoSizes.mlDsa65Es256PrivateKeyLength);
  });
}
