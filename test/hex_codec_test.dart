/// HexCodec: the hex used for signatures.
library;

import 'dart:typed_data';
import 'package:test/test.dart';
import 'package:dart_jwk_duo/src/hex_codec.dart';

void main() {
  group('HexCodec', () {
    test('encode produces lowercase, zero-padded hex', () {
      final Uint8List bytes = Uint8List.fromList(<int>[0x00, 0x0f, 0xa5, 0xff]);
      expect(HexCodec.encode(bytes), equals('000fa5ff'),
          reason: 'Each byte must render as exactly two lowercase hex digits');
    });

    test('encode and decode round trip', () {
      final Uint8List bytes =
          Uint8List.fromList(List<int>.generate(64, (int i) => i * 3 % 256));
      final String hex = HexCodec.encode(bytes);
      expect(hex.length, equals(128));
      expect(HexCodec.decode(hex, expectedLength: 128), equals(bytes),
          reason: 'decode(encode(x)) must be x');
    });

    test('decode accepts uppercase hex', () {
      expect(HexCodec.decode('ABCDEF', expectedLength: 6),
          equals(Uint8List.fromList(<int>[0xab, 0xcd, 0xef])),
          reason: 'Uppercase input is valid hex even though we never emit it');
    });

    test('decode rejects wrong length and non-hex characters', () {
      expect(() => HexCodec.decode('abcd', expectedLength: 6),
          throwsA(isA<FormatException>()),
          reason: 'Length mismatch must be rejected');
      expect(() => HexCodec.decode('abcz', expectedLength: 4),
          throwsA(isA<FormatException>()),
          reason: 'Non-hex characters must be rejected');
      expect(() => HexCodec.decode('ab cd', expectedLength: 5),
          throwsA(isA<FormatException>()),
          reason: 'Whitespace must be rejected, not silently stripped');
    });
  });
}
