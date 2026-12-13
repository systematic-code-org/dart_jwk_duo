/// Container for both signing and encryption key pairs.
library;

import 'dart:convert';
import 'dart:typed_data';
import 'constants.dart';
import 'interfaces.dart';
import 'signing_key_pair.dart';
import 'encryption_key_pair.dart';
import 'crypto_service.dart';
import 'hex_codec.dart';
import 'public_key.dart';

/// Container holding both signing and encryption key pairs.
/// 
/// Provides type-safe access to both key pairs with compile-time guarantees
/// about the key types and their intended uses.
class KeyDuo implements IKeyDuo {

  /// Creates a new KeyDuo container.
  /// 
  /// [signing] - The signing key pair (ECDSA P-256)
  /// [encryption] - The encryption key pair (HPKE-8)
  KeyDuo({
    required SigningKeyPair signing,
    required EncryptionKeyPair encryption,
  }) : _signing = signing,
       _encryption = encryption;
  final SigningKeyPair _signing;
  final EncryptionKeyPair _encryption;

  @override
  IKeyPair get signing => _signing;

  @override
  IKeyPair get encryption => _encryption;
  
  /// Access the concrete SigningKeyPair for signing operations.
  SigningKeyPair get signingKeyPair => _signing;
  
  /// Access the concrete EncryptionKeyPair for encryption operations.
  EncryptionKeyPair get encryptionKeyPair => _encryption;

  /// Export both public keys as a typed [PublicKeyDuo].
  ///
  /// Prefer this over exporting the two keys separately: the slots are
  /// typed, so the pair cannot be assembled with the arguments transposed or
  /// with the same key in both fields.
  Future<PublicKeyDuo> exportPublicKeyDuo() async {
    return PublicKeyDuo(signing: _signing.publicKey, encryption: _encryption.publicKey);
  }

  /// Wraps [data] to this KeyDuo's own encryption key; returns a JWE compact
  /// string.
  ///
  /// Delegates to [CryptoService.wrap]. To wrap to someone else, call that
  /// with their [EncryptionPublicKey]: a whole KeyDuo is not required.
  /// [info] is bound but not sent; [unwrap] must pass the same bytes.
  Future<String> wrap(Uint8List data, {Uint8List? info}) async {
    return await CryptoService.wrap(data, _encryption.publicKey, info: info);
  }

  /// Opens a JWE compact string with this KeyDuo's encryption key.
  ///
  /// Delegates to [CryptoService.unwrap], whose errors it throws: [StateError]
  /// if this KeyDuo has no private key, [FormatException] if [jwe] does not
  /// open with this key and [info].
  Future<Uint8List> unwrap(String jwe, {Uint8List? info}) async {
    return await CryptoService.unwrap(jwe, _encryption, info: info);
  }

  /// Sign data with this KeyDuo's signing key
  /// 
  /// Convenience method that delegates to SigningKeyPair.signBytes().
  /// 
  /// [data] - The data to sign
  /// 
  /// Returns signature bytes.
  Future<Uint8List> sign(Uint8List data) async {
    return await _signing.signBytes(data);
  }
  
  /// Verify signature with this KeyDuo's signing key
  /// 
  /// Convenience method that delegates to SigningKeyPair.verifyBytes().
  /// 
  /// [data] - The original data
  /// [signature] - The signature to verify
  /// 
  /// Returns `true` if signature is valid, `false` otherwise.
  Future<bool> verifySignature(Uint8List data, Uint8List signature) async {
    return await _signing.verifyBytes(signature, data);
  }
  
  /// Sign string, return hex signature
  /// 
  /// Convenience method for string signing.
  /// 
  /// [data] - The string to sign
  /// 
  /// Returns hex-encoded signature.
  Future<String> signString(String data) async {
    final Uint8List dataBytes = utf8.encode(data);
    return HexCodec.encode(await sign(dataBytes));
  }
  
  /// Verify hex signature
  /// 
  /// Convenience method for string signature verification.
  /// 
  /// [data] - The original string
  /// [signatureHex] - Hex-encoded signature
  /// 
  /// Returns `true` if signature is valid, `false` otherwise.
  Future<bool> verifySignatureString(String data, String signatureHex) async {
    final Uint8List signatureBytes = HexCodec.decode(
      signatureHex,
      expectedLength: CryptoSizes.ecdsaP256SignatureLength * 2,
    );
    final Uint8List dataBytes = utf8.encode(data);
    return await verifySignature(dataBytes, signatureBytes);
  }

  /// Releases the native handles of both key pairs.
  void dispose() {
    _signing.dispose();
    _encryption.dispose();
  }
}
