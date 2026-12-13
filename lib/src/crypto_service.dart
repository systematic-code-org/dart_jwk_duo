/// Cryptographic operations: JWE (HPKE-8) wrapping, AES-256-GCM, ECDSA signing.
library;

import 'dart:convert';
import 'dart:typed_data';
import 'bridge/api.dart' as r;
import 'constants.dart';
import 'encryption_key_pair.dart';
import 'errors.dart';
import 'hex_codec.dart';
import 'init.dart';
import 'public_key.dart';
import 'signing_key_pair.dart';
import 'symmetric_key.dart';

/// Static cryptographic operations. All primitives run in rust_jwk_duo.
class CryptoService {
  // ═══════════════════════════════════════════════════════════════════════════
  // Asymmetric Operations - JWE compact, JOSE HPKE-8
  // ═══════════════════════════════════════════════════════════════════════════

  /// Largest [info] accepted by [wrap] and [unwrap], in bytes.
  static const int maxInfoLength = 60 * 1024;

  /// Encrypts [plaintext] to [recipient] and returns a JWE compact string:
  /// `B64U(header).B64U(encapsulated key)..B64U(ciphertext).` with header
  /// `{"alg":"HPKE-8","kid":<recipient thumbprint>}`.
  ///
  /// [info] is bound into the encryption but not sent: [unwrap] must pass the
  /// same bytes. Other JOSE implementations use an empty [info]. Throws
  /// [ArgumentError] if [info] is longer than [maxInfoLength].
  static Future<String> wrap(
    Uint8List plaintext,
    EncryptionPublicKey recipient, {
    Uint8List? info,
  }) async {
    await ensureInitialized();
    return rethrowAsDart(() => r.jweWrap(
          plaintext: plaintext,
          recipientJwk: recipient.jwk,
          info: info ?? Uint8List(0),
        ));
  }

  /// Decrypts a JWE compact string made by [wrap] (or any HPKE-8 JWE).
  ///
  /// Throws [StateError] if [recipient] is public-only, [ArgumentError] if
  /// [info] is too long, and [FormatException] if [jwe] is malformed, uses an
  /// unsupported header, or fails authentication (wrong key or [info], or
  /// tampered data). The header's `kid` is only a hint.
  static Future<Uint8List> unwrap(
    String jwe,
    EncryptionKeyPair recipient, {
    Uint8List? info,
  }) async {
    await ensureInitialized();
    return Uint8List.fromList(rethrowAsDart(() => r.jweUnwrap(
          jwe: jwe,
          recipient: encryptionHandleOf(recipient),
          info: info ?? Uint8List(0),
        )));
  }

  /// Signs [data] with [signer]. Returns a 64-byte P1363 signature.
  static Future<Uint8List> sign(Uint8List data, SigningKeyPair signer) async {
    return await signer.signBytes(data);
  }

  /// Verifies [signature] over [data]; `false` if it does not verify.
  static Future<bool> verifySignature(
      Uint8List data, Uint8List signature, SigningKeyPair verifier) async {
    return await verifier.verifyBytes(signature, data);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // Symmetric Operations (SymmetricKey-based)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Encrypts [data] with AES-256-GCM, optionally binding [aad].
  static Future<Uint8List> encryptSymmetric(
      Uint8List data, SymmetricKey symmetricKey, {Uint8List? aad}) async {
    await ensureInitialized();
    return Uint8List.fromList(rethrowAsDart(() => r.symmetricEncrypt(
        data: data, k: symmetricHandleOf(symmetricKey), aad: aad ?? Uint8List(0))));
  }

  /// Decrypts a blob produced by [encryptSymmetric].
  ///
  /// Throws [FormatException] if [data] is malformed or authentication fails
  /// (wrong key or [aad], or tampered data).
  static Future<Uint8List> decryptSymmetric(
      Uint8List data, SymmetricKey symmetricKey, {Uint8List? aad}) async {
    await ensureInitialized();
    return Uint8List.fromList(rethrowAsDart(() => r.symmetricDecrypt(
        data: data, k: symmetricHandleOf(symmetricKey), aad: aad ?? Uint8List(0))));
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // Convenience Methods (String-based)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Signs a UTF-8 string; returns the signature as hex.
  static Future<String> signString(String data, SigningKeyPair signer) async {
    return HexCodec.encode(await sign(utf8.encode(data), signer));
  }

  /// Verifies a hex signature over a UTF-8 string.
  static Future<bool> verifySignatureString(
      String data, String signatureHex, SigningKeyPair verifier) async {
    final Uint8List signatureBytes = HexCodec.decode(
      signatureHex,
      expectedLength: CryptoSizes.ecdsaP256SignatureLength * 2,
    );
    return await verifySignature(utf8.encode(data), signatureBytes, verifier);
  }
}
