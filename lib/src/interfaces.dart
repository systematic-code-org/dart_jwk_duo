/// Core interfaces for type-safe key pair management.
library;

import 'exported_jwk.dart';

/// Generic interface for a cryptographic key pair.
///
/// Secret material stays inside the native library; this interface only
/// exposes exports that return structured DTOs with guaranteed metadata.
/// Public keys leave only as JWKs: see `SigningKeyPair.publicKey` and
/// `EncryptionKeyPair.publicKey`.
abstract class IKeyPair {
  /// Whether this key pair has a private key available
  bool get hasPrivateKey;

  /// Exports the private key as an ExportedJwk DTO.
  ///
  /// Throws [StateError] if this is a public-only key pair.
  Future<ExportedJwk> exportPrivateKey();

  /// Exports the public key as an ExportedJwk DTO.
  Future<ExportedJwk> exportPublicKey();

  /// Calculates the RFC 7638 JWK thumbprint for this key pair.
  ///
  /// Returns a base64url-encoded SHA-256 hash of the canonical public key.
  Future<String> calculateKeyId();

  /// Releases the native key handle. The key pair must not be used afterwards.
  void dispose();
}

/// Interface for a container holding both signing and encryption key pairs.
abstract class IKeyDuo {
  /// The signing key pair (ML-DSA-65-ES256: ML-DSA-65 + ECDSA P-256)
  IKeyPair get signing;

  /// The encryption key pair (HPKE-8: ML-KEM-768 + P-256)
  IKeyPair get encryption;
}
