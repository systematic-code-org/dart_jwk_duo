/// Constants for JWK field values and algorithms.
library;

/// JWK key type constants
class JwkKeyType {
  const JwkKeyType._();
  
  /// Elliptic Curve key type (the ES256 signing key)
  static const String ec = 'EC';

  /// Algorithm Key Pair key type, RFC 9964 (the HPKE-8 encryption key)
  static const String akp = 'AKP';
}

/// JWK algorithm constants
class JwkAlgorithm {
  const JwkAlgorithm._();
  
  /// ECDSA using P-256 and SHA-256
  static const String es256 = 'ES256';
  
  /// JOSE HPKE-8 (draft-ietf-jose-hpke-pq-pqt): KEM MLKEM768-P256, KDF
  /// SHAKE256, AEAD AES-256-GCM, Integrated Encryption.
  static const String hpke8 = 'HPKE-8';
}

/// JWK use (public key use) constants
class JwkUse {
  const JwkUse._();
  
  /// Signature use
  static const String signature = 'sig';
  
  /// Encryption use
  static const String encryption = 'enc';
}

/// Elliptic curve names
class JwkCurve {
  const JwkCurve._();
  
  /// NIST P-256 curve
  static const String p256 = 'P-256';
}

/// Cryptographic size constants (bytes unless noted)
class CryptoSizes {
  const CryptoSizes._();

  /// AES-GCM initialization vector length (12 bytes / 96 bits)
  static const int aesGcmIvLength = 12;

  /// AES-GCM authentication tag length (16 bytes / 128 bits)
  ///
  /// Appended to the ciphertext, so an AES-GCM ciphertext is always exactly
  /// this much longer than its plaintext.
  static const int aesGcmTagLength = 16;

  /// HPKE-8 public key (the JWK `pub`): ML-KEM-768 key (1184) + SEC1 P-256 (65).
  static const int hpke8PublicKeyLength = 1249;

  /// HPKE-8 private key (the JWK `priv`): the 32-byte seed.
  static const int hpke8PrivateKeyLength = 32;

  /// HPKE-8 encapsulated key (the JWE Encrypted Key part).
  static const int hpke8EncapsulatedKeyLength = 1153;

  /// ECDSA P-256 signature length
  static const int ecdsaP256SignatureLength = 64;
}
