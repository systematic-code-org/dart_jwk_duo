/// Constants for JWK field values and algorithms.
library;

/// JWK key type constants
class JwkKeyType {
  const JwkKeyType._();
  
  /// Algorithm Key Pair key type, RFC 9964 (both keys: ML-DSA-65-ES256 signing,
  /// HPKE-8 encryption)
  static const String akp = 'AKP';
}

/// JWK algorithm constants
class JwkAlgorithm {
  const JwkAlgorithm._();
  
  /// JOSE composite ML-DSA-65 + ECDSA P-256 with SHA-256
  /// (draft-ietf-jose-pq-composite-sigs, RFC 10073). A signature is valid only
  /// if both components verify.
  static const String mlDsa65Es256 = 'ML-DSA-65-ES256';
  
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

  /// ML-DSA-65-ES256 public key (the JWK `pub`): ML-DSA-65 key (1952) + SEC1 P-256 (65).
  static const int mlDsa65Es256PublicKeyLength = 2017;

  /// ML-DSA-65-ES256 private key (the JWK `priv`): ML-DSA seed (32) + DER
  /// ECPrivateKey without publicKey (51).
  static const int mlDsa65Es256PrivateKeyLength = 83;

  /// Largest ML-DSA-65-ES256 signature: ML-DSA-65 signature (3309) + DER ECDSA (at most 72).
  static const int mlDsa65Es256SignatureMaxLength = 3381;

  /// The same bound in unpadded base64url characters (signature text).
  static const int mlDsa65Es256SignatureMaxBase64UrlLength = 4508;
}
