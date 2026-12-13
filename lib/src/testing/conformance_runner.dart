/// Runs the rust_jwk_duo conformance vectors through the Dart public API.
library;

import 'dart:convert';
import 'dart:typed_data';
import '../bridge/api.dart' as r;
import '../crypto_service.dart';
import '../init.dart';
import '../jwk_thumbprint.dart';
import '../key_duo.dart';
import '../key_duo_serializer.dart';
import '../public_key.dart';
import '../signing_key_pair.dart';
import '../symmetric_key.dart';

/// Exact case count per file. A truncated, emptied or extended file fails.
/// Mirrors the FILES table in rust_jwk_duo/tests/conformance_cases.rs.
const Map<String, int> _expectedCases = <String, int>{
  'jwk_duo/public_key_duo.json': 20,
  'jwk_duo/thumbprint.json': 13,
  'jwk_duo/jwk_set_valid.json': 4,
  'jwk_duo/jwk_set_invalid.json': 51,
  'jwk_duo/exported_jwk.json': 13,
  'jwk_duo/signature_verify.json': 29,
  'jwk_duo/jwe_unwrap.json': 40,
  'jwk_duo/symmetric_open.json': 16,
};

/// Ops the README marks Rust-only: Dart 3.0 has no public `ExportedJwk`
/// constructor. They are counted as skipped, never as passed.
const Set<String> _rustOnlyOps = <String>{'exported_jwk.check'};

/// The outcome of [runConformance].
class ConformanceReport {
  ConformanceReport._(this.files, this.failures, this.skippedOps);

  /// Per file: cases that ran (passed or failed), passed, and skipped.
  /// `run + skipped` equals the file's case count when the file loaded.
  final Map<String, ({int run, int passed, int skipped})> files;

  /// One human-readable line per failure. Empty when everything conformed.
  final List<String> failures;

  /// The distinct ops that were skipped.
  final Set<String> skippedOps;

  /// Cases that ran and matched.
  int get passed => files.values.fold(0, (int a, ({int passed, int run, int skipped}) f) => a + f.passed);

  /// Cases that ran, passed or not.
  int get run => files.values.fold(0, (int a, ({int passed, int run, int skipped}) f) => a + f.run);

  /// Cases skipped because their op is Rust-only.
  int get skipped => files.values.fold(0, (int a, ({int passed, int run, int skipped}) f) => a + f.skipped);
}

/// Runs the rust_jwk_duo conformance cases through the Dart public API.
/// [load] reads a file relative to the conformance directory, so the same
/// runner works from `dart test` (File) and inside an app (rootBundle).
///
/// Never throws for a conformance mismatch: every problem lands in
/// [ConformanceReport.failures].
Future<ConformanceReport> runConformance({
  required Future<String> Function(String relPath) load,
  required List<String> files,
}) async {
  await ensureInitialized();
  final Map<String, ({int run, int passed, int skipped})> perFile =
      <String, ({int run, int passed, int skipped})>{};
  final List<String> failures = <String>[];
  final Set<String> skippedOps = <String>{};

  for (final String file in files) {
    final _Counter c = _Counter();
    try {
      final Object? doc = jsonDecode(await load(file));
      if (doc is! Map<String, dynamic>) {
        failures.add('$file: top level must be an object');
      } else {
        await _runCaseFile(file, doc, c, failures, skippedOps);
      }
    } catch (e) {
      failures.add('$file: could not load or parse: $e');
    }
    perFile[file] = (run: c.run, passed: c.passed, skipped: c.skipped);
  }
  return ConformanceReport._(perFile, failures, skippedOps);
}

class _Counter {
  int run = 0;
  int passed = 0;
  int skipped = 0;
}

Future<void> _runCaseFile(String file, Map<String, dynamic> doc, _Counter c,
    List<String> failures, Set<String> skippedOps) async {
  final int? want = _expectedCases[file];
  if (want == null) {
    failures.add('$file: no expected case count registered for this file');
    return;
  }
  if (doc['format_version'] != r.formatVersion()) {
    failures.add('$file: format_version ${doc['format_version']} != ${r.formatVersion()}');
    return;
  }
  final Object? cases = doc['cases'];
  if (cases is! List<dynamic>) {
    failures.add('$file: cases must be an array');
    return;
  }
  if (cases.length != want) {
    failures.add('$file: case count ${cases.length} != expected $want (truncated or extended file)');
    return;
  }

  final Set<String> ids = <String>{};
  for (final Object? raw in cases) {
    if (raw is! Map<String, dynamic> || raw['id'] is! String) {
      failures.add('$file: case is not an object with a string "id"');
      c.run++;
      continue;
    }
    final Map<String, dynamic> cs = raw;
    final String id = cs['id'] as String;
    final String where = '$file/$id';
    if (!ids.add(id)) {
      failures.add('$where: duplicate id');
      c.run++;
      continue;
    }
    // A case-level op wins over the file's.
    final Object? op = cs['op'] ?? doc['op'];
    if (op is! String) {
      failures.add('$where: no op');
      c.run++;
      continue;
    }
    if (_rustOnlyOps.contains(op)) {
      c.skipped++;
      skippedOps.add(op);
      continue;
    }
    c.run++;
    final String? problem = await _runCase(op, cs);
    if (problem == null) {
      c.passed++;
    } else {
      failures.add('$where ($op): $problem');
    }
  }
}

/// Runs one case. Returns null on conformance, else the reason.
Future<String?> _runCase(String op, Map<String, dynamic> cs) async {
  final Object? expect = cs['expect'];
  if (expect is! Map<String, dynamic> || expect.length != 1) {
    return 'expect must have exactly one member';
  }
  final Map<String, dynamic> input = cs['input'] as Map<String, dynamic>;

  Object? got;
  Object? thrown;
  try {
    got = await _dispatch(op, input);
  } catch (e) {
    thrown = e;
  }

  if (expect.containsKey('ok')) {
    if (thrown != null) return 'expected ok, got ${thrown.runtimeType}: $thrown';
    return _deepEqual(got, expect['ok']) ? null : 'expected ${jsonEncode(expect['ok'])}, got ${jsonEncode(got)}';
  }
  final Object? wantKind = expect['error'];
  if (wantKind is! String) return 'expect must be {ok} or {error}';
  if (thrown == null) return 'expected error $wantKind, got ok ${jsonEncode(got)}';
  final String? kind = _kindOf(thrown);
  if (kind == null) return 'expected error $wantKind, got unmapped ${thrown.runtimeType}: $thrown';
  return kind == wantKind ? null : 'expected error $wantKind, got $kind ($thrown)';
}

/// The runner's own failure (malformed fixture, unknown op). Deliberately not
/// a FormatException/StateError/ArgumentError, so [_kindOf] never maps it and
/// it can never satisfy an expected error kind.
class _RunnerError implements Exception {
  _RunnerError(this.message);
  final String message;
  @override
  String toString() => 'runner error: $message';
}

String? _kindOf(Object e) {
  if (e is FormatException) return 'format';
  if (e is StateError) return 'state';
  if (e is ArgumentError) return 'argument';
  return null;
}

String _s(Map<String, dynamic> input, String k) {
  final Object? v = input[k];
  if (v is! String) throw _RunnerError('input member $k must be a string');
  return v;
}

Uint8List _b64(Map<String, dynamic> input, String k) {
  try {
    return base64.decode(_s(input, k));
  } on FormatException {
    throw _RunnerError('input member $k is not valid base64');
  }
}

Future<Object?> _dispatch(String op, Map<String, dynamic> input) async {
  switch (op) {
    case 'public_key_duo.from_json':
      // Dart's signature takes a Map, so a non-object cannot reach it; the
      // vectors still require the "not an object" case to be a format error.
      final Object? json = input['json'];
      if (json is! Map<String, dynamic>) {
        throw const FormatException('PublicKeyDuo JSON must be an object');
      }
      return (await PublicKeyDuo.fromJson(json)).toJson();
    case 'thumbprint':
      return await calculateJwkThumbprint(input['jwk'] as Map<String, dynamic>);
    case 'jwk_set.import_private':
      return await _publicDuoJson(await const KeyDuoSerializer().importKeyDuoJwk(_s(input, 'jwk_set')));
    case 'jwk_set.import_public':
      return await _publicDuoJson(await const KeyDuoSerializer().importPublicKeyDuoJwk(_s(input, 'jwk_set')));
    case 'signature.verify':
      final SigningKeyPair key =
          await SigningKeyPair.importPublicKey(await SigningPublicKey.parse(_s(input, 'public_jwk')));
      try {
        return await key.verifySignatureString(_s(input, 'message'), _s(input, 'signature_b64u'));
      } finally {
        key.dispose();
      }
    case 'crypto.unwrap':
      final KeyDuo duo = await const KeyDuoSerializer().importKeyDuoJwk(_s(input, 'jwk_set'));
      try {
        final Uint8List pt =
            await CryptoService.unwrap(_s(input, 'jwe'), duo.encryptionKeyPair, info: _b64(input, 'info_b64'));
        return base64.encode(pt);
      } finally {
        duo.dispose();
      }
    case 'symmetric.decrypt':
      final SymmetricKey key = await SymmetricKey.fromJwk(_s(input, 'key_jwk'));
      try {
        return base64.encode(
            await CryptoService.decryptSymmetric(_b64(input, 'blob_b64'), key, aad: _b64(input, 'aad_b64')));
      } finally {
        key.dispose();
      }
    default:
      throw _RunnerError('unknown op $op');
  }
}

Future<Map<String, dynamic>> _publicDuoJson(KeyDuo duo) async {
  try {
    return (await duo.exportPublicKeyDuo()).toJson();
  } finally {
    duo.dispose();
  }
}

bool _deepEqual(Object? a, Object? b) {
  if (a is Map && b is Map) {
    if (a.length != b.length) return false;
    for (final Object? k in a.keys) {
      if (!b.containsKey(k) || !_deepEqual(a[k], b[k])) return false;
    }
    return true;
  }
  if (a is List && b is List) {
    if (a.length != b.length) return false;
    for (int i = 0; i < a.length; i++) {
      if (!_deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  return a == b;
}
