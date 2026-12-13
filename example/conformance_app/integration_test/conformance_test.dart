import 'package:dart_jwk_duo/testing.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

const List<String> _files = <String>[
  'jwk_duo/public_key_duo.json',
  'jwk_duo/thumbprint.json',
  'jwk_duo/jwk_set_valid.json',
  'jwk_duo/jwk_set_invalid.json',
  'jwk_duo/exported_jwk.json',
  'jwk_duo/signature_verify.json',
  'jwk_duo/jwe_unwrap.json',
  'jwk_duo/symmetric_open.json',
];

/// (cases run, cases skipped) per file; same table as test/conformance_test.dart.
const Map<String, (int, int)> _runSkipped = <String, (int, int)>{
  'jwk_duo/public_key_duo.json': (20, 0),
  'jwk_duo/thumbprint.json': (13, 0),
  'jwk_duo/jwk_set_valid.json': (4, 0),
  'jwk_duo/jwk_set_invalid.json': (51, 0),
  'jwk_duo/exported_jwk.json': (0, 13), // exported_jwk.check is Rust-only
  'jwk_duo/signature_verify.json': (29, 0),
  'jwk_duo/jwe_unwrap.json': (40, 0),
  'jwk_duo/symmetric_open.json': (16, 0),
};

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('every bundled conformance file is wired into the runner', (tester) async {
    final AssetManifest manifest = await AssetManifest.loadFromAssetBundle(rootBundle);
    final List<String> bundled = manifest
        .listAssets()
        .where((String a) => a.startsWith('assets/conformance/') && a.endsWith('.json'))
        .map((String a) => a.substring('assets/conformance/'.length))
        .toList()
      ..sort();
    expect(bundled, equals(<String>[..._files]..sort()));
  });

  testWidgets('all conformance cases conform on this platform', (tester) async {
    final ConformanceReport report = await runConformance(
      load: (String p) => rootBundle.loadString('assets/conformance/$p'),
      files: _files,
    );

    expect(report.failures, isEmpty, reason: report.failures.join('\n'));
    for (final String f in _files) {
      final (int run, int skipped) = _runSkipped[f]!;
      final r = report.files[f];
      expect(r, isNotNull, reason: f);
      expect((r!.run, r.skipped), equals((run, skipped)), reason: '$f run/skipped');
      expect(r.passed, equals(run), reason: '$f passed');
    }
    expect(report.files.keys.toSet(), equals(_files.toSet()));
    expect(report.run, equals(173));
    expect(report.passed, equals(173));
    expect(report.skipped, equals(13));
    expect(report.skippedOps, equals(<String>{'exported_jwk.check'}));
  });
}
