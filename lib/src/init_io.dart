import 'dart:ffi' show Abi;
import 'dart:io';
import 'dart:isolate';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart' show ExternalLibrary;
import 'bridge/frb_generated.dart';
import 'host_library.dart';

/// Loads the native library. Platform half of `ensureInitialized`.
Future<void> loadBridge() async {
  final String? override = Platform.environment['DART_JWK_DUO_NATIVE_LIB'];
  if (override != null) {
    await JwkDuoRust.init(externalLibrary: ExternalLibrary.open(override));
  } else if (Platform.isMacOS || Platform.isLinux) {
    // `dart build cli` bundle: the library sits in lib/ beside bin/.
    // dart test / dart run: use the build hook's output, as episutra does.
    // Inside a Flutter app the hook output cannot be located this way (see below).
    File? lib = _bundledBesideExecutable();
    try {
      lib ??= _hookOutput();
    } on UnsupportedError {
      // Isolate.resolvePackageUriSync is unsupported under the Flutter engine
      // (a packaged macOS app, flutter_tester), where there is no hook output
      // to find. Fall back to FRB's default loading, which finds the library
      // the app bundles.
      lib = null;
    }
    await JwkDuoRust.init(externalLibrary: lib == null ? null : ExternalLibrary.open(lib.path));
  } else {
    await JwkDuoRust.init(); // packaged app: FRB's default loading (verified on iOS simulator and Android emulator, x86_64)
  }
}

String get _libraryFileName =>
    Platform.isMacOS ? 'libdart_jwk_duo_bridge.dylib' : 'libdart_jwk_duo_bridge.so';

/// `dart build cli` writes `bundle/bin/<exe>` and `bundle/lib/<library>`.
/// Skipped under `dart run` and `dart test`, where the executable is the Dart
/// VM: a stray copy in the VM's `../lib` must not shadow the hook output.
File? _bundledBesideExecutable() {
  final File exe = File(Platform.resolvedExecutable);
  if (exe.uri.pathSegments.last == 'dart') return null;
  final File lib = File.fromUri(exe.parent.parent.uri.resolve('lib/$_libraryFileName'));
  return lib.existsSync() ? lib : null;
}

File? _hookOutput() {
  final String name = _libraryFileName;
  // Resolve against the package root, not the current directory, so it works
  // from any working directory and from dependent packages' tests.
  final Uri? libDir = Isolate.resolvePackageUriSync(Uri.parse('package:dart_jwk_duo/'));
  final Uri pkgRoot = libDir == null ? Directory.current.uri : libDir.resolve('../');
  final File? built = hostLibrary(pkgRoot, Abi.current());
  if (built != null) return built;
  final Directory dir = Directory.fromUri(pkgRoot.resolve('.dart_tool/'));
  if (!dir.existsSync()) return null;
  for (final File f in dir.listSync(recursive: true, followLinks: false).whereType<File>()) {
    if (f.uri.pathSegments.last == name) return f;
  }
  return null;
}
