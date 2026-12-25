import 'dart:ffi' show Abi;
import 'dart:io';

import 'package:dart_jwk_duo/src/host_library.dart';
import 'package:test/test.dart';

void main() {
  late Directory root;
  setUp(() => root = Directory.systemTemp.createTempSync('jwk-duo-lib-'));
  tearDown(() => root.deleteSync(recursive: true));

  const String dylib = 'libdart_jwk_duo_bridge.dylib';
  const String so = 'libdart_jwk_duo_bridge.so';

  /// A file where cargo puts the library of [target].
  File build(String target, String name, {String below = ''}) => File(
      '${root.path}/rust/target/native-assets/$target/$target/release/$below$name')
    ..createSync(recursive: true);

  test('picks the build of the running machine among all others', () {
    final Map<Abi, File> built = <Abi, File>{
      Abi.macosX64: build('x86_64-apple-darwin', dylib),
      Abi.macosArm64: build('aarch64-apple-darwin', dylib),
      Abi.linuxX64: build('x86_64-unknown-linux-gnu', so),
      Abi.linuxArm64: build('aarch64-unknown-linux-gnu', so),
    };
    build('aarch64-apple-ios', dylib);
    build('aarch64-apple-ios-sim', dylib);
    build('aarch64-linux-android', so);
    built.forEach((Abi abi, File file) {
      expect(hostLibrary(root.uri, abi)?.path, file.path, reason: '$abi');
    });
  });

  test('another architecture, a phone build or a file in deps/ is no match', () {
    build('x86_64-apple-darwin', dylib);
    build('aarch64-apple-ios', dylib);
    build('aarch64-apple-darwin', dylib, below: 'deps/');
    expect(hostLibrary(root.uri, Abi.macosArm64), isNull);
  });

  test('nothing built, or a system without a build', () {
    expect(hostLibrary(root.uri, Abi.macosArm64), isNull);
    build('aarch64-apple-darwin', dylib);
    expect(hostLibrary(root.uri, Abi.windowsX64), isNull);
  });

  test('the build hook writes to the place the loader reads', () {
    // package:test runs the hook first, so this machine's build is there.
    expect(hostLibrary(Directory.current.uri, Abi.current()), isNotNull);
  }, testOn: 'mac-os || linux');
}
