import 'dart:ffi' show Abi;
import 'dart:io';

/// The native library the build hook made for [abi] in the package at
/// [packageRoot], or null when there is none.
///
/// The hook keeps the builds of all targets side by side under the same file
/// name (the other Mac architecture, iOS, Android), so only the exact place of
/// this one will do. `hook/build.dart` writes it there.
File? hostLibrary(Uri packageRoot, Abi abi) {
  final String? target = switch (abi) {
    Abi.macosArm64 => 'aarch64-apple-darwin',
    Abi.macosX64 => 'x86_64-apple-darwin',
    Abi.linuxArm64 => 'aarch64-unknown-linux-gnu',
    Abi.linuxX64 => 'x86_64-unknown-linux-gnu',
    _ => null,
  };
  if (target == null) return null;
  final String extension = target.endsWith('darwin') ? 'dylib' : 'so';
  final File lib = File.fromUri(packageRoot.resolve(
    'rust/target/native-assets/$target/$target/release/libdart_jwk_duo_bridge.$extension',
  ));
  return lib.existsSync() ? lib : null;
}
