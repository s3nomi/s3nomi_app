import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// Picked up automatically by `flutter test` for every test file in this
/// directory.
///
/// `flutter_rust_bridge_codegen generate` only emits bindings; it never builds
/// the native library. The generated loader looks for
/// `rust/target/release/librust_lib_s3nomi_app.{so,dylib,dll}` (relative to the
/// package root), so make sure it is built and up to date before any test calls
/// `RustLib.init()`. Cargo no-ops quickly when nothing has changed.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  await _ensureNativeLibrary();
  await testMain();
}

Future<void>? _build;

Future<void> _ensureNativeLibrary() => _build ??= _runCargoBuild();

Future<void> _runCargoBuild() async {
  final result = await Process.run(
    'cargo',
    ['build', '--release', '--lib'],
    workingDirectory: '${Directory.current.path}/rust',
  );
  if (result.exitCode != 0) {
    throw StateError(
      'cargo build --release failed (exit ${result.exitCode}):\n'
      '${result.stdout}\n${result.stderr}',
    );
  }
}
