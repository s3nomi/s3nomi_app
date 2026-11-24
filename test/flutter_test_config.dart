import 'dart:async';

export 'test_helpers/test_rust_lib.dart';

/// Picked up automatically by `flutter test` for every test file in `test/`.
///
/// Pure-Dart suites (such as `web_runtime_and_downloads_test.dart`) execute
/// immediately with zero Cargo or FFI startup overhead, while FFI-backed tests
/// call `initTestRustLib()` to build `rust/target/dev-ffi/` once per invocation
/// under `rust/target/.flutter_test_build.lock`.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  await testMain();
}
