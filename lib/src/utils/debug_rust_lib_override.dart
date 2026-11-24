import 'package:flutter/foundation.dart';

String? _debugActiveExternalLibraryPath;

/// In non-release builds, holds the explicit native FFI library path opened by
/// `initTestRustLib()` in the current isolate so spawned child worker isolates
/// load the exact same `dev-ffi` library without CWD file hooks or release-mode `dlopen`.
String? get debugActiveExternalLibraryPath =>
    !kReleaseMode ? _debugActiveExternalLibraryPath : null;

@visibleForTesting
void setDebugActiveExternalLibraryPath(String? path) {
  if (!kReleaseMode) {
    _debugActiveExternalLibraryPath = path;
  }
}
