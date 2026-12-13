import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';

/// No-op on native IO platforms; `RustLib.init()` opens the native library normally.
Future<ExternalLibrary?> loadCspSafeWebRustLib({
  String moduleRoot = 'pkg/rust_lib_s3nomi_app',
}) async => null;
