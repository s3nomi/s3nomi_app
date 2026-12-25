import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Receives `s3nomi://share/...`, `s3nomi://claim/...`, and `s3nomi://guardian/...`
/// custom URI deep links via the native `"com.s3nomi.app/deep_link"` platform
/// channel across all non-Web native platforms (Android, iOS, macOS, Linux, and
/// Windows) without ever logging secret `#fragment` values.
///
/// Desktop runners strip `s3nomi://` arguments before starting Dart and forward
/// them over the authenticated local IPC channel; the `args` inspection fallback
/// in [init] is retained only for synthetic unit tests.
class DeepLinkBridge {
  static const MethodChannel _channel = MethodChannel(
    'com.s3nomi.app/deep_link',
  );

  static final DeepLinkBridge instance = DeepLinkBridge._();

  final ValueNotifier<String?> pendingUri = ValueNotifier<String?>(null);
  bool _initialized = false;

  DeepLinkBridge._();

  /// Registers the native deep-link channel handler across all non-Web platforms,
  /// consumes any buffered native startup URI, and falls back to `args` when
  /// provided in synthetic unit tests.
  Future<void> init(List<String> args) async {
    String? argsFallback;
    for (final raw in args) {
      if (isSupportedS3nomiDeepLink(raw)) {
        argsFallback = raw.trim();
        break;
      }
    }
    if (kIsWeb) {
      if (argsFallback != null) {
        pendingUri.value = argsFallback;
      }
      return;
    }
    if (!_initialized) {
      _initialized = true;
      _channel.setMethodCallHandler((call) async {
        if (call.method == 'onDeepLink') {
          final raw = call.arguments;
          if (raw is String && isSupportedS3nomiDeepLink(raw)) {
            pendingUri.value = raw.trim();
          }
        }
      });
    }
    try {
      final initial = await _channel.invokeMethod<String>(
        'consumeInitialDeepLink',
      );
      if (initial != null &&
          isSupportedS3nomiDeepLink(initial) &&
          pendingUri.value == null) {
        pendingUri.value = initial.trim();
      }
    } catch (_) {
      // Headless/unit test runners do not register the native deep-link channel.
    }
    if (pendingUri.value == null && argsFallback != null) {
      pendingUri.value = argsFallback;
    }
  }

  /// Returns `true` when `raw` begins with `s3nomi://share/`, `s3nomi://claim/`,
  /// or `s3nomi://guardian/` (case-insensitive).
  static bool isSupportedS3nomiDeepLink(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return false;
    final lower = trimmed.toLowerCase();
    return lower.startsWith('s3nomi://share/') ||
        lower.startsWith('s3nomi://claim/') ||
        lower.startsWith('s3nomi://guardian/');
  }

  /// Returns and clears the pending deep link URI so it is processed once and scrubbed promptly.
  String? consumePendingUri() {
    final current = pendingUri.value;
    pendingUri.value = null;
    return current;
  }

  @visibleForTesting
  void resetForTesting() {
    pendingUri.value = null;
    if (!kIsWeb && _initialized) {
      try {
        _channel.setMethodCallHandler(null);
      } catch (_) {
        // Ignore if test binding has not initialized services.
      }
    }
    _initialized = false;
  }
}
