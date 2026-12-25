import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Receives `s3nomi://share/...`, `s3nomi://claim/...`, and `s3nomi://guardian/...`
/// custom URI deep links from CLI args (Linux/Windows) or native platform channels
/// (Android/iOS/macOS) without ever logging secret `#fragment` values.
class DeepLinkBridge {
  static const MethodChannel _channel = MethodChannel(
    'com.s3nomi.app/deep_link',
  );

  static final DeepLinkBridge instance = DeepLinkBridge._();

  final ValueNotifier<String?> pendingUri = ValueNotifier<String?>(null);
  bool _initialized = false;

  DeepLinkBridge._();

  /// Initializes native channel listeners and inspects CLI `args` for a `s3nomi://` URI.
  Future<void> init(List<String> args) async {
    for (final raw in args) {
      if (isSupportedS3nomiDeepLink(raw)) {
        pendingUri.value = raw.trim();
        break;
      }
    }
    if (kIsWeb || _initialized) return;
    _initialized = true;
    _channel.setMethodCallHandler((call) async {
      if (call.method == 'onDeepLink') {
        final raw = call.arguments;
        if (raw is String && isSupportedS3nomiDeepLink(raw)) {
          pendingUri.value = raw.trim();
        }
      }
    });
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
    _initialized = false;
  }
}
