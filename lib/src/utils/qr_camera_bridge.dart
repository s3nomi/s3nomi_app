import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Failure modes for on-demand camera QR capture.
enum QrCameraFailureKind { permissionDenied, unavailable, cancelled }

/// Exception thrown when on-demand camera QR capture fails or is unavailable.
class QrCameraException implements Exception {
  final QrCameraFailureKind kind;
  final String message;

  const QrCameraException(this.kind, this.message);

  @override
  String toString() => 'QrCameraException($kind): $message';
}

void _bestEffortScrubBytes(Uint8List bytes) {
  if (bytes.isEmpty) return;
  try {
    bytes.fillRange(0, bytes.length, 0);
  } on UnsupportedError catch (_) {
    // Platform codec byte views on Android/iOS may be unmodifiable.
  }
}

/// Zeroizable 8-bit grayscale luma frame returned by the platform camera bridge.
class QrLumaFrame {
  final Uint8List luma;
  final int width;
  final int height;

  const QrLumaFrame({
    required this.luma,
    required this.width,
    required this.height,
  });

  /// Zeroizes the raw luma bytes in memory after QR decoding completes or fails.
  void scrub() {
    _bestEffortScrubBytes(luma);
  }
}

/// On-demand method channel bridge for platform camera QR luma frame capture.
class QrCameraBridge {
  static const MethodChannel channel = MethodChannel(
    'com.s3nomi.app/qr_camera',
  );

  @visibleForTesting
  static bool? debugIsSupportedOverride;

  /// Returns whether on-demand camera QR scanning is supported on this platform.
  static bool get isSupported {
    final override = debugIsSupportedOverride;
    if (override != null) return override;
    if (kIsWeb) return false;
    return defaultTargetPlatform == TargetPlatform.android ||
        defaultTargetPlatform == TargetPlatform.iOS ||
        defaultTargetPlatform == TargetPlatform.macOS;
  }

  /// Requests an on-demand camera luma frame from the platform bridge.
  ///
  /// Returns `null` if the user cancels the camera capture sheet.
  static Future<QrLumaFrame?> captureQrLumaFrame() async {
    if (!isSupported) {
      throw const QrCameraException(
        QrCameraFailureKind.unavailable,
        'On-demand camera QR capture is unavailable on this platform',
      );
    }

    try {
      final response = await channel.invokeMapMethod<String, Object?>(
        'captureQrLumaFrame',
      );
      if (response == null) {
        return null;
      }

      final rawLuma = response['luma'];
      final rawWidth = response['width'];
      final rawHeight = response['height'];

      if (rawLuma is! Uint8List || rawWidth is! int || rawHeight is! int) {
        if (rawLuma is Uint8List) {
          _bestEffortScrubBytes(rawLuma);
        }
        throw const QrCameraException(
          QrCameraFailureKind.unavailable,
          'Malformed camera frame payload from platform bridge',
        );
      }

      if (rawWidth <= 0 ||
          rawHeight <= 0 ||
          rawLuma.length != rawWidth * rawHeight) {
        _bestEffortScrubBytes(rawLuma);
        throw const QrCameraException(
          QrCameraFailureKind.unavailable,
          'Invalid camera frame dimensions from platform bridge',
        );
      }

      final ownedLuma = Uint8List.fromList(rawLuma);
      _bestEffortScrubBytes(rawLuma);
      return QrLumaFrame(luma: ownedLuma, width: rawWidth, height: rawHeight);
    } on MissingPluginException catch (e) {
      throw QrCameraException(
        QrCameraFailureKind.unavailable,
        e.message ?? 'On-demand camera QR bridge is unavailable',
      );
    } on PlatformException catch (e) {
      if (e.code == 'camera_cancelled') {
        return null;
      }
      if (e.code == 'camera_permission_denied') {
        throw QrCameraException(
          QrCameraFailureKind.permissionDenied,
          e.message ?? 'Camera access was denied',
        );
      }
      throw QrCameraException(
        QrCameraFailureKind.unavailable,
        e.message ?? 'Camera capture is unavailable (${e.code})',
      );
    }
  }
}
