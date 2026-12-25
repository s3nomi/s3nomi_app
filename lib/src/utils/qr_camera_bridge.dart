import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../l10n/app_localizations.dart';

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

/// Cancellation token signaled when a live camera QR scan ends without a
/// decoded QR code (e.g. user cancel, native error, or start failure).
class QrScanCancellationToken {
  bool _cancelled = false;

  /// Whether cancellation has been requested for the active scan session.
  bool get isCancelled => _cancelled;

  /// Marks the active scan session as cancelled.
  void cancel() {
    _cancelled = true;
  }
}

/// Localized UI and accessibility labels passed to the native live QR scanner.
class QrScannerViewfinderLabels {
  final String promptText;
  final String cancelLabel;
  final String cancelSemanticLabel;
  final String flashOffLabel;
  final String flashOnLabel;
  final String turnFlashOnSemanticLabel;
  final String turnFlashOffSemanticLabel;

  const QrScannerViewfinderLabels({
    this.promptText = 'Align QR code inside frame',
    this.cancelLabel = 'Cancel',
    this.cancelSemanticLabel = 'Cancel QR scan',
    this.flashOffLabel = 'Flash Off',
    this.flashOnLabel = 'Flash On',
    this.turnFlashOnSemanticLabel = 'Turn flash on',
    this.turnFlashOffSemanticLabel = 'Turn flash off',
  });

  factory QrScannerViewfinderLabels.fromL10n(AppLocalizations l10n) =>
      QrScannerViewfinderLabels(
        promptText: l10n.qrScannerAlignPrompt,
        cancelLabel: l10n.cancelButton,
        cancelSemanticLabel: l10n.qrScannerCancelSemantic,
        flashOffLabel: l10n.qrScannerFlashOffLabel,
        flashOnLabel: l10n.qrScannerFlashOnLabel,
        turnFlashOnSemanticLabel: l10n.qrScannerTurnFlashOnSemantic,
        turnFlashOffSemanticLabel: l10n.qrScannerTurnFlashOffSemantic,
      );
}

/// On-demand method channel bridge for platform camera QR luma frame capture.
class QrCameraBridge {
  static const MethodChannel channel = MethodChannel(
    'com.s3nomi.app/qr_camera',
  );

  static bool _liveScanInFlight = false;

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

  /// Launches the native live camera QR viewfinder and streams grayscale luma
  /// frames to [onFrame] until a valid QR is accepted, the user cancels, or an
  /// error occurs.
  ///
  /// Each frame passed to [onFrame] is an owned mutable copy; the incoming
  /// platform buffer is scrubbed immediately and the owned copy is scrubbed in
  /// `finally` on every frame.
  ///
  /// Returns `true` when [onFrame] accepted a decoded QR code, or `false` if
  /// the user cancelled or the scan ended before any QR was accepted.
  static Future<bool> scanQrWithLiveViewfinder({
    required Future<bool> Function(QrLumaFrame frame) onFrame,
    int maxDimension = 1440,
    QrScannerViewfinderLabels labels = const QrScannerViewfinderLabels(),
    QrScanCancellationToken? cancelToken,
  }) async {
    if (!isSupported) {
      throw const QrCameraException(
        QrCameraFailureKind.unavailable,
        'On-demand camera QR capture is unavailable on this platform',
      );
    }
    if (_liveScanInFlight) {
      throw const QrCameraException(
        QrCameraFailureKind.unavailable,
        'Camera is already scanning a QR code.',
      );
    }

    final cancellationToken = cancelToken ?? QrScanCancellationToken();
    final completer = Completer<bool>();
    // Prevent unhandled zone errors if the platform channel fails before
    // execution reaches `await completer.future`.
    completer.future.ignore();
    var sessionClosed = false;
    var frameAccepted = false;
    var ownsLiveScan = false;
    Future<void>? inFlightFrameWork;

    void completeSuccess(bool value) {
      if (!completer.isCompleted) {
        completer.complete(value);
      }
    }

    void completeFailure(Object error, StackTrace stackTrace) {
      if (!completer.isCompleted) {
        completer.completeError(error, stackTrace);
      }
    }

    _liveScanInFlight = true;
    ownsLiveScan = true;
    channel.setMethodCallHandler((MethodCall call) async {
      switch (call.method) {
        case 'onQrLumaFrame':
          final args = call.arguments;
          if (args is! Map) {
            cancellationToken.cancel();
            completeFailure(
              const QrCameraException(
                QrCameraFailureKind.unavailable,
                'Malformed camera frame payload from platform bridge',
              ),
              StackTrace.current,
            );
            return false;
          }
          final rawLuma = args['luma'];
          final rawWidth = args['width'];
          final rawHeight = args['height'];
          if (rawLuma is! Uint8List || rawWidth is! int || rawHeight is! int) {
            if (rawLuma is Uint8List) {
              _bestEffortScrubBytes(rawLuma);
            }
            cancellationToken.cancel();
            completeFailure(
              const QrCameraException(
                QrCameraFailureKind.unavailable,
                'Malformed camera frame payload from platform bridge',
              ),
              StackTrace.current,
            );
            return false;
          }
          const maxAllowedFrameDimension = 8192;
          if (rawWidth <= 0 ||
              rawHeight <= 0 ||
              rawWidth > maxAllowedFrameDimension ||
              rawHeight > maxAllowedFrameDimension ||
              rawLuma.length != rawWidth * rawHeight) {
            _bestEffortScrubBytes(rawLuma);
            cancellationToken.cancel();
            completeFailure(
              const QrCameraException(
                QrCameraFailureKind.unavailable,
                'Invalid camera frame dimensions from platform bridge',
              ),
              StackTrace.current,
            );
            return false;
          }
          if (sessionClosed ||
              cancellationToken.isCancelled ||
              completer.isCompleted) {
            _bestEffortScrubBytes(rawLuma);
            return frameAccepted;
          }
          final ownedLuma = Uint8List.fromList(rawLuma);
          _bestEffortScrubBytes(rawLuma);
          final frame = QrLumaFrame(
            luma: ownedLuma,
            width: rawWidth,
            height: rawHeight,
          );
          final workCompleter = Completer<bool>();
          final work = workCompleter.future.then<void>((_) {});
          inFlightFrameWork = work;
          try {
            final accepted = await onFrame(frame);
            if (sessionClosed || cancellationToken.isCancelled) {
              if (!workCompleter.isCompleted) {
                workCompleter.complete(false);
              }
              return false;
            }
            if (accepted) {
              frameAccepted = true;
              completeSuccess(true);
              if (!workCompleter.isCompleted) {
                workCompleter.complete(true);
              }
              return true;
            }
            if (!workCompleter.isCompleted) {
              workCompleter.complete(false);
            }
            return false;
          } catch (e, st) {
            if (!sessionClosed && !cancellationToken.isCancelled) {
              completeFailure(e, st);
            }
            if (!workCompleter.isCompleted) {
              workCompleter.complete(false);
            }
            return false;
          } finally {
            frame.scrub();
            if (identical(inFlightFrameWork, work)) {
              inFlightFrameWork = null;
            }
          }

        case 'onQrScanClosed':
          sessionClosed = true;
          final args = call.arguments;
          final reason = args is Map ? args['reason'] : null;
          final message = args is Map ? args['message'] : null;
          if (reason == 'cancelled') {
            cancellationToken.cancel();
            completeSuccess(false);
          } else if (reason == 'error') {
            cancellationToken.cancel();
            final detail = message is String && message.trim().isNotEmpty
                ? message
                : 'Camera QR scan session failed';
            completeFailure(
              QrCameraException(QrCameraFailureKind.unavailable, detail),
              StackTrace.current,
            );
          } else {
            if (!frameAccepted) {
              cancellationToken.cancel();
            }
            completeSuccess(frameAccepted);
          }
          return null;

        default:
          return null;
      }
    });

    var shouldStopNativeSession = true;
    try {
      final started = await channel.invokeMethod<bool>(
        'startQrScanSession',
        <String, Object>{
          'maxDimension': maxDimension,
          'promptText': labels.promptText,
          'cancelLabel': labels.cancelLabel,
          'cancelSemanticLabel': labels.cancelSemanticLabel,
          'flashOffLabel': labels.flashOffLabel,
          'flashOnLabel': labels.flashOnLabel,
          'turnFlashOnSemanticLabel': labels.turnFlashOnSemanticLabel,
          'turnFlashOffSemanticLabel': labels.turnFlashOffSemanticLabel,
        },
      );
      if (started == false && !completer.isCompleted) {
        cancellationToken.cancel();
        return false;
      }
      final result = await completer.future;
      if (!result) {
        cancellationToken.cancel();
      }
      return result;
    } on MissingPluginException catch (e) {
      cancellationToken.cancel();
      throw QrCameraException(
        QrCameraFailureKind.unavailable,
        e.message ?? 'On-demand camera QR bridge is unavailable',
      );
    } on PlatformException catch (e) {
      cancellationToken.cancel();
      if (e.code == 'camera_busy') {
        shouldStopNativeSession = false;
      }
      if (e.code == 'camera_cancelled') {
        return false;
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
    } catch (_) {
      cancellationToken.cancel();
      rethrow;
    } finally {
      if (ownsLiveScan) {
        if (!frameAccepted) {
          cancellationToken.cancel();
        }
        channel.setMethodCallHandler(null);
        if (shouldStopNativeSession && !sessionClosed) {
          try {
            await channel.invokeMethod<bool>('stopQrScanSession');
          } catch (_) {
            // Session may already be torn down or running in a headless test host.
          }
        }
        final pendingWork = inFlightFrameWork;
        if (pendingWork != null) {
          try {
            await pendingWork;
          } catch (_) {}
        }
        _liveScanInFlight = false;
      }
    }
  }
}
