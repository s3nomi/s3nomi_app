import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/utils/qr_camera_bridge.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  tearDown(() {
    QrCameraBridge.debugIsSupportedOverride = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(QrCameraBridge.channel, null);
  });

  Future<Object?> sendNative(String method, Object? args) {
    const codec = StandardMethodCodec();
    final data = codec.encodeMethodCall(MethodCall(method, args));
    final completer = Completer<Object?>();
    unawaited(
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(QrCameraBridge.channel.name, data, (
            ByteData? reply,
          ) {
            completer.complete(
              reply == null ? null : codec.decodeEnvelope(reply),
            );
          }),
    );
    return completer.future;
  }

  group('QrCameraBridge live viewfinder safety', () {
    test(
      'rejects oversized frame dimensions exceeding 8192 before multiplying',
      () async {
        QrCameraBridge.debugIsSupportedOverride = true;
        var frameCalls = 0;
        final rawBuf = Uint8List.fromList(List<int>.filled(16, 0x5A));
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
              if (call.method == 'stopQrScanSession') return true;
              unawaited(
                Future<void>.microtask(() async {
                  await sendNative('onQrLumaFrame', <String, Object>{
                    'luma': rawBuf,
                    'width': 8193,
                    'height': 8193,
                  });
                }),
              );
              return true;
            });

        await expectLater(
          QrCameraBridge.scanQrWithLiveViewfinder(
            onFrame: (_) async {
              frameCalls++;
              return true;
            },
          ),
          throwsA(
            isA<QrCameraException>().having(
              (e) => e.kind,
              'kind',
              QrCameraFailureKind.unavailable,
            ),
          ),
        );
        expect(frameCalls, equals(0));
      },
    );

    test('rejects 64-bit multiplication wrap dimensions without matching small buffer', () async {
      QrCameraBridge.debugIsSupportedOverride = true;
      var frameCalls = 0;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') return true;
            unawaited(
              Future<void>.microtask(() async {
                await sendNative('onQrLumaFrame', <String, Object>{
                  'luma': Uint8List(4),
                  'width': 1 << 32,
                  'height': 1 << 32,
                });
              }),
            );
            return true;
          });

      await expectLater(
        QrCameraBridge.scanQrWithLiveViewfinder(
          onFrame: (_) async {
            frameCalls++;
            return true;
          },
        ),
        throwsA(
          isA<QrCameraException>().having(
            (e) => e.kind,
            'kind',
            QrCameraFailureKind.unavailable,
          ),
        ),
      );
      expect(frameCalls, equals(0));
    });

    test('surfaces frame error delivered before startQrScanSession resolves with zero unhandled zone errors', () async {
      QrCameraBridge.debugIsSupportedOverride = true;
      final unhandledErrors = <Object>[];
      final startGate = Completer<bool>();

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(QrCameraBridge.channel, (call) async {
            if (call.method == 'stopQrScanSession') return true;
            // Deliver malformed frame BEFORE startQrScanSession Future completes.
            unawaited(
              sendNative('onQrLumaFrame', <String, Object>{
                'luma': 'not-bytes',
                'width': 4,
                'height': 4,
              }),
            );
            return startGate.future;
          });

      await runZonedGuarded(
        () async {
          final scanFuture = QrCameraBridge.scanQrWithLiveViewfinder(
            onFrame: (_) async => false,
          );
          // Yield so the native malformed-frame message runs while startGate is pending.
          await Future<void>.delayed(Duration.zero);
          await Future<void>.delayed(Duration.zero);
          startGate.complete(true);
          await expectLater(
            scanFuture,
            throwsA(
              isA<QrCameraException>().having(
                (e) => e.kind,
                'kind',
                QrCameraFailureKind.unavailable,
              ),
            ),
          );
        },
        (error, _) {
          unhandledErrors.add(error);
        },
      );
      expect(unhandledErrors, isEmpty);
    });
  });
}
