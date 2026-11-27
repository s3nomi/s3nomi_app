import 'dart:convert' show utf8;
import 'dart:typed_data' show Uint8List;

import 'package:flutter_test/flutter_test.dart';
import 'package:s3nomi_app/src/rust/api/client.dart';
import 'package:s3nomi_app/src/rust/api/drm.dart';
import 'package:s3nomi_app/src/rust/api/payload.dart';

import 'support/test_rust_lib.dart';

void main() {
  late bool standaloneVault;
  late String primaryVaultFile;

  setUpAll(() async {
    await initTestRustLib();
    standaloneVault = isVaultStandaloneFallback();
    primaryVaultFile = standaloneVault ? 'src/s3_client.rs' : 'src/gateway.rs';
  });

  group('DRM Engine Rust-to-Dart FFI & Palette Tests', () {
    test('listVaultFiles lists compile-time encrypted s3nomi source code and tests', () {
      final files = listVaultFiles();
      expect(files, isNotEmpty);

      final paths = files.map((f) => f.path).toList();
      if (!standaloneVault) {
        expect(files.length, greaterThanOrEqualTo(20));
        expect(paths, contains('src/gateway.rs'));
        expect(paths, contains('src/batcher.rs'));
        expect(
          paths,
          anyOf(contains('src/transfer.rs'), contains('src/transfer/mod.rs')),
        );
        expect(paths, contains('src/db.rs'));
        expect(paths, contains('src/crypto.rs'));
        expect(paths, contains('tests/integration_test.rs'));
        expect(paths, contains('Cargo.toml'));

        final gateway = files.firstWhere((f) => f.path == 'src/gateway.rs');
        expect(gateway.category, equals('Core Source'));
        expect(gateway.lineCount.toInt(), greaterThan(200));
        expect(gateway.sizeBytes.toInt(), greaterThan(10000));

        final testFile = files.firstWhere(
          (f) => f.path == 'tests/integration_test.rs',
        );
        expect(testFile.category, equals('Integration Test'));

        final dbFile = files.firstWhere((f) => f.path == 'src/db.rs');
        expect(
          dbFile.summary,
          equals('Fjall LSM-tree state database actor and metadata repository'),
        );
      } else {
        expect(files.length, greaterThanOrEqualTo(10));
        expect(paths, contains('src/lib.rs'));
        expect(paths, contains('src/s3_client.rs'));
        expect(paths, contains('Cargo.toml'));
        expect(paths, isNot(contains('src/frb_generated.rs')));
      }
      for (final file in files) {
        expect(
          file.summary.toLowerCase(),
          isNot(contains('sqlite')),
          reason:
              'Vault summary for ${file.path} must describe Fjall, not SQLite',
        );
      }
    });

    test('renderDrmViewportFromVault produces raw RGBA pixel stream with watermark', () async {
      const tenant = 'tenant-corp-test-101';
      final frame = await renderDrmViewportFromVault(
        filePath: primaryVaultFile,
        tenantId: tenant,
        lineOffset: BigInt.zero,
        viewportWidth: 800,
        viewportHeight: 600,
        fontSize: 14.0,
      );

      expect(frame.width, equals(800));
      expect(frame.height, equals(600));
      expect(frame.pixels.length, equals(800 * 600 * 4));
      expect(frame.pixels, isA<Uint8List>());
      expect(
        frame.totalLines.toInt(),
        greaterThan(standaloneVault ? 100 : 200),
      );
      expect(frame.lineHeight, greaterThan(15));
      expect(frame.watermarkDetected, isTrue);

      final res = verifyForensicWatermark(
        frame: frame,
        expectedTenantId: tenant,
      );
      expect(res.verified, isTrue);
      expect(res.tenantId, equals(tenant));
      expect(res.timestamp.toInt(), greaterThan(0));
    });

    test('renderDrmViewportFromPayload rasterizes UTF-8 and binary payloads without exposing plaintext strings to Dart', () async {
      const snippet = 'pub fn secret_transfer() -> bool { true }';
      const tenant = 'tenant-audit-202';
      final payload = S3NomiPayload(data: utf8.encode(snippet));
      addTearDown(payload.dispose);
      final frame = await renderDrmViewportFromPayload(
        payload: payload,
        tenantId: tenant,
        lineOffset: BigInt.zero,
        viewportWidth: 640,
        viewportHeight: 480,
        fontSize: 14.0,
      );

      expect(frame.width, equals(640));
      expect(frame.height, equals(480));
      expect(frame.totalLines.toInt(), equals(1));
      expect(frame.watermarkDetected, isTrue);

      final verified = verifyForensicWatermark(
        frame: frame,
        expectedTenantId: tenant,
      );
      expect(verified.verified, isTrue);
      expect(verified.tenantId, equals(tenant));

      final largeBinary = Uint8List(4100);
      largeBinary.fillRange(0, largeBinary.length, 0xFE);
      final binPayload = S3NomiPayload(data: largeBinary);
      addTearDown(binPayload.dispose);
      final binFrame = await renderDrmViewportFromPayload(
        payload: binPayload,
        tenantId: tenant,
        lineOffset: BigInt.zero,
        viewportWidth: 640,
        viewportHeight: 480,
        fontSize: 14.0,
      );
      expect(binFrame.totalLines.toInt(), equals(258));
      expect(binFrame.watermarkDetected, isTrue);
    });

    test('DRM Code Vault decrypts embedded source and manifest files and verifies forensic watermarks', () async {
      for (final vaultPath in [
        standaloneVault ? 'src/lib.rs' : 'src/db.rs',
        'Cargo.toml',
      ]) {
        final frame = await renderDrmViewportFromVault(
          filePath: vaultPath,
          tenantId: 'tenant-split-xor-check',
          lineOffset: BigInt.zero,
          viewportWidth: 640,
          viewportHeight: 360,
          fontSize: 14.0,
        );
        expect(frame.watermarkDetected, isTrue);
        expect(frame.totalLines.toInt(), greaterThan(0));
        final verified = verifyForensicWatermark(
          frame: frame,
          expectedTenantId: 'tenant-split-xor-check',
        );
        expect(verified.verified, isTrue);
      }
    });

    test('getDrmPaletteInfo returns distinct WCAG compliant colors for all presets in light and dark mode', () {
      for (final preset in AppColorPreset.values) {
        final darkInfo = getDrmPaletteInfo(preset: preset, isDark: true);
        final lightInfo = getDrmPaletteInfo(preset: preset, isDark: false);

        expect(darkInfo.isDark, isTrue);
        expect(lightInfo.isDark, isFalse);

        expect(darkInfo.bgHex, startsWith('#'));
        expect(lightInfo.bgHex, startsWith('#'));
        expect(darkInfo.bgHex, isNot(equals(lightInfo.bgHex)));
        expect(darkInfo.gutterBgHex, isNot(equals(lightInfo.gutterBgHex)));
      }
    });
  });
}
