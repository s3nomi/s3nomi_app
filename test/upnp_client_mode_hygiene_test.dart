import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

String _readRepoFile(String relativePath) {
  final file = File(relativePath);
  expect(
    file.existsSync(),
    isTrue,
    reason: 'Expected $relativePath to exist in the repository root',
  );
  return file.readAsStringSync();
}

String _extractTomlSection(String content, String header) {
  final lines = content.split('\n');
  final buffer = StringBuffer();
  var inSection = false;
  for (final line in lines) {
    final trimmed = line.trim();
    if (trimmed == header) {
      inSection = true;
      continue;
    }
    if (inSection && trimmed.startsWith('[') && trimmed.endsWith(']')) {
      break;
    }
    if (inSection) {
      buffer.writeln(line);
    }
  }
  return buffer.toString();
}

void main() {
  group('Client P2P UPnP and IGD suppression hygiene', () {
    test(
      'root Cargo manifest patches saorsa-core from local patches directory',
      () {
        final cargoToml = _readRepoFile('rust/Cargo.toml');
        final patchSection = _extractTomlSection(
          cargoToml,
          '[patch.crates-io]',
        );
        expect(
          patchSection,
          contains('saorsa-core = { path = "patches/saorsa-core" }'),
        );
      },
    );

    test('patched saorsa-core native feature disables saorsa-transport upnp default feature', () {
      final patchedManifest = _readRepoFile(
        'rust/patches/saorsa-core/Cargo.toml',
      );
      final featuresSection = _extractTomlSection(
        patchedManifest,
        '[features]',
      );
      expect(featuresSection, isNot(contains('"saorsa-transport/default"')));
      expect(featuresSection, isNot(contains('"saorsa-transport/upnp"')));
      expect(featuresSection, contains('"saorsa-transport/native"'));
      expect(featuresSection, contains('"saorsa-transport/platform-verifier"'));
      expect(featuresSection, contains('"saorsa-transport/network-discovery"'));
    });

    test('native and wasm lockfiles exclude igd-next and UPnP client dependency edges', () {
      for (final lockPath in <String>[
        'rust/Cargo.lock',
        'rust/s3nomi_oob_wasm/Cargo.lock',
      ]) {
        final lockContent = _readRepoFile(lockPath);
        expect(
          lockContent,
          isNot(contains('name = "igd-next"')),
          reason: '$lockPath must not lock igd-next for client P2P readers',
        );
        expect(
          lockContent,
          isNot(contains('"igd-next"')),
          reason: '$lockPath must not retain any dependency edge to igd-next',
        );
      }
    });

    test('patched saorsa-core adapter disables UPnP when not advertising external addresses or on loopback', () {
      final adapterSource = _readRepoFile(
        'rust/patches/saorsa-core/src/transport/saorsa_transport_adapter.rs',
      );
      expect(adapterSource, contains('fn upnp_config_for('));
      expect(
        adapterSource,
        contains(
          'if !advertise_external_addresses || canonicalize_ip(bind_addr.ip()).is_loopback()',
        ),
      );
      expect(adapterSource, contains('UpnpConfig::disabled()'));
      expect(
        adapterSource,
        contains(
          'upnp: upnp_config_for(bind_addr, advertise_external_addresses)',
        ),
      );
    });

    test('client mode propagates disabled external address advertisement into saorsa-core transport', () {
      final antCoreNetwork = _readRepoFile(
        'rust/patches/ant-core/src/data/network.rs',
      );
      expect(antCoreNetwork, contains('.mode(NodeMode::Client)'));

      final transportHandle = _readRepoFile(
        'rust/patches/saorsa-core/src/transport_handle.rs',
      );
      expect(
        transportHandle,
        contains(
          'advertise_external_addresses: config.mode != crate::network::NodeMode::Client',
        ),
      );
    });
  });
}
