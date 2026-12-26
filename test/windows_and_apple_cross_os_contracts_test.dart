import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

const String _portableHarnessSource = r'''
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <unordered_set>
#include <vector>

#include "portable_format.h"

namespace {

std::string FoldAsciiUpper(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (char ch : s) {
    if (ch == '/') {
      out.push_back('\\');
    } else if (ch >= 'a' && ch <= 'z') {
      out.push_back(static_cast<char>(ch - ('a' - 'A')));
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

struct ArchiveEntry {
  std::string rel_path;
  std::vector<std::uint8_t> data;
  std::uint8_t sha256[s3nomi_portable::kSha256Len] = {};
  std::uint8_t flags = 0;
};

struct RawEntryHeader {
  std::string rel_path;
  std::uint64_t declared_size = 0;
  std::uint8_t flags = 0;
  std::vector<std::uint8_t> data;
};

std::string BuildArchiveBytes(
    const std::uint8_t magic[8],
    std::uint32_t declared_count,
    std::uint64_t declared_total,
    const std::vector<RawEntryHeader>& entries) {
  std::string out;
  out.append(reinterpret_cast<const char*>(magic), 8);
  s3nomi_portable::AppendU32LE(&out, declared_count);
  s3nomi_portable::AppendU64LE(&out, declared_total);
  for (std::size_t i = 0; i < entries.size(); ++i) {
    const RawEntryHeader& e = entries[i];
    s3nomi_portable::AppendU16LE(
        &out, static_cast<std::uint16_t>(e.rel_path.size()));
    s3nomi_portable::AppendU64LE(&out, e.declared_size);
    std::uint8_t digest[s3nomi_portable::kSha256Len];
    for (std::size_t j = 0; j < s3nomi_portable::kSha256Len; ++j) {
      digest[j] = static_cast<std::uint8_t>((i * 31u + j) & 0xFFu);
    }
    out.append(reinterpret_cast<const char*>(digest),
               s3nomi_portable::kSha256Len);
    out.push_back(static_cast<char>(e.flags));
    out.append(e.rel_path);
    out.append(reinterpret_cast<const char*>(e.data.data()), e.data.size());
  }
  return out;
}

bool ParseArchivePortable(const std::string& raw,
                          std::vector<ArchiveEntry>* out_entries,
                          std::string* out_error) {
  const auto* bytes = reinterpret_cast<const std::uint8_t*>(raw.data());
  if (raw.size() < 20) {
    *out_error = "header_truncated";
    return false;
  }
  if (std::memcmp(bytes, s3nomi_portable::kArchiveMagic,
                  sizeof(s3nomi_portable::kArchiveMagic)) != 0) {
    *out_error = "bad_magic";
    return false;
  }
  const std::uint32_t count = s3nomi_portable::ReadU32LE(bytes + 8);
  const std::uint64_t declared_total = s3nomi_portable::ReadU64LE(bytes + 12);
  if (count == 0 || count > s3nomi_portable::kMaxArchiveEntries) {
    *out_error = "entry_count_out_of_bounds";
    return false;
  }
  if (declared_total > s3nomi_portable::kMaxTotalPayloadBytes) {
    *out_error = "total_payload_out_of_bounds";
    return false;
  }

  out_entries->clear();
  std::unordered_set<std::string> seen_folded;
  std::size_t pos = 20;
  std::uint64_t sum_bytes = 0;

  for (std::uint32_t i = 0; i < count; ++i) {
    constexpr std::size_t kEntryHeaderFixed =
        2u + 8u + s3nomi_portable::kSha256Len + 1u;
    if (pos + kEntryHeaderFixed > raw.size()) {
      *out_error = "entry_header_truncated";
      return false;
    }
    const std::uint16_t path_len = s3nomi_portable::ReadU16LE(bytes + pos);
    pos += 2;
    const std::uint64_t file_size = s3nomi_portable::ReadU64LE(bytes + pos);
    pos += 8;
    ArchiveEntry entry;
    std::memcpy(entry.sha256, bytes + pos, s3nomi_portable::kSha256Len);
    pos += s3nomi_portable::kSha256Len;
    entry.flags = bytes[pos++];
    if ((entry.flags & ~s3nomi_portable::kEntryFlagCriticalHash) != 0) {
      *out_error = "invalid_entry_flags";
      return false;
    }
    if (path_len == 0 || path_len > s3nomi_portable::kMaxRelativePathBytes) {
      *out_error = "path_len_out_of_bounds";
      return false;
    }
    if (file_size > s3nomi_portable::kMaxSingleFileBytes) {
      *out_error = "single_file_out_of_bounds";
      return false;
    }
    if (pos + path_len > raw.size()) {
      *out_error = "path_truncated";
      return false;
    }
    entry.rel_path.assign(raw.data() + pos, path_len);
    pos += path_len;
    if (!s3nomi_portable::ValidateArchiveRelativePathUtf8(entry.rel_path)) {
      *out_error = "invalid_relative_path";
      return false;
    }
    if (file_size > raw.size() - pos) {
      *out_error = "payload_truncated";
      return false;
    }
    entry.data.assign(bytes + pos, bytes + pos + static_cast<std::size_t>(file_size));
    pos += static_cast<std::size_t>(file_size);

    sum_bytes += file_size;
    if (sum_bytes > declared_total ||
        sum_bytes > s3nomi_portable::kMaxTotalPayloadBytes) {
      *out_error = "payload_sum_mismatch";
      return false;
    }
    const std::string folded = FoldAsciiUpper(entry.rel_path);
    if (!seen_folded.insert(folded).second) {
      *out_error = "duplicate_entry";
      return false;
    }
    out_entries->push_back(std::move(entry));
  }
  if (pos != raw.size() || sum_bytes != declared_total) {
    *out_error = "trailing_or_size_mismatch";
    return false;
  }
  return true;
}

bool Require(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << "\n";
    return false;
  }
  return true;
}

int RunRoundTrip() {
  std::vector<RawEntryHeader> inputs = {
      {"s3nomi_app.exe", 5, s3nomi_portable::kEntryFlagCriticalHash,
       {'M', 'Z', 0x90, 0x00, 0x03}},
      {"data/flutter_assets/manifest.json", 4, 0, {'{', '}', '\n', ' '}},
      {"rust_lib_s3nomi_app.dll.sig", 2, s3nomi_portable::kEntryFlagCriticalHash,
       {0xAA, 0xBB}},
  };
  const std::string raw = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, static_cast<std::uint32_t>(inputs.size()),
      11, inputs);
  std::vector<ArchiveEntry> parsed;
  std::string err;
  if (!Require(ParseArchivePortable(raw, &parsed, &err), err.c_str())) {
    return 1;
  }
  if (!Require(parsed.size() == 3, "expected 3 entries")) return 1;
  if (!Require(parsed[0].rel_path == "s3nomi_app.exe", "entry 0 path")) return 1;
  if (!Require(parsed[0].data == inputs[0].data, "entry 0 data")) return 1;
  if (!Require(s3nomi_portable::IsCriticalBinaryFilename("s3nomi_app.EXE"),
               "exe critical")) return 1;
  if (!Require(s3nomi_portable::IsCriticalBinaryFilename("lib.Dll"),
               "dll critical")) return 1;
  if (!Require(s3nomi_portable::IsCriticalBinaryFilename("lib.dll.SIG"),
               "sig critical")) return 1;
  if (!Require(!s3nomi_portable::IsCriticalBinaryFilename("notes.txt"),
               "txt non-critical")) return 1;
  std::uint8_t digest_a[s3nomi_portable::kSha256Len] = {};
  std::uint8_t digest_b[s3nomi_portable::kSha256Len] = {};
  digest_a[0] = 0x5A;
  digest_b[0] = 0x5A;
  if (!Require(s3nomi_portable::ConstantTimeEqual32(digest_a, digest_b),
               "equal digests")) return 1;
  digest_b[31] = 0x01;
  if (!Require(!s3nomi_portable::ConstantTimeEqual32(digest_a, digest_b),
               "unequal digests")) return 1;
  const std::wstring hex =
      s3nomi_portable::BytesToLowerHexW(digest_a, s3nomi_portable::kSha256Len);
  if (!Require(s3nomi_portable::IsLowerHex64W(hex), "valid lower hex 64")) {
    return 1;
  }
  std::wstring upper_hex = hex;
  upper_hex[0] = L'F';
  if (!Require(!s3nomi_portable::IsLowerHex64W(upper_hex), "reject upper hex")) {
    return 1;
  }
  return 0;
}

int RunPathTraversal() {
  const std::vector<std::string> bad_paths = {
      "",
      "..",
      "../escape.dll",
      "data/../../escape.dll",
      ".",
      "./file.txt",
      "data/./file.txt",
      "/abs/path.txt",
      "\\abs\\path.txt",
      "dir/",
      "dir//file.txt",
      "C:/Windows/System32/evil.dll",
      "C:relative.txt",
      "stream.txt:ads",
      "dir\\backslash.txt",
      std::string("nul\0byte.txt", 12),
      "ctrl\x07char.txt",
      "wild*card.txt",
      "query?.txt",
      "quote\".txt",
      "lt<.txt",
      "gt>.txt",
      "pipe|.txt",
      "trailingdot.",
      "trailingspace ",
      "CON",
      "sub/prn.txt",
      "AUX",
      "nul.log",
      "COM1",
      "lpt9.dat",
      std::string("COM\xC2\xB9.txt"),
      std::string("LPT\xC2\xB2"),
      ".ready",
      ".READY",
      ".active.lock",
  };
  for (const std::string& p : bad_paths) {
    if (s3nomi_portable::ValidateArchiveRelativePathUtf8(p)) {
      std::cerr << "FAIL: accepted forbidden path len=" << p.size() << "\n";
      return 1;
    }
    if (!p.empty()) {
      RawEntryHeader bad_entry{p, 1, 0, {0x42}};
      const std::string raw = BuildArchiveBytes(
          s3nomi_portable::kArchiveMagic, 1, 1, {bad_entry});
      std::vector<ArchiveEntry> parsed;
      std::string err;
      if (!Require(!ParseArchivePortable(raw, &parsed, &err),
                   "parser must reject forbidden path")) {
        return 1;
      }
      if (!Require(err == "invalid_relative_path", err.c_str())) {
        return 1;
      }
    }
  }
  if (!Require(s3nomi_portable::ValidateArchiveRelativePathUtf8("data/assets/ok-1.bin"),
               "valid nested path rejected")) {
    return 1;
  }
  return 0;
}

int RunDuplicateRejection() {
  std::vector<RawEntryHeader> dup_entries = {
      {"bin/App.dll", 1, s3nomi_portable::kEntryFlagCriticalHash, {0x01}},
      {"bin/app.DLL", 1, s3nomi_portable::kEntryFlagCriticalHash, {0x02}},
  };
  const std::string raw = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, 2, 2, dup_entries);
  std::vector<ArchiveEntry> parsed;
  std::string err;
  if (!Require(!ParseArchivePortable(raw, &parsed, &err),
               "duplicate case-insensitive entry must fail")) {
    return 1;
  }
  if (!Require(err == "duplicate_entry", err.c_str())) {
    return 1;
  }
  return 0;
}

int RunTruncationAndMagic() {
  std::vector<ArchiveEntry> parsed;
  std::string err;

  if (!Require(!ParseArchivePortable("S3NP\x01", &parsed, &err) &&
                   err == "header_truncated",
               "short header must fail")) {
    return 1;
  }

  std::uint8_t wrong_magic[8] = {'S', '3', 'N', 'P', 0x02, 0x00, 0x00, 0x00};
  const std::string bad_magic =
      BuildArchiveBytes(wrong_magic, 1, 1, {{"ok.bin", 1, 0, {0x11}}});
  if (!Require(!ParseArchivePortable(bad_magic, &parsed, &err) &&
                   err == "bad_magic",
               "wrong magic version must fail")) {
    return 1;
  }

  const std::string valid = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, 1, 4, {{"ok.bin", 4, 0, {1, 2, 3, 4}}});
  const std::string truncated_payload = valid.substr(0, valid.size() - 1);
  if (!Require(!ParseArchivePortable(truncated_payload, &parsed, &err) &&
                   err == "payload_truncated",
               "truncated payload must fail")) {
    return 1;
  }

  const std::string bad_flag = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, 1, 1, {{"ok.bin", 1, 0x02, {0x11}}});
  if (!Require(!ParseArchivePortable(bad_flag, &parsed, &err) &&
                   err == "invalid_entry_flags",
               "unknown flag bit must fail")) {
    return 1;
  }

  std::string trailing = valid;
  trailing.push_back(0x00);
  if (!Require(!ParseArchivePortable(trailing, &parsed, &err) &&
                   err == "trailing_or_size_mismatch",
               "trailing byte must fail")) {
    return 1;
  }
  return 0;
}

int RunBounds() {
  std::vector<ArchiveEntry> parsed;
  std::string err;

  const std::string zero_entries =
      BuildArchiveBytes(s3nomi_portable::kArchiveMagic, 0, 0, {});
  if (!Require(!ParseArchivePortable(zero_entries, &parsed, &err) &&
                   err == "entry_count_out_of_bounds",
               "zero entries must fail")) {
    return 1;
  }

  const std::string over_max_entries = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, s3nomi_portable::kMaxArchiveEntries + 1u,
      0, {});
  if (!Require(!ParseArchivePortable(over_max_entries, &parsed, &err) &&
                   err == "entry_count_out_of_bounds",
               "count above kMaxArchiveEntries must fail")) {
    return 1;
  }

  const std::string max_valid_path(s3nomi_portable::kMaxRelativePathBytes, 'a');
  if (!Require(s3nomi_portable::ValidateArchiveRelativePathUtf8(max_valid_path),
               "path at exact kMaxRelativePathBytes must pass")) {
    return 1;
  }
  const std::string over_max_path(s3nomi_portable::kMaxRelativePathBytes + 1u, 'a');
  if (!Require(!s3nomi_portable::ValidateArchiveRelativePathUtf8(over_max_path),
               "path above kMaxRelativePathBytes must fail")) {
    return 1;
  }
  const std::string over_max_path_archive = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, 1, 1, {{over_max_path, 1, 0, {0x01}}});
  if (!Require(!ParseArchivePortable(over_max_path_archive, &parsed, &err) &&
                   err == "path_len_out_of_bounds",
               "archive path above kMaxRelativePathBytes must fail")) {
    return 1;
  }

  const std::string over_total = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, 1,
      s3nomi_portable::kMaxTotalPayloadBytes + 1u, {});
  if (!Require(!ParseArchivePortable(over_total, &parsed, &err) &&
                   err == "total_payload_out_of_bounds",
               "declared total above kMaxTotalPayloadBytes must fail")) {
    return 1;
  }

  const std::string over_single = BuildArchiveBytes(
      s3nomi_portable::kArchiveMagic, 1,
      s3nomi_portable::kMaxSingleFileBytes + 1u,
      {{"big.bin", s3nomi_portable::kMaxSingleFileBytes + 1u, 0, {}}});
  if (!Require(!ParseArchivePortable(over_single, &parsed, &err) &&
                   err == "single_file_out_of_bounds",
               "single file above kMaxSingleFileBytes must fail")) {
    return 1;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: harness <case>\n";
    return 2;
  }
  const std::string mode = argv[1];
  if (mode == "roundtrip") return RunRoundTrip();
  if (mode == "path-traversal") return RunPathTraversal();
  if (mode == "duplicates") return RunDuplicateRejection();
  if (mode == "truncation-and-magic") return RunTruncationAndMagic();
  if (mode == "bounds") return RunBounds();
  std::cerr << "unknown case: " << mode << "\n";
  return 2;
}
''';

void main() {
  final repoRoot = Directory.current.path;

  String readRepoFile(String relativePath) {
    final file = File('$repoRoot/$relativePath');
    expect(
      file.existsSync(),
      isTrue,
      reason: 'Expected repository file to exist: $relativePath',
    );
    return file.readAsStringSync();
  }

  group('Windows portable S3NP v1 archive format C++17 verification', () {
    Directory? tempDir;
    late String harnessBinary;

    setUpAll(() async {
      const clangPath = '/usr/bin/clang++';
      expect(
        File(clangPath).existsSync(),
        isTrue,
        reason: 'Expected /usr/bin/clang++ to compile portable_format.h test',
      );
      final dir = await Directory.systemTemp.createTemp(
        's3nomi_portable_format_test_',
      );
      tempDir = dir;
      try {
        final srcFile = File('${dir.path}/portable_format_harness.cpp');
        srcFile.writeAsStringSync(_portableHarnessSource);
        harnessBinary = '${dir.path}/portable_format_harness';
        final compile = await Process.run(clangPath, <String>[
          '-std=c++17',
          '-Wall',
          '-Wextra',
          '-Werror',
          '-I$repoRoot/windows/portable_stub',
          srcFile.path,
          '-o',
          harnessBinary,
        ]);
        expect(
          compile.exitCode,
          equals(0),
          reason:
              'clang++ failed compiling portable_format.h harness:\n${compile.stdout}\n${compile.stderr}',
        );
      } catch (_) {
        if (dir.existsSync()) {
          dir.deleteSync(recursive: true);
        }
        rethrow;
      }
    });

    tearDownAll(() {
      final dir = tempDir;
      if (dir != null && dir.existsSync()) {
        dir.deleteSync(recursive: true);
      }
    });

    Future<void> runCppCase(String caseName) async {
      final res = await Process.run(harnessBinary, <String>[caseName]);
      expect(
        res.exitCode,
        equals(0),
        reason:
            'C++ portable_format case "$caseName" failed (${res.exitCode}):\n${res.stdout}\n${res.stderr}',
      );
    }

    test(
      'round-trips valid S3NP v1 archive entries and digest helpers',
      () => runCppCase('roundtrip'),
    );

    test(
      'rejects traversal, drive-letter, NUL, ADS, DOS-device, and sentinel paths',
      () => runCppCase('path-traversal'),
    );

    test(
      'rejects duplicate case-insensitive archive entries',
      () => runCppCase('duplicates'),
    );

    test(
      'rejects truncated headers, wrong magic versions, unknown flags, and truncated payloads',
      () => runCppCase('truncation-and-magic'),
    );

    test(
      'enforces zero/max entry count, max relative path length, and payload size bounds',
      () => runCppCase('bounds'),
    );
  });

  group('Windows and Linux native runner security contracts', () {
    test('Windows CMake wires S3NOMI_OFFICIAL_SIGNED_RELEASE env default and 8 MiB stack', () {
      final rootCmake = readRepoFile('windows/CMakeLists.txt');
      final runnerCmake = readRepoFile('windows/runner/CMakeLists.txt');

      expect(rootCmake, contains(r'$ENV{S3NOMI_OFFICIAL_SIGNED_RELEASE}'));
      expect(rootCmake, contains('option(S3NOMI_OFFICIAL_SIGNED_RELEASE'));
      expect(runnerCmake, contains('target_link_options('));
      expect(runnerCmake, contains('/STACK:8388608'));
      expect(runnerCmake, contains('S3NOMI_OFFICIAL_SIGNED_RELEASE=1'));
    });

    test('Windows runner verifies detached library handles, locks DLL dirs, and scrubs command lines', () {
      final mainCpp = readRepoFile('windows/runner/main.cpp');
      expect(mainCpp, contains('SetDefaultDllDirectories'));
      expect(mainCpp, contains('s3nomi_verify_detached_lib_handle'));
      expect(mainCpp, contains('SecureZeroMemory'));
      expect(mainCpp, contains('kOfficialSignedRelease'));
    });

    test('Windows portable stub hardens image load policy and validates S3NP archives strictly', () {
      final portableMain = readRepoFile(
        'windows/portable_stub/portable_main.cpp',
      );
      expect(portableMain, contains('HardenSelfProcess'));
      expect(portableMain, contains('SetProcessMitigationPolicy'));
      expect(portableMain, contains('s3nomi_portable::kArchiveMagic'));
      expect(portableMain, contains('s3nomi_portable::kMaxArchiveEntries'));
      expect(
        portableMain,
        contains('s3nomi_portable::ValidateArchiveRelativePathUtf8'),
      );
      expect(portableMain, contains('CompareStringOrdinal'));
      expect(portableMain, contains('s3nomi_portable::ConstantTimeEqual32'));
    });

    test('Linux CMake and runner enforce signed-release verification, O_NOFOLLOW fds, and GDK_BACKEND fallback', () {
      final linuxCmake = readRepoFile('linux/CMakeLists.txt');
      final linuxMain = readRepoFile('linux/runner/main.cc');

      expect(linuxCmake, contains(r'$ENV{S3NOMI_OFFICIAL_SIGNED_RELEASE}'));
      expect(linuxCmake, contains('option(S3NOMI_OFFICIAL_SIGNED_RELEASE'));
      expect(linuxMain, contains('s3nomi_verify_detached_lib_fd'));
      expect(linuxMain, contains('O_NOFOLLOW'));
      expect(linuxMain, contains('VolatileZero'));
      expect(linuxMain, contains('GDK_BACKEND'));
    });
  });

  group('Apple and Android cross-OS sandbox and deep-link contracts', () {
    test('macOS Info.plist registers s3nomi URL scheme and AppDelegate preserves fragments', () {
      final plist = readRepoFile('macos/Runner/Info.plist');
      final appDelegate = readRepoFile('macos/Runner/AppDelegate.swift');

      expect(plist, contains('<key>CFBundleURLSchemes</key>'));
      expect(plist, contains('<string>s3nomi</string>'));
      expect(
        plist,
        contains('<key>NSAllowsArbitraryLoads</key>\n\t\t<false/>'),
      );
      expect(appDelegate, contains(r'$0.scheme?.lowercased() == "s3nomi"'));
      expect(appDelegate, contains('consumeInitialDeepLink'));
    });

    test('macOS MainFlutterWindow acquires security-scoped access before canonical URL resolution', () {
      final windowSwift = readRepoFile('macos/Runner/MainFlutterWindow.swift');
      final fnStart = windowSwift.indexOf(
        'static func withSecurityScopedDirectory',
      );
      expect(fnStart, greaterThanOrEqualTo(0));
      final fnSlice = windowSwift.substring(
        fnStart,
        (fnStart + 420).clamp(0, windowSwift.length),
      );
      final startAccessIdx = fnSlice.indexOf('startAccess(url)');
      final resolveIdx = fnSlice.indexOf('resolveCanonicalURL(url)');
      expect(startAccessIdx, greaterThan(0));
      expect(resolveIdx, greaterThan(startAccessIdx));
      expect(fnSlice, contains('stopAccess(url)'));
      expect(
        windowSwift,
        contains('sharingType = enabled ? .none : .readOnly'),
      );
      expect(windowSwift, contains('isExcludedFromBackup = true'));
    });

    test('iOS Info.plist disables file sharing and registers s3nomi scheme with backup and blur guards', () {
      final plist = readRepoFile('ios/Runner/Info.plist');
      final appDelegate = readRepoFile('ios/Runner/AppDelegate.swift');

      expect(plist, contains('<key>UIFileSharingEnabled</key>\n\t<false/>'));
      expect(
        plist,
        contains('<key>LSSupportsOpeningDocumentsInPlace</key>\n\t<false/>'),
      );
      expect(plist, contains('<key>CFBundleURLSchemes</key>'));
      expect(plist, contains('<string>s3nomi</string>'));
      expect(appDelegate, contains('handleIncomingDeepLink'));
      expect(appDelegate, contains('isExcludedFromBackup = true'));
      expect(appDelegate, contains('UIVisualEffectView(effect: UIBlurEffect'));
      expect(appDelegate, contains('s3nomi_export'));
    });

    test('Android Gradle, CI packaging, and manifest enforce minSdk 24, 3-ABI JNI targets, and s3nomi deep links', () {
      final gradle = readRepoFile('android/app/build.gradle.kts');
      final pluginGradle = readRepoFile('rust_builder/android/build.gradle');
      final manifest = readRepoFile('android/app/src/main/AndroidManifest.xml');
      final ciYml = readRepoFile('.github/workflows/ci.yml');

      expect(gradle, contains('minSdk = maxOf(flutter.minSdkVersion, 24)'));
      expect(pluginGradle, contains('minSdkVersion 24'));
      expect(
        ciYml,
        contains(
          'aarch64-linux-android armv7-linux-androideabi x86_64-linux-android',
        ),
      );
      expect(manifest, contains('android:allowBackup="false"'));
      expect(manifest, contains('android:fullBackupContent="false"'));
      expect(manifest, contains('android.intent.action.VIEW'));
      expect(manifest, contains('android.intent.category.BROWSABLE'));
      expect(manifest, contains('<data android:scheme="s3nomi"/>'));
    });
  });
}
