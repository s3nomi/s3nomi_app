import 'dart:async';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:isolate';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:s3nomi_app/src/rust/frb_generated.dart';
import 'package:s3nomi_app/src/utils/debug_rust_lib_override.dart';

Future<String>? _isolateDylibPathFuture;
int _tmpFileSeq = 0;

String _nativeDylibFileName() {
  if (Platform.isWindows) {
    return 'rust_lib_s3nomi_app.dll';
  }
  if (Platform.isMacOS) {
    return 'librust_lib_s3nomi_app.dylib';
  }
  return 'librust_lib_s3nomi_app.so';
}

bool _isTruthyEnv(String? raw) {
  if (raw == null) return false;
  final norm = raw.trim().toLowerCase();
  return norm == '1' || norm == 'true' || norm == 'yes';
}

/// Resolves Cargo's effective target directory when invoking `cargo` with
/// `workingDirectory: '$repoRoot/rust'`, honoring `CARGO_TARGET_DIR`.
String _resolveCargoBuildTargetDir(String repoRoot) {
  final rawEnv = Platform.environment['CARGO_TARGET_DIR']?.trim();
  if (rawEnv != null && rawEnv.isNotEmpty) {
    final envDir = Directory(rawEnv);
    if (envDir.isAbsolute) {
      return envDir.path;
    }
    return Directory('$repoRoot/rust/$rawEnv').absolute.path;
  }
  return Directory('$repoRoot/rust/target').absolute.path;
}

/// Returns candidate Cargo target directories to probe for prebuilt libraries
/// when `S3NOMI_SKIP_CARGO_BUILD=1` is set (covering relative `CARGO_TARGET_DIR`
/// resolved against either repo root or `$repoRoot/rust`).
List<String> _candidatePrebuiltTargetDirs(String repoRoot) {
  final rawEnv = Platform.environment['CARGO_TARGET_DIR']?.trim();
  if (rawEnv != null && rawEnv.isNotEmpty) {
    final envDir = Directory(rawEnv);
    if (envDir.isAbsolute) {
      return <String>[envDir.path];
    }
    final fromRepoRoot = Directory('$repoRoot/$rawEnv').absolute.path;
    final fromRustDir = Directory('$repoRoot/rust/$rawEnv').absolute.path;
    return fromRepoRoot == fromRustDir
        ? <String>[fromRepoRoot]
        : <String>[fromRepoRoot, fromRustDir];
  }
  return <String>[Directory('$repoRoot/rust/target').absolute.path];
}

// =============================================================================
// Per-Open-File-Description Cross-Isolate & Cross-Process Lock
//
// POSIX `RandomAccessFile.lock` uses `fcntl(F_SETLK)`, which is keyed by
// `(inode, PID)` — so two Dart isolates inside the same `flutter_tester` PID
// do NOT block each other under `F_SETLK` and closing one fd drops the entire
// PID's lock. On Linux/macOS we instead acquire BSD `flock(2)` (`LOCK_EX | LOCK_NB`)
// on a fresh `fopen(..., "a+b")` stream (with `FD_CLOEXEC`), which is kernel-keyed
// per open file description (`struct file`) and therefore serializes BOTH
// multiple Dart isolates inside one PID AND multiple OS processes.
// On Windows, `RandomAccessFile.lock` (`LockFileEx`) is already per-HANDLE.
// =============================================================================

typedef _FopenNative = ffi.Pointer<ffi.Void> Function(
  ffi.Pointer<ffi.Uint8>,
  ffi.Pointer<ffi.Uint8>,
);
typedef _FilenoNative = ffi.Int32 Function(ffi.Pointer<ffi.Void>);
typedef _FlockNative = ffi.Int32 Function(ffi.Int32, ffi.Int32);
typedef _FcntlSetFdNative = ffi.Int32 Function(
  ffi.Int32,
  ffi.Int32,
  ffi.VarArgs<(ffi.Int32,)>,
);
typedef _FcloseNative = ffi.Int32 Function(ffi.Pointer<ffi.Void>);
typedef _MallocNative = ffi.Pointer<ffi.Uint8> Function(ffi.IntPtr);
typedef _FreeNative = ffi.Void Function(ffi.Pointer<ffi.Uint8>);

class _PosixFlockBindings {
  static _PosixFlockBindings? _cached;
  static _PosixFlockBindings get instance =>
      _cached ??= _PosixFlockBindings._();

  late final ffi.Pointer<ffi.Void> Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Pointer<ffi.Uint8>,
  )
  fopen;
  late final int Function(ffi.Pointer<ffi.Void>) fileno;
  late final int Function(int, int) flock;
  late final int Function(int, int, int) fcntlSetFd;
  late final int Function(ffi.Pointer<ffi.Void>) fclose;
  late final ffi.Pointer<ffi.Uint8> Function(int) malloc;
  late final void Function(ffi.Pointer<ffi.Uint8>) free;

  _PosixFlockBindings._() {
    final lib = ffi.DynamicLibrary.process();
    fopen = lib
        .lookupFunction<
          _FopenNative,
          ffi.Pointer<ffi.Void> Function(
            ffi.Pointer<ffi.Uint8>,
            ffi.Pointer<ffi.Uint8>,
          )
        >('fopen');
    fileno = lib
        .lookupFunction<_FilenoNative, int Function(ffi.Pointer<ffi.Void>)>(
          'fileno',
        );
    flock = lib.lookupFunction<_FlockNative, int Function(int, int)>('flock');
    fcntlSetFd = lib
        .lookupFunction<_FcntlSetFdNative, int Function(int, int, int)>(
          'fcntl',
        );
    fclose = lib
        .lookupFunction<_FcloseNative, int Function(ffi.Pointer<ffi.Void>)>(
          'fclose',
        );
    malloc = lib
        .lookupFunction<_MallocNative, ffi.Pointer<ffi.Uint8> Function(int)>(
          'malloc',
        );
    free = lib
        .lookupFunction<_FreeNative, void Function(ffi.Pointer<ffi.Uint8>)>(
          'free',
        );
  }

  ffi.Pointer<ffi.Uint8> allocCString(String s) {
    final bytes = utf8.encode(s);
    final ptr = malloc(bytes.length + 1);
    if (ptr == ffi.nullptr) {
      throw StateError('malloc failed allocating lock path C-string');
    }
    final buf = ptr.asTypedList(bytes.length + 1);
    buf.setRange(0, bytes.length, bytes);
    buf[bytes.length] = 0;
    return ptr;
  }
}

const int _kFlockEx = 2; // LOCK_EX (Linux & Darwin)
const int _kFlockNb = 4; // LOCK_NB (Linux & Darwin)
const int _kFlockUn = 8; // LOCK_UN (Linux & Darwin)
const int _kFSetFd = 2; // F_SETFD (Linux & Darwin)
const int _kFdCloexec = 1; // FD_CLOEXEC (Linux & Darwin)

Future<T> _withExclusiveFileLock<T>(
  File lockFile,
  Future<T> Function() action,
) async {
  lockFile.parent.createSync(recursive: true);

  if (Platform.isLinux || Platform.isMacOS) {
    final posix = _PosixFlockBindings.instance;
    final pathPtr = posix.allocCString(lockFile.path);
    final modePtr = posix.allocCString('a+b');
    ffi.Pointer<ffi.Void> stream = ffi.nullptr;
    try {
      stream = posix.fopen(pathPtr, modePtr);
    } finally {
      posix.free(pathPtr);
      posix.free(modePtr);
    }
    if (stream == ffi.nullptr) {
      throw FileSystemException('fopen failed on lock file', lockFile.path);
    }
    final fd = posix.fileno(stream);
    if (fd < 0) {
      posix.fclose(stream);
      throw FileSystemException('fileno failed on lock stream', lockFile.path);
    }
    // Prevent spawned `cargo` / `rustc` subprocesses from inheriting the lock fd
    // (`ffi.VarArgs` ensures proper stack-passed variadic ABI on `arm64` macOS).
    if (posix.fcntlSetFd(fd, _kFSetFd, _kFdCloexec) == -1) {
      posix.fclose(stream);
      throw FileSystemException(
        'fcntl(F_SETFD, FD_CLOEXEC) failed on lock stream',
        lockFile.path,
      );
    }

    var locked = false;
    try {
      while (true) {
        if (posix.flock(fd, _kFlockEx | _kFlockNb) == 0) {
          locked = true;
          break;
        }
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      return await action();
    } finally {
      if (locked) {
        posix.flock(fd, _kFlockUn);
      }
      posix.fclose(stream);
    }
  }

  // Windows: `RandomAccessFile.lock` (`LockFileEx`) is already per-HANDLE (not per-PID).
  final raf = await lockFile.open(mode: FileMode.append);
  try {
    while (true) {
      try {
        await raf.lock(FileLock.exclusive);
        break;
      } on FileSystemException {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
    }
    try {
      return await action();
    } finally {
      try {
        await raf.unlock();
      } catch (_) {}
    }
  } finally {
    try {
      await raf.close();
    } catch (_) {}
  }
}

/// Computes a monotonic, NTP-immune token identifying the parent CLI `flutter test`
/// orchestrator across all worker waves (`Wave 1..N`) on Linux (`/proc/<ppid>/stat`
/// monotonic boot-ticks `starttime`), returning `null` when running under `--machine`
/// persistent IDE daemons or on platforms without `/proc` so source edits are never missed.
String? _currentBatchTestInvocationToken() {
  if (!Platform.isLinux) return null;
  try {
    // Parse `/proc/self/stat`: `<pid> (<comm>) <state> <ppid> ...`
    final selfStat = File('/proc/self/stat').readAsStringSync();
    final selfCloseParen = selfStat.lastIndexOf(')');
    if (selfCloseParen <= 0 || selfCloseParen + 2 >= selfStat.length) {
      return null;
    }
    final selfFields = selfStat
        .substring(selfCloseParen + 2)
        .trim()
        .split(RegExp(r'\s+'));
    if (selfFields.length < 2) return null;
    final ppid = int.tryParse(selfFields[1]);
    if (ppid == null || ppid <= 1) return null;

    // Do not coalesce across persistent `--machine` daemon invocations where edits
    // can occur while the parent `flutter_tools` daemon remains alive.
    final parentCmdBytes = File('/proc/$ppid/cmdline').readAsBytesSync();
    final parentCmd = utf8.decode(parentCmdBytes, allowMalformed: true);
    if (parentCmd.contains('--machine')) {
      return null;
    }

    final parentStat = File('/proc/$ppid/stat').readAsStringSync();
    final parentCloseParen = parentStat.lastIndexOf(')');
    if (parentCloseParen <= 0 || parentCloseParen + 2 >= parentStat.length) {
      return null;
    }
    final parentFields = parentStat
        .substring(parentCloseParen + 2)
        .trim()
        .split(RegExp(r'\s+'));
    // Field 22 of `/proc/<pid>/stat` (index 19 after `<state>`) is monotonic boot clock ticks.
    if (parentFields.length <= 19) return null;
    final startTicks = parentFields[19];
    final s3nomiDirTag = Platform.environment['S3NOMI_DIR']?.trim() ?? '';
    final seedTag = Platform.environment['S3NOMI_BUILD_SEED']?.trim() ?? '';
    return 'linux_ppid:$ppid:$startTicks:$s3nomiDirTag:$seedTag';
  } catch (_) {
    return null;
  }
}

({String invocationToken, String dylibPath})? _readBuildStamp(File stampFile) {
  if (!stampFile.existsSync()) return null;
  try {
    final lines = stampFile.readAsLinesSync();
    String? token;
    String? dylibPath;
    for (final line in lines) {
      if (line.startsWith('invocation_token=')) {
        token = line.substring('invocation_token='.length).trim();
      } else if (line.startsWith('dylib_path=')) {
        dylibPath = line.substring('dylib_path='.length).trim();
      }
    }
    if (token != null &&
        token.isNotEmpty &&
        dylibPath != null &&
        dylibPath.isNotEmpty &&
        File(dylibPath).existsSync()) {
      return (invocationToken: token, dylibPath: dylibPath);
    }
  } catch (_) {}
  return null;
}

void _writeBuildStamp({
  required File stampFile,
  required String invocationToken,
  required String dylibPath,
}) {
  _tmpFileSeq++;
  final uniqueSuffix = '$pid.${Isolate.current.hashCode}.$_tmpFileSeq';
  final tmpStamp = File('${stampFile.path}.$uniqueSuffix.tmp');
  tmpStamp.writeAsStringSync(
    'invocation_token=$invocationToken\ndylib_path=$dylibPath\n',
    flush: true,
  );
  tmpStamp.renameSync(stampFile.path);
}

String _resolvePrebuiltDylibPath(String repoRoot) {
  final explicitPath = Platform.environment['S3NOMI_TEST_FFI_LIB_PATH']?.trim();
  if (explicitPath != null && explicitPath.isNotEmpty) {
    final f = File(explicitPath);
    if (!f.existsSync()) {
      throw StateError(
        'S3NOMI_TEST_FFI_LIB_PATH points to missing library: $explicitPath',
      );
    }
    return f.absolute.path;
  }

  final libName = _nativeDylibFileName();
  final candidates = <File>[];
  final probedPaths = <String>[];
  for (final targetDirPath in _candidatePrebuiltTargetDirs(repoRoot)) {
    for (final profile in const <String>['dev-ffi', 'release']) {
      final f = File('$targetDirPath/$profile/$libName');
      probedPaths.add(f.path);
      if (f.existsSync()) {
        candidates.add(f);
      }
    }
  }

  if (candidates.isNotEmpty) {
    File newest = candidates.first;
    DateTime newestMtime = newest.lastModifiedSync();
    for (final c in candidates.skip(1)) {
      final mtime = c.lastModifiedSync();
      if (mtime.isAfter(newestMtime)) {
        newest = c;
        newestMtime = mtime;
      }
    }
    return newest.absolute.path;
  }

  throw StateError(
    'S3NOMI_SKIP_CARGO_BUILD=1 was set, but no prebuilt FFI library was found at: '
    '${probedPaths.join(', ')}.',
  );
}

/// Ensures the fast `[profile.dev-ffi]` native library (`lto = false`) is up to date
/// using a per-open-file-description OS file lock (`$targetDir/.flutter_test_build.lock`)
/// so parallel `flutter test` workers never stampede Cargo or pay the fat-LTO release cost.
Future<String> ensureTestNativeLibraryBuilt() {
  return _isolateDylibPathFuture ??= _ensureNativeLibraryUnderLock();
}

Future<String> _ensureNativeLibraryUnderLock() async {
  final repoRoot = Directory.current.absolute.path;
  if (_isTruthyEnv(Platform.environment['S3NOMI_SKIP_CARGO_BUILD'])) {
    return _resolvePrebuiltDylibPath(repoRoot);
  }

  final targetDirPath = _resolveCargoBuildTargetDir(repoRoot);
  final lockFile = File('$targetDirPath/.flutter_test_build.lock');
  final stampFile = File('$targetDirPath/.flutter_test_build.stamp');

  return _withExclusiveFileLock(lockFile, () async {
    final invocationToken = _currentBatchTestInvocationToken();
    if (invocationToken != null) {
      final existingStamp = _readBuildStamp(stampFile);
      if (existingStamp != null &&
          existingStamp.invocationToken == invocationToken) {
        return existingStamp.dylibPath;
      }
    }

    final result = await Process.run('cargo', [
      'build',
      '--profile',
      'dev-ffi',
      '--lib',
      '--target-dir',
      targetDirPath,
    ], workingDirectory: '$repoRoot/rust');
    if (result.exitCode != 0) {
      throw StateError(
        'cargo build --profile dev-ffi --lib failed (exit ${result.exitCode}):\n'
        '${result.stdout}\n${result.stderr}',
      );
    }

    final libName = _nativeDylibFileName();
    final builtLib = File('$targetDirPath/dev-ffi/$libName');
    if (!builtLib.existsSync()) {
      throw StateError(
        'Expected dev-ffi FFI library was not produced at ${builtLib.path}.',
      );
    }

    final resolvedPath = builtLib.absolute.path;
    if (invocationToken != null) {
      _writeBuildStamp(
        stampFile: stampFile,
        invocationToken: invocationToken,
        dylibPath: resolvedPath,
      );
    }
    return resolvedPath;
  });
}

/// Initializes `RustLib` for Dart unit and widget tests against `rust/target/dev-ffi/`
/// (or a prebuilt library when `S3NOMI_SKIP_CARGO_BUILD=1`), recording the resolved
/// path in `debugActiveExternalLibraryPath` so spawned child worker isolates open
/// the exact same library image.
Future<void> initTestRustLib() async {
  final dylibPath = await ensureTestNativeLibraryBuilt();
  setDebugActiveExternalLibraryPath(dylibPath);
  if (!RustLib.instance.initialized) {
    await RustLib.init(externalLibrary: ExternalLibrary.open(dylibPath));
  }
}

/// Serializes the few bridge tests that intentionally mutate process-global
/// `setPlatformDownloadsDirOverride` across both isolates sharing a single PID
/// and separate OS processes.
Future<T> withGlobalDownloadsOverrideLock<T>(Future<T> Function() action) {
  final lockFile = File(
    '${Directory.systemTemp.path}/s3nomi_flutter_test_dl_override.lock',
  );
  return _withExclusiveFileLock(lockFile, action);
}
