import 'dart:async';
import 'package:flutter/foundation.dart';
import '../rust/api/client.dart';
import '../utils/debug_rust_lib_override.dart';

/// Returns `true` when two S3 folder prefixes are identical or have an
/// ancestor/descendant relationship (e.g. `'project/'` and `'project/sub/'`),
/// while returning `false` for sibling prefixes that merely share a text
/// prefix (e.g. `'project/'` and `'project_v2/'`).
bool doTransferPrefixesOverlap(String prefixA, String prefixB) {
  String normalizePrefix(String p) {
    var clean = p;
    while (clean.startsWith('/')) {
      clean = clean.substring(1);
    }
    if (clean.isEmpty) return '';
    if (!clean.endsWith('/')) {
      clean = '$clean/';
    }
    return clean;
  }

  final cleanA = normalizePrefix(prefixA);
  final cleanB = normalizePrefix(prefixB);
  if (cleanA.isEmpty || cleanB.isEmpty) return false;
  return cleanA.startsWith(cleanB) || cleanB.startsWith(cleanA);
}

/// Returns `true` when an S3 object key or folder marker falls inside
/// [folderPrefix] (e.g. `'docs/sub/a.txt'` inside `'docs/'`).
bool doesKeyFallUnderPrefix(String key, String folderPrefix) {
  var cleanKey = key;
  while (cleanKey.startsWith('/')) {
    cleanKey = cleanKey.substring(1);
  }
  var cleanPrefix = folderPrefix;
  while (cleanPrefix.startsWith('/')) {
    cleanPrefix = cleanPrefix.substring(1);
  }
  if (cleanKey.isEmpty || cleanPrefix.isEmpty) return false;
  if (!cleanPrefix.endsWith('/')) {
    cleanPrefix = '$cleanPrefix/';
  }
  return cleanKey == cleanPrefix || cleanKey.startsWith(cleanPrefix);
}

class _WaitQueueEntry {
  final Completer<void> completer;
  final bool Function()? shouldAbort;

  const _WaitQueueEntry(this.completer, this.shouldAbort);
}

/// Process-wide concurrency limiter capping the total number of active folder
/// transfer workers (across concurrent folder uploads and downloads) to
/// [maxGlobalWorkers] (default 4).
class TransferWorkerPoolLimiter {
  static int maxGlobalWorkers = 4;
  static int _activeWorkers = 0;
  static final List<_WaitQueueEntry> _waitQueue = <_WaitQueueEntry>[];

  static int get activeWorkers => _activeWorkers;

  static int get waitingJobsCount => _waitQueue.length;

  /// Acquires between `1` and `requested` worker slots, waiting asynchronously
  /// if all [maxGlobalWorkers] slots are currently in use.
  static Future<int> acquireWorkerSlots(
    int requested, {
    bool Function()? shouldAbort,
  }) async {
    final target = requested.clamp(1, maxGlobalWorkers);
    while (_activeWorkers >= maxGlobalWorkers) {
      if (shouldAbort != null && shouldAbort()) {
        notifyWaiters();
        return 0;
      }
      final completer = Completer<void>();
      _waitQueue.add(_WaitQueueEntry(completer, shouldAbort));
      await completer.future;
    }
    if (shouldAbort != null && shouldAbort()) {
      notifyWaiters();
      return 0;
    }
    final available = (maxGlobalWorkers - _activeWorkers).clamp(1, target);
    _activeWorkers += available;
    if (_activeWorkers < maxGlobalWorkers && _waitQueue.isNotEmpty) {
      notifyWaiters();
    }
    return available;
  }

  static void releaseWorkerSlots([int count = 1]) {
    if (count <= 0) return;
    _activeWorkers = (_activeWorkers - count).clamp(0, maxGlobalWorkers);
    notifyWaiters();
  }

  /// Wakes any queued waiters whose [shouldAbort] predicate is now true, and
  /// wakes the next active waiter in FIFO order when worker slots are free.
  static void notifyWaiters() {
    for (int i = _waitQueue.length - 1; i >= 0; i--) {
      final entry = _waitQueue[i];
      if (entry.shouldAbort != null && entry.shouldAbort!()) {
        _waitQueue.removeAt(i);
        if (!entry.completer.isCompleted) {
          entry.completer.complete();
        }
      }
    }
    while (_activeWorkers < maxGlobalWorkers && _waitQueue.isNotEmpty) {
      final next = _waitQueue.removeAt(0);
      if (!next.completer.isCompleted) {
        next.completer.complete();
        break;
      }
    }
  }

  static void resetForTesting() {
    _activeWorkers = 0;
    while (_waitQueue.isNotEmpty) {
      final next = _waitQueue.removeAt(0);
      if (!next.completer.isCompleted) {
        next.completer.complete();
      }
    }
  }
}

typedef DirectoryUploadPoolRunner = Future<bool> Function({
  required ConnectionConfig config,
  required String bucket,
  required Uint8List? derivedVaultKey,
  required List<String> filePaths,
  required List<String> fileKeys,
  required List<String> emptyFolderKeys,
  required bool isFastMode,
  required int maxUploadWorkers,
  required void Function(void Function() cancel) registerCancel,
  required void Function(void Function() cancel) unregisterCancel,
  required bool Function() shouldAbort,
  required void Function(
    Map<dynamic, dynamic> msg,
    void Function() shutdownAll,
    bool Function() decrementAndCheckDone,
  ) onMessage,
});

class DirectoryScanArgs {
  final String dirPath;
  final String baseDirName;
  final String currentPrefix;

  const DirectoryScanArgs({
    required this.dirPath,
    required this.baseDirName,
    required this.currentPrefix,
  });
}

class DirectoryScanResult {
  final List<String> filePaths;
  final List<String> fileKeys;
  final List<String> discoveredFolders;
  final Map<String, int> folderCountMap;

  const DirectoryScanResult({
    required this.filePaths,
    required this.fileKeys,
    required this.discoveredFolders,
    required this.folderCountMap,
  });
}

class DirectoryUploadWorkerArgs {
  final dynamic sendPort;
  final String endpoint;
  final String tenant;
  final String bucket;
  final String accessKey;
  final String secretKey;
  final Uint8List? derivedKey;
  final List<String> filePaths;
  final List<String> fileKeys;
  final List<String> emptyFolderKeys;
  final bool isFastMode;
  final int workerId;
  final bool Function()? shouldStop;
  final String? debugNativeLibPath;

  DirectoryUploadWorkerArgs({
    required this.sendPort,
    required this.endpoint,
    required this.tenant,
    required this.bucket,
    required this.accessKey,
    required this.secretKey,
    required Uint8List? derivedKey,
    required this.filePaths,
    required this.fileKeys,
    this.emptyFolderKeys = const [],
    required this.isFastMode,
    this.workerId = 0,
    this.shouldStop,
    String? debugNativeLibPath,
  }) : derivedKey = derivedKey != null ? Uint8List.fromList(derivedKey) : null,
       debugNativeLibPath = !kReleaseMode
           ? (debugNativeLibPath ?? debugActiveExternalLibraryPath)
           : null;
}

class UploadingFolderItem {
  final String key;
  int totalFiles;
  int completedFiles;
  int failedFiles;
  double progress;
  Timer? timer;
  String status;
  bool isErrorStatus;
  bool hasCustomStatus;
  String? currentFileName;
  String? latestDatamap;
  ObjectMetadata? resultMeta;

  UploadingFolderItem({
    required this.key,
    this.totalFiles = 0,
    this.completedFiles = 0,
    this.failedFiles = 0,
    this.progress = 0.08,
    this.status = 'Synchronizing with Autonomi...',
    this.isErrorStatus = false,
    this.hasCustomStatus = false,
    this.timer,
    this.currentFileName,
    this.latestDatamap,
    this.resultMeta,
  });
}

class DownloadingFolderItem {
  final String key;
  int totalFiles;
  int completedFiles;
  double progress;
  String status;
  String? currentFileName;
  String? destinationPath;
  Timer? timer;

  DownloadingFolderItem({
    required this.key,
    this.totalFiles = 0,
    this.completedFiles = 0,
    this.progress = 0.0,
    this.status = 'Preparing download...',
    this.currentFileName,
    this.destinationPath,
    this.timer,
  });
}

class DeletingFolderItem {
  final String key;
  int totalFiles;
  int deletedFiles;
  double progress;
  String status;
  String? currentFileName;

  DeletingFolderItem({
    required this.key,
    this.totalFiles = 0,
    this.deletedFiles = 0,
    this.progress = 0.0,
    this.status = 'Preparing deletion...',
    this.currentFileName,
  });
}
