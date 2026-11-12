import 'dart:async';
import 'dart:typed_data';
import '../rust/api/client.dart';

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
  }) : derivedKey = derivedKey != null ? Uint8List.fromList(derivedKey) : null;
}

class UploadingFolderItem {
  final String key;
  int totalFiles;
  int completedFiles;
  double progress;
  Timer? timer;
  String status;
  String? currentFileName;
  String? latestDatamap;
  ObjectMetadata? resultMeta;

  UploadingFolderItem({
    required this.key,
    this.totalFiles = 0,
    this.completedFiles = 0,
    this.progress = 0.08,
    this.status = 'Synchronizing with Autonomi...',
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
