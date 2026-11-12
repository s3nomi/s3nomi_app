import 'dart:typed_data';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import 'platform_io_web.dart';

DirectoryScanResult scanDirectoryWorker(DirectoryScanArgs args) {
  final rootFolderKey = '${args.currentPrefix}${args.baseDirName}/';
  final cleanDir = args.dirPath.endsWith('/') && args.dirPath.length > 1
      ? args.dirPath.substring(0, args.dirPath.length - 1)
      : args.dirPath;
  final dirPrefix = '$cleanDir/';

  final filePaths = <String>[];
  final fileKeys = <String>[];
  final discoveredFolders = <String>{rootFolderKey};
  final folderCountMap = <String, int>{rootFolderKey: 0};

  for (final d in webVirtualDirectories) {
    if (d.startsWith(dirPrefix)) {
      final rel = d.substring(dirPrefix.length);
      if (rel.isNotEmpty) {
        final folderKey = '$rootFolderKey$rel/';
        discoveredFolders.add(folderKey);
        folderCountMap.putIfAbsent(folderKey, () => 0);
      }
    }
  }

  final sortedPaths = webVirtualFiles.keys
      .where((p) => p.startsWith(dirPrefix))
      .toList()
    ..sort();
  for (final p in sortedPaths) {
    final rel = p.substring(dirPrefix.length);
    if (rel.isEmpty) continue;
    final fileKey = '$rootFolderKey$rel';
    filePaths.add(p);
    fileKeys.add(fileKey);

    int slashIdx = fileKey.indexOf('/');
    while (slashIdx != -1) {
      final prefix = fileKey.substring(0, slashIdx + 1);
      discoveredFolders.add(prefix);
      folderCountMap[prefix] = (folderCountMap[prefix] ?? 0) + 1;
      slashIdx = fileKey.indexOf('/', slashIdx + 1);
    }
  }

  return DirectoryScanResult(
    filePaths: filePaths,
    fileKeys: fileKeys,
    discoveredFolders: discoveredFolders.toList()..sort(),
    folderCountMap: folderCountMap,
  );
}

void directoryUploadWorkerEntryPoint(DirectoryUploadWorkerArgs args) {}

Future<bool> runDirectoryUploadIsolatePool({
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
}) async =>
    false;
