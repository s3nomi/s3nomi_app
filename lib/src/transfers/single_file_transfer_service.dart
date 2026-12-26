import 'dart:async';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../models/folder_transfer_models.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';
import '../rust/frb_generated.dart';
import '../utils/accessibility.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/app_persistence.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/s3nomi_ffi_validators.dart';
import '../views/explorer/explorer_dialogs.dart'
    show showAskUploadShareableDialog;
import 'explorer_transfer_controller.dart';
import 'worker_batch_runner.dart';

typedef PickedLocalFileEntry = ({
  String name,
  String? path,
  Future<Uint8List> Function() readBytes,
});

typedef SingleObjectDownloadSaver = Future<String?> Function({
  required S3NomiSession session,
  required String key,
  required String leafName,
  required String bucket,
});

/// Streams Web file slices through Rust's chunked `beginStreamingUploadWithOptions`
/// API so share-enabled uploads can force `isSync: true` and `standalone: true` (`35.3`).
Future<ObjectMetadata> streamUploadSlicesWithOptions({
  required S3NomiSession session,
  required Future<int> Function() getLength,
  required Stream<List<int>> Function([int? start, int? end]) openRead,
  required String key,
  required bool isSync,
  required bool standalone,
  String? bucket,
  bool Function()? shouldAbort,
}) async {
  final totalLen = await getLength();
  final upload = await session.beginStreamingUploadWithOptions(
    key: key,
    totalPlaintextBytes: BigInt.from(totalLen),
    isSync: isSync,
    standalone: standalone,
    bucket: bucket,
  );
  bool finalized = false;
  try {
    try {
      if (totalLen == 0) {
        if (shouldAbort != null && shouldAbort()) {
          await session.abortStreamingUpload(upload: upload);
          finalized = true;
          throw const TransferCancelledException();
        }
        final meta = await session.uploadStreamingChunk(
          upload: upload,
          plaintextChunk: Uint8List(0),
          isFinal: true,
        );
        finalized = true;
        if (shouldAbort != null && shouldAbort()) {
          throw const TransferCancelledException();
        }
        if (meta == null) {
          throw StateError('Empty streaming upload did not return metadata');
        }
        if (kIsWeb && s3IsCommittedDatamap(meta.dataMap)) {
          await verifyCommittedDatamapSpotCheckOnWeb(
            session: session,
            datamapJson: meta.dataMap,
            batchOffset: meta.batchOffset.toInt(),
            fileLength: meta.fileLength.toInt(),
          );
        }
        return meta;
      }

      int offset = 0;
      while (offset < totalLen) {
        if (shouldAbort != null && shouldAbort()) {
          await session.abortStreamingUpload(upload: upload);
          finalized = true;
          throw const TransferCancelledException();
        }
        final end = (offset + kWebStreamChunkBytes) < totalLen
            ? (offset + kWebStreamChunkBytes)
            : totalLen;
        final isFinal = end >= totalLen;

        final builder = BytesBuilder(copy: false);
        await for (final sub in openRead(offset, end)) {
          builder.add(sub);
        }
        final chunkBytes = builder.takeBytes();
        try {
          final meta = await session.uploadStreamingChunk(
            upload: upload,
            plaintextChunk: chunkBytes,
            isFinal: isFinal,
          );
          if (isFinal) {
            finalized = true;
            if (shouldAbort != null && shouldAbort()) {
              throw const TransferCancelledException();
            }
            if (meta == null) {
              throw StateError(
                'Final streaming upload chunk returned null metadata',
              );
            }
            if (kIsWeb && s3IsCommittedDatamap(meta.dataMap)) {
              await verifyCommittedDatamapSpotCheckOnWeb(
                session: session,
                datamapJson: meta.dataMap,
                batchOffset: meta.batchOffset.toInt(),
                fileLength: meta.fileLength.toInt(),
              );
            }
            return meta;
          }
        } finally {
          chunkBytes.fillRange(0, chunkBytes.length, 0);
        }
        offset = end;
      }
      throw StateError(
        'Streaming upload exited unexpectedly before final chunk',
      );
    } catch (_) {
      if (!finalized) {
        try {
          await session.abortStreamingUpload(upload: upload);
        } catch (_) {}
      }
      rethrow;
    }
  } finally {
    if (!upload.isDisposed) {
      upload.dispose();
    }
  }
}

typedef ModeSingleObjectDownloadSaver = Future<String?> Function({
  required S3NomiSession session,
  required String key,
  required String leafName,
  required String bucket,
  required bool rawCiphertext,
});

typedef ConfirmForceRawCiphertextCallback = Future<bool> Function(
  BuildContext context,
  String targetName,
);

Future<String?> defaultPlatformModeSingleObjectDownloadSaver({
  required S3NomiSession session,
  required String key,
  required String leafName,
  required String bucket,
  required bool rawCiphertext,
}) {
  if (kIsWeb) {
    return streamDownloadObjectOnWeb(
      session: session,
      key: key,
      targetPathOrName: leafName,
      bucket: bucket,
      allowFilePicker: true,
      rawCiphertext: rawCiphertext,
    );
  }
  if (AndroidSafBridge.isAndroidPlatform) {
    return AndroidSafBridge.streamDownloadObjectOnAndroid(
      session: session,
      key: key,
      suggestedFileName: leafName,
      bucket: bucket,
      rawCiphertext: rawCiphertext,
    );
  }
  if (AppleStorageBridge.isIOSPlatform) {
    return AppleStorageBridge.streamDownloadObjectOnIOS(
      session: session,
      key: key,
      suggestedFileName: leafName,
      bucket: bucket,
      rawCiphertext: rawCiphertext,
    );
  }
  if (rawCiphertext) {
    return session.downloadObjectToDownloadsFolderMode(
      key: key,
      bucket: bucket,
      rawCiphertext: true,
    );
  }
  return session.downloadObjectToDownloadsFolder(key: key, bucket: bucket);
}

Future<String?> defaultPlatformSingleObjectDownloadSaver({
  required S3NomiSession session,
  required String key,
  required String leafName,
  required String bucket,
}) => defaultPlatformModeSingleObjectDownloadSaver(
  session: session,
  key: key,
  leafName: leafName,
  bucket: bucket,
  rawCiphertext: false,
);

/// Unifies single-file upload/picker flows, 4-way platform single-object
/// downloads, single-object deletion, and batched folder deletion.
class SingleFileTransferService {
  final ExplorerTransferHost host;
  final ExplorerTransferController controller;
  final SingleObjectDownloadSaver downloadSaver;
  final ModeSingleObjectDownloadSaver? modeDownloadSaver;
  final ConfirmForceRawCiphertextCallback? confirmForceRawCiphertext;

  const SingleFileTransferService({
    required this.host,
    required this.controller,
    this.downloadSaver = defaultPlatformSingleObjectDownloadSaver,
    this.modeDownloadSaver,
    this.confirmForceRawCiphertext,
  });

  static bool isDirectChildKey(String fileKey, String prefix) {
    final cleanPrefix = prefix.isEmpty ? '' : s3NormalizeFolderPrefix(prefix);
    if (!fileKey.startsWith(cleanPrefix)) return false;
    final rel = fileKey.substring(cleanPrefix.length);
    return rel.isNotEmpty && !rel.contains('/');
  }

  static String extractLeafFileName(String cleanKey) =>
      s3SanitizeDownloadFilename(cleanKey);

  static void scrubPickedMobileTempFileIfApplicable(String filePath) {
    final norm = filePath.replaceAll('\\', '/');
    if ((AndroidSafBridge.isAndroidPlatform &&
            norm.contains('/file_picker/')) ||
        (AppleStorageBridge.isIOSPlatform &&
            norm.contains('/flutter_file_picker/'))) {
      scrubAndDeleteLocalTempFileSync(filePath);
    }
  }

  Future<void> _advanceAndPersistVaultEpoch(
    S3NomiSession session,
    String bucket,
    int initialBucketGen,
  ) async {
    if (!host.isSameBucketSession(bucket, initialBucketGen) ||
        session.isDisposed ||
        !session.isGatewaySessionActive() ||
        session.isOobRecoveryOnly() ||
        bucket.trim().isEmpty) {
      return;
    }
    await session.advanceActiveBucketVaultEpoch(bucket: bucket);
    unawaited(AppPersistenceService.instance.persistVaultEpochState());
  }

  void _syncWorkerUploadToParentSession({
    required S3NomiSession parentSession,
    required S3NomiSession workerSession,
    required ObjectMetadata item,
    required String? bucket,
  }) {
    if (identical(parentSession, workerSession) || parentSession.isDisposed) {
      return;
    }
    final resolvedBucket = bucket ?? parentSession.currentBucket();
    parentSession.addObject(item: item, bucket: resolvedBucket);
    if (!workerSession.isDisposed) {
      final disp = workerSession.latestCommitVerificationDisposition();
      if (disp != null) {
        parentSession.recordWebCommitVerificationDisposition(disposition: disp);
      }
    }
  }

  void _releaseScopedUploadSession(
    ({S3NomiSession session, bool ownsSession})? scoped,
    String? groupId,
  ) {
    if (scoped == null || !scoped.ownsSession) return;
    if (!scoped.session.isDisposed) {
      scoped.session.dispose();
    }
    if (groupId != null && RustLib.instance.initialized) {
      try {
        S3NomiSession.releaseTransferGroup(transferGroupId: groupId);
      } catch (_) {}
    }
  }

  Future<ObjectMetadata> uploadBytes(
    String targetKey,
    Uint8List rawBytes, {
    bool? isSync,
    bool allowLinkSharing = false,
    String? bucket,
    bool advanceVaultEpoch = true,
    S3NomiSession? sessionOverride,
  }) async {
    validateObjectKey(key: targetKey);
    final parentSession = host.session;
    final resolvedBucket = bucket ?? parentSession.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    String? localGroupId;
    ({S3NomiSession session, bool ownsSession})? localScoped;
    final S3NomiSession opSession;
    if (sessionOverride != null) {
      opSession = sessionOverride;
    } else {
      localGroupId = nextTransferGroupId('single_bytes');
      localScoped = deriveScopedSessionOrBorrow(
        parentSession,
        transferGroupId: localGroupId,
        bucket: resolvedBucket,
      );
      opSession = localScoped.session;
    }
    try {
      final meta = await controller.runWithBackgroundKeepalive(() {
        if (allowLinkSharing) {
          return opSession.uploadObjectWithOptions(
            key: targetKey,
            rawBytes: rawBytes,
            isSync: true,
            standalone: true,
            bucket: bucket,
          );
        }
        return isSync != null
            ? opSession.uploadObjectMode(
                key: targetKey,
                rawBytes: rawBytes,
                isSync: isSync,
                bucket: bucket,
              )
            : opSession.uploadObject(
                key: targetKey,
                rawBytes: rawBytes,
                bucket: bucket,
              );
      }, reason: 'upload_bytes');
      if (host.isSameBucketSession(resolvedBucket, initialBucketGen)) {
        _syncWorkerUploadToParentSession(
          parentSession: parentSession,
          workerSession: opSession,
          item: meta,
          bucket: resolvedBucket,
        );
        if (kIsWeb && s3IsCommittedDatamap(meta.dataMap)) {
          await verifyCommittedDatamapSpotCheckOnWeb(
            session: parentSession,
            datamapJson: meta.dataMap,
            batchOffset: meta.batchOffset.toInt(),
            fileLength: meta.fileLength.toInt(),
          );
        }
      }
      if (advanceVaultEpoch) {
        if (!identical(parentSession, opSession)) {
          await _advanceAndPersistVaultEpoch(
            parentSession,
            resolvedBucket,
            initialBucketGen,
          );
        } else if (host.isSameBucketSession(resolvedBucket, initialBucketGen)) {
          unawaited(AppPersistenceService.instance.persistVaultEpochState());
        }
      }
      return meta;
    } finally {
      _releaseScopedUploadSession(localScoped, localGroupId);
    }
  }

  Future<ObjectMetadata> uploadFile(
    String targetKey,
    String filePath, {
    bool? isSync,
    bool allowLinkSharing = false,
    String? bucket,
    bool advanceVaultEpoch = true,
    S3NomiSession? sessionOverride,
  }) async {
    validateObjectKey(key: targetKey);
    if (kIsWeb) {
      final rawBytes = readLocalFileBytesSync(filePath);
      try {
        return await uploadBytes(
          targetKey,
          rawBytes,
          isSync: isSync,
          allowLinkSharing: allowLinkSharing,
          bucket: bucket,
          advanceVaultEpoch: advanceVaultEpoch,
          sessionOverride: sessionOverride,
        );
      } finally {
        rawBytes.fillRange(0, rawBytes.length, 0);
      }
    }
    final parentSession = host.session;
    final resolvedBucket = bucket ?? parentSession.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    String? localGroupId;
    ({S3NomiSession session, bool ownsSession})? localScoped;
    final S3NomiSession opSession;
    if (sessionOverride != null) {
      opSession = sessionOverride;
    } else {
      localGroupId = nextTransferGroupId('single_file');
      localScoped = deriveScopedSessionOrBorrow(
        parentSession,
        transferGroupId: localGroupId,
        bucket: resolvedBucket,
      );
      opSession = localScoped.session;
    }
    try {
      final meta = await controller.runWithBackgroundKeepalive(() {
        if (allowLinkSharing) {
          return opSession.uploadFileFromPathWithOptions(
            key: targetKey,
            filePath: filePath,
            isSync: true,
            standalone: true,
            bucket: bucket,
          );
        }
        return isSync != null
            ? opSession.uploadFileFromPathMode(
                key: targetKey,
                filePath: filePath,
                isSync: isSync,
                bucket: bucket,
              )
            : opSession.uploadFileFromPath(
                key: targetKey,
                filePath: filePath,
                bucket: bucket,
              );
      }, reason: 'upload_file');
      if (host.isSameBucketSession(resolvedBucket, initialBucketGen)) {
        _syncWorkerUploadToParentSession(
          parentSession: parentSession,
          workerSession: opSession,
          item: meta,
          bucket: resolvedBucket,
        );
      }
      if (advanceVaultEpoch) {
        if (!identical(parentSession, opSession)) {
          await _advanceAndPersistVaultEpoch(
            parentSession,
            resolvedBucket,
            initialBucketGen,
          );
        } else if (host.isSameBucketSession(resolvedBucket, initialBucketGen)) {
          unawaited(AppPersistenceService.instance.persistVaultEpochState());
        }
      }
      return meta;
    } finally {
      _releaseScopedUploadSession(localScoped, localGroupId);
    }
  }

  void _finishPickedFilesFeedback(
    BuildContext context, {
    required int count,
    required String initialPrefix,
  }) {
    if (!context.mounted) return;
    unawaited(host.loadStateFromRust(syncGateway: true));
    if (count <= 0) return;
    final l10n = context.l10n;
    final label = initialPrefix.isEmpty ? l10n.rootCrumbLabel : initialPrefix;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(l10n.uploadedFilesIntoPrefixSnackbar(count, label)),
          backgroundColor: Colors.green,
        ),
      );
    AppAccessibility.announce(
      context,
      l10n.uploadedFilesIntoCurrentDirAnnouncement(count),
    );
  }

  void _showFilesPickedError(BuildContext context, Object error) {
    if (!context.mounted) return;
    final l10n = context.l10n;
    controller.showDismissibleErrorSnackbar(
      context,
      l10n.filePickerUploadErrorSnackbar(
        S3nomiErrorFormatter.format(error, l10n),
      ),
    );
  }

  Future<void> pickAndUploadFiles(
    BuildContext context, {
    bool? allowLinkSharing,
    Future<List<PickedLocalFileEntry>> Function()? pickNativeFilesOverride,
    Future<void> Function(Iterable<String?> paths) wipeAndroidFiles =
        AndroidSafBridge.wipeAndClearAndroidPickedFiles,
    Future<void> Function(Iterable<String?> paths) wipeIOSFiles =
        AppleStorageBridge.wipeAndClearIOSPickedFiles,
  }) async {
    final session = host.session;
    final initialBucket = session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    final initialPrefix = host.currentPrefix;
    List<String?> pickedPaths = const <String?>[];
    bool hadPickedFiles = false;
    bool cancelled = false;
    String? batchGroupId;
    ({S3NomiSession session, bool ownsSession})? batchScoped;
    void cancelPickUpload() {
      if (cancelled) return;
      cancelled = true;
      final activeGroupId = batchGroupId;
      final activeScoped = batchScoped;
      if (activeScoped != null &&
          activeScoped.ownsSession &&
          activeGroupId != null &&
          RustLib.instance.initialized) {
        try {
          S3NomiSession.cancelTransferGroup(transferGroupId: activeGroupId);
        } catch (_) {}
      }
      if (!session.isDisposed) {
        if (initialBucket.trim().isNotEmpty && RustLib.instance.initialized) {
          session.cancelBucketTransfers(bucket: initialBucket);
        } else {
          session.cancelActiveTransfers();
        }
      }
    }

    try {
      int count = 0;
      if (kIsWeb && pickNativeFilesOverride == null) {
        final webFiles = await pickFilesForUploadOnWeb(allowMultiple: true);
        if (webFiles == null ||
            webFiles.isEmpty ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        final sharesEligible =
            !session.isDisposed &&
            !session.isOobRecoveryOnly() &&
            session.isSharesEligible();
        final webLengths = <int>[
          for (final file in webFiles) await file.getLength(),
        ];
        if (!host.isSameBucketSession(initialBucket, initialBucketGen) ||
            !context.mounted) {
          return;
        }
        final savedPref = sharesEligible
            ? await AppPersistenceService.instance
                  .loadShareableUploadPreference()
            : ShareableUploadPreference.ask;
        final decision = resolveUploadShareableDecision(
          sharesEligible: sharesEligible,
          explicitAllowLinkSharing: allowLinkSharing,
          fastMode: host.fastMode,
          plaintextSizes: webLengths,
          savedPreference: savedPref,
        );
        if (!context.mounted ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        bool selectionAllowShare = decision.defaultAllowLinkSharing;
        if (decision.shouldPrompt) {
          final choice = await showAskUploadShareableDialog(
            context: context,
            session: session,
          );
          if (choice == null ||
              !host.isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
          selectionAllowShare = choice;
        }
        batchGroupId = nextTransferGroupId('pick_web');
        batchScoped = deriveScopedSessionOrBorrow(
          session,
          transferGroupId: batchGroupId,
          bucket: initialBucket,
        );
        final opSession = batchScoped.session;
        controller.registerCancel(cancelPickUpload);
        try {
          await controller.runWithBackgroundKeepalive(() async {
            for (int fi = 0; fi < webFiles.length; fi++) {
              final file = webFiles[fi];
              final fileSize = webLengths[fi];
              if (cancelled ||
                  !host.isMounted() ||
                  !host.isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                sharesEligible: sharesEligible,
                selectionAllowLinkSharing: selectionAllowShare,
                plaintextBytes: fileSize,
                explicitAllowLinkSharing: allowLinkSharing,
              );
              final ObjectMetadata meta;
              if (fileAllowShare) {
                meta = await streamUploadSlicesWithOptions(
                  session: opSession,
                  getLength: () async => fileSize,
                  openRead: file.openRead,
                  key: '$initialPrefix${file.relPath}',
                  isSync: true,
                  standalone: true,
                  bucket: initialBucket,
                  shouldAbort: () =>
                      cancelled ||
                      !host.isMounted() ||
                      !host.isSameBucketSession(
                        initialBucket,
                        initialBucketGen,
                      ),
                );
              } else {
                meta = await streamUploadSlicesOnWeb(
                  session: opSession,
                  getLength: () async => fileSize,
                  openRead: file.openRead,
                  key: '$initialPrefix${file.relPath}',
                  isSync: !host.fastMode,
                  bucket: initialBucket,
                  shouldAbort: () =>
                      cancelled ||
                      !host.isMounted() ||
                      !host.isSameBucketSession(
                        initialBucket,
                        initialBucketGen,
                      ),
                );
              }
              if (cancelled ||
                  !host.isMounted() ||
                  !host.isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              _syncWorkerUploadToParentSession(
                parentSession: session,
                workerSession: opSession,
                item: meta,
                bucket: initialBucket,
              );
              count++;
              host.refreshLocalState();
            }
          }, reason: 'pick_upload_files');
        } finally {
          controller.unregisterCancel(cancelPickUpload);
          _releaseScopedUploadSession(batchScoped, batchGroupId);
          batchScoped = null;
          if (count > 0) {
            await _advanceAndPersistVaultEpoch(
              session,
              initialBucket,
              initialBucketGen,
            );
          }
        }
      } else {
        final List<PickedLocalFileEntry> files = pickNativeFilesOverride != null
            ? await pickNativeFilesOverride()
            : [
                for (final f in await FilePicker.pickFiles())
                  (name: f.name, path: f.path, readBytes: f.xFile.readAsBytes),
              ];
        if (files.isEmpty) return;
        hadPickedFiles = true;
        pickedPaths = files.map((f) => f.path).toList(growable: false);
        if (!host.isSameBucketSession(initialBucket, initialBucketGen)) return;

        final sharesEligible =
            !session.isDisposed &&
            !session.isOobRecoveryOnly() &&
            session.isSharesEligible();
        final nativeSizes = <int>[
          for (final f in files)
            (f.path != null && f.path!.isNotEmpty)
                ? localFileLengthSync(f.path!)
                : 0,
        ];
        final savedPref = sharesEligible
            ? await AppPersistenceService.instance
                  .loadShareableUploadPreference()
            : ShareableUploadPreference.ask;
        final decision = resolveUploadShareableDecision(
          sharesEligible: sharesEligible,
          explicitAllowLinkSharing: allowLinkSharing,
          fastMode: host.fastMode,
          plaintextSizes: nativeSizes,
          savedPreference: savedPref,
        );
        if (!context.mounted ||
            !host.isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        bool selectionAllowShare = decision.defaultAllowLinkSharing;
        if (decision.shouldPrompt) {
          final choice = await showAskUploadShareableDialog(
            context: context,
            session: session,
          );
          if (choice == null ||
              !host.isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
          selectionAllowShare = choice;
        }

        batchGroupId = nextTransferGroupId('pick_native');
        batchScoped = deriveScopedSessionOrBorrow(
          session,
          transferGroupId: batchGroupId,
          bucket: initialBucket,
        );
        final opSession = batchScoped.session;
        controller.registerCancel(cancelPickUpload);
        try {
          await controller.runWithBackgroundKeepalive(() async {
            for (int fi = 0; fi < files.length; fi++) {
              final file = files[fi];
              if (cancelled ||
                  !host.isMounted() ||
                  !host.isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              final targetKey = '$initialPrefix${file.name}';
              final filePath = file.path;
              try {
                if (filePath != null && filePath.isNotEmpty) {
                  final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                    sharesEligible: sharesEligible,
                    selectionAllowLinkSharing: selectionAllowShare,
                    plaintextBytes: nativeSizes[fi],
                    explicitAllowLinkSharing: allowLinkSharing,
                  );
                  await uploadFile(
                    targetKey,
                    filePath,
                    isSync: fileAllowShare ? true : !host.fastMode,
                    allowLinkSharing: fileAllowShare,
                    bucket: initialBucket,
                    advanceVaultEpoch: false,
                    sessionOverride: opSession,
                  );
                } else {
                  final bytes = await file.readBytes();
                  try {
                    if (cancelled ||
                        !host.isMounted() ||
                        !host.isSameBucketSession(
                          initialBucket,
                          initialBucketGen,
                        )) {
                      break;
                    }
                    final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                      sharesEligible: sharesEligible,
                      selectionAllowLinkSharing: selectionAllowShare,
                      plaintextBytes: bytes.length,
                      explicitAllowLinkSharing: allowLinkSharing,
                    );
                    await uploadBytes(
                      targetKey,
                      bytes,
                      isSync: fileAllowShare ? true : !host.fastMode,
                      allowLinkSharing: fileAllowShare,
                      bucket: initialBucket,
                      advanceVaultEpoch: false,
                      sessionOverride: opSession,
                    );
                  } finally {
                    bytes.fillRange(0, bytes.length, 0);
                  }
                }
              } finally {
                if (filePath != null && filePath.isNotEmpty) {
                  scrubPickedMobileTempFileIfApplicable(filePath);
                }
              }
              if (cancelled ||
                  !host.isMounted() ||
                  !host.isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              count++;
              host.refreshLocalState();
            }
          }, reason: 'pick_upload_files');
        } finally {
          controller.unregisterCancel(cancelPickUpload);
          _releaseScopedUploadSession(batchScoped, batchGroupId);
          batchScoped = null;
          if (count > 0) {
            await _advanceAndPersistVaultEpoch(
              session,
              initialBucket,
              initialBucketGen,
            );
          }
        }
      }

      if (!cancelled &&
          context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        _finishPickedFilesFeedback(
          context,
          count: count,
          initialPrefix: initialPrefix,
        );
      }
    } catch (e, st) {
      if (!cancelled) {
        if (!S3nomiErrorFormatter.isCancelled(e)) {
          final redactedPickerErr = AppDiagnosticLogger.instance.redact(
            '$e\n$st',
          );
          debugPrint('File picker upload error: $redactedPickerErr');
          logStderr('File picker upload error: $redactedPickerErr');
        }
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'file_upload',
          stackTrace: st,
        );
        if (context.mounted &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          _showFilesPickedError(context, e);
        }
      }
    } finally {
      if (hadPickedFiles) {
        await wipeAndroidFiles(pickedPaths);
        await wipeIOSFiles(pickedPaths);
      }
    }
  }

  /// Re-uploads an existing non-standalone object in place as `isSync: true`
  /// and `standalone: true` so a share link can be minted without leaving it
  /// co-batched or spooled. Zeroizes every plaintext chunk in `finally`.
  ///
  /// For externally encrypted raw-ciphertext objects (`.age`, `.gpg`, `rclone`),
  /// delegates directly to `promoteRawCiphertextObjectToStandalone` so the raw
  /// ciphertext is uploaded verbatim with preserved `Content-Type` and user
  /// metadata without `S3N\x03` double-encryption.
  Future<ObjectMetadata> promoteObjectToStandaloneForShare(
    ObjectMetadata item, {
    required String bucket,
    String? transferGroupId,
    bool Function()? isCancelled,
  }) async {
    final parentSession = host.session;
    final initialBucketGen = host.bucketSwitchGeneration;
    final cleanKey = item.key.replaceAll(RegExp(r'^/+'), '');
    final groupId = transferGroupId ?? nextTransferGroupId('promote_share');
    final scoped = deriveScopedSessionOrBorrow(
      parentSession,
      transferGroupId: groupId,
      bucket: bucket,
    );
    final opSession = scoped.session;
    StreamingDownloadSession? downloadSession;
    StreamingUploadSession? uploadSession;
    bool uploadFinalized = false;
    void throwIfCancelled() {
      if (isCancelled != null && isCancelled()) {
        throw const S3nomiError(
          code: S3nomiErrorCode.cancelled,
          message: 'Standalone share promotion cancelled',
        );
      }
    }

    try {
      final promoted = await controller.runWithBackgroundKeepalive(() async {
        throwIfCancelled();
        try {
          downloadSession = await opSession.beginStreamingDownload(
            key: cleanKey,
            bucket: bucket,
          );
        } on S3nomiError catch (e) {
          if (e.code != S3nomiErrorCode.nonV3BespokeCiphertext) {
            rethrow;
          }
          throwIfCancelled();
          final maxBuf = S3NomiPayload.maxBufferBytes().toInt();
          final estSize = item.sizeBytes.toInt();
          if (estSize > maxBuf) {
            throw S3nomiError(
              code: S3nomiErrorCode.objectTooLargeForBuffer,
              message:
                  'Object exceeds ${maxBuf ~/ (1024 * 1024)} MiB in-memory limit for raw standalone promotion',
            );
          }
          return await opSession.promoteRawCiphertextObjectToStandalone(
            key: cleanKey,
            bucket: bucket,
          );
        }

        throwIfCancelled();
        final dl = downloadSession!;
        uploadSession = await opSession.beginStreamingUploadWithOptions(
          key: cleanKey,
          totalPlaintextBytes: dl.totalPlaintextBytes(),
          isSync: true,
          standalone: true,
          bucket: bucket,
        );
        final up = uploadSession!;

        Uint8List? pendingChunk = await opSession
            .readNextStreamingDownloadChunk(download: dl);
        if (pendingChunk == null) {
          throwIfCancelled();
          final meta = await opSession.uploadStreamingChunk(
            upload: up,
            plaintextChunk: Uint8List(0),
            isFinal: true,
          );
          uploadFinalized = true;
          if (meta == null) {
            throw StateError(
              'Empty standalone re-upload did not return object metadata',
            );
          }
          return meta;
        }

        ObjectMetadata? finalMeta;
        while (pendingChunk != null) {
          throwIfCancelled();
          final currentChunk = pendingChunk;
          final nextChunk = await opSession.readNextStreamingDownloadChunk(
            download: dl,
          );
          final isFinal = nextChunk == null;
          try {
            final meta = await opSession.uploadStreamingChunk(
              upload: up,
              plaintextChunk: currentChunk,
              isFinal: isFinal,
            );
            if (isFinal) {
              uploadFinalized = true;
              finalMeta = meta;
            }
          } finally {
            if (currentChunk.isNotEmpty) {
              currentChunk.fillRange(0, currentChunk.length, 0);
            }
          }
          pendingChunk = nextChunk;
        }
        if (finalMeta == null) {
          throw StateError(
            'Standalone re-upload finished without returning object metadata',
          );
        }
        return finalMeta;
      }, reason: 'promote_share_standalone');

      if (host.isSameBucketSession(bucket, initialBucketGen)) {
        _syncWorkerUploadToParentSession(
          parentSession: parentSession,
          workerSession: opSession,
          item: promoted,
          bucket: bucket,
        );
        if (kIsWeb && s3IsCommittedDatamap(promoted.dataMap)) {
          await verifyCommittedDatamapSpotCheckOnWeb(
            session: parentSession,
            datamapJson: promoted.dataMap,
            batchOffset: promoted.batchOffset.toInt(),
            fileLength: promoted.fileLength.toInt(),
          );
        }
      }
      if (!identical(parentSession, opSession)) {
        await _advanceAndPersistVaultEpoch(
          parentSession,
          bucket,
          initialBucketGen,
        );
      } else if (host.isSameBucketSession(bucket, initialBucketGen)) {
        unawaited(AppPersistenceService.instance.persistVaultEpochState());
      }
      host.refreshLocalState();
      return promoted;
    } catch (_) {
      final up = uploadSession;
      if (up != null && !uploadFinalized && !opSession.isDisposed) {
        try {
          await opSession.abortStreamingUpload(upload: up);
        } catch (_) {}
      }
      rethrow;
    } finally {
      downloadSession?.dispose();
      uploadSession?.dispose();
      _releaseScopedUploadSession(scoped, groupId);
    }
  }

  Future<void> downloadObject(
    BuildContext context,
    String key, {
    bool rawCiphertext = false,
  }) async {
    final cleanKey = key.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.isEmpty || controller.hasAnyActiveObjectTransfer(cleanKey)) {
      return;
    }
    controller.inFlightObjectDownloadKeys.add(cleanKey);
    final session = host.session;
    final effectiveRaw =
        rawCiphertext ||
        (!session.isDisposed && session.isOobRecoveryRawOnly());
    final initialBucket = session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    bool cancelled = false;
    bool promptForceRawRetry = false;
    void cancelDownload() {
      if (cancelled) return;
      cancelled = true;
      if (!session.isDisposed) {
        if (initialBucket.trim().isNotEmpty && RustLib.instance.initialized) {
          session.cancelBucketTransfers(bucket: initialBucket);
        } else {
          session.cancelActiveTransfers();
        }
      }
    }

    controller.registerCancel(cancelDownload);
    try {
      await controller.runWithBackgroundKeepalive(() async {
        final leafName = extractLeafFileName(cleanKey);
        final String? savedPath;
        if (!effectiveRaw &&
            modeDownloadSaver == null &&
            downloadSaver != defaultPlatformSingleObjectDownloadSaver) {
          savedPath = await downloadSaver(
            session: session,
            key: key,
            leafName: leafName,
            bucket: initialBucket,
          );
        } else {
          final saver =
              modeDownloadSaver ?? defaultPlatformModeSingleObjectDownloadSaver;
          savedPath = await saver(
            session: session,
            key: key,
            leafName: leafName,
            bucket: initialBucket,
            rawCiphertext: effectiveRaw,
          );
        }
        if (savedPath == null || cancelled) return;
        if (context.mounted &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          final l10n = context.l10n;
          final msg = effectiveRaw
              ? l10n.rawCiphertextDownloadedSnackbar(savedPath)
              : l10n.downloadedObjectSnackbar(key, savedPath);
          final announceMsg = effectiveRaw
              ? l10n.rawCiphertextDownloadedSnackbar(savedPath)
              : l10n.downloadedObjectAnnouncement(key, savedPath);
          ScaffoldMessenger.of(context)
            ..hideCurrentSnackBar()
            ..showSnackBar(
              SnackBar(
                key: AppKeys.snackbarDownloadSuccess,
                content: Text(msg),
                backgroundColor: Colors.teal,
                duration: const Duration(seconds: 4),
              ),
            );
          AppAccessibility.announce(context, announceMsg);
        }
      }, reason: 'download_object');
    } catch (e, st) {
      final errCode = S3nomiErrorFormatter.codeOf(e);
      if (!cancelled &&
          !effectiveRaw &&
          errCode == S3nomiErrorCode.nonV3BespokeCiphertext &&
          confirmForceRawCiphertext != null &&
          context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        promptForceRawRetry = true;
      } else if (!cancelled) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'object_download',
          stackTrace: st,
        );
        if (context.mounted &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          final l10n = context.l10n;
          final cleanErr = S3nomiErrorFormatter.format(e, l10n);
          ScaffoldMessenger.of(context)
            ..hideCurrentSnackBar()
            ..showSnackBar(
              SnackBar(
                key: AppKeys.snackbarDownloadFailed,
                content: Text(l10n.downloadFailedSnackbar(cleanErr)),
                backgroundColor: Colors.red,
              ),
            );
          AppAccessibility.announce(
            context,
            l10n.downloadFailedForObjectAnnouncement(key, cleanErr),
          );
        }
      }
    } finally {
      controller.unregisterCancel(cancelDownload);
      if (host.bucketSwitchGeneration == initialBucketGen &&
          !session.isDisposed &&
          session.currentBucket() == initialBucket) {
        controller.inFlightObjectDownloadKeys.remove(cleanKey);
      }
    }

    if (promptForceRawRetry &&
        context.mounted &&
        host.isSameBucketSession(initialBucket, initialBucketGen)) {
      final leafName = extractLeafFileName(cleanKey);
      final confirmed = await confirmForceRawCiphertext!(
        context,
        leafName.isNotEmpty ? leafName : cleanKey,
      );
      if (confirmed &&
          context.mounted &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        await downloadObject(context, key, rawCiphertext: true);
      }
    }
  }

  Future<void> deleteObject(
    BuildContext context,
    String objectKey, {
    String? bucket,
  }) async {
    final cleanKey = objectKey.replaceAll(RegExp(r'^/+'), '');
    if (cleanKey.trim().isEmpty ||
        controller.hasAnyActiveObjectTransfer(cleanKey)) {
      return;
    }
    controller.inFlightObjectDeleteKeys.add(cleanKey);
    final session = host.session;
    final targetBucket = bucket ?? session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    try {
      final prevEpochJson = RustLib.instance.initialized
          ? S3NomiSession.exportPersistedVaultEpochStateJson()
          : '';
      final deleted = await session.removeObject(
        key: objectKey,
        bucket: targetBucket,
      );
      if (deleted) {
        final nextEpochJson = RustLib.instance.initialized
            ? S3NomiSession.exportPersistedVaultEpochStateJson()
            : '';
        if (RustLib.instance.initialized && nextEpochJson != prevEpochJson) {
          unawaited(AppPersistenceService.instance.persistVaultEpochState());
        } else {
          await _advanceAndPersistVaultEpoch(
            session,
            targetBucket,
            initialBucketGen,
          );
        }
      }
      if (!context.mounted ||
          !host.isSameBucketSession(targetBucket, initialBucketGen)) {
        return;
      }
      final l10n = context.l10n;
      final messenger = ScaffoldMessenger.maybeOf(context);
      if (deleted) {
        unawaited(host.loadStateFromRust(syncGateway: true));
        AppAccessibility.announce(
          context,
          l10n.objectRemovedFromBucketAnnouncement(objectKey, targetBucket),
        );
        messenger
          ?..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarFileDeleted,
              content: Text(l10n.objectRemovedFromBucketSnackbar),
            ),
          );
      } else {
        host.refreshLocalState();
        AppAccessibility.announce(
          context,
          l10n.failedToRemoveObjectAnnouncement(objectKey),
        );
        messenger
          ?..clearSnackBars()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarFileDeleteError,
              content: Text(l10n.failedToRemoveObjectKeySnackbar(objectKey)),
              backgroundColor: Colors.red,
            ),
          );
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'object_delete',
        stackTrace: st,
      );
      if (context.mounted &&
          host.isSameBucketSession(targetBucket, initialBucketGen)) {
        final msg = context.l10n.failedToRemoveObjectError(
          S3nomiErrorFormatter.format(e, context.l10n),
        );
        host.refreshLocalState();
        AppAccessibility.announce(context, msg);
        ScaffoldMessenger.maybeOf(context)
          ?..clearSnackBars()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarFileDeleteError,
              content: Text(msg),
              backgroundColor: Colors.red,
            ),
          );
      }
    } finally {
      if (host.bucketSwitchGeneration == initialBucketGen &&
          !session.isDisposed &&
          session.currentBucket() == targetBucket) {
        controller.inFlightObjectDeleteKeys.remove(cleanKey);
      }
    }
  }

  Future<void> deleteFolder(BuildContext context, String folderPrefix) async {
    final normalizedPrefix = s3NormalizeFolderPrefix(folderPrefix);
    if (normalizedPrefix.isEmpty ||
        controller.hasAnyOverlappingFolderTransfer(normalizedPrefix)) {
      return;
    }

    final session = host.session;
    final initialBucket = session.currentBucket();
    final initialBucketGen = host.bucketSwitchGeneration;
    // `32.12`: `O(S log N + F)` sorted-index walk replaces the `O(N)`
    // UI-thread full-bucket `listObjects()` clone. The folder marker key
    // itself is included only when present (same as the previous filter).
    final keysToDelete = collectCatalogKeysUnderPrefixForDelete(
      session,
      normalizedPrefix: normalizedPrefix,
      bucket: initialBucket,
    );
    if (session.getObjectMetadata(
          key: normalizedPrefix,
          bucket: initialBucket,
        ) !=
        null) {
      keysToDelete.insert(0, normalizedPrefix);
    }

    var totalCount = keysToDelete.isEmpty ? 1 : keysToDelete.length;

    final deleteItem = DeletingFolderItem(
      key: normalizedPrefix,
      totalFiles: totalCount,
      deletedFiles: 0,
      progress: 0.0,
      phase: FolderTransferPhase.inProgress,
    );
    controller.mutate(() => controller.deletingFolders.add(deleteItem));

    final groupId = nextTransferGroupId('folder_del');
    final scoped = deriveScopedSessionOrBorrow(
      session,
      transferGroupId: groupId,
      bucket: initialBucket,
    );
    final opSession = scoped.session;

    bool cancelled = false;
    void cancelDelete() {
      if (cancelled) return;
      cancelled = true;
      if (scoped.ownsSession && RustLib.instance.initialized) {
        try {
          S3NomiSession.cancelTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      } else if (!session.isDisposed) {
        session.cancelActiveTransfers();
      }
    }

    bool canContinue() =>
        host.isMounted() &&
        !cancelled &&
        host.isSameBucketSession(initialBucket, initialBucketGen);

    bool epochAdvanced = false;
    int totalRemovedForEpoch = 0;
    controller.registerCancel(cancelDelete);
    try {
      await controller.runWithBackgroundKeepalive(() async {
        int totalRemoved = 0;
        if (host.syncInProgress ||
            (!session.isDisposed && session.isActiveBucketIngestCapped())) {
          List<ObjectMetadata> remoteItems = const <ObjectMetadata>[];
          try {
            if (host.syncAndCollectRemotePrefixObjects != null) {
              remoteItems = await host.syncAndCollectRemotePrefixObjects!(
                normalizedPrefix,
                initialBucket,
              );
            } else {
              await host.syncRemotePrefixIntoSession(
                normalizedPrefix,
                initialBucket,
              );
            }
          } catch (_) {}
          if (!canContinue()) return;
          final known = keysToDelete.toSet();
          for (final key in collectCatalogKeysUnderPrefixForDelete(
            session,
            normalizedPrefix: normalizedPrefix,
            bucket: initialBucket,
          )) {
            if (known.add(key)) keysToDelete.add(key);
          }
          for (final remote in remoteItems) {
            if (remote.key == normalizedPrefix) {
              if (known.add(remote.key)) keysToDelete.add(remote.key);
              continue;
            }
            if (!remote.key.startsWith(normalizedPrefix) ||
                remote.key.length <= normalizedPrefix.length) {
              continue;
            }
            if (!isSafeDownloadRelativePath(
              remote.key.substring(normalizedPrefix.length),
            )) {
              continue;
            }
            if (known.add(remote.key)) keysToDelete.add(remote.key);
          }
          if (session.getObjectMetadata(
                    key: normalizedPrefix,
                    bucket: initialBucket,
                  ) !=
                  null &&
              known.add(normalizedPrefix)) {
            keysToDelete.add(normalizedPrefix);
          }
          totalCount = keysToDelete.isEmpty ? 1 : keysToDelete.length;
          deleteItem
            ..totalFiles = totalCount
            ..phase = FolderTransferPhase.inProgress;
          if (host.isMounted()) controller.mutate(() {});
        }

        if (keysToDelete.isEmpty) {
          await opSession.deleteFolderRemote(
            folderPrefix: normalizedPrefix,
            bucket: initialBucket,
          );
          if (!canContinue()) return;
          totalRemoved = session
              .removeLocalFolder(
                folderPrefix: normalizedPrefix,
                bucket: initialBucket,
              )
              .toInt();
          totalRemovedForEpoch = totalRemoved;
          await _advanceAndPersistVaultEpoch(
            session,
            initialBucket,
            initialBucketGen,
          );
          epochAdvanced = true;
          deleteItem
            ..deletedFiles = 1
            ..progress = 1.0
            ..phase = FolderTransferPhase.completed;
          if (host.isMounted()) controller.mutate(() {});
        } else {
          final throttleWatch = Stopwatch()..start();
          int? lastUiMs;
          for (int i = 0; i < keysToDelete.length; i += 16) {
            if (!canContinue()) return;
            final end = (i + 16 < keysToDelete.length)
                ? i + 16
                : keysToDelete.length;
            final chunk = keysToDelete.sublist(i, end);
            final shortName = chunk.last.substring(
              chunk.last.lastIndexOf('/') + 1,
            );
            deleteItem
              ..currentFileName = shortName.isNotEmpty ? shortName : chunk.last
              ..phase = FolderTransferPhase.inProgress;

            await opSession.deleteRemoteObjects(
              keys: chunk,
              bucket: initialBucket,
            );
            if (!canContinue()) return;
            totalRemoved += session
                .removeLocalObjects(keys: chunk, bucket: initialBucket)
                .toInt();
            totalRemovedForEpoch = totalRemoved;

            deleteItem
              ..deletedFiles = end
              ..progress = (end / totalCount).clamp(0.0, 1.0)
              ..phase = FolderTransferPhase.inProgress;
            final now = throttleWatch.elapsedMilliseconds;
            if (lastUiMs == null ||
                now - lastUiMs >= 80 ||
                end == keysToDelete.length) {
              lastUiMs = now;
              if (host.isMounted()) controller.mutate(() {});
            }
            await Future<void>.delayed(const Duration(milliseconds: 10));
          }
          if (!canContinue()) return;
          await opSession.deleteFolderRemote(
            folderPrefix: normalizedPrefix,
            bucket: initialBucket,
          );
          if (!canContinue()) return;
          totalRemoved += session
              .removeLocalFolder(
                folderPrefix: normalizedPrefix,
                bucket: initialBucket,
              )
              .toInt();
          totalRemovedForEpoch = totalRemoved;
          await _advanceAndPersistVaultEpoch(
            session,
            initialBucket,
            initialBucketGen,
          );
          epochAdvanced = true;
        }

        if (host.isMounted() &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          deleteItem
            ..progress = 1.0
            ..currentFileName = null
            ..phase = FolderTransferPhase.completed;
          controller.mutate(() {});
        }
        await Future<void>.delayed(const Duration(milliseconds: 60));

        if (context.mounted &&
            !cancelled &&
            host.isSameBucketSession(initialBucket, initialBucketGen)) {
          final l10n = context.l10n;
          final underDeleted = doesKeyFallUnderPrefix(
            host.currentPrefix,
            normalizedPrefix,
          );
          controller.mutate(() {
            controller.deletingFolders.remove(deleteItem);
            if (underDeleted) {
              final stripped = normalizedPrefix.substring(
                0,
                normalizedPrefix.length - 1,
              );
              final slash = stripped.lastIndexOf('/');
              host.setCurrentPrefixRaw(
                slash >= 0 ? stripped.substring(0, slash + 1) : '',
              );
            }
          }, forceStructural: underDeleted);
          unawaited(host.loadStateFromRust(syncGateway: true));

          final count = totalRemoved > 0 ? totalRemoved : totalCount;
          AppAccessibility.announce(
            context,
            l10n.folderAndItemsDeletedAnnouncement(folderPrefix, count),
          );
          ScaffoldMessenger.maybeOf(context)
            ?..hideCurrentSnackBar()
            ..showSnackBar(
              SnackBar(
                key: AppKeys.snackbarFolderDeleted,
                content: Text(l10n.folderDeletedSnackbar(folderPrefix, count)),
                backgroundColor: Colors.orange,
              ),
            );
        }
      }, reason: 'delete_folder');
    } catch (e, st) {
      if (!epochAdvanced && totalRemovedForEpoch > 0) {
        try {
          await _advanceAndPersistVaultEpoch(
            session,
            initialBucket,
            initialBucketGen,
          );
        } catch (_) {}
      }
      if (!cancelled) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'folder_delete',
          stackTrace: st,
        );
      }
      if (context.mounted &&
          !cancelled &&
          host.isSameBucketSession(initialBucket, initialBucketGen)) {
        final msg = context.l10n.deleteFolderFailedMessage(
          S3nomiErrorFormatter.format(e, context.l10n),
        );
        controller.mutate(() => controller.deletingFolders.remove(deleteItem));
        host.refreshLocalState();
        ScaffoldMessenger.maybeOf(context)
          ?..clearSnackBars()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarFolderDeleteError,
              content: Text(msg),
              backgroundColor: Colors.red,
            ),
          );
        AppAccessibility.announce(context, msg);
      }
    } finally {
      controller.unregisterCancel(cancelDelete);
      if (scoped.ownsSession && !opSession.isDisposed) {
        opSession.dispose();
      }
      if (scoped.ownsSession && RustLib.instance.initialized) {
        try {
          S3NomiSession.releaseTransferGroup(transferGroupId: groupId);
        } catch (_) {}
      }
      if (host.isMounted() && controller.deletingFolders.contains(deleteItem)) {
        controller.mutate(() => controller.deletingFolders.remove(deleteItem));
      } else {
        controller.deletingFolders.remove(deleteItem);
      }
    }
  }
}
