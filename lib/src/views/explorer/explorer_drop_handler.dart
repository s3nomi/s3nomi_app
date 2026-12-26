import 'dart:async';

import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../rust/frb_generated.dart';
import '../../transfers/worker_batch_runner.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';
import '../../utils/apple_storage_bridge.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_error_formatter.dart';
import 'explorer_dialogs.dart' show showAskUploadShareableDialog;

typedef ExplorerDropDirectoryWithSharingUploader =
    Future<({int uploadedCount, int errorCount})> Function(
      String dirPath,
      String baseDirName, {
      required String bucket,
      required String prefix,
      required bool syncGatewayOnComplete,
      required bool allowLinkSharing,
    });

typedef ExplorerDropWebDirectoryWithSharingUploader =
    Future<({int uploadedCount, int errorCount})> Function({
      required WebPickedDirectoryForUpload picked,
      required String bucket,
      required String prefix,
      required bool emitCompletionSnackbars,
      required bool allowLinkSharing,
    });

typedef ExplorerDropFileWithSharingUploader = Future<void> Function(
  String key,
  String filePath, {
  required bool isSync,
  required bool allowLinkSharing,
  required String bucket,
});

typedef ExplorerDropBytesWithSharingUploader = Future<void> Function(
  String key,
  Uint8List bytes, {
  required bool isSync,
  required bool allowLinkSharing,
  required String bucket,
});

typedef ExplorerDropWebStreamWithSharingUploader =
    Future<ObjectMetadata> Function({
      required S3NomiSession session,
      required Future<int> Function() getLength,
      required Stream<Uint8List> Function([int? start, int? end]) openRead,
      required String key,
      required bool isSync,
      required bool standalone,
      required String bucket,
      required bool Function() shouldAbort,
    });

typedef ExplorerDropDirectoryUploader =
    Future<({int uploadedCount, int errorCount})> Function(
      String dirPath,
      String baseDirName, {
      required String bucket,
      required String prefix,
      required bool syncGatewayOnComplete,
    });

typedef ExplorerDropWebDirectoryUploader =
    Future<({int uploadedCount, int errorCount})> Function({
      required WebPickedDirectoryForUpload picked,
      required String bucket,
      required String prefix,
      required bool emitCompletionSnackbars,
    });

typedef ExplorerDropFileUploader = Future<void> Function(
  String key,
  String filePath, {
  required bool isSync,
  required String bucket,
});

typedef ExplorerDropBytesUploader = Future<void> Function(
  String key,
  Uint8List bytes, {
  required bool isSync,
  required String bucket,
});

typedef ExplorerDropWebStreamUploader = Future<ObjectMetadata> Function({
  required S3NomiSession session,
  required Future<int> Function() getLength,
  required Stream<Uint8List> Function([int? start, int? end]) openRead,
  required String key,
  required bool isSync,
  required String bucket,
  required bool Function() shouldAbort,
});

Future<bool> _defaultStartAccessingMacOSBookmark(Uint8List bookmark) =>
    DesktopDrop.instance.startAccessingSecurityScopedResource(
      bookmark: bookmark,
    );

Future<void> _defaultStopAccessingMacOSBookmark(Uint8List bookmark) =>
    DesktopDrop.instance.stopAccessingSecurityScopedResource(
      bookmark: bookmark,
    );

/// Handles OS/browser drag-and-drop ingestion for Storage Explorer, isolating
/// macOS security-scoped bookmark lifecycles, `/Drops/` file-promise scrubbing,
/// Web `DropItemDirectory` tree walking, and zeroized byte fallbacks from
/// widget layout code.
class ExplorerDropHandler {
  final S3NomiSession Function() getSession;
  final bool Function() isMounted;
  final bool Function(String bucket, int generation) isSameBucketSession;
  final ExplorerDropDirectoryUploader uploadDirectoryRecursive;
  final ExplorerDropWebDirectoryUploader uploadWebSliceEntriesRecursive;
  final ExplorerDropFileUploader uploadFile;
  final ExplorerDropBytesUploader uploadBytes;
  final ExplorerDropWebStreamUploader streamWebSlices;
  final ExplorerDropDirectoryWithSharingUploader? uploadDirectoryWithSharing;
  final ExplorerDropWebDirectoryWithSharingUploader?
  uploadWebDirectoryWithSharing;
  final ExplorerDropFileWithSharingUploader? uploadFileWithSharing;
  final ExplorerDropBytesWithSharingUploader? uploadBytesWithSharing;
  final ExplorerDropWebStreamWithSharingUploader? streamWebSlicesWithSharing;
  final VoidCallback refreshLocalState;
  final Future<void> Function() syncGatewayAfterDrop;
  final bool Function(String path) directoryExistsSync;
  final bool Function(String path) fileExistsSync;
  final List<String> Function(String dirPath) listDirectoryFilesSync;
  final void Function(String filePath) scrubTempFileSync;
  final void Function(String dirPath) deleteDirectorySync;
  final Future<bool> Function(Uint8List bookmark) startAccessingBookmark;
  final Future<void> Function(Uint8List bookmark) stopAccessingBookmark;
  final bool isWeb;
  final bool? isMacOSOverride;

  const ExplorerDropHandler({
    required this.getSession,
    required this.isMounted,
    required this.isSameBucketSession,
    required this.uploadDirectoryRecursive,
    required this.uploadWebSliceEntriesRecursive,
    required this.uploadFile,
    required this.uploadBytes,
    this.streamWebSlices = streamUploadSlicesOnWeb,
    this.uploadDirectoryWithSharing,
    this.uploadWebDirectoryWithSharing,
    this.uploadFileWithSharing,
    this.uploadBytesWithSharing,
    this.streamWebSlicesWithSharing,
    required this.refreshLocalState,
    required this.syncGatewayAfterDrop,
    this.directoryExistsSync = localDirectoryExistsSync,
    this.fileExistsSync = localFileExistsSync,
    this.listDirectoryFilesSync = listLocalDirectoryFilesSync,
    this.scrubTempFileSync = scrubAndDeleteLocalTempFileSync,
    this.deleteDirectorySync = deleteLocalDirectorySync,
    this.startAccessingBookmark = _defaultStartAccessingMacOSBookmark,
    this.stopAccessingBookmark = _defaultStopAccessingMacOSBookmark,
    this.isWeb = kIsWeb,
    this.isMacOSOverride,
  });

  bool get _isMacOS => isMacOSOverride ?? AppleStorageBridge.isMacOSPlatform;

  void _scrubMacOSPromiseDropIfNeeded(DropItem xfile) {
    if (!_isMacOS ||
        !xfile.fromPromise ||
        !xfile.path.replaceAll('\\', '/').contains('/Drops/')) {
      return;
    }
    if (directoryExistsSync(xfile.path)) {
      for (final f in listDirectoryFilesSync(xfile.path)) {
        scrubTempFileSync(f);
      }
      deleteDirectorySync(xfile.path);
    } else {
      scrubTempFileSync(xfile.path);
    }
  }

  /// Recursively flattens a browser-dropped [DropItemDirectory] into relative
  /// file slice sources and empty folder markers (`"sub/empty/"`).
  static Future<
    ({List<WebUploadFileSliceSource> files, List<String> emptyDirs})
  >
  collectWebDroppedDirectory(DropItemDirectory rootDir) async {
    final dropFiles = <WebUploadFileSliceSource>[];
    final dropEmptyDirs = <String>[];

    Future<void> walk(DropItemDirectory dirItem, String relPrefix) async {
      if (dirItem.children.isEmpty && relPrefix.isNotEmpty) {
        dropEmptyDirs.add('$relPrefix/');
        return;
      }
      for (final child in dirItem.children) {
        final childName = child.name.isNotEmpty
            ? child.name
            : localDirectoryLeafName(child.path, fallback: 'item');
        final childRel = relPrefix.isEmpty
            ? childName
            : '$relPrefix/$childName';
        if (child is DropItemDirectory) {
          await walk(child, childRel);
        } else {
          final len = await child.length();
          dropFiles.add(
            WebUploadFileSliceSource(
              relPath: childRel,
              sizeBytes: len,
              getLength: () async => len,
              openRead: child.openRead,
            ),
          );
        }
      }
    }

    await walk(rootDir, '');
    return (files: dropFiles, emptyDirs: dropEmptyDirs);
  }

  /// Processes a completed drag-and-drop gesture over Storage Explorer.
  Future<void> handleDropDone({
    required BuildContext context,
    required DropDoneDetails detail,
    required bool isActive,
    required String initialBucket,
    required int initialBucketGen,
    required String initialPrefix,
    required bool fastMode,
  }) async {
    final scrubbedIndices = <int>{};
    final startedMacosBookmarks = <int, Uint8List>{};

    Future<void> ensureMacosBookmarkStarted(int idx, DropItem xfile) async {
      if (!_isMacOS || startedMacosBookmarks.containsKey(idx)) return;
      final bm = xfile.extraAppleBookmark;
      if (bm == null || bm.isEmpty) return;
      try {
        final started = await startAccessingBookmark(bm);
        if (started) {
          startedMacosBookmarks[idx] = bm;
        }
      } on MissingPluginException {
        // Plugin unavailable in test or unsupported host environments.
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'explorer.macos_security_bookmark',
          stackTrace: st,
        );
        debugPrint(
          'macOS startAccessingSecurityScopedResource warning: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
        );
      }
    }

    Future<void> stopMacosBookmarkIfStarted(int idx) async {
      final bm = startedMacosBookmarks.remove(idx);
      if (bm == null) return;
      try {
        await stopAccessingBookmark(bm);
      } on MissingPluginException {
        // Plugin unavailable in test or unsupported host environments.
      } catch (e, st) {
        AppDiagnosticLogger.instance.recordOperationalError(
          e,
          source: 'explorer.macos_security_bookmark',
          stackTrace: st,
        );
        debugPrint(
          'macOS stopAccessingSecurityScopedResource warning: '
          '${AppDiagnosticLogger.instance.redact('$e')}',
        );
      }
    }

    try {
      if (!isActive) return;
      final session = getSession();
      final messenger = ScaffoldMessenger.of(context);
      int uploadedCount = 0;
      int singleFilesUploadedCount = 0;
      int partialErrorCount = 0;
      String? dropError;
      String? dropWebGroupId;
      ({S3NomiSession session, bool ownsSession})? dropWebScoped;

      final sharesEligible =
          !session.isDisposed &&
          !session.isOobRecoveryOnly() &&
          session.isSharesEligible();
      final collectedWebDirs =
          <
            int,
            ({List<WebUploadFileSliceSource> files, List<String> emptyDirs})
          >{};
      final itemSizes = <int, int>{};
      bool selectionAllowShare = false;
      if (sharesEligible && detail.files.isNotEmpty) {
        for (int idx = 0; idx < detail.files.length; idx++) {
          final item = detail.files[idx];
          if (_isMacOS &&
              !startedMacosBookmarks.containsKey(idx) &&
              (item.extraAppleBookmark?.isNotEmpty ?? false)) {
            await ensureMacosBookmarkStarted(idx, item);
          }
        }
        final plaintextSizes = <int>[];
        for (int idx = 0; idx < detail.files.length; idx++) {
          final xfile = detail.files[idx];
          if (directoryExistsSync(xfile.path)) {
            for (final f in listDirectoryFilesSync(xfile.path)) {
              plaintextSizes.add(localFileLengthSync(f));
            }
          } else if (isWeb && xfile is DropItemDirectory) {
            final collected = await collectWebDroppedDirectory(xfile);
            collectedWebDirs[idx] = collected;
            for (final f in collected.files) {
              plaintextSizes.add(f.sizeBytes);
            }
          } else if (fileExistsSync(xfile.path)) {
            final sz = localFileLengthSync(xfile.path);
            itemSizes[idx] = sz;
            plaintextSizes.add(sz);
          } else if (isWeb) {
            final sz = await xfile.length();
            itemSizes[idx] = sz;
            plaintextSizes.add(sz);
          } else {
            plaintextSizes.add(0);
          }
        }
        if (!context.mounted ||
            !isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        final savedPref = await AppPersistenceService.instance
            .loadShareableUploadPreference();
        final decision = resolveUploadShareableDecision(
          sharesEligible: sharesEligible,
          explicitAllowLinkSharing: null,
          fastMode: fastMode,
          plaintextSizes: plaintextSizes,
          savedPreference: savedPref,
        );
        if (!context.mounted ||
            !isSameBucketSession(initialBucket, initialBucketGen)) {
          return;
        }
        selectionAllowShare = decision.defaultAllowLinkSharing;
        if (decision.shouldPrompt) {
          final choice = await showAskUploadShareableDialog(
            context: context,
            session: session,
          );
          if (choice == null ||
              !isSameBucketSession(initialBucket, initialBucketGen)) {
            return;
          }
          selectionAllowShare = choice;
        }
      }

      try {
        for (int idx = 0; idx < detail.files.length; idx++) {
          final xfile = detail.files[idx];
          if (!isSameBucketSession(initialBucket, initialBucketGen)) {
            break;
          }
          try {
            if (_isMacOS &&
                !startedMacosBookmarks.containsKey(idx) &&
                (xfile.extraAppleBookmark?.isNotEmpty ?? false)) {
              await ensureMacosBookmarkStarted(idx, xfile);
            }

            if (directoryExistsSync(xfile.path)) {
              final baseDirName = localDirectoryLeafName(
                xfile.path,
                fallback: 'folder',
              );
              final dirSharingCb = uploadDirectoryWithSharing;
              final result = dirSharingCb != null
                  ? await dirSharingCb(
                      xfile.path,
                      baseDirName,
                      bucket: initialBucket,
                      prefix: initialPrefix,
                      syncGatewayOnComplete: false,
                      allowLinkSharing: selectionAllowShare,
                    )
                  : await uploadDirectoryRecursive(
                      xfile.path,
                      baseDirName,
                      bucket: initialBucket,
                      prefix: initialPrefix,
                      syncGatewayOnComplete: false,
                    );
              uploadedCount += result.uploadedCount;
              partialErrorCount += result.errorCount;
            } else if (isWeb && xfile is DropItemDirectory) {
              final baseDirName = xfile.name.isNotEmpty
                  ? xfile.name
                  : localDirectoryLeafName(xfile.path, fallback: 'folder');
              final collected =
                  collectedWebDirs[idx] ??
                  await collectWebDroppedDirectory(xfile);
              if (!isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              final webDirSharingCb = uploadWebDirectoryWithSharing;
              final pickedDir = WebPickedDirectoryForUpload(
                folderName: baseDirName,
                files: collected.files,
                emptyDirs: collected.emptyDirs,
              );
              final result = webDirSharingCb != null
                  ? await webDirSharingCb(
                      picked: pickedDir,
                      bucket: initialBucket,
                      prefix: initialPrefix,
                      emitCompletionSnackbars: false,
                      allowLinkSharing: selectionAllowShare,
                    )
                  : await uploadWebSliceEntriesRecursive(
                      picked: pickedDir,
                      bucket: initialBucket,
                      prefix: initialPrefix,
                      emitCompletionSnackbars: false,
                    );
              uploadedCount += result.uploadedCount;
              partialErrorCount += result.errorCount;
            } else {
              final targetKey = '$initialPrefix${xfile.name}';
              if (fileExistsSync(xfile.path)) {
                final fileSz =
                    itemSizes[idx] ?? localFileLengthSync(xfile.path);
                final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                  sharesEligible: sharesEligible,
                  selectionAllowLinkSharing: selectionAllowShare,
                  plaintextBytes: fileSz,
                );
                final fileSharingCb = uploadFileWithSharing;
                if (fileSharingCb != null) {
                  await fileSharingCb(
                    targetKey,
                    xfile.path,
                    isSync: fileAllowShare ? true : !fastMode,
                    allowLinkSharing: fileAllowShare,
                    bucket: initialBucket,
                  );
                } else {
                  await uploadFile(
                    targetKey,
                    xfile.path,
                    isSync: fileAllowShare ? true : !fastMode,
                    bucket: initialBucket,
                  );
                }
              } else if (isWeb) {
                if (dropWebScoped == null) {
                  dropWebGroupId = nextTransferGroupId('drop_web');
                  dropWebScoped = deriveScopedSessionOrBorrow(
                    session,
                    transferGroupId: dropWebGroupId,
                    bucket: initialBucket,
                  );
                }
                final opSession = dropWebScoped.session;
                final fileSz = itemSizes[idx] ?? await xfile.length();
                final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                  sharesEligible: sharesEligible,
                  selectionAllowLinkSharing: selectionAllowShare,
                  plaintextBytes: fileSz,
                );
                final streamSharingCb = streamWebSlicesWithSharing;
                final meta = (fileAllowShare && streamSharingCb != null)
                    ? await streamSharingCb(
                        session: opSession,
                        getLength: () async => fileSz,
                        openRead: xfile.openRead,
                        key: targetKey,
                        isSync: true,
                        standalone: true,
                        bucket: initialBucket,
                        shouldAbort: () =>
                            !isMounted() ||
                            !isSameBucketSession(
                              initialBucket,
                              initialBucketGen,
                            ),
                      )
                    : await streamWebSlices(
                        session: opSession,
                        getLength: () async => fileSz,
                        openRead: xfile.openRead,
                        key: targetKey,
                        isSync: fileAllowShare ? true : !fastMode,
                        bucket: initialBucket,
                        shouldAbort: () =>
                            !isMounted() ||
                            !isSameBucketSession(
                              initialBucket,
                              initialBucketGen,
                            ),
                      );
                if (!isMounted() ||
                    !isSameBucketSession(initialBucket, initialBucketGen)) {
                  break;
                }
                if (dropWebScoped.ownsSession && !session.isDisposed) {
                  session.addObject(item: meta, bucket: initialBucket);
                  if (!opSession.isDisposed) {
                    final disp = opSession
                        .latestCommitVerificationDisposition();
                    if (disp != null) {
                      session.recordWebCommitVerificationDisposition(
                        disposition: disp,
                      );
                    }
                  }
                }
              } else {
                final bytes = await xfile.readAsBytes();
                try {
                  if (!isSameBucketSession(initialBucket, initialBucketGen)) {
                    break;
                  }
                  final fileAllowShare = resolveEffectiveFileAllowLinkSharing(
                    sharesEligible: sharesEligible,
                    selectionAllowLinkSharing: selectionAllowShare,
                    plaintextBytes: bytes.length,
                  );
                  final bytesSharingCb = uploadBytesWithSharing;
                  if (bytesSharingCb != null) {
                    await bytesSharingCb(
                      targetKey,
                      bytes,
                      isSync: fileAllowShare ? true : !fastMode,
                      allowLinkSharing: fileAllowShare,
                      bucket: initialBucket,
                    );
                  } else {
                    await uploadBytes(
                      targetKey,
                      bytes,
                      isSync: fileAllowShare ? true : !fastMode,
                      bucket: initialBucket,
                    );
                  }
                } finally {
                  bytes.fillRange(0, bytes.length, 0);
                }
              }
              if (!isSameBucketSession(initialBucket, initialBucketGen)) {
                break;
              }
              uploadedCount++;
              singleFilesUploadedCount++;
              refreshLocalState();
            }
          } catch (e, st) {
            AppDiagnosticLogger.instance.recordOperationalError(
              e,
              source: 'explorer_drag_drop',
              stackTrace: st,
            );
            dropError = context.mounted
                ? S3nomiErrorFormatter.format(e, context.l10n)
                : S3nomiErrorFormatter.cleanMessage(e);
            debugPrint(
              'Error reading dropped item: '
              '${AppDiagnosticLogger.instance.redact('$e')}',
            );
          } finally {
            await stopMacosBookmarkIfStarted(idx);
            scrubbedIndices.add(idx);
            _scrubMacOSPromiseDropIfNeeded(xfile);
          }
        }
      } finally {
        if (dropWebScoped != null && dropWebScoped.ownsSession) {
          if (!dropWebScoped.session.isDisposed) {
            dropWebScoped.session.dispose();
          }
          if (dropWebGroupId != null && RustLib.instance.initialized) {
            try {
              S3NomiSession.releaseTransferGroup(
                transferGroupId: dropWebGroupId,
              );
            } catch (_) {}
          }
        }
      }

      if (singleFilesUploadedCount > 0 &&
          isSameBucketSession(initialBucket, initialBucketGen) &&
          !session.isDisposed &&
          session.isGatewaySessionActive() &&
          !session.isOobRecoveryOnly() &&
          initialBucket.trim().isNotEmpty) {
        try {
          await session.advanceActiveBucketVaultEpoch(bucket: initialBucket);
          if (isSameBucketSession(initialBucket, initialBucketGen)) {
            unawaited(AppPersistenceService.instance.persistVaultEpochState());
          }
        } catch (e, st) {
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'explorer_drag_drop',
            stackTrace: st,
          );
          dropError ??= context.mounted
              ? S3nomiErrorFormatter.format(e, context.l10n)
              : S3nomiErrorFormatter.cleanMessage(e);
          debugPrint(
            'Error advancing vault epoch after drop: '
            '${AppDiagnosticLogger.instance.redact('$e')}',
          );
        }
      }
      if (!context.mounted ||
          !isSameBucketSession(initialBucket, initialBucketGen)) {
        return;
      }
      unawaited(syncGatewayAfterDrop());
      final l10n = context.l10n;
      if (dropError != null) {
        final redactedDropError = AppDiagnosticLogger.instance.redact(
          dropError,
        );
        debugPrint('Drop upload failed: $redactedDropError');
        logStderr('Drop upload failed: $redactedDropError');
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: AppKeys.snackbarDropError,
            content: SelectableText(l10n.dropUploadFailedSnackbar(dropError)),
            backgroundColor: Colors.red.shade800,
            duration: const Duration(seconds: 45),
            action: SnackBarAction(
              label: l10n.dismissUpper,
              textColor: Colors.white,
              onPressed: () => messenger.hideCurrentSnackBar(),
            ),
          ),
        );
        AppAccessibility.announce(
          context,
          l10n.dropUploadFailedSnackbar(dropError),
        );
      } else if (uploadedCount > 0) {
        final targetLabel = initialPrefix.isEmpty
            ? l10n.rootCrumbLabel
            : initialPrefix;
        if (partialErrorCount == 0) {
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: AppKeys.snackbarDropSuccess,
              content: Text(
                l10n.dropUploadSuccessSnackbar(uploadedCount, targetLabel),
              ),
              backgroundColor: Colors.green,
            ),
          );
        }
        AppAccessibility.announce(
          context,
          l10n.dropUploadSuccessAnnouncement(uploadedCount, targetLabel),
        );
      }
    } finally {
      for (final idx in startedMacosBookmarks.keys.toList()) {
        await stopMacosBookmarkIfStarted(idx);
      }
      // Guarantee all macOS file-promise `/Drops/` temp files materialized by
      // `desktop_drop` are scrubbed even if `!isActive` returned early or
      // `isSameBucketSession` aborted mid-batch.
      for (int idx = 0; idx < detail.files.length; idx++) {
        if (!scrubbedIndices.contains(idx)) {
          _scrubMacOSPromiseDropIfNeeded(detail.files[idx]);
        }
      }
    }
  }
}

/// Visual banner rendered above the breadcrumbs when an OS/browser drag hover
/// is active over Storage Explorer.
class ExplorerDropHoverBanner extends StatelessWidget {
  final String currentPrefix;

  const ExplorerDropHoverBanner({super.key, required this.currentPrefix});

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final colorScheme = Theme.of(context).colorScheme;
    final targetLabel = currentPrefix.isEmpty
        ? l10n.rootCrumbLabel
        : currentPrefix;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 12),
      margin: const EdgeInsets.only(bottom: 12),
      decoration: BoxDecoration(
        color: colorScheme.primaryContainer.withAlpha(140),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(Icons.file_download, color: colorScheme.primary),
          const SizedBox(width: 8),
          Flexible(
            child: Text(
              l10n.dropToUploadBanner(targetLabel),
              textAlign: TextAlign.center,
              style: TextStyle(
                fontWeight: FontWeight.bold,
                color: colorScheme.primary,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
