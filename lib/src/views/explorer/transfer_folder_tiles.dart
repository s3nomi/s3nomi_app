import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../models/folder_transfer_models.dart';
import '../../utils/accessibility.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import '../../widgets/pulsing_progress_bar.dart';
import '../../constants/widget_keys.dart';

/// Renders a folder tile currently undergoing directory tree pre-scanning.
class ScanningFolderTile extends StatelessWidget {
  final String folderName;
  final bool isCupertino;
  final bool isFluent;

  const ScanningFolderTile({
    super.key,
    required this.folderName,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final fontFamily = AdaptiveShellStyle.fontFamilyFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final folderIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.folder_open,
            color: cupertino.CupertinoColors.systemYellow,
            size: 26,
          )
        : (isFluent
              ? const Icon(
                  fluent.FluentIcons.folder_open,
                  color: Colors.amber,
                  size: 26,
                )
              : const Icon(Icons.folder_open, color: Colors.amber, size: 26));

    final Widget scanningSpinner = isCupertino
        ? cupertino.CupertinoActivityIndicator(
            key: AppKeys.scanningProgress(folderName),
            radius: 7,
          )
        : (isFluent
              ? SizedBox(
                  width: 14,
                  height: 14,
                  child: fluent.ProgressRing(
                    key: AppKeys.scanningProgress(folderName),
                    strokeWidth: 2,
                  ),
                )
              : SizedBox(
                  width: 14,
                  height: 14,
                  child: CircularProgressIndicator(
                    key: AppKeys.scanningProgress(folderName),
                    strokeWidth: 2,
                    valueColor: AlwaysStoppedAnimation<Color>(
                      theme.colorScheme.primary,
                    ),
                  ),
                ));

    return Semantics(
      container: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.scanningFolderSemantic(folderName),
      ),
      child: Card(
        key: AppKeys.scanningCard(folderName),
        margin: const EdgeInsets.symmetric(vertical: 4),
        elevation: isCupertino ? 0 : (isFluent ? 0 : 2),
        color: isCupertino
            ? cupertino.CupertinoColors.systemBackground
                  .resolveFrom(context)
                  .withAlpha(180)
            : theme.colorScheme.surfaceContainerHighest.withAlpha(180),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(
            color: isCupertino
                ? cupertino.CupertinoColors.systemBlue.withAlpha(120)
                : theme.colorScheme.primary.withAlpha(120),
            width: 1.5,
          ),
        ),
        child: Padding(
          padding: const EdgeInsets.all(12.0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  folderIcon,
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          folderName,
                          style: TextStyle(
                            fontWeight: FontWeight.bold,
                            fontSize: 14,
                            fontFamily: fontFamily,
                          ),
                          overflow: TextOverflow.ellipsis,
                        ),
                        const SizedBox(height: 2),
                        Text(
                          l10n.scanningDirectorySubtitle,
                          style: TextStyle(
                            fontSize: 11,
                            fontFamily: fontFamily,
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                      ],
                    ),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 10,
                      vertical: 6,
                    ),
                    decoration: BoxDecoration(
                      color: theme.colorScheme.primary.withAlpha(30),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        scanningSpinner,
                        const SizedBox(width: 8),
                        Text(
                          l10n.scanningBadge,
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.bold,
                            fontFamily: fontFamily,
                            color: theme.colorScheme.primary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              ClipRRect(
                borderRadius: BorderRadius.circular(4),
                child: LinearProgressIndicator(
                  minHeight: 4,
                  backgroundColor: theme.colorScheme.surfaceContainerHighest,
                  valueColor: AlwaysStoppedAnimation<Color>(
                    theme.colorScheme.primary.withAlpha(150),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

String _resolveTransferFolderDisplayName(String key, String currentPrefix) {
  final cleanKey = s3NormalizeFolderPrefix(key);
  final cleanPrefix = s3NormalizeFolderPrefix(currentPrefix);
  if (cleanKey.isNotEmpty &&
      cleanKey.startsWith(cleanPrefix) &&
      cleanKey.length > cleanPrefix.length) {
    return cleanKey.substring(cleanPrefix.length);
  }
  final segments = key.split('/').where((s) => s.isNotEmpty).toList();
  return segments.isNotEmpty ? '${segments.last}/' : key;
}

String _resolveUploadingStatusText(
  UploadingFolderItem item,
  String displayName,
  int percent,
  AppLocalizations l10n,
) {
  switch (item.phase) {
    case FolderTransferPhase.preparing:
    case FolderTransferPhase.synchronizingAutonomi:
    case FolderTransferPhase.inProgress:
    case FolderTransferPhase.completed:
      return item.totalFiles > 0
          ? l10n.filesConfirmedProgress(
              item.completedFiles,
              item.totalFiles,
              percent,
            )
          : l10n.synchronizingWithAutonomiStatus;
    case FolderTransferPhase.folderSpooled:
    case FolderTransferPhase.completedEmpty:
      return l10n.folderSpooledStatus;
    case FolderTransferPhase.datamapConfirmed:
      return l10n.datamapConfirmedStatus(
        item.latestDatamap ?? item.resultMeta?.dataMap ?? '',
      );
    case FolderTransferPhase.completedSpooled:
      return l10n.uploadedFilesToDiskStatus(item.completedFiles);
    case FolderTransferPhase.completedCommitted:
      return l10n.uploadedFilesIntoFolderStatus(
        item.completedFiles,
        item.targetFolderName ?? displayName,
      );
    case FolderTransferPhase.failed:
      final detail = item.errorDetail;
      if (detail == null) {
        return l10n.errorInternal;
      }
      final formatted = S3nomiErrorFormatter.format(
        detail.error,
        l10n,
        errorCode: detail.errorCode,
      );
      final fileName = detail.fileName;
      return (fileName != null && fileName.isNotEmpty)
          ? l10n.uploadingFolderFileError(fileName, formatted)
          : formatted;
  }
}

/// Renders a folder tile actively uploading files into Autonomi.
class UploadingFolderTile extends StatelessWidget {
  final UploadingFolderItem item;
  final String currentPrefix;
  final bool isCupertino;
  final bool isFluent;
  final VoidCallback onTap;
  final Key? indicatorKey;

  const UploadingFolderTile({
    super.key,
    required this.item,
    required this.currentPrefix,
    required this.isCupertino,
    required this.isFluent,
    required this.onTap,
    this.indicatorKey,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final fontFamily = AdaptiveShellStyle.fontFamilyFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final displayName = _resolveTransferFolderDisplayName(
      item.key,
      currentPrefix,
    );
    final percent = (item.progress * 100).clamp(0, 100).toInt();
    final statusText = _resolveUploadingStatusText(
      item,
      displayName,
      percent,
      l10n,
    );

    final folderZipIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.folder_badge_plus,
            color: cupertino.CupertinoColors.systemYellow,
            size: 28,
          )
        : (isFluent
              ? const Icon(
                  fluent.FluentIcons.folder,
                  color: Colors.amber,
                  size: 28,
                )
              : const Icon(
                  Icons.folder_zip_outlined,
                  color: Colors.amber,
                  size: 28,
                ));

    final isRtl = Directionality.of(context) == TextDirection.rtl;
    final chevronIcon = isCupertino
        ? Icon(
            isRtl
                ? cupertino.CupertinoIcons.chevron_left
                : cupertino.CupertinoIcons.chevron_right,
            size: 14,
            color: cupertino.CupertinoColors.systemGrey,
          )
        : (isFluent
              ? Icon(
                  isRtl
                      ? fluent.FluentIcons.chevron_left
                      : fluent.FluentIcons.chevron_right,
                  size: 12,
                  color: Colors.grey,
                )
              : const Icon(Icons.chevron_right, size: 16, color: Colors.grey));

    final spinner = isCupertino
        ? const cupertino.CupertinoActivityIndicator(radius: 6)
        : (isFluent
              ? const SizedBox(
                  width: 12,
                  height: 12,
                  child: fluent.ProgressRing(strokeWidth: 2),
                )
              : const SizedBox(
                  width: 12,
                  height: 12,
                  child: CircularProgressIndicator(strokeWidth: 2),
                ));

    return Semantics(
      container: true,
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.syncingFolderSemantic(displayName, statusText),
      ),
      child: InkWell(
        key: AppKeys.uploadingFolderTile(item.key),
        borderRadius: BorderRadius.circular(8),
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          decoration: BoxDecoration(
            color: Theme.of(context).colorScheme.primaryContainer.withAlpha(30),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(
              color: Theme.of(context).colorScheme.primary.withAlpha(80),
            ),
          ),
          margin: const EdgeInsets.symmetric(vertical: 4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  folderZipIcon,
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Flexible(
                              child: Text(
                                displayName,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontWeight: FontWeight.bold,
                                  fontSize: 15,
                                  fontFamily: fontFamily,
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            chevronIcon,
                          ],
                        ),
                        const SizedBox(height: 2),
                        Text(
                          statusText,
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            fontFamily: fontFamily,
                            color: Theme.of(context).colorScheme.primary,
                          ),
                        ),
                        if (item.latestDatamap != null &&
                            item.latestDatamap!.isNotEmpty)
                          Padding(
                            padding: const EdgeInsets.only(top: 2.0),
                            child: Text(
                              l10n.datamapLabel(
                                item.latestDatamap!.length > 28
                                    ? '${item.latestDatamap!.substring(0, 28)}...'
                                    : item.latestDatamap!,
                              ),
                              style: TextStyle(
                                fontSize: 11,
                                fontFamily: 'monospace',
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                            ),
                          ),
                        if (item.currentFileName != null &&
                            item.currentFileName!.isNotEmpty)
                          Padding(
                            padding: const EdgeInsets.only(top: 2.0),
                            child: Text(
                              l10n.uploadingFileLabel(item.currentFileName!),
                              style: TextStyle(
                                fontSize: 11,
                                fontFamily: fontFamily,
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: Theme.of(context).colorScheme.primary
                          .withAlpha(40),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        spinner,
                        const SizedBox(width: 6),
                        Text(
                          '$percent%',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.bold,
                            fontFamily: fontFamily,
                            color: Theme.of(context).colorScheme.primary,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              PulsingProgressBar(
                key: AppKeys.pulsingBar(item.key),
                indicatorKey:
                    indicatorKey ?? AppKeys.folderSyncUploadProgress(item.key),
                value: item.progress,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

String _resolveDownloadingStatusText(
  DownloadingFolderItem item,
  int percent,
  AppLocalizations l10n,
) {
  switch (item.phase) {
    case FolderTransferPhase.preparing:
      if (item.totalFiles > 0) {
        return item.progress < 1.0
            ? l10n.filesDownloadedProgress(
                item.processedFiles,
                item.totalFiles,
                percent,
              )
            : l10n.filesDownloadedProgress(
                item.completedFiles,
                item.totalFiles,
                100,
              );
      }
      return l10n.preparingDownloadStatus;
    case FolderTransferPhase.inProgress:
    case FolderTransferPhase.synchronizingAutonomi:
      return item.totalFiles > 0
          ? l10n.filesDownloadedProgress(
              item.processedFiles,
              item.totalFiles,
              percent,
            )
          : l10n.preparingDownloadStatus;
    case FolderTransferPhase.completed:
    case FolderTransferPhase.folderSpooled:
    case FolderTransferPhase.datamapConfirmed:
    case FolderTransferPhase.completedSpooled:
    case FolderTransferPhase.completedCommitted:
      return item.totalFiles > 0
          ? l10n.filesDownloadedProgress(
              item.completedFiles,
              item.totalFiles,
              100,
            )
          : l10n.downloadedEmptyFolderStatus;
    case FolderTransferPhase.completedEmpty:
      return l10n.downloadedEmptyFolderStatus;
    case FolderTransferPhase.failed:
      if (item.failedFiles > 0) {
        return l10n.downloadedWithFailuresStatus(
          item.completedFiles,
          item.failedFiles,
        );
      }
      final detail = item.errorDetail;
      if (detail != null) {
        return S3nomiErrorFormatter.format(
          detail.error,
          l10n,
          errorCode: detail.errorCode,
        );
      }
      return l10n.errorInternal;
  }
}

/// Renders a folder tile actively downloading files to local storage.
class DownloadingFolderTile extends StatelessWidget {
  final DownloadingFolderItem item;
  final String currentPrefix;
  final bool isCupertino;
  final bool isFluent;
  final VoidCallback? onTap;

  const DownloadingFolderTile({
    super.key,
    required this.item,
    required this.currentPrefix,
    required this.isCupertino,
    required this.isFluent,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final isDark = style.isDark;
    final fontFamily = style.fontFamily;
    final tealFg = isDark ? Colors.tealAccent.shade200 : Colors.teal.shade800;
    final displayName = _resolveTransferFolderDisplayName(
      item.key,
      currentPrefix,
    );
    final percent = (item.progress * 100).clamp(0, 100).toInt();
    final statusText = _resolveDownloadingStatusText(item, percent, l10n);

    final downloadIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.cloud_download,
            color: cupertino.CupertinoColors.systemTeal,
            size: 28,
          )
        : (isFluent
              ? Icon(fluent.FluentIcons.download, color: tealFg, size: 28)
              : Icon(Icons.downloading, color: tealFg, size: 28));

    final spinner = isCupertino
        ? const cupertino.CupertinoActivityIndicator(radius: 6)
        : (isFluent
              ? const SizedBox(
                  width: 12,
                  height: 12,
                  child: fluent.ProgressRing(strokeWidth: 2),
                )
              : SizedBox(
                  width: 12,
                  height: 12,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    valueColor: AlwaysStoppedAnimation<Color>(tealFg),
                  ),
                ));

    final checkIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.check_mark_circled_solid,
            size: 14,
            color: cupertino.CupertinoColors.systemTeal,
          )
        : (isFluent
              ? Icon(
                  fluent.FluentIcons.completed_solid,
                  size: 14,
                  color: tealFg,
                )
              : Icon(Icons.check_circle, size: 14, color: tealFg));

    return Semantics(
      container: true,
      button: onTap != null,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.downloadingFolderSemantic(
          displayName,
          item.destinationPath ?? l10n.defaultDownloadDestinationDisk,
          statusText,
        ),
      ),
      child: InkWell(
        key: AppKeys.downloadingFolderTile(item.key),
        borderRadius: BorderRadius.circular(8),
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
          decoration: BoxDecoration(
            color: Colors.teal.withAlpha(25),
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: Colors.teal.withAlpha(80)),
          ),
          margin: const EdgeInsets.symmetric(vertical: 4),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  downloadIcon,
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Flexible(
                              child: Text(
                                displayName,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(
                                  fontWeight: FontWeight.bold,
                                  fontSize: 15,
                                  fontFamily: fontFamily,
                                ),
                              ),
                            ),
                            if (item.destinationPath != null) ...[
                              const SizedBox(width: 8),
                              Flexible(
                                child: Text(
                                  '→ ${item.destinationPath}',
                                  style: TextStyle(
                                    fontSize: 11,
                                    color: Theme.of(context)
                                        .colorScheme
                                        .onSurfaceVariant,
                                    fontFamily: fontFamily,
                                  ),
                                  overflow: TextOverflow.ellipsis,
                                ),
                              ),
                            ],
                          ],
                        ),
                        const SizedBox(height: 2),
                        Text(
                          statusText,
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            color: tealFg,
                            fontFamily: fontFamily,
                          ),
                        ),
                        if (item.currentFileName != null &&
                            item.currentFileName!.isNotEmpty)
                          Padding(
                            padding: const EdgeInsets.only(top: 2.0),
                            child: Text(
                              l10n.downloadingFileLabel(item.currentFileName!),
                              style: TextStyle(
                                fontSize: 11,
                                fontFamily: fontFamily,
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 4,
                    ),
                    decoration: BoxDecoration(
                      color: Colors.teal.withAlpha(40),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        if (percent < 100) ...[
                          spinner,
                          const SizedBox(width: 6),
                        ] else ...[
                          checkIcon,
                          const SizedBox(width: 4),
                        ],
                        Text(
                          '$percent%',
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.bold,
                            color: tealFg,
                            fontFamily: fontFamily,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              ClipRRect(
                borderRadius: BorderRadius.circular(4),
                child: LinearProgressIndicator(
                  key: AppKeys.folderDownloadProgressBar(item.key),
                  value: item.progress,
                  minHeight: 6,
                  backgroundColor: Colors.teal.withAlpha(30),
                  valueColor: AlwaysStoppedAnimation<Color>(tealFg),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

String _resolveDeletingStatusText(
  DeletingFolderItem item,
  int percent,
  AppLocalizations l10n,
) {
  switch (item.phase) {
    case FolderTransferPhase.preparing:
    case FolderTransferPhase.inProgress:
    case FolderTransferPhase.synchronizingAutonomi:
    case FolderTransferPhase.folderSpooled:
    case FolderTransferPhase.datamapConfirmed:
    case FolderTransferPhase.completedSpooled:
    case FolderTransferPhase.completedCommitted:
    case FolderTransferPhase.completed:
    case FolderTransferPhase.completedEmpty:
      return item.totalFiles > 0
          ? l10n.itemsDeletedProgress(
              item.deletedFiles,
              item.totalFiles,
              percent,
            )
          : l10n.preparingDeletionStatus;
    case FolderTransferPhase.failed:
      final detail = item.errorDetail;
      if (detail != null) {
        return S3nomiErrorFormatter.format(
          detail.error,
          l10n,
          errorCode: detail.errorCode,
        );
      }
      return l10n.errorInternal;
  }
}

/// Renders a folder tile actively deleting objects from S3 / Autonomi.
class DeletingFolderTile extends StatelessWidget {
  final DeletingFolderItem item;
  final String currentPrefix;
  final bool isCupertino;
  final bool isFluent;

  const DeletingFolderTile({
    super.key,
    required this.item,
    required this.currentPrefix,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final isDark = style.isDark;
    final fontFamily = style.fontFamily;
    final redFg = isDark ? Colors.redAccent.shade100 : Colors.red.shade800;
    final displayName = _resolveTransferFolderDisplayName(
      item.key,
      currentPrefix,
    );
    final percent = (item.progress * 100).clamp(0, 100).toInt();
    final statusText = _resolveDeletingStatusText(item, percent, l10n);

    final deleteIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.trash,
            color: cupertino.CupertinoColors.systemRed,
            size: 28,
          )
        : (isFluent
              ? Icon(fluent.FluentIcons.delete, color: redFg, size: 28)
              : Icon(Icons.delete_sweep_outlined, color: redFg, size: 28));

    final spinner = isCupertino
        ? const cupertino.CupertinoActivityIndicator(radius: 6)
        : (isFluent
              ? const SizedBox(
                  width: 12,
                  height: 12,
                  child: fluent.ProgressRing(strokeWidth: 2),
                )
              : SizedBox(
                  width: 12,
                  height: 12,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    valueColor: AlwaysStoppedAnimation<Color>(redFg),
                  ),
                ));

    return Semantics(
      container: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.deletingFolderSemantic(displayName, statusText),
      ),
      child: Container(
        key: AppKeys.deletingFolderTile(item.key),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        decoration: BoxDecoration(
          color: Colors.red.withAlpha(25),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: Colors.red.withAlpha(80)),
        ),
        margin: const EdgeInsets.symmetric(vertical: 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                deleteIcon,
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        displayName,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontWeight: FontWeight.bold,
                          fontSize: 15,
                          fontFamily: fontFamily,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        statusText,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: redFg,
                          fontFamily: fontFamily,
                        ),
                      ),
                      if (item.currentFileName != null &&
                          item.currentFileName!.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 2.0),
                          child: Text(
                            l10n.deletingFileLabel(item.currentFileName!),
                            style: TextStyle(
                              fontSize: 11,
                              fontFamily: fontFamily,
                              color: Theme.of(context)
                                  .colorScheme
                                  .onSurfaceVariant,
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    color: Colors.red.withAlpha(40),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      spinner,
                      const SizedBox(width: 6),
                      Text(
                        '$percent%',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.bold,
                          color: redFg,
                          fontFamily: fontFamily,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            ClipRRect(
              borderRadius: BorderRadius.circular(4),
              child: LinearProgressIndicator(
                key: AppKeys.folderDeleteProgressBar(item.key),
                value: item.progress,
                minHeight: 6,
                backgroundColor: Colors.red.withAlpha(30),
                valueColor: AlwaysStoppedAnimation<Color>(redFg),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
