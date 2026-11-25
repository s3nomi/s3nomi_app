import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../models/folder_transfer_models.dart';
import '../../utils/s3nomi_ffi_validators.dart';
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
      label: l10n.scanningFolderSemantic(folderName),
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
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
                          ),
                          overflow: TextOverflow.ellipsis,
                        ),
                        const SizedBox(height: 2),
                        Text(
                          l10n.scanningDirectorySubtitle,
                          style: TextStyle(
                            fontSize: 11,
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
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
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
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
    final displayName = _resolveTransferFolderDisplayName(
      item.key,
      currentPrefix,
    );
    final percent = (item.progress * 100).clamp(0, 100).toInt();
    final isErrorStatus =
        item.isErrorStatus || item.status.startsWith('Error ');
    final statusText = (isErrorStatus || item.hasCustomStatus)
        ? item.status
        : (item.totalFiles > 0
              ? l10n.filesConfirmedProgress(
                  item.completedFiles,
                  item.totalFiles,
                  percent,
                )
              : (item.status == 'Synchronizing with Autonomi...'
                    ? l10n.synchronizingWithAutonomiStatus
                    : item.status));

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

    final chevronIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.chevron_right,
            size: 14,
            color: cupertino.CupertinoColors.systemGrey,
          )
        : (isFluent
              ? const Icon(
                  fluent.FluentIcons.chevron_right,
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
      label: l10n.syncingFolderSemantic(displayName, statusText),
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
                                  fontFamily: isCupertino
                                      ? '.SF Pro Text'
                                      : (isFluent ? 'Segoe UI' : null),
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
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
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
                                fontFamily: isCupertino
                                    ? '.SF Pro Text'
                                    : (isFluent ? 'Segoe UI' : null),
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
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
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
    final isDark = isCupertino
        ? cupertino.CupertinoTheme.of(context).brightness == Brightness.dark
        : (isFluent
              ? fluent.FluentTheme.maybeOf(context)?.brightness ==
                    Brightness.dark
              : Theme.of(context).brightness == Brightness.dark);
    final tealFg = isDark ? Colors.tealAccent.shade200 : Colors.teal.shade800;
    final displayName = _resolveTransferFolderDisplayName(
      item.key,
      currentPrefix,
    );
    final percent = (item.progress * 100).clamp(0, 100).toInt();
    final statusText = item.totalFiles > 0 && item.progress < 1.0
        ? l10n.filesDownloadedProgress(
            item.completedFiles,
            item.totalFiles,
            percent,
          )
        : (item.status == 'Downloaded empty folder (100%)'
              ? l10n.downloadedEmptyFolderStatus
              : item.status);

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
      label: l10n.downloadingFolderSemantic(
        displayName,
        item.destinationPath ?? 'disk',
        statusText,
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
                                  fontFamily: isCupertino
                                      ? '.SF Pro Text'
                                      : (isFluent ? 'Segoe UI' : null),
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
                                    fontFamily: isCupertino
                                        ? '.SF Pro Text'
                                        : (isFluent ? 'Segoe UI' : null),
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
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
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
                                fontFamily: isCupertino
                                    ? '.SF Pro Text'
                                    : (isFluent ? 'Segoe UI' : null),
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
                            fontFamily: isCupertino
                                ? '.SF Pro Text'
                                : (isFluent ? 'Segoe UI' : null),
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
    final isDark = isCupertino
        ? cupertino.CupertinoTheme.of(context).brightness == Brightness.dark
        : (isFluent
              ? fluent.FluentTheme.maybeOf(context)?.brightness ==
                    Brightness.dark
              : Theme.of(context).brightness == Brightness.dark);
    final redFg = isDark ? Colors.redAccent.shade100 : Colors.red.shade800;
    final displayName = _resolveTransferFolderDisplayName(
      item.key,
      currentPrefix,
    );
    final percent = (item.progress * 100).clamp(0, 100).toInt();
    final statusText = item.totalFiles > 0
        ? l10n.itemsDeletedProgress(item.deletedFiles, item.totalFiles, percent)
        : item.status;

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
      label: l10n.deletingFolderSemantic(displayName, statusText),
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
                          fontFamily: isCupertino
                              ? '.SF Pro Text'
                              : (isFluent ? 'Segoe UI' : null),
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        statusText,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: redFg,
                          fontFamily: isCupertino
                              ? '.SF Pro Text'
                              : (isFluent ? 'Segoe UI' : null),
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
                              fontFamily: isCupertino
                                  ? '.SF Pro Text'
                                  : (isFluent ? 'Segoe UI' : null),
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
                          fontFamily: isCupertino
                              ? '.SF Pro Text'
                              : (isFluent ? 'Segoe UI' : null),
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
