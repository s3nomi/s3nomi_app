import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/s3nomi_ffi_validators.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Actions available from the folder row context / options popup menu.
enum ExplorerFolderMenuAction { open, download, downloadRawCiphertext, delete }

/// Actions available from the object row context / options popup menu.
enum ExplorerFileMenuAction {
  download,
  downloadRawCiphertext,
  share,
  inspect,
  delete,
}

/// Returns `true` strictly when [item] is a standalone 1-object committed
/// Autonomi DataMap eligible for `S3S\x01` link sharing (`35.3`).
bool isObjectShareable(ObjectMetadata item) =>
    !item.key.endsWith('/') &&
    item.isStandalone &&
    item.batchOffset == BigInt.zero &&
    s3IsCommittedDatamap(item.dataMap);

/// Returns `true` when [item] is a standalone object still spooled on the
/// gateway waiting for its decentralized Autonomi commit before sharing (`43.2`).
bool isObjectSharePendingCommit(ObjectMetadata item) =>
    !item.key.endsWith('/') &&
    item.isStandalone &&
    item.batchOffset == BigInt.zero &&
    !s3IsCommittedDatamap(item.dataMap);

RelativeRect _resolvePopupMenuPosition(
  BuildContext context,
  Offset globalPosition,
) {
  final overlay =
      Overlay.maybeOf(context)?.context.findRenderObject() as RenderBox?;
  return overlay != null
      ? RelativeRect.fromRect(
          globalPosition & Size.zero,
          Offset.zero & overlay.size,
        )
      : RelativeRect.fromLTRB(
          globalPosition.dx,
          globalPosition.dy,
          globalPosition.dx,
          globalPosition.dy,
        );
}

/// Displays the adaptive popup context menu for a folder row and returns the
/// selected [ExplorerFolderMenuAction] (or `null` if dismissed).
Future<ExplorerFolderMenuAction?> showExplorerFolderContextMenu({
  required BuildContext context,
  required Offset globalPosition,
  required bool isCupertino,
  required bool isFluent,
  bool isReadOnly = false,
  bool isRawCiphertextOnly = false,
}) {
  final openIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.folder_open,
          size: 20,
          color: Colors.amber,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.folder_open,
                size: 18,
                color: Colors.amber,
              )
            : const Icon(Icons.folder_open, size: 20, color: Colors.amber));
  final downloadFolderIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.cloud_download,
          size: 20,
          color: Colors.blueAccent,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.download,
                size: 18,
                color: Colors.blueAccent,
              )
            : const Icon(
                Icons.download_for_offline_outlined,
                size: 20,
                color: Colors.blueAccent,
              ));
  final deleteFolderIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.trash,
          size: 20,
          color: Colors.redAccent,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.delete,
                size: 18,
                color: Colors.redAccent,
              )
            : const Icon(
                Icons.delete_outline,
                size: 20,
                color: Colors.redAccent,
              ));

  final rawCiphertextFolderIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.lock_shield,
          size: 20,
          color: Colors.deepPurpleAccent,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.encryption,
                size: 18,
                color: Colors.deepPurpleAccent,
              )
            : const Icon(
                Icons.enhanced_encryption_outlined,
                size: 20,
                color: Colors.deepPurpleAccent,
              ));

  final l10n = context.l10n;
  return showMenu<ExplorerFolderMenuAction>(
    context: context,
    position: _resolvePopupMenuPosition(context, globalPosition),
    items: [
      PopupMenuItem<ExplorerFolderMenuAction>(
        key: AppKeys.menuItemOpenFolder,
        value: ExplorerFolderMenuAction.open,
        child: Row(
          children: [
            openIcon,
            const SizedBox(width: 12),
            Expanded(child: Text(l10n.openFolderMenu)),
          ],
        ),
      ),
      if (!isRawCiphertextOnly)
        PopupMenuItem<ExplorerFolderMenuAction>(
          key: AppKeys.menuItemDownloadFolder,
          value: ExplorerFolderMenuAction.download,
          child: Row(
            children: [
              downloadFolderIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.downloadFolderMenu)),
            ],
          ),
        ),
      PopupMenuItem<ExplorerFolderMenuAction>(
        key: AppKeys.menuFolderDownloadRawCiphertext,
        value: ExplorerFolderMenuAction.downloadRawCiphertext,
        child: Row(
          children: [
            rawCiphertextFolderIcon,
            const SizedBox(width: 12),
            Expanded(child: Text(l10n.downloadRawCiphertextAction)),
          ],
        ),
      ),
      if (!isReadOnly)
        PopupMenuItem<ExplorerFolderMenuAction>(
          key: AppKeys.menuItemDeleteFolder,
          value: ExplorerFolderMenuAction.delete,
          child: Row(
            children: [
              deleteFolderIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.deleteFolderMenu)),
            ],
          ),
        ),
    ],
  );
}

/// Displays the adaptive popup context menu for an object row and returns the
/// selected [ExplorerFileMenuAction] (or `null` if dismissed).
Future<ExplorerFileMenuAction?> showExplorerFileContextMenu({
  required BuildContext context,
  required Offset globalPosition,
  required bool isCupertino,
  required bool isFluent,
  bool isReadOnly = false,
  bool isRawCiphertextOnly = false,
  bool canShare = false,
  bool isSharePendingCommit = false,
}) {
  final downloadFileIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.cloud_download,
          size: 20,
          color: Colors.blueAccent,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.download,
                size: 18,
                color: Colors.blueAccent,
              )
            : const Icon(
                Icons.download_for_offline_outlined,
                size: 20,
                color: Colors.blueAccent,
              ));
  final shareFileIcon = isCupertino
      ? const Icon(cupertino.CupertinoIcons.share, size: 20, color: Colors.teal)
      : (isFluent
            ? const Icon(fluent.FluentIcons.share, size: 18, color: Colors.teal)
            : const Icon(Icons.share_outlined, size: 20, color: Colors.teal));
  final inspectFileIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.graph_square,
          size: 20,
          color: Colors.teal,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.analytics_view,
                size: 18,
                color: Colors.teal,
              )
            : const Icon(
                Icons.analytics_outlined,
                size: 20,
                color: Colors.teal,
              ));
  final deleteFileIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.trash,
          size: 20,
          color: Colors.redAccent,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.delete,
                size: 18,
                color: Colors.redAccent,
              )
            : const Icon(
                Icons.delete_outline,
                size: 20,
                color: Colors.redAccent,
              ));

  final rawCiphertextFileIcon = isCupertino
      ? const Icon(
          cupertino.CupertinoIcons.lock_shield,
          size: 20,
          color: Colors.deepPurpleAccent,
        )
      : (isFluent
            ? const Icon(
                fluent.FluentIcons.encryption,
                size: 18,
                color: Colors.deepPurpleAccent,
              )
            : const Icon(
                Icons.enhanced_encryption_outlined,
                size: 20,
                color: Colors.deepPurpleAccent,
              ));

  final l10n = context.l10n;
  return showMenu<ExplorerFileMenuAction>(
    context: context,
    position: _resolvePopupMenuPosition(context, globalPosition),
    items: [
      if (!isRawCiphertextOnly)
        PopupMenuItem<ExplorerFileMenuAction>(
          key: AppKeys.menuItemDownloadFile,
          value: ExplorerFileMenuAction.download,
          child: Row(
            children: [
              downloadFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.downloadFileMenu)),
            ],
          ),
        ),
      PopupMenuItem<ExplorerFileMenuAction>(
        key: AppKeys.menuItemDownloadRawCiphertext,
        value: ExplorerFileMenuAction.downloadRawCiphertext,
        child: Row(
          children: [
            rawCiphertextFileIcon,
            const SizedBox(width: 12),
            Expanded(child: Text(l10n.downloadRawCiphertextAction)),
          ],
        ),
      ),
      if (canShare && !isReadOnly && !isSharePendingCommit)
        PopupMenuItem<ExplorerFileMenuAction>(
          key: AppKeys.menuItemShareFile,
          value: ExplorerFileMenuAction.share,
          child: Row(
            children: [
              shareFileIcon,
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  l10n.shareLinkMenu,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
        ),
      PopupMenuItem<ExplorerFileMenuAction>(
        key: AppKeys.menuItemInspectFile,
        value: ExplorerFileMenuAction.inspect,
        child: Row(
          children: [
            inspectFileIcon,
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                l10n.inspectCoordinatesMenu,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
      ),
      if (!isReadOnly)
        PopupMenuItem<ExplorerFileMenuAction>(
          key: AppKeys.menuItemDeleteFile,
          value: ExplorerFileMenuAction.delete,
          child: Row(
            children: [
              deleteFileIcon,
              const SizedBox(width: 12),
              Expanded(child: Text(l10n.deleteObjectMenu)),
            ],
          ),
        ),
    ],
  );
}

/// Shared 48x48dp trailing options button rendered on both [ExplorerFolderRow]
/// and [ExplorerObjectRow] across Material, Cupertino, and Fluent shells.
class ExplorerOptionsPopupButton extends StatelessWidget {
  final Key buttonKey;
  final FocusNode focusNode;
  final String tooltip;
  final String semanticLabel;
  final bool isCupertino;
  final bool isFluent;
  final void Function(BuildContext buttonContext, Offset globalAnchor)
  onPressedWithAnchor;

  const ExplorerOptionsPopupButton({
    super.key,
    required this.buttonKey,
    required this.focusNode,
    required this.tooltip,
    required this.semanticLabel,
    required this.isCupertino,
    required this.isFluent,
    required this.onPressedWithAnchor,
  });

  void _trigger(BuildContext buttonContext) {
    final box = buttonContext.findRenderObject() as RenderBox?;
    final pos = box != null
        ? box.localToGlobal(box.size.bottomLeft(Offset.zero))
        : Offset.zero;
    onPressedWithAnchor(buttonContext, pos);
  }

  @override
  Widget build(BuildContext context) {
    return Builder(
      builder: (btnContext) {
        final Widget button;
        if (isCupertino) {
          button = Tooltip(
            message: tooltip,
            child: cupertino.CupertinoButton(
              key: buttonKey,
              focusNode: focusNode,
              padding: EdgeInsets.zero,
              minimumSize: const Size(48, 48),
              onPressed: () => _trigger(btnContext),
              child: const Icon(
                cupertino.CupertinoIcons.ellipsis,
                color: cupertino.CupertinoColors.systemGrey,
                size: 20,
              ),
            ),
          );
        } else if (isFluent) {
          button = ConstrainedBox(
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            child: Tooltip(
              message: tooltip,
              child: fluent.IconButton(
                key: buttonKey,
                focusNode: focusNode,
                icon: const Icon(
                  fluent.FluentIcons.more,
                  color: Colors.grey,
                  size: 16,
                ),
                onPressed: () => _trigger(btnContext),
              ),
            ),
          );
        } else {
          button = IconButton(
            key: buttonKey,
            focusNode: focusNode,
            icon: const Icon(Icons.more_vert, color: Colors.grey),
            tooltip: tooltip,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: () => _trigger(btnContext),
          );
        }

        return Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            btnContext,
            semanticLabel,
          ),
          child: Focus(skipTraversal: true, child: button),
        );
      },
    );
  }
}

/// Standalone folder row widget in Storage Explorer.
class ExplorerFolderRow extends StatelessWidget {
  final int index;
  final String folder;
  final String currentPrefix;
  final AdaptiveShellStyle? adaptiveStyle;
  final FocusNode scopeFocusNode;
  final FocusNode tileFocusNode;
  final FocusNode optionsFocusNode;
  final ValueChanged<String> onOpenFolder;
  final void Function(
    BuildContext context,
    Offset globalPosition,
    FocusNode returnFocusNode,
  )
  onShowContextMenu;

  const ExplorerFolderRow({
    super.key,
    required this.index,
    required this.folder,
    required this.currentPrefix,
    this.adaptiveStyle,
    required this.scopeFocusNode,
    required this.tileFocusNode,
    required this.optionsFocusNode,
    required this.onOpenFolder,
    required this.onShowContextMenu,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = adaptiveStyle ?? context.adaptiveStyle;
    final isCupertino = style.isCupertino;
    final isFluent = style.isFluent;

    final cleanFolder = s3NormalizeFolderPrefix(folder);
    final cleanCurrent = s3NormalizeFolderPrefix(currentPrefix);
    final displayName =
        (cleanFolder.isNotEmpty && cleanFolder.startsWith(cleanCurrent))
        ? cleanFolder.substring(cleanCurrent.length)
        : folder;

    final folderIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.folder_fill,
            color: cupertino.CupertinoColors.systemYellow,
            size: 28,
          )
        : (isFluent
              ? const Icon(
                  fluent.FluentIcons.folder_fill,
                  color: Colors.amber,
                  size: 26,
                )
              : const Icon(Icons.folder, color: Colors.amber, size: 28));

    final isRtl = Directionality.of(context) == TextDirection.rtl;
    final chevronIcon = isCupertino
        ? Icon(
            isRtl
                ? cupertino.CupertinoIcons.chevron_left
                : cupertino.CupertinoIcons.chevron_right,
            size: 16,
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
              : const Icon(Icons.chevron_right, color: Colors.grey));

    return Semantics(
      container: true,
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.folderTileSemantic(displayName),
      ),
      child: Focus(
        focusNode: scopeFocusNode,
        skipTraversal: true,
        child: GestureDetector(
          key: AppKeys.folderGesture(index),
          behavior: HitTestBehavior.opaque,
          onSecondaryTapDown: (details) =>
              onShowContextMenu(context, details.globalPosition, tileFocusNode),
          onLongPressStart: (details) =>
              onShowContextMenu(context, details.globalPosition, tileFocusNode),
          child: ListTile(
            key: AppKeys.folderTile(index),
            focusNode: tileFocusNode,
            leading: folderIcon,
            title: Text(
              displayName,
              style: TextStyle(
                fontWeight: FontWeight.bold,
                fontSize: 15,
                fontFamily: style.fontFamily,
              ),
            ),
            subtitle: Text(
              l10n.folderTileSubtitle(folder),
              style: TextStyle(fontSize: 12, fontFamily: style.fontFamily),
            ),
            onTap: () => onOpenFolder(folder),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                ExplorerOptionsPopupButton(
                  buttonKey: AppKeys.folderOptions(index),
                  focusNode: optionsFocusNode,
                  tooltip: l10n.folderOptionsTooltip,
                  semanticLabel: l10n.optionsForFolderSemantic(displayName),
                  isCupertino: isCupertino,
                  isFluent: isFluent,
                  onPressedWithAnchor: (btnContext, pos) =>
                      onShowContextMenu(btnContext, pos, optionsFocusNode),
                ),
                chevronIcon,
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Standalone S3 object row widget in Storage Explorer.
class ExplorerObjectRow extends StatelessWidget {
  final int index;
  final ObjectMetadata item;
  final String currentPrefix;
  final AdaptiveShellStyle? adaptiveStyle;
  final FocusNode scopeFocusNode;
  final FocusNode tileFocusNode;
  final FocusNode optionsFocusNode;
  final VoidCallback? onSelectTile;
  final void Function(
    BuildContext context,
    Offset globalPosition,
    FocusNode returnFocusNode,
  )
  onShowContextMenu;

  const ExplorerObjectRow({
    super.key,
    required this.index,
    required this.item,
    required this.currentPrefix,
    this.adaptiveStyle,
    required this.scopeFocusNode,
    required this.tileFocusNode,
    required this.optionsFocusNode,
    this.onSelectTile,
    required this.onShowContextMenu,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = adaptiveStyle ?? context.adaptiveStyle;
    final isCupertino = style.isCupertino;
    final isFluent = style.isFluent;

    final displayName = item.getDisplayName(prefix: currentPrefix);
    final kbSize = (item.sizeBytes.toInt() / 1024).toStringAsFixed(2);
    final spooledFg = style.spooledBadgeForeground;
    final spooledBorder = style.spooledBadgeBorder;
    final fileIcon = style.buildFileLeadingIcon(item.key);

    final datamapCheckIcon = isCupertino
        ? const Icon(
            cupertino.CupertinoIcons.check_mark_circled_solid,
            size: 16,
            color: cupertino.CupertinoColors.systemGreen,
          )
        : (isFluent
              ? const Icon(
                  fluent.FluentIcons.completed_solid,
                  size: 16,
                  color: Colors.green,
                )
              : const Icon(Icons.check_circle, size: 16, color: Colors.green));

    final spooledIcon = isCupertino
        ? Icon(cupertino.CupertinoIcons.clock, size: 12, color: spooledFg)
        : (isFluent
              ? Icon(fluent.FluentIcons.clock, size: 12, color: spooledFg)
              : Icon(Icons.hourglass_top, size: 12, color: spooledFg));

    return Semantics(
      container: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.objectTileSemantic(displayName, item.key, kbSize),
      ),
      child: Focus(
        focusNode: scopeFocusNode,
        skipTraversal: true,
        child: GestureDetector(
          key: AppKeys.fileGesture(index),
          behavior: HitTestBehavior.opaque,
          onSecondaryTapDown: (details) =>
              onShowContextMenu(context, details.globalPosition, tileFocusNode),
          onLongPressStart: (details) =>
              onShowContextMenu(context, details.globalPosition, tileFocusNode),
          child: ListTile(
            key: AppKeys.fileTile(index),
            focusNode: tileFocusNode,
            onTap: () {
              onSelectTile?.call();
              tileFocusNode.requestFocus();
            },
            leading: fileIcon,
            title: Text(
              displayName,
              style: TextStyle(
                fontWeight: FontWeight.w600,
                fontFamily: style.fontFamily,
              ),
            ),
            subtitle: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.objectTileSubtitle(kbSize, item.key),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontFamily: style.fontFamily),
                ),
                const SizedBox(height: 3),
                if (item.dataMap == 'spooled' || item.dataMap.isEmpty)
                  Wrap(
                    children: [
                      Tooltip(
                        message: l10n.spooledBadgeTooltip,
                        child: Container(
                          key: AppKeys.spooledBadge(index),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 6,
                            vertical: 2,
                          ),
                          decoration: BoxDecoration(
                            color: Colors.amber.withAlpha(40),
                            borderRadius: BorderRadius.circular(4),
                            border: Border.all(color: spooledBorder),
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              spooledIcon,
                              const SizedBox(width: 4),
                              Flexible(
                                child: Text(
                                  l10n.spooledBadgeLabel,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 11,
                                    color: spooledFg,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  )
                else if (s3IsCommittedDatamap(item.dataMap))
                  Tooltip(
                    message: l10n.confirmedOnAutonomiTooltip(item.dataMap),
                    child: Padding(
                      padding: const EdgeInsets.only(top: 2.0),
                      child: datamapCheckIcon,
                    ),
                  ),
              ],
            ),
            trailing: ExplorerOptionsPopupButton(
              buttonKey: AppKeys.fileOptions(index),
              focusNode: optionsFocusNode,
              tooltip: l10n.optionsTooltip,
              semanticLabel: l10n.optionsForObjectSemantic(displayName),
              isCupertino: isCupertino,
              isFluent: isFluent,
              onPressedWithAnchor: (btnContext, pos) =>
                  onShowContextMenu(btnContext, pos, optionsFocusNode),
            ),
          ),
        ),
      ),
    );
  }
}

/// Standalone header toolbar rendering folder/file counts, New Folder button,
/// Fast/Sync Mode toggle, and Refresh button across responsive breakpoints and shells.
class ExplorerHeaderToolbar extends StatelessWidget {
  final String selectedBucket;
  final String currentPrefix;
  final int totalFolderCount;
  final int fileCount;
  final double availableWidth;
  final bool fastMode;
  final bool isReadOnly;
  final AdaptiveShellStyle? adaptiveStyle;
  final FocusNode? newFolderFocusNode;
  final FocusNode fastModeFocusNode;
  final FocusNode refreshButtonFocusNode;
  final VoidCallback? onNewFolder;
  final ValueChanged<bool> onFastModeChanged;
  final VoidCallback onRefresh;

  const ExplorerHeaderToolbar({
    super.key,
    required this.selectedBucket,
    required this.currentPrefix,
    required this.totalFolderCount,
    required this.fileCount,
    required this.availableWidth,
    required this.fastMode,
    this.isReadOnly = false,
    this.adaptiveStyle,
    this.newFolderFocusNode,
    required this.fastModeFocusNode,
    required this.refreshButtonFocusNode,
    this.onNewFolder,
    required this.onFastModeChanged,
    required this.onRefresh,
  });

  Widget _buildNewFolderButton(BuildContext context, AdaptiveShellStyle style) {
    final l10n = context.l10n;
    final Widget button;
    if (style.isCupertino) {
      final isDark = style.isDark;
      button = Tooltip(
        message: l10n.createNewFolderSemantic,
        child: cupertino.CupertinoButton(
          key: AppKeys.btnNewFolder,
          focusNode: newFolderFocusNode,
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
          minimumSize: const Size(48, 48),
          color: isDark ? const Color(0xFF2C2C2E) : const Color(0xFFD1D1D6),
          borderRadius: BorderRadius.circular(8),
          onPressed: onNewFolder,
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                cupertino.CupertinoIcons.folder_badge_plus,
                size: 16,
                color: isDark ? Colors.white : Colors.black87,
              ),
              const SizedBox(width: 6),
              Flexible(
                child: Text(
                  l10n.newFolderButton,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: isDark ? Colors.white : Colors.black87,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
    } else if (style.isFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: Tooltip(
          message: l10n.createNewFolderSemantic,
          child: fluent.Button(
            key: AppKeys.btnNewFolder,
            focusNode: newFolderFocusNode,
            onPressed: onNewFolder,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(fluent.FluentIcons.new_folder, size: 14),
                const SizedBox(width: 6),
                Flexible(
                  child: Text(
                    l10n.newFolderButton,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontFamily: AdaptiveShellStyle.fluentFontFamily,
                      fontSize: 13,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    } else {
      button = Tooltip(
        message: l10n.createNewFolderSemantic,
        child: OutlinedButton.icon(
          key: AppKeys.btnNewFolder,
          focusNode: newFolderFocusNode,
          style: OutlinedButton.styleFrom(
            minimumSize: const Size(48, 48),
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
          ),
          onPressed: onNewFolder,
          icon: const Icon(Icons.create_new_folder_outlined, size: 16),
          label: Text(
            l10n.newFolderButton,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      );
    }

    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.createNewFolderSemantic,
      ),
      child: Focus(skipTraversal: true, child: button),
    );
  }

  Widget _buildFastModeToggle(BuildContext context, AdaptiveShellStyle style) {
    final l10n = context.l10n;
    final semanticLabel = fastMode
        ? l10n.fastModeActiveSemantic
        : l10n.syncModeActiveSemantic;
    final tooltipMsg = fastMode ? l10n.fastModeTooltip : l10n.syncModeTooltip;

    if (style.isCupertino) {
      final cupFastFg = fastMode
          ? style.warningForeground
          : (style.isDark ? Colors.tealAccent.shade200 : Colors.teal.shade900);
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(context, semanticLabel),
          child: Focus(
            skipTraversal: true,
            child: cupertino.CupertinoButton(
              key: AppKeys.btnToggleFastMode,
              focusNode: fastModeFocusNode,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
              minimumSize: const Size(48, 48),
              color: fastMode
                  ? cupertino.CupertinoColors.systemYellow.withAlpha(45)
                  : cupertino.CupertinoColors.systemTeal.withAlpha(45),
              borderRadius: BorderRadius.circular(16),
              onPressed: () => onFastModeChanged(!fastMode),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(
                    fastMode
                        ? cupertino.CupertinoIcons.bolt_fill
                        : cupertino.CupertinoIcons.cloud_fill,
                    size: 14,
                    color: cupFastFg,
                  ),
                  const SizedBox(width: 5),
                  Flexible(
                    child: Text(
                      fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: cupFastFg,
                        fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    } else if (style.isFluent) {
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(context, semanticLabel),
          child: Focus(
            skipTraversal: true,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: fluent.Button(
                key: AppKeys.btnToggleFastMode,
                focusNode: fastModeFocusNode,
                onPressed: () => onFastModeChanged(!fastMode),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      fastMode
                          ? fluent.FluentIcons.lightning_bolt
                          : fluent.FluentIcons.cloud,
                      size: 14,
                      color: fastMode ? Colors.amber.shade800 : Colors.teal,
                    ),
                    const SizedBox(width: 6),
                    Flexible(
                      child: Text(
                        fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          fontFamily: AdaptiveShellStyle.fluentFontFamily,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
    } else {
      return Tooltip(
        message: tooltipMsg,
        child: Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(context, semanticLabel),
          child: Focus(
            skipTraversal: true,
            child: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: FilterChip(
                key: AppKeys.btnToggleFastMode,
                focusNode: fastModeFocusNode,
                materialTapTargetSize: MaterialTapTargetSize.padded,
                selected: fastMode,
                avatar: Icon(
                  fastMode ? Icons.bolt : Icons.cloud_done,
                  size: 18,
                  color: fastMode ? Colors.amber.shade800 : Colors.teal,
                ),
                label: Text(
                  fastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                onSelected: onFastModeChanged,
              ),
            ),
          ),
        ),
      );
    }
  }

  Widget _buildRefreshButton(BuildContext context, AdaptiveShellStyle style) {
    final l10n = context.l10n;
    final Widget button;
    if (style.isCupertino) {
      button = Tooltip(
        message: l10n.refreshObjectsTooltip,
        child: cupertino.CupertinoButton(
          key: AppKeys.btnRefreshObjects,
          focusNode: refreshButtonFocusNode,
          padding: EdgeInsets.zero,
          minimumSize: const Size(48, 48),
          onPressed: onRefresh,
          child: const Icon(cupertino.CupertinoIcons.arrow_clockwise, size: 20),
        ),
      );
    } else if (style.isFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: Tooltip(
          message: l10n.refreshObjectsTooltip,
          child: fluent.IconButton(
            key: AppKeys.btnRefreshObjects,
            focusNode: refreshButtonFocusNode,
            icon: const Icon(fluent.FluentIcons.refresh, size: 16),
            onPressed: onRefresh,
          ),
        ),
      );
    } else {
      button = IconButton(
        key: AppKeys.btnRefreshObjects,
        focusNode: refreshButtonFocusNode,
        icon: const Icon(Icons.refresh),
        tooltip: l10n.refreshObjectsTooltip,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        onPressed: onRefresh,
      );
    }

    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.refreshObjectsSemantic,
      ),
      child: Focus(skipTraversal: true, child: button),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = adaptiveStyle ?? context.adaptiveStyle;
    final headerText = currentPrefix.isEmpty
        ? l10n.rootContentsHeader(totalFolderCount, fileCount)
        : l10n.prefixContentsHeader(
            selectedBucket,
            currentPrefix,
            totalFolderCount,
            fileCount,
          );
    final titleWidget = Text(
      headerText,
      style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
    );
    if (isReadOnly) {
      return Semantics(header: true, child: titleWidget);
    }
    final textScale = MediaQuery.textScalerOf(context).scale(14.0) / 14.0;
    final useWideRow = availableWidth >= 560 && textScale <= 1.35;
    final controlsWrap = Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      alignment: useWideRow ? WrapAlignment.end : WrapAlignment.start,
      children: [
        if (onNewFolder != null)
          ConstrainedBox(
            constraints: BoxConstraints(maxWidth: availableWidth),
            child: _buildNewFolderButton(context, style),
          ),
        ConstrainedBox(
          constraints: BoxConstraints(maxWidth: availableWidth),
          child: _buildFastModeToggle(context, style),
        ),
        ConstrainedBox(
          constraints: BoxConstraints(maxWidth: availableWidth),
          child: _buildRefreshButton(context, style),
        ),
      ],
    );

    return Semantics(
      header: true,
      child: useWideRow
          ? Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(child: titleWidget),
                const SizedBox(width: 12),
                ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: availableWidth * 0.72),
                  child: controlsWrap,
                ),
              ],
            )
          : Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 8,
              runSpacing: 8,
              children: [
                titleWidget,
                ConstrainedBox(
                  constraints: BoxConstraints(maxWidth: availableWidth),
                  child: controlsWrap,
                ),
              ],
            ),
    );
  }
}

/// Standalone floating upload action button rendered across Material,
/// Cupertino, and Fluent shells.
class ExplorerUploadFab extends StatelessWidget {
  final String selectedBucket;
  final FocusNode focusNode;
  final VoidCallback onPressed;
  final bool isCupertino;
  final bool isFluent;

  const ExplorerUploadFab({
    super.key,
    required this.selectedBucket,
    required this.focusNode,
    required this.onPressed,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final tooltipMsg = selectedBucket.isNotEmpty
        ? l10n.uploadToBucketTooltip(selectedBucket)
        : l10n.uploadButton;
    final Widget button;
    if (isCupertino) {
      button = Semantics(
        button: true,
        attributedLabel: AppAccessibility.attributed(context, tooltipMsg),
        child: Tooltip(
          message: tooltipMsg,
          child: cupertino.CupertinoButton.filled(
            key: AppKeys.fabUpload,
            focusNode: focusNode,
            minimumSize: const Size(48, 48),
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 12),
            borderRadius: BorderRadius.circular(24),
            onPressed: onPressed,
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(
                  cupertino.CupertinoIcons.cloud_upload,
                  size: 20,
                  color: cupertino.CupertinoColors.white,
                ),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    l10n.uploadButton,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontWeight: FontWeight.w600,
                      color: cupertino.CupertinoColors.white,
                      fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    } else if (isFluent) {
      button = Semantics(
        button: true,
        attributedLabel: AppAccessibility.attributed(context, tooltipMsg),
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
          child: Tooltip(
            message: tooltipMsg,
            child: fluent.FilledButton(
              key: AppKeys.fabUpload,
              focusNode: focusNode,
              onPressed: onPressed,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(
                    fluent.FluentIcons.upload,
                    size: 16,
                    color: Colors.white,
                  ),
                  const SizedBox(width: 8),
                  Flexible(
                    child: Text(
                      l10n.uploadButton,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontWeight: FontWeight.w600,
                        color: Colors.white,
                        fontFamily: AdaptiveShellStyle.fluentFontFamily,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    } else {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: FloatingActionButton.extended(
          key: AppKeys.fabUpload,
          focusNode: focusNode,
          tooltip: tooltipMsg,
          onPressed: onPressed,
          icon: const Icon(Icons.file_upload),
          label: Text(
            l10n.uploadButton,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
        ),
      );
    }

    return Focus(skipTraversal: true, child: button);
  }
}

/// Responsive, WCAG-accessible gateway sync error banner rendered across
/// Material, Cupertino, and Fluent shells without horizontal overflow at
/// `375 dp` / `2.0x` text scale in EN and ES.
class ExplorerGatewaySyncErrorBanner extends StatelessWidget {
  final String syncError;
  final AdaptiveShellStyle? adaptiveStyle;
  final VoidCallback onRetry;
  final VoidCallback onDismiss;

  const ExplorerGatewaySyncErrorBanner({
    super.key,
    required this.syncError,
    this.adaptiveStyle,
    required this.onRetry,
    required this.onDismiss,
  });

  Widget _buildRetryButton(BuildContext context, AdaptiveShellStyle style) {
    final l10n = context.l10n;
    if (style.isCupertino) {
      return cupertino.CupertinoButton(
        key: AppKeys.btnRetryGatewaySync,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        minimumSize: const Size(48, 48),
        onPressed: onRetry,
        child: Text(
          l10n.retryUpper,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontWeight: FontWeight.w600,
            color: style.errorForeground,
            fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
          ),
        ),
      );
    } else if (style.isFluent) {
      return ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: fluent.Button(
          key: AppKeys.btnRetryGatewaySync,
          onPressed: onRetry,
          child: Text(
            l10n.retryUpper,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontWeight: FontWeight.w600,
              fontFamily: AdaptiveShellStyle.fluentFontFamily,
            ),
          ),
        ),
      );
    } else {
      return TextButton(
        key: AppKeys.btnRetryGatewaySync,
        style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
        onPressed: onRetry,
        child: Text(
          l10n.retryUpper,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
      );
    }
  }

  Widget _buildDismissButton(BuildContext context, AdaptiveShellStyle style) {
    final l10n = context.l10n;
    final errFg = style.errorForeground;
    final Widget button;
    if (style.isCupertino) {
      button = Tooltip(
        message: l10n.dismissGatewaySyncErrorTooltip,
        excludeFromSemantics: true,
        child: cupertino.CupertinoButton(
          key: AppKeys.btnDismissGatewaySyncError,
          padding: EdgeInsets.zero,
          minimumSize: const Size(48, 48),
          onPressed: onDismiss,
          child: Icon(cupertino.CupertinoIcons.xmark, size: 16, color: errFg),
        ),
      );
    } else if (style.isFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: Tooltip(
          message: l10n.dismissGatewaySyncErrorTooltip,
          excludeFromSemantics: true,
          child: fluent.IconButton(
            key: AppKeys.btnDismissGatewaySyncError,
            icon: Icon(fluent.FluentIcons.chrome_close, size: 14, color: errFg),
            onPressed: onDismiss,
          ),
        ),
      );
    } else {
      button = IconButton(
        key: AppKeys.btnDismissGatewaySyncError,
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        icon: Icon(Icons.close, size: 18, color: errFg),
        tooltip: l10n.dismissGatewaySyncErrorTooltip,
        onPressed: onDismiss,
      );
    }
    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(
        context,
        l10n.dismissGatewaySyncErrorTooltip,
      ),
      child: button,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = adaptiveStyle ?? context.adaptiveStyle;
    final errFg = style.errorForeground;
    final fullMessage = l10n.gatewaySyncFailedMessage(syncError);
    final leadingIcon = style.isCupertino
        ? Icon(
            cupertino.CupertinoIcons.exclamationmark_circle,
            color: errFg,
            size: 20,
          )
        : (style.isFluent
              ? Icon(fluent.FluentIcons.error_badge, color: errFg, size: 18)
              : Icon(Icons.error_outline, color: errFg, size: 20));
    final scaledFontSize = MediaQuery.textScalerOf(context).scale(14.0);

    return Semantics(
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(context, fullMessage),
      child: Container(
        key: AppKeys.bannerGatewaySyncError,
        margin: const EdgeInsets.only(bottom: 12),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        decoration: BoxDecoration(
          color: Colors.red.withAlpha(28),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: errFg),
        ),
        child: LayoutBuilder(
          builder: (context, bannerConstraints) {
            final useStackedActions =
                !bannerConstraints.maxWidth.isFinite ||
                bannerConstraints.maxWidth < 520 ||
                scaledFontSize > 18.0;

            final messageText = Text(
              fullMessage,
              key: AppKeys.textGatewaySyncError,
              maxLines: useStackedActions ? 3 : 2,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: errFg,
                fontSize: 13,
                fontFamily: style.fontFamily,
              ),
            );

            if (useStackedActions) {
              final maxActionWidth = bannerConstraints.maxWidth.isFinite
                  ? bannerConstraints.maxWidth
                  : 320.0;
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Padding(
                        padding: const EdgeInsets.only(top: 2),
                        child: leadingIcon,
                      ),
                      const SizedBox(width: 10),
                      Expanded(child: messageText),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    alignment: WrapAlignment.end,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 8,
                    runSpacing: 4,
                    children: [
                      ConstrainedBox(
                        constraints: BoxConstraints(maxWidth: maxActionWidth),
                        child: _buildRetryButton(context, style),
                      ),
                      _buildDismissButton(context, style),
                    ],
                  ),
                ],
              );
            }

            return Row(
              children: [
                leadingIcon,
                const SizedBox(width: 10),
                Expanded(child: messageText),
                const SizedBox(width: 6),
                Flexible(child: _buildRetryButton(context, style)),
                _buildDismissButton(context, style),
              ],
            );
          },
        ),
      ),
    );
  }
}
