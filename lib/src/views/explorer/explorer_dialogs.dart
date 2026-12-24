import 'dart:async' show unawaited;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';
import '../../utils/diagnostic_logger.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import '../../widgets/adaptive/adaptive_text_input_dialog.dart';

/// Shows an adaptive confirmation dialog tailored to Cupertino, Fluent, or Material.
Future<bool> showAdaptiveConfirmDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  S3NomiSession? session,
  required Key dialogKey,
  required Key cancelKey,
  required Key confirmKey,
  required String title,
  required String message,
  String? confirmLabel,
  String? cancelLabel,
  bool isDestructive = true,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final l10n = context.l10n;
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final resolvedConfirmLabel = confirmLabel ?? l10n.deleteButton;
  final resolvedCancelLabel = cancelLabel ?? l10n.cancelButton;
  bool didClose = false;

  void popConfirmOnce(BuildContext dialogCtx, bool result) {
    if (didClose) return;
    didClose = true;
    if (dialogCtx.mounted && (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
      Navigator.of(dialogCtx).pop(result);
    }
  }

  Widget wrapConfirmPopScope(Widget child) {
    return PopScope(
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) {
          didClose = true;
        }
      },
      child: child,
    );
  }

  try {
    if (style.isCupertino) {
      final res = await cupertino.showCupertinoDialog<bool>(
        context: context,
        builder: (ctx) => wrapConfirmPopScope(
          cupertino.CupertinoAlertDialog(
            key: dialogKey,
            title: Semantics(header: true, child: Text(title)),
            content: Padding(
              padding: const EdgeInsets.only(top: 8.0),
              child: Text(message),
            ),
            actions: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: cancelKey,
                  onPressed: () => popConfirmOnce(ctx, false),
                  child: Text(resolvedCancelLabel),
                ),
              ),
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: cupertino.CupertinoDialogAction(
                  key: confirmKey,
                  isDestructiveAction: isDestructive,
                  isDefaultAction: !isDestructive,
                  onPressed: () => popConfirmOnce(ctx, true),
                  child: Text(resolvedConfirmLabel),
                ),
              ),
            ],
          ),
        ),
      );
      return res ?? false;
    }

    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      final res = await fluent.showDialog<bool>(
        context: context,
        builder: (ctx) => wrapConfirmPopScope(
          fluent.ContentDialog(
            key: dialogKey,
            title: Semantics(
              header: true,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 120),
                child: SingleChildScrollView(child: Text(title)),
              ),
            ),
            content: SingleChildScrollView(child: Text(message)),
            actions: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: fluent.Button(
                  key: cancelKey,
                  onPressed: () => popConfirmOnce(ctx, false),
                  child: Text(resolvedCancelLabel, textAlign: TextAlign.center),
                ),
              ),
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: fluent.FilledButton(
                  key: confirmKey,
                  style: isDestructive
                      ? fluent.ButtonStyle(
                          backgroundColor: WidgetStateProperty.all(
                            AdaptiveShellStyle.destructiveButtonBackground,
                          ),
                        )
                      : null,
                  onPressed: () => popConfirmOnce(ctx, true),
                  child: Text(
                    resolvedConfirmLabel,
                    textAlign: TextAlign.center,
                    style: isDestructive
                        ? const TextStyle(color: Colors.white)
                        : null,
                  ),
                ),
              ),
            ],
          ),
        ),
      );
      return res ?? false;
    }

    final res = await showDialog<bool>(
      context: context,
      builder: (ctx) => wrapConfirmPopScope(
        AlertDialog(
          key: dialogKey,
          scrollable: true,
          title: Semantics(header: true, child: Text(title)),
          content: Text(message),
          actions: [
            TextButton(
              key: cancelKey,
              style: TextButton.styleFrom(minimumSize: const Size(64, 48)),
              onPressed: () => popConfirmOnce(ctx, false),
              child: Text(resolvedCancelLabel, textAlign: TextAlign.center),
            ),
            ElevatedButton(
              key: confirmKey,
              style: isDestructive
                  ? ElevatedButton.styleFrom(
                      minimumSize: const Size(88, 48),
                      backgroundColor:
                          AdaptiveShellStyle.destructiveButtonBackground,
                      foregroundColor: Colors.white,
                    )
                  : ElevatedButton.styleFrom(minimumSize: const Size(88, 48)),
              onPressed: () => popConfirmOnce(ctx, true),
              child: Text(resolvedConfirmLabel, textAlign: TextAlign.center),
            ),
          ],
        ),
      ),
    );
    return res ?? false;
  } finally {
    AppAccessibility.restoreFocus(
      returnFocusNode,
      fallbackFocusNode ?? previousFocus,
    );
  }
}

/// Confirmation dialog for folder deletion across all shells.
Future<bool> confirmDeleteFolderDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  required String folder,
  FocusNode? returnFocusNode,
}) {
  final l10n = context.l10n;
  final normalized = s3NormalizeFolderPrefix(folder);
  final cleanFolder = normalized.isNotEmpty ? normalized : folder;
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: AppKeys.dialogConfirmDeleteFolder,
    cancelKey: AppKeys.btnCancelDeleteFolder,
    confirmKey: AppKeys.btnConfirmDeleteFolder,
    title: l10n.deleteFolderTitle,
    message: l10n.deleteFolderConfirmMessage(cleanFolder),
    confirmLabel: l10n.deleteButton,
    cancelLabel: l10n.cancelButton,
    isDestructive: true,
    returnFocusNode: returnFocusNode,
  );
}

/// Confirmation dialog for file deletion across all shells.
Future<bool> confirmDeleteFileDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  required String fileKey,
  FocusNode? returnFocusNode,
}) {
  final l10n = context.l10n;
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: AppKeys.dialogConfirmDeleteFile,
    cancelKey: AppKeys.btnCancelDeleteFile,
    confirmKey: AppKeys.btnConfirmDeleteFile,
    title: l10n.deleteFileTitle,
    message: l10n.deleteFileConfirmMessage(fileKey),
    confirmLabel: l10n.deleteButton,
    cancelLabel: l10n.cancelButton,
    isDestructive: true,
    returnFocusNode: returnFocusNode,
  );
}

/// Confirmation dialog for overwriting existing local files during folder download.
Future<bool> confirmOverwriteFilesDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  required int conflictCount,
  required String targetBaseDirPath,
  FocusNode? returnFocusNode,
}) {
  final l10n = context.l10n;
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: AppKeys.dialogConfirmOverwrite,
    cancelKey: AppKeys.btnOverwriteCancel,
    confirmKey: AppKeys.btnOverwriteConfirm,
    title: l10n.overwriteExistingFilesTitle,
    message: l10n.overwriteExistingFilesMessage(
      conflictCount,
      targetBaseDirPath,
    ),
    confirmLabel: l10n.overwriteButton,
    cancelLabel: l10n.cancelButton,
    isDestructive: true,
    returnFocusNode: returnFocusNode,
  );
}

/// Displays an adaptive dialog to create a new S3 folder segment.
Future<void> showExplorerNewFolderDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  required String currentPrefix,
  required void Function(String fullPath) onFolderConfirmed,
  FocusNode? returnFocusNode,
}) {
  final l10n = context.l10n;
  return showAdaptiveTextInputDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    inputKey: AppKeys.inputNewFolderName,
    cancelButtonKey: AppKeys.btnCancelNewFolder,
    confirmButtonKey: AppKeys.btnConfirmCreateFolder,
    title: l10n.createNewS3FolderTitle,
    inputSemanticLabel: l10n.folderNameInputSemantic,
    materialLabelText: l10n.folderNameLabel,
    materialHintText: l10n.folderNameHint,
    placeholderText: l10n.folderNamePlaceholder,
    prefixText: currentPrefix.isNotEmpty ? currentPrefix : null,
    cancelLabel: l10n.cancelButton,
    confirmLabel: l10n.createFolderButton,
    returnFocusNode: returnFocusNode,
    onSubmit: (dialogCtx, rawInput, _) {
      final raw = rawInput
          .replaceAll(RegExp(r'^[ /]+|[ /]+$'), '')
          .replaceAll(RegExp(r'/+'), '/');
      if (raw.isEmpty) {
        return null;
      }
      final folderSegment = '$raw/';
      final fullPath = '$currentPrefix$folderSegment';
      try {
        validateObjectKey(key: rawInput);
        validateObjectKey(key: raw);
        validateObjectKey(key: fullPath);
      } catch (e) {
        final errL10n = dialogCtx.mounted ? dialogCtx.l10n : l10n;
        final messenger =
            (dialogCtx.mounted ? ScaffoldMessenger.maybeOf(dialogCtx) : null) ??
            (context.mounted ? ScaffoldMessenger.maybeOf(context) : null);
        messenger?.showSnackBar(
          SnackBar(
            key: AppKeys.snackbarInvalidFolderName,
            content: Text(
              errL10n.invalidFolderNameSnackbar(
                S3nomiErrorFormatter.format(e, errL10n),
              ),
              style: const TextStyle(color: Colors.white),
            ),
            backgroundColor: AdaptiveShellStyle.destructiveButtonBackground,
          ),
        );
        return null;
      }
      return () => onFolderConfirmed(fullPath);
    },
  );
}

/// Accessible confirmation dialog shown when a default `S3N\x03` download encounters external
/// bespoke pre-encryption (`S3nomiErrorCode.nonV3BespokeCiphertext`) (`34.4`).
Future<bool> confirmForceRawCiphertextDownloadDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  required String targetName,
  FocusNode? returnFocusNode,
}) {
  final l10n = context.l10n;
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: AppKeys.dialogForceRawCiphertextDownload,
    cancelKey: AppKeys.btnCancelForceRawCiphertext,
    confirmKey: AppKeys.btnConfirmForceRawCiphertext,
    title: l10n.forceRawCiphertextDialogTitle,
    message: l10n.forceRawCiphertextDialogBody(targetName),
    confirmLabel: l10n.forceRawCiphertextConfirmButton,
    cancelLabel: l10n.cancelButton,
    isDestructive: false,
    returnFocusNode: returnFocusNode,
  );
}

/// Choice returned by [showExplorerUploadOptionsDialog] (`35.3`).
enum ExplorerUploadWithOptionsKind { files, folder }

/// Displays an adaptive dialog letting the user toggle
/// `"Allow Link Sharing (Standalone Sync Commit)"` (defaulting off) before
/// picking files or a folder (`35.3`).
Future<({ExplorerUploadWithOptionsKind kind, bool allowLinkSharing})?>
showExplorerUploadOptionsDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  S3NomiSession? session,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final l10n = context.l10n;
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final bool sharesEligible =
      session != null && !session.isDisposed && session.isSharesEligible();
  bool allowLinkSharing = false;
  bool didClose = false;

  void popOnce(
    BuildContext dialogCtx,
    ({ExplorerUploadWithOptionsKind kind, bool allowLinkSharing})? result,
  ) {
    if (didClose) return;
    didClose = true;
    if (dialogCtx.mounted && (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
      Navigator.of(dialogCtx).pop(result);
    }
  }

  Widget buildContent(
    BuildContext ctx,
    void Function(void Function()) setLocalState,
  ) {
    final cardBg = style.isDark
        ? const Color(0xFF132226)
        : const Color(0xFFF0F9F8);
    final borderColor = allowLinkSharing
        ? (style.isDark ? const Color(0xFF5EEAD4) : const Color(0xFF0F766E))
        : (style.isDark ? Colors.grey.shade700 : Colors.grey.shade400);
    final titleColor = style.isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final subtitleColor = style.mutedTextColor;
    final badgeBg = style.isDark
        ? const Color(0xFF0B3B36)
        : const Color(0xFFCCFBF1);
    final badgeFg = style.isDark
        ? const Color(0xFF99F6E4)
        : const Color(0xFF0F4C46);

    void toggleValue(bool next) {
      setLocalState(() => allowLinkSharing = sharesEligible ? next : false);
      if (ctx.mounted) {
        AppAccessibility.announce(
          ctx,
          next
              ? l10n.allowLinkSharingEnabledAnnouncement
              : l10n.allowLinkSharingDisabledAnnouncement,
        );
      }
    }

    if (!sharesEligible) {
      return const SizedBox.shrink();
    }
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: cardBg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: borderColor,
          width: allowLinkSharing ? 1.5 : 1,
        ),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Semantics(
            toggled: allowLinkSharing,
            attributedLabel: AppAccessibility.attributed(
              ctx,
              l10n.allowLinkSharingToggleTitle,
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        l10n.allowLinkSharingToggleTitle,
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w700,
                          color: titleColor,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        l10n.allowLinkSharingToggleSubtitle,
                        style: TextStyle(fontSize: 12, color: subtitleColor),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                _buildAdaptiveSwitch(
                  key: AppKeys.switchExplorerAllowLinkSharing,
                  value: allowLinkSharing,
                  style: style,
                  onChanged: toggleValue,
                ),
              ],
            ),
          ),
          if (allowLinkSharing) ...[
            const SizedBox(height: 10),
            Container(
              key: AppKeys.badgeAllowLinkSharingLocked,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: badgeBg,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: borderColor),
              ),
              child: Row(
                children: [
                  Icon(Icons.lock_outline, size: 16, color: badgeFg),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.allowLinkSharingLockedSyncBadge,
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: badgeFg,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget wrapScope(Widget child) => PopScope(
    onPopInvokedWithResult: (didPop, _) {
      if (didPop) didClose = true;
    },
    child: child,
  );

  try {
    if (style.isCupertino) {
      return await cupertino.showCupertinoDialog<
        ({ExplorerUploadWithOptionsKind kind, bool allowLinkSharing})
      >(
        context: context,
        builder: (ctx) => wrapScope(
          StatefulBuilder(
            builder: (innerCtx, setLocalState) => Center(
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 20,
                ),
                child: ConstrainedBox(
                  constraints: BoxConstraints(
                    maxWidth: 480,
                    maxHeight: MediaQuery.sizeOf(innerCtx).height * 0.85,
                  ),
                  child: cupertino.CupertinoPopupSurface(
                    key: AppKeys.dialogExplorerUploadOptions,
                    child: Container(
                      color: cupertino.CupertinoColors.systemBackground
                          .resolveFrom(innerCtx),
                      child: Material(
                        type: MaterialType.transparency,
                        child: SingleChildScrollView(
                          padding: const EdgeInsets.all(18),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              Semantics(
                                header: true,
                                child: Text(
                                  l10n.uploadShareOptionsDialogTitle,
                                  style: TextStyle(
                                    fontSize: 17,
                                    fontWeight: FontWeight.w700,
                                    fontFamily: style.fontFamily,
                                  ),
                                ),
                              ),
                              const SizedBox(height: 12),
                              buildContent(innerCtx, setLocalState),
                              const SizedBox(height: 16),
                              Wrap(
                                alignment: WrapAlignment.end,
                                spacing: 8,
                                runSpacing: 8,
                                children: [
                                  cupertino.CupertinoButton(
                                    key: AppKeys.btnCancelExplorerUploadOptions,
                                    minimumSize: const Size(48, 48),
                                    onPressed: () => popOnce(innerCtx, null),
                                    child: Text(l10n.cancelButton),
                                  ),
                                  cupertino.CupertinoButton.filled(
                                    key: AppKeys
                                        .btnExplorerUploadFilesWithOptions,
                                    minimumSize: const Size(48, 48),
                                    onPressed: () => popOnce(innerCtx, (
                                      kind: ExplorerUploadWithOptionsKind.files,
                                      allowLinkSharing: allowLinkSharing,
                                    )),
                                    child: Text(
                                      l10n.uploadShareOptionsFilesButton,
                                      textAlign: TextAlign.center,
                                    ),
                                  ),
                                  cupertino.CupertinoButton.filled(
                                    key: AppKeys
                                        .btnExplorerUploadFolderWithOptions,
                                    minimumSize: const Size(48, 48),
                                    onPressed: () => popOnce(innerCtx, (
                                      kind:
                                          ExplorerUploadWithOptionsKind.folder,
                                      allowLinkSharing: allowLinkSharing,
                                    )),
                                    child: Text(
                                      l10n.uploadShareOptionsFolderButton,
                                      textAlign: TextAlign.center,
                                    ),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    }

    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      return await fluent.showDialog<
        ({ExplorerUploadWithOptionsKind kind, bool allowLinkSharing})
      >(
        context: context,
        builder: (ctx) => wrapScope(
          StatefulBuilder(
            builder: (innerCtx, setLocalState) => fluent.ContentDialog(
              key: AppKeys.dialogExplorerUploadOptions,
              constraints: const BoxConstraints(maxWidth: 480),
              title: Semantics(
                header: true,
                child: Text(l10n.uploadShareOptionsDialogTitle),
              ),
              content: ConstrainedBox(
                constraints: BoxConstraints(
                  maxHeight: (MediaQuery.sizeOf(innerCtx).height * 0.48).clamp(
                    140.0,
                    400.0,
                  ),
                ),
                child: Material(
                  type: MaterialType.transparency,
                  child: SingleChildScrollView(
                    child: buildContent(innerCtx, setLocalState),
                  ),
                ),
              ),
              actions: [
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.Button(
                    key: AppKeys.btnCancelExplorerUploadOptions,
                    onPressed: () => popOnce(innerCtx, null),
                    child: Text(l10n.cancelButton, textAlign: TextAlign.center),
                  ),
                ),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.FilledButton(
                    key: AppKeys.btnExplorerUploadFilesWithOptions,
                    onPressed: () => popOnce(innerCtx, (
                      kind: ExplorerUploadWithOptionsKind.files,
                      allowLinkSharing: allowLinkSharing,
                    )),
                    child: Text(
                      l10n.uploadShareOptionsFilesButton,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.FilledButton(
                    key: AppKeys.btnExplorerUploadFolderWithOptions,
                    onPressed: () => popOnce(innerCtx, (
                      kind: ExplorerUploadWithOptionsKind.folder,
                      allowLinkSharing: allowLinkSharing,
                    )),
                    child: Text(
                      l10n.uploadShareOptionsFolderButton,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    }

    return await showDialog<
      ({ExplorerUploadWithOptionsKind kind, bool allowLinkSharing})
    >(
      context: context,
      builder: (ctx) => wrapScope(
        StatefulBuilder(
          builder: (innerCtx, setLocalState) => Dialog(
            key: AppKeys.dialogExplorerUploadOptions,
            insetPadding: const EdgeInsets.symmetric(
              horizontal: 12,
              vertical: 20,
            ),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: 480,
                maxHeight: MediaQuery.sizeOf(innerCtx).height * 0.86,
              ),
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(20),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Semantics(
                      header: true,
                      child: Text(
                        l10n.uploadShareOptionsDialogTitle,
                        style: Theme.of(innerCtx).textTheme.titleLarge
                            ?.copyWith(fontWeight: FontWeight.w700),
                      ),
                    ),
                    const SizedBox(height: 14),
                    buildContent(innerCtx, setLocalState),
                    const SizedBox(height: 16),
                    Wrap(
                      alignment: WrapAlignment.end,
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        TextButton(
                          key: AppKeys.btnCancelExplorerUploadOptions,
                          style: TextButton.styleFrom(
                            minimumSize: const Size(48, 48),
                          ),
                          onPressed: () => popOnce(innerCtx, null),
                          child: Text(l10n.cancelButton),
                        ),
                        FilledButton.icon(
                          key: AppKeys.btnExplorerUploadFilesWithOptions,
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(48, 48),
                          ),
                          onPressed: () => popOnce(innerCtx, (
                            kind: ExplorerUploadWithOptionsKind.files,
                            allowLinkSharing: allowLinkSharing,
                          )),
                          icon: const Icon(Icons.upload_file, size: 18),
                          label: Text(l10n.uploadShareOptionsFilesButton),
                        ),
                        FilledButton.icon(
                          key: AppKeys.btnExplorerUploadFolderWithOptions,
                          style: FilledButton.styleFrom(
                            minimumSize: const Size(48, 48),
                          ),
                          onPressed: () => popOnce(innerCtx, (
                            kind: ExplorerUploadWithOptionsKind.folder,
                            allowLinkSharing: allowLinkSharing,
                          )),
                          icon: const Icon(Icons.drive_folder_upload, size: 18),
                          label: Text(l10n.uploadShareOptionsFolderButton),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  } finally {
    if (context.mounted) {
      AppAccessibility.restoreFocus(previousFocus, fallbackFocusNode);
    }
  }
}

/// Accessible explicit confirmation shown when minting a share link for an object
/// lacking a `S3N\x03` header (`S3nomiErrorCode.nonV3BespokeCiphertext`) (`35.3`).
Future<bool> showRawCiphertextShareConfirmDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  S3NomiSession? session,
  required String targetName,
  FocusNode? returnFocusNode,
}) {
  final l10n = context.l10n;
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    session: session,
    dialogKey: AppKeys.dialogConfirmRawCiphertextShare,
    cancelKey: AppKeys.btnCancelRawCiphertextShare,
    confirmKey: AppKeys.btnConfirmRawCiphertextShare,
    title: l10n.rawCiphertextShareDialogTitle,
    message: l10n.rawCiphertextShareDialogBody(targetName),
    confirmLabel: l10n.rawCiphertextShareConfirmButton,
    cancelLabel: l10n.cancelButton,
    isDestructive: false,
    returnFocusNode: returnFocusNode,
  );
}

/// Formats a UTC millisecond timestamp cleanly for share expiry badges (`35.3`).
String formatShareExpiryUtc(BigInt expiresAtMs) {
  final dt = DateTime.fromMillisecondsSinceEpoch(
    expiresAtMs.toInt(),
    isUtc: true,
  );
  final mm = dt.month.toString().padLeft(2, '0');
  final dd = dt.day.toString().padLeft(2, '0');
  final hh = dt.hour.toString().padLeft(2, '0');
  final min = dt.minute.toString().padLeft(2, '0');
  return '${dt.year}-$mm-$dd $hh:$min UTC';
}

Widget _buildAdaptiveSwitch({
  required Key key,
  required bool value,
  required AdaptiveShellStyle style,
  required ValueChanged<bool>? onChanged,
}) {
  if (style.isCupertino) {
    return ConstrainedBox(
      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
      child: Center(
        child: cupertino.CupertinoSwitch(
          key: key,
          value: value,
          onChanged: onChanged,
        ),
      ),
    );
  }
  if (style.isFluent) {
    return ConstrainedBox(
      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
      child: Center(
        child: fluent.ToggleSwitch(
          key: key,
          checked: value,
          onChanged: onChanged,
        ),
      ),
    );
  }
  return ConstrainedBox(
    constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
    child: Center(
      child: Switch(key: key, value: value, onChanged: onChanged),
    ),
  );
}

/// Shows the adaptive post-commit Share Link dialog (Material / Cupertino / Fluent)
/// supporting `S3S\x01` link minting, `Raw Ciphertext Share Link` confirmation,
/// P2P IP OpSec callout, active share listing, `AdminDisabled` badges, and
/// 1-click revocation (`35.3`).
Future<void> showAdaptiveShareLinkDialog({
  required BuildContext context,
  required S3NomiSession session,
  required ObjectMetadata item,
  required String bucket,
  bool? isCupertino,
  bool? isFluent,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  if (session.isDisposed ||
      session.isOobRecoveryOnly() ||
      !session.isSharesEligible()) {
    return;
  }
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  try {
    if (style.isCupertino) {
      await cupertino.showCupertinoDialog<void>(
        context: context,
        builder: (ctx) => _ShareLinkDialog(
          session: session,
          item: item,
          bucket: bucket,
          isCupertino: true,
          isFluent: false,
        ),
      );
    } else if (style.isFluent &&
        AdaptiveShellStyle.canPresentFluentModal(context)) {
      await fluent.showDialog<void>(
        context: context,
        builder: (ctx) => _ShareLinkDialog(
          session: session,
          item: item,
          bucket: bucket,
          isCupertino: false,
          isFluent: true,
        ),
      );
    } else {
      await showDialog<void>(
        context: context,
        builder: (ctx) => _ShareLinkDialog(
          session: session,
          item: item,
          bucket: bucket,
          isCupertino: false,
          isFluent: style.isFluent,
        ),
      );
    }
  } finally {
    if (context.mounted) {
      AppAccessibility.restoreFocus(previousFocus, fallbackFocusNode);
    }
  }
}

class _ShareLinkDialog extends StatefulWidget {
  final S3NomiSession session;
  final ObjectMetadata item;
  final String bucket;
  final bool isCupertino;
  final bool isFluent;

  const _ShareLinkDialog({
    required this.session,
    required this.item,
    required this.bucket,
    required this.isCupertino,
    required this.isFluent,
  });

  @override
  State<_ShareLinkDialog> createState() => _ShareLinkDialogState();
}

class _ShareLinkDialogState extends State<_ShareLinkDialog> {
  final TextEditingController _maxOpensCtrl = TextEditingController();
  bool _includeFilename = false;
  BigInt? _selectedTtlSecs;
  BigInt? _selectedMaxOpens;
  bool _isCreating = false;
  bool _isLoadingList = true;
  String? _revokingShareId;
  bool _copiedFeedback = false;
  bool _didClose = false;
  String? _errorText;
  CreatedShareLink? _createdLink;
  List<ShareLinkListItem> _activeShares = const [];

  @override
  void initState() {
    super.initState();
    unawaited(_loadActiveShares());
  }

  @override
  void dispose() {
    _createdLink = null;
    _maxOpensCtrl.dispose();
    super.dispose();
  }

  void _closeOnce() {
    if (_didClose || !mounted) return;
    _didClose = true;
    if (ModalRoute.of(context)?.isCurrent ?? false) {
      Navigator.of(context).pop();
    }
  }

  Future<void> _loadActiveShares() async {
    if (widget.session.isDisposed) {
      if (mounted) {
        setState(() => _isLoadingList = false);
      }
      return;
    }
    if (mounted) {
      setState(() => _isLoadingList = true);
    }
    try {
      final shares = await widget.session.listObjectShareLinks(
        key: widget.item.key,
        bucket: widget.bucket,
      );
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _activeShares = shares;
        _isLoadingList = false;
      });
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'share_list',
        stackTrace: st,
      );
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _isLoadingList = false;
        _errorText = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  BigInt? _resolveEffectiveMaxOpens() {
    final raw = _maxOpensCtrl.text.trim();
    if (raw.isEmpty) {
      return _selectedMaxOpens;
    }
    final parsed = BigInt.tryParse(raw);
    if (parsed == null || parsed <= BigInt.zero) {
      return BigInt.from(-1);
    }
    return parsed;
  }

  Future<void> _handleCreateShareLink() async {
    if (_isCreating || widget.session.isDisposed) return;
    final effectiveMaxOpens = _resolveEffectiveMaxOpens();
    if (effectiveMaxOpens != null && effectiveMaxOpens < BigInt.zero) {
      setState(() {
        _errorText = S3nomiErrorFormatter.format(
          const FormatException('max_opens must be a positive integer (>= 1)'),
          context.l10n,
        );
      });
      return;
    }

    setState(() {
      _isCreating = true;
      _copiedFeedback = false;
      _errorText = null;
    });

    try {
      CreatedShareLink created;
      try {
        created = await widget.session.createObjectShareLink(
          key: widget.item.key,
          bucket: widget.bucket,
          includeFilename: _includeFilename,
          ttlSecs: _selectedTtlSecs,
          maxOpens: effectiveMaxOpens,
          allowRawCiphertext: false,
        );
      } catch (e) {
        if (!mounted || widget.session.isDisposed) return;
        if (S3nomiErrorFormatter.isNonV3BespokeCiphertext(e)) {
          final confirmed = await showRawCiphertextShareConfirmDialog(
            context: context,
            isCupertino: widget.isCupertino,
            isFluent: widget.isFluent,
            session: widget.session,
            targetName: widget.item.key,
          );
          if (!mounted || widget.session.isDisposed || !confirmed) {
            if (mounted) {
              setState(() => _isCreating = false);
            }
            return;
          }
          created = await widget.session.createObjectShareLink(
            key: widget.item.key,
            bucket: widget.bucket,
            includeFilename: _includeFilename,
            ttlSecs: _selectedTtlSecs,
            maxOpens: effectiveMaxOpens,
            allowRawCiphertext: true,
          );
        } else {
          rethrow;
        }
      }

      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _createdLink = created;
        _isCreating = false;
        _errorText = null;
      });
      AppAccessibility.announce(
        context,
        context.l10n.shareLinkCreatedAnnouncement,
      );
      unawaited(_loadActiveShares());
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'share_create',
        stackTrace: st,
      );
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _isCreating = false;
        _errorText = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  Future<void> _handleCopyLink() async {
    final created = _createdLink;
    if (created == null || !mounted) return;
    await Clipboard.setData(ClipboardData(text: created.shareUrl));
    if (!mounted) return;
    setState(() => _copiedFeedback = true);
    AppAccessibility.announce(
      context,
      context.l10n.shareLinkCopiedAnnouncement,
    );
  }

  Future<void> _handleRevokeShare(String shareId) async {
    if (_revokingShareId != null || widget.session.isDisposed) return;
    setState(() {
      _revokingShareId = shareId;
      _errorText = null;
    });
    try {
      await widget.session.revokeObjectShareLink(
        shareId: shareId,
        bucket: widget.bucket,
      );
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _revokingShareId = null;
        if (_createdLink?.shareId == shareId) {
          _createdLink = null;
        }
      });
      AppAccessibility.announce(
        context,
        context.l10n.shareLinkRevokedAnnouncement(shareId),
      );
      unawaited(_loadActiveShares());
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'share_revoke',
        stackTrace: st,
      );
      if (!mounted || widget.session.isDisposed) return;
      setState(() {
        _revokingShareId = null;
        _errorText = S3nomiErrorFormatter.format(e, context.l10n);
      });
    }
  }

  Widget _buildPresetButton({
    required Key buttonKey,
    required String label,
    required bool selected,
    required AdaptiveShellStyle style,
    required VoidCallback onPressed,
  }) {
    final bg = selected
        ? (style.isDark ? const Color(0xFF0F3F3C) : const Color(0xFFCCFBF1))
        : Colors.transparent;
    final fg = selected
        ? (style.isDark ? const Color(0xFF99F6E4) : const Color(0xFF0F4C46))
        : (style.isDark ? const Color(0xFFE2E8F0) : const Color(0xFF0F172A));
    final borderColor = selected
        ? (style.isDark ? const Color(0xFF5EEAD4) : const Color(0xFF0F766E))
        : (style.isDark ? Colors.grey.shade600 : Colors.grey.shade400);

    return OutlinedButton(
      key: buttonKey,
      onPressed: _isCreating ? null : onPressed,
      style: OutlinedButton.styleFrom(
        backgroundColor: bg,
        foregroundColor: fg,
        minimumSize: const Size(48, 48),
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        side: BorderSide(color: borderColor, width: selected ? 1.5 : 1),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
      child: Text(
        label,
        textAlign: TextAlign.center,
        softWrap: true,
        style: TextStyle(
          fontSize: 12.5,
          fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
        ),
      ),
    );
  }

  Widget _buildBody(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
  ) {
    final opsecBg = style.isDark
        ? const Color(0xFF2B1B0E)
        : const Color(0xFFFEF3C7);
    final opsecBorder = style.isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFF92400E);
    final opsecFg = style.isDark
        ? const Color(0xFFFEF3C7)
        : const Color(0xFF451A03);
    final errBg = style.isDark
        ? const Color(0xFF3F1212)
        : const Color(0xFFFEF2F2);
    final errBorder = style.isDark
        ? const Color(0xFFF87171)
        : const Color(0xFF991B1B);
    final cardBg = style.isDark
        ? const Color(0xFF0F172A)
        : const Color(0xFFF8FAFC);
    final cardBorder = style.isDark
        ? Colors.grey.shade700
        : Colors.grey.shade300;
    final created = _createdLink;

    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Semantics(
          container: true,
          child: Container(
            key: AppKeys.bannerShareOpsecNotice,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: opsecBg,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: opsecBorder, width: 1.25),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(Icons.privacy_tip_outlined, size: 18, color: opsecFg),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        l10n.shareOpsecCalloutTitle,
                        style: TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                          color: opsecFg,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  l10n.shareOpsecCalloutBody,
                  style: TextStyle(fontSize: 12, color: opsecFg),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
          decoration: BoxDecoration(
            color: cardBg,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: cardBorder),
          ),
          child: Semantics(
            toggled: _includeFilename,
            attributedLabel: AppAccessibility.attributed(
              context,
              l10n.shareIncludeFilenameTitle,
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        l10n.shareIncludeFilenameTitle,
                        style: const TextStyle(
                          fontSize: 13.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        l10n.shareIncludeFilenameSubtitle,
                        style: TextStyle(
                          fontSize: 12,
                          color: style.mutedTextColor,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 8),
                _buildAdaptiveSwitch(
                  key: AppKeys.switchShareIncludeFilename,
                  value: _includeFilename,
                  style: style,
                  onChanged: _isCreating
                      ? null
                      : (v) => setState(() => _includeFilename = v),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Text(
          l10n.shareExpirationLabel,
          style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            _buildPresetButton(
              buttonKey: AppKeys.btnShareTtlNone,
              label: l10n.shareTtlNone,
              selected: _selectedTtlSecs == null,
              style: style,
              onPressed: () => setState(() => _selectedTtlSecs = null),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareTtl1h,
              label: l10n.shareTtl1Hour,
              selected: _selectedTtlSecs == BigInt.from(3600),
              style: style,
              onPressed: () =>
                  setState(() => _selectedTtlSecs = BigInt.from(3600)),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareTtl24h,
              label: l10n.shareTtl24Hours,
              selected: _selectedTtlSecs == BigInt.from(86400),
              style: style,
              onPressed: () =>
                  setState(() => _selectedTtlSecs = BigInt.from(86400)),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareTtl7d,
              label: l10n.shareTtl7Days,
              selected: _selectedTtlSecs == BigInt.from(604800),
              style: style,
              onPressed: () =>
                  setState(() => _selectedTtlSecs = BigInt.from(604800)),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareTtl30d,
              label: l10n.shareTtl30Days,
              selected: _selectedTtlSecs == BigInt.from(2592000),
              style: style,
              onPressed: () =>
                  setState(() => _selectedTtlSecs = BigInt.from(2592000)),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Text(
          l10n.shareMaxOpensLabel,
          style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            _buildPresetButton(
              buttonKey: AppKeys.btnShareMaxOpensUnlimited,
              label: l10n.shareMaxOpensUnlimited,
              selected:
                  _maxOpensCtrl.text.trim().isEmpty &&
                  _selectedMaxOpens == null,
              style: style,
              onPressed: () => setState(() {
                _maxOpensCtrl.clear();
                _selectedMaxOpens = null;
              }),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareMaxOpensBurn,
              label: l10n.shareMaxOpensBurnAfterReading,
              selected:
                  _maxOpensCtrl.text.trim().isEmpty &&
                  _selectedMaxOpens == BigInt.one,
              style: style,
              onPressed: () => setState(() {
                _maxOpensCtrl.clear();
                _selectedMaxOpens = BigInt.one;
              }),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareMaxOpens5,
              label: l10n.shareMaxOpensCountValue(5),
              selected:
                  _maxOpensCtrl.text.trim().isEmpty &&
                  _selectedMaxOpens == BigInt.from(5),
              style: style,
              onPressed: () => setState(() {
                _maxOpensCtrl.clear();
                _selectedMaxOpens = BigInt.from(5);
              }),
            ),
            _buildPresetButton(
              buttonKey: AppKeys.btnShareMaxOpens25,
              label: l10n.shareMaxOpensCountValue(25),
              selected:
                  _maxOpensCtrl.text.trim().isEmpty &&
                  _selectedMaxOpens == BigInt.from(25),
              style: style,
              onPressed: () => setState(() {
                _maxOpensCtrl.clear();
                _selectedMaxOpens = BigInt.from(25);
              }),
            ),
          ],
        ),
        const SizedBox(height: 10),
        if (widget.isCupertino) ...[
          Text(
            l10n.shareMaxOpensCustomLabel,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 4),
          cupertino.CupertinoTextField(
            key: AppKeys.inputShareMaxOpens,
            controller: _maxOpensCtrl,
            keyboardType: TextInputType.number,
            placeholder: l10n.shareMaxOpensCustomHint,
            onChanged: (_) => setState(() {}),
          ),
        ] else if (widget.isFluent) ...[
          Text(
            l10n.shareMaxOpensCustomLabel,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 4),
          fluent.TextBox(
            key: AppKeys.inputShareMaxOpens,
            controller: _maxOpensCtrl,
            keyboardType: TextInputType.number,
            placeholder: l10n.shareMaxOpensCustomHint,
            onChanged: (_) => setState(() {}),
          ),
        ] else
          TextField(
            key: AppKeys.inputShareMaxOpens,
            controller: _maxOpensCtrl,
            keyboardType: TextInputType.number,
            onChanged: (_) => setState(() {}),
            decoration: InputDecoration(
              labelText: l10n.shareMaxOpensCustomLabel,
              hintText: l10n.shareMaxOpensCustomHint,
              border: const OutlineInputBorder(),
              isDense: true,
            ),
          ),
        const SizedBox(height: 12),
        if (_errorText != null) ...[
          Container(
            key: AppKeys.bannerShareDialogError,
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: errBg,
              borderRadius: BorderRadius.circular(8),
              border: Border.all(color: errBorder),
            ),
            child: Text(
              _errorText!,
              style: TextStyle(
                fontSize: 12.5,
                fontWeight: FontWeight.w600,
                color: style.errorForeground,
              ),
            ),
          ),
          const SizedBox(height: 10),
        ],
        FilledButton.icon(
          key: AppKeys.btnCreateShareLink,
          style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
          onPressed: _isCreating ? null : _handleCreateShareLink,
          icon: _isCreating
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.add_link),
          label: Text(
            _isCreating
                ? l10n.creatingShareLinkStatus
                : l10n.createShareLinkButton,
            textAlign: TextAlign.center,
          ),
        ),
        if (created != null) ...[
          const SizedBox(height: 12),
          Container(
            key: AppKeys.cardCreatedShareLink,
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: style.isDark
                  ? const Color(0xFF0A2E2B)
                  : const Color(0xFFF0FDF4),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: style.successForeground),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (created.isRawCiphertext) ...[
                  Container(
                    key: AppKeys.badgeCreatedShareRawCiphertext,
                    margin: const EdgeInsets.only(bottom: 8),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 5,
                    ),
                    decoration: BoxDecoration(
                      color: opsecBg,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: opsecBorder),
                    ),
                    child: Text(
                      l10n.shareRawCiphertextBadge,
                      style: TextStyle(
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                        color: opsecFg,
                      ),
                    ),
                  ),
                ],
                SelectableText(
                  created.shareUrl,
                  key: AppKeys.textCreatedShareUrl,
                  style: TextStyle(
                    fontSize: 12,
                    fontFamily: style.monoFontFamily,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 10),
                OutlinedButton.icon(
                  key: AppKeys.btnCopyShareLink,
                  style: OutlinedButton.styleFrom(
                    minimumSize: const Size(48, 48),
                  ),
                  onPressed: _handleCopyLink,
                  icon: Icon(_copiedFeedback ? Icons.check : Icons.copy),
                  label: Text(
                    _copiedFeedback
                        ? l10n.shareLinkCopiedAnnouncement
                        : l10n.copyShareLinkButton,
                    textAlign: TextAlign.center,
                  ),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 16),
        Text(
          l10n.activeShareLinksHeading,
          style: const TextStyle(fontSize: 13.5, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 8),
        Container(
          key: AppKeys.listActiveShareLinks,
          child: _isLoadingList
              ? const Padding(
                  padding: EdgeInsets.symmetric(vertical: 12),
                  child: Center(child: CircularProgressIndicator()),
                )
              : (_activeShares.isEmpty
                    ? Text(
                        l10n.noActiveShareLinksText,
                        style: TextStyle(
                          fontSize: 12.5,
                          color: style.mutedTextColor,
                        ),
                      )
                    : Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          for (final share in _activeShares)
                            Padding(
                              padding: const EdgeInsets.only(bottom: 8),
                              child: Container(
                                key: AppKeys.shareListItem,
                                padding: const EdgeInsets.all(10),
                                decoration: BoxDecoration(
                                  color: cardBg,
                                  borderRadius: BorderRadius.circular(8),
                                  border: Border.all(color: cardBorder),
                                ),
                                child: Column(
                                  crossAxisAlignment:
                                      CrossAxisAlignment.stretch,
                                  children: [
                                    Text(
                                      share.shareId,
                                      style: TextStyle(
                                        fontSize: 12,
                                        fontFamily: style.monoFontFamily,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      l10n.shareOpenCountLabel(
                                        share.openCount.toInt(),
                                        share.maxOpens?.toString() ?? '∞',
                                      ),
                                      style: TextStyle(
                                        fontSize: 12,
                                        color: style.mutedTextColor,
                                      ),
                                    ),
                                    if (share.expiresAtMs != null) ...[
                                      const SizedBox(height: 2),
                                      Text(
                                        l10n.openShareExpiresLabel(
                                          formatShareExpiryUtc(
                                            share.expiresAtMs!,
                                          ),
                                        ),
                                        style: TextStyle(
                                          fontSize: 12,
                                          color: style.mutedTextColor,
                                        ),
                                      ),
                                    ],
                                    if (share.adminDisabled) ...[
                                      const SizedBox(height: 6),
                                      Container(
                                        key: AppKeys.badgeShareAdminDisabled,
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 8,
                                          vertical: 5,
                                        ),
                                        decoration: BoxDecoration(
                                          color: AdaptiveShellStyle
                                              .destructiveButtonBackground,
                                          borderRadius: BorderRadius.circular(
                                            6,
                                          ),
                                        ),
                                        child: Text(
                                          l10n.shareAdminDisabledBadge,
                                          style: const TextStyle(
                                            fontSize: 11.5,
                                            fontWeight: FontWeight.w700,
                                            color: Colors.white,
                                          ),
                                        ),
                                      ),
                                    ],
                                    const SizedBox(height: 8),
                                    ElevatedButton.icon(
                                      key: AppKeys.btnRevokeShareLink,
                                      style: ElevatedButton.styleFrom(
                                        backgroundColor: AdaptiveShellStyle
                                            .destructiveButtonBackground,
                                        foregroundColor: Colors.white,
                                        minimumSize: const Size(48, 48),
                                      ),
                                      onPressed:
                                          _revokingShareId == share.shareId
                                          ? null
                                          : () => _handleRevokeShare(
                                              share.shareId,
                                            ),
                                      icon: const Icon(
                                        Icons.link_off,
                                        size: 18,
                                      ),
                                      label: Text(
                                        l10n.revokeShareLinkButton,
                                        textAlign: TextAlign.center,
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                        ],
                      )),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final style = context.adaptiveStyleFor(
      session: widget.session,
      isCupertino: widget.isCupertino,
      isFluent: widget.isFluent,
    );
    final headerTitle = l10n.shareLinkDialogTitle(widget.item.key);

    final body = _buildBody(context, l10n, style);

    final header = Row(
      children: [
        Expanded(
          child: Semantics(
            header: true,
            child: Text(
              headerTitle,
              style: TextStyle(
                fontSize: 17,
                fontWeight: FontWeight.w700,
                fontFamily: style.fontFamily,
              ),
              maxLines: 3,
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ),
        const SizedBox(width: 8),
        Semantics(
          button: true,
          attributedLabel: AppAccessibility.attributed(
            context,
            l10n.closeShareDialogSemantic,
          ),
          child: IconButton(
            key: AppKeys.btnCloseShareDialog,
            tooltip: l10n.closeShareDialogSemantic,
            constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
            onPressed: _closeOnce,
            icon: const Icon(Icons.close),
          ),
        ),
      ],
    );

    if (widget.isCupertino) {
      return PopScope(
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) _didClose = true;
        },
        child: Center(
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxWidth: 560,
                maxHeight: MediaQuery.sizeOf(context).height * 0.88,
              ),
              child: cupertino.CupertinoPopupSurface(
                key: AppKeys.dialogShareLink,
                child: Container(
                  color: cupertino.CupertinoColors.systemBackground.resolveFrom(
                    context,
                  ),
                  child: Material(
                    type: MaterialType.transparency,
                    child: Padding(
                      padding: const EdgeInsets.all(18),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          header,
                          const SizedBox(height: 12),
                          Flexible(child: SingleChildScrollView(child: body)),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    }

    if (widget.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      final maxHeight = (MediaQuery.sizeOf(context).height * 0.62).clamp(
        200.0,
        540.0,
      );
      return PopScope(
        onPopInvokedWithResult: (didPop, _) {
          if (didPop) _didClose = true;
        },
        child: fluent.ContentDialog(
          key: AppKeys.dialogShareLink,
          constraints: const BoxConstraints(maxWidth: 560),
          title: Material(type: MaterialType.transparency, child: header),
          content: ConstrainedBox(
            constraints: BoxConstraints(maxHeight: maxHeight),
            child: Material(
              type: MaterialType.transparency,
              child: SingleChildScrollView(child: body),
            ),
          ),
          actions: [
            ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: fluent.Button(
                onPressed: _closeOnce,
                child: Text(
                  l10n.closeDialogTooltip,
                  textAlign: TextAlign.center,
                ),
              ),
            ),
          ],
        ),
      );
    }

    return PopScope(
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) _didClose = true;
      },
      child: Dialog(
        key: AppKeys.dialogShareLink,
        insetPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 20),
        child: ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: 560,
            maxHeight: MediaQuery.sizeOf(context).height * 0.88,
          ),
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                header,
                const SizedBox(height: 12),
                Flexible(child: SingleChildScrollView(child: body)),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// Adaptive tri-shell prompt shown after file/folder selection for eligible
/// Fast Mode uploads containing at least one file under the 18 MB standalone floor.
///
/// Returns:
/// - `true` when the user chooses **Make Shareable** (persisting `always` if Remember is ON)
/// - `false` when the user chooses **Standard Upload** (persisting `never` if Remember is ON)
/// - `null` when dismissed/cancelled (never mutating the saved preference)
Future<bool?> showAskUploadShareableDialog({
  required BuildContext context,
  S3NomiSession? session,
  bool? isCupertino,
  bool? isFluent,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final l10n = context.l10n;
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  bool rememberChoice = false;
  bool didClose = false;

  void popOnce(BuildContext dialogCtx, bool? result) {
    if (didClose) return;
    didClose = true;
    if (dialogCtx.mounted && (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
      Navigator.of(dialogCtx).pop(result);
    }
  }

  Future<void> choose(BuildContext dialogCtx, bool makeShareable) async {
    if (rememberChoice) {
      await AppPersistenceService.instance.setShareableUploadPreference(
        makeShareable
            ? ShareableUploadPreference.always
            : ShareableUploadPreference.never,
      );
    }
    if (dialogCtx.mounted) {
      popOnce(dialogCtx, makeShareable);
    }
  }

  Widget wrapScope(Widget child) => PopScope(
    onPopInvokedWithResult: (didPop, _) {
      if (didPop) didClose = true;
    },
    child: child,
  );

  Widget buildRememberToggle(
    BuildContext ctx,
    void Function(void Function()) setLocalState,
  ) {
    return Semantics(
      toggled: rememberChoice,
      attributedLabel: AppAccessibility.attributed(
        ctx,
        l10n.shareableUploadRememberChoiceLabel,
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: Row(
          children: [
            Expanded(
              child: Text(
                l10n.shareableUploadRememberChoiceLabel,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.fontFamily,
                  fontSize: 13.5,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            const SizedBox(width: 8),
            _buildAdaptiveSwitch(
              key: AppKeys.toggleRememberShareableChoice,
              value: rememberChoice,
              style: style,
              onChanged: (next) => setLocalState(() => rememberChoice = next),
            ),
          ],
        ),
      ),
    );
  }

  try {
    if (style.isCupertino) {
      return await cupertino.showCupertinoDialog<bool>(
        context: context,
        builder: (ctx) => wrapScope(
          StatefulBuilder(
            builder: (innerCtx, setLocalState) =>
                cupertino.CupertinoAlertDialog(
                  key: AppKeys.dialogAskUploadShareable,
                  title: Semantics(
                    header: true,
                    child: Text(l10n.shareableUploadPromptTitle),
                  ),
                  content: Material(
                    type: MaterialType.transparency,
                    child: Padding(
                      padding: const EdgeInsets.only(top: 8.0),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Text(
                            l10n.shareableUploadPromptMessage,
                            textAlign: TextAlign.start,
                          ),
                          const SizedBox(height: 12),
                          buildRememberToggle(innerCtx, setLocalState),
                        ],
                      ),
                    ),
                  ),
                  actions: [
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: cupertino.CupertinoDialogAction(
                        key: AppKeys.btnUploadMakeShareable,
                        isDefaultAction: true,
                        onPressed: () => unawaited(choose(innerCtx, true)),
                        child: Text(l10n.shareableUploadMakeShareableButton),
                      ),
                    ),
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: cupertino.CupertinoDialogAction(
                        key: AppKeys.btnUploadStandardFast,
                        onPressed: () => unawaited(choose(innerCtx, false)),
                        child: Text(l10n.shareableUploadStandardFastButton),
                      ),
                    ),
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: cupertino.CupertinoDialogAction(
                        key: AppKeys.btnCancelShareablePrompt,
                        onPressed: () => popOnce(innerCtx, null),
                        child: Text(l10n.cancelButton),
                      ),
                    ),
                  ],
                ),
          ),
        ),
      );
    }

    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      return await fluent.showDialog<bool>(
        context: context,
        builder: (ctx) => wrapScope(
          StatefulBuilder(
            builder: (innerCtx, setLocalState) => fluent.ContentDialog(
              key: AppKeys.dialogAskUploadShareable,
              title: Semantics(
                header: true,
                child: Text(l10n.shareableUploadPromptTitle),
              ),
              content: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(l10n.shareableUploadPromptMessage),
                    const SizedBox(height: 12),
                    buildRememberToggle(innerCtx, setLocalState),
                  ],
                ),
              ),
              actions: [
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.Button(
                    key: AppKeys.btnCancelShareablePrompt,
                    onPressed: () => popOnce(innerCtx, null),
                    child: Text(l10n.cancelButton, textAlign: TextAlign.center),
                  ),
                ),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.Button(
                    key: AppKeys.btnUploadStandardFast,
                    onPressed: () => unawaited(choose(innerCtx, false)),
                    child: Text(
                      l10n.shareableUploadStandardFastButton,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.FilledButton(
                    key: AppKeys.btnUploadMakeShareable,
                    onPressed: () => unawaited(choose(innerCtx, true)),
                    child: Text(
                      l10n.shareableUploadMakeShareableButton,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    }

    return await showDialog<bool>(
      context: context,
      builder: (ctx) => wrapScope(
        StatefulBuilder(
          builder: (innerCtx, setLocalState) => AlertDialog(
            key: AppKeys.dialogAskUploadShareable,
            scrollable: true,
            title: Semantics(
              header: true,
              child: Text(l10n.shareableUploadPromptTitle),
            ),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(l10n.shareableUploadPromptMessage),
                const SizedBox(height: 12),
                buildRememberToggle(innerCtx, setLocalState),
              ],
            ),
            actions: [
              TextButton(
                key: AppKeys.btnCancelShareablePrompt,
                style: TextButton.styleFrom(minimumSize: const Size(64, 48)),
                onPressed: () => popOnce(innerCtx, null),
                child: Text(l10n.cancelButton, textAlign: TextAlign.center),
              ),
              OutlinedButton(
                key: AppKeys.btnUploadStandardFast,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(88, 48),
                ),
                onPressed: () => unawaited(choose(innerCtx, false)),
                child: Text(
                  l10n.shareableUploadStandardFastButton,
                  textAlign: TextAlign.center,
                ),
              ),
              ElevatedButton(
                key: AppKeys.btnUploadMakeShareable,
                style: ElevatedButton.styleFrom(
                  minimumSize: const Size(88, 48),
                ),
                onPressed: () => unawaited(choose(innerCtx, true)),
                child: Text(
                  l10n.shareableUploadMakeShareableButton,
                  textAlign: TextAlign.center,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  } finally {
    AppAccessibility.restoreFocus(
      returnFocusNode,
      fallbackFocusNode ?? previousFocus,
    );
  }
}

/// Adaptive tri-shell confirmation dialog warning that re-uploading a
/// non-standalone file for sharing will consume upload quota.
Future<bool> showConfirmReuploadForShareDialog({
  required BuildContext context,
  required String fileName,
  required String estimatedQuotaLabel,
  S3NomiSession? session,
  bool? isCupertino,
  bool? isFluent,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) {
  final l10n = context.l10n;
  return showAdaptiveConfirmDialog(
    context: context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: AppKeys.dialogConfirmReuploadForShare,
    cancelKey: AppKeys.btnCancelReuploadForShare,
    confirmKey: AppKeys.btnConfirmReuploadForShare,
    title: l10n.reuploadForShareDialogTitle,
    message: l10n.reuploadForShareDialogMessage(fileName, estimatedQuotaLabel),
    confirmLabel: l10n.reuploadForShareConfirmButton,
    cancelLabel: l10n.cancelButton,
    isDestructive: false,
    returnFocusNode: returnFocusNode,
    fallbackFocusNode: fallbackFocusNode,
  );
}
