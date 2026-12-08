import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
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
