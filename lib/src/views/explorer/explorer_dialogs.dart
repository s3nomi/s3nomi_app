import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/s3nomi_ffi_validators.dart';
import '../../constants/widget_keys.dart';

/// Shows an adaptive confirmation dialog tailored to Cupertino, Fluent, or Material.
Future<bool> showAdaptiveConfirmDialog({
  required BuildContext context,
  required bool isCupertino,
  required bool isFluent,
  required Key dialogKey,
  required Key cancelKey,
  required Key confirmKey,
  required String title,
  required String message,
  String? confirmLabel,
  String? cancelLabel,
  bool isDestructive = true,
  FocusNode? returnFocusNode,
}) async {
  final l10n = context.l10n;
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final resolvedConfirmLabel = confirmLabel ?? l10n.deleteButton;
  final resolvedCancelLabel = cancelLabel ?? l10n.cancelButton;

  try {
    if (isCupertino) {
      final res = await cupertino.showCupertinoDialog<bool>(
        context: context,
        builder: (ctx) => cupertino.CupertinoAlertDialog(
          key: dialogKey,
          title: Text(title),
          content: Padding(
            padding: const EdgeInsets.only(top: 8.0),
            child: Text(message),
          ),
          actions: [
            cupertino.CupertinoDialogAction(
              key: cancelKey,
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(resolvedCancelLabel),
            ),
            cupertino.CupertinoDialogAction(
              key: confirmKey,
              isDestructiveAction: isDestructive,
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(resolvedConfirmLabel),
            ),
          ],
        ),
      );
      return res ?? false;
    }

    if (isFluent) {
      final res = await fluent.showDialog<bool>(
        context: context,
        builder: (ctx) => fluent.ContentDialog(
          key: dialogKey,
          title: Text(title),
          content: Text(message),
          actions: [
            fluent.Button(
              key: cancelKey,
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(resolvedCancelLabel),
            ),
            fluent.FilledButton(
              key: confirmKey,
              style: isDestructive
                  ? fluent.ButtonStyle(
                      backgroundColor: WidgetStateProperty.all(
                        Colors.redAccent,
                      ),
                    )
                  : null,
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(resolvedConfirmLabel),
            ),
          ],
        ),
      );
      return res ?? false;
    }

    final res = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        key: dialogKey,
        title: Text(title),
        content: Text(message),
        actions: [
          TextButton(
            key: cancelKey,
            style: TextButton.styleFrom(minimumSize: const Size(64, 48)),
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(resolvedCancelLabel),
          ),
          ElevatedButton(
            key: confirmKey,
            style: isDestructive
                ? ElevatedButton.styleFrom(
                    minimumSize: const Size(88, 48),
                    backgroundColor: Colors.redAccent,
                    foregroundColor: Colors.white,
                  )
                : ElevatedButton.styleFrom(minimumSize: const Size(88, 48)),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(resolvedConfirmLabel),
          ),
        ],
      ),
    );
    return res ?? false;
  } finally {
    AppAccessibility.restoreFocus(returnFocusNode, previousFocus);
  }
}

/// Confirmation dialog for folder deletion across all shells.
Future<bool> confirmDeleteFolderDialog({
  required BuildContext context,
  required bool isCupertino,
  required bool isFluent,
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
  required bool isCupertino,
  required bool isFluent,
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
  required bool isCupertino,
  required bool isFluent,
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
  required bool isCupertino,
  required bool isFluent,
  required String currentPrefix,
  required void Function(String fullPath) onFolderConfirmed,
  FocusNode? returnFocusNode,
}) async {
  final l10n = context.l10n;
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final resources = DialogResourceTracker();
  final nameCtrl = resources.controller;
  final inputFocusNode = resources.focusNode;

  void submit(BuildContext dialogCtx) {
    final rawInput = nameCtrl.text;
    final raw = rawInput
        .replaceAll(RegExp(r'^[ /]+|[ /]+$'), '')
        .replaceAll(RegExp(r'/+'), '/');
    if (raw.isNotEmpty) {
      final folderSegment = '$raw/';
      final fullPath = '$currentPrefix$folderSegment';
      try {
        validateObjectKey(key: rawInput);
        validateObjectKey(key: raw);
        validateObjectKey(key: fullPath);
      } catch (e) {
        final messenger =
            (dialogCtx.mounted ? ScaffoldMessenger.maybeOf(dialogCtx) : null) ??
            (context.mounted ? ScaffoldMessenger.maybeOf(context) : null);
        messenger?.showSnackBar(
          SnackBar(
            key: AppKeys.snackbarInvalidFolderName,
            content: Text(
              l10n.invalidFolderNameSnackbar(
                S3nomiErrorFormatter.format(e, l10n),
              ),
            ),
            backgroundColor: Colors.red,
          ),
        );
        inputFocusNode.requestFocus();
        return;
      }
      Navigator.of(dialogCtx).pop();
      onFolderConfirmed(fullPath);
    }
  }

  try {
    if (isCupertino) {
      await cupertino.showCupertinoDialog<void>(
        context: context,
        builder: (ctx) => DialogResourceScope(
          tracker: resources,
          child: cupertino.CupertinoAlertDialog(
            title: Text(l10n.createNewS3FolderTitle),
            content: Padding(
              padding: const EdgeInsets.only(top: 12.0),
              child: cupertino.CupertinoTextField(
                key: AppKeys.inputNewFolderName,
                controller: nameCtrl,
                focusNode: inputFocusNode,
                autofocus: true,
                onSubmitted: (_) => submit(ctx),
                placeholder: l10n.folderNamePlaceholder,
                prefix: currentPrefix.isNotEmpty
                    ? Padding(
                        padding: const EdgeInsets.only(left: 6.0),
                        child: Text(
                          currentPrefix,
                          style: const TextStyle(
                            color: cupertino.CupertinoColors.secondaryLabel,
                            fontSize: 13,
                          ),
                        ),
                      )
                    : null,
              ),
            ),
            actions: [
              cupertino.CupertinoDialogAction(
                key: AppKeys.btnCancelNewFolder,
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(l10n.cancelButton),
              ),
              cupertino.CupertinoDialogAction(
                key: AppKeys.btnConfirmCreateFolder,
                isDefaultAction: true,
                onPressed: () => submit(ctx),
                child: Text(l10n.createFolderButton),
              ),
            ],
          ),
        ),
      );
      return;
    }

    if (isFluent) {
      await fluent.showDialog<void>(
        context: context,
        builder: (ctx) => DialogResourceScope(
          tracker: resources,
          child: fluent.ContentDialog(
            title: Text(l10n.createNewS3FolderTitle),
            content: Padding(
              padding: const EdgeInsets.only(top: 12.0),
              child: fluent.TextBox(
                key: AppKeys.inputNewFolderName,
                controller: nameCtrl,
                focusNode: inputFocusNode,
                autofocus: true,
                onSubmitted: (_) => submit(ctx),
                placeholder: l10n.folderNamePlaceholder,
                prefix: currentPrefix.isNotEmpty
                    ? Padding(
                        padding: const EdgeInsets.only(left: 8.0),
                        child: Text(
                          currentPrefix,
                          style: const TextStyle(
                            fontSize: 12,
                            color: Colors.grey,
                          ),
                        ),
                      )
                    : null,
              ),
            ),
            actions: [
              fluent.Button(
                key: AppKeys.btnCancelNewFolder,
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(l10n.cancelButton),
              ),
              fluent.FilledButton(
                key: AppKeys.btnConfirmCreateFolder,
                onPressed: () => submit(ctx),
                child: Text(l10n.createFolderButton),
              ),
            ],
          ),
        ),
      );
      return;
    }

    await showDialog<void>(
      context: context,
      builder: (ctx) => DialogResourceScope(
        tracker: resources,
        child: AlertDialog(
          title: Semantics(
            header: true,
            child: Text(l10n.createNewS3FolderTitle),
          ),
          content: Semantics(
            label: l10n.folderNameInputSemantic,
            textField: true,
            child: TextField(
              key: AppKeys.inputNewFolderName,
              controller: nameCtrl,
              focusNode: inputFocusNode,
              autofocus: true,
              textInputAction: TextInputAction.done,
              onSubmitted: (_) => submit(ctx),
              decoration: InputDecoration(
                labelText: l10n.folderNameLabel,
                hintText: l10n.folderNameHint,
                prefixText: currentPrefix.isNotEmpty ? currentPrefix : null,
                border: const OutlineInputBorder(),
              ),
            ),
          ),
          actions: [
            TextButton(
              key: AppKeys.btnCancelNewFolder,
              style: TextButton.styleFrom(minimumSize: const Size(64, 48)),
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(l10n.cancelButton),
            ),
            ElevatedButton(
              key: AppKeys.btnConfirmCreateFolder,
              style: ElevatedButton.styleFrom(minimumSize: const Size(120, 48)),
              onPressed: () => submit(ctx),
              child: Text(l10n.createFolderButton),
            ),
          ],
        ),
      ),
    );
  } finally {
    resources.disposeIfNeverMounted();
    AppAccessibility.restoreFocus(returnFocusNode, previousFocus);
  }
}
