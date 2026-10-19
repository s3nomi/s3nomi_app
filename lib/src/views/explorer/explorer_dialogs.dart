import 'package:flutter/cupertino.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/material.dart';
import '../../rust/api/client.dart';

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
  String confirmLabel = 'Delete',
  String cancelLabel = 'Cancel',
  bool isDestructive = true,
}) async {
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
            child: Text(cancelLabel),
          ),
          cupertino.CupertinoDialogAction(
            key: confirmKey,
            isDestructiveAction: isDestructive,
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(confirmLabel),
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
            child: Text(cancelLabel),
          ),
          fluent.FilledButton(
            key: confirmKey,
            style: isDestructive
                ? fluent.ButtonStyle(
                    backgroundColor: WidgetStateProperty.all(Colors.redAccent),
                  )
                : null,
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(confirmLabel),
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
          onPressed: () => Navigator.of(ctx).pop(false),
          child: Text(cancelLabel),
        ),
        ElevatedButton(
          key: confirmKey,
          style: isDestructive
              ? ElevatedButton.styleFrom(
                  backgroundColor: Colors.redAccent,
                  foregroundColor: Colors.white,
                )
              : null,
          onPressed: () => Navigator.of(ctx).pop(true),
          child: Text(confirmLabel),
        ),
      ],
    ),
  );
  return res ?? false;
}

/// Confirmation dialog for folder deletion across all shells.
Future<bool> confirmDeleteFolderDialog({
  required BuildContext context,
  required bool isCupertino,
  required bool isFluent,
  required String folder,
}) {
  final cleanFolder = folder.endsWith('/') ? folder : '$folder/';
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: const Key('dialog_confirm_delete_folder'),
    cancelKey: const Key('btn_cancel_delete_folder'),
    confirmKey: const Key('btn_confirm_delete_folder'),
    title: 'Delete Folder',
    message: 'Are you sure you want to delete folder "$cleanFolder" and all its contents? This action cannot be undone.',
    confirmLabel: 'Delete',
    cancelLabel: 'Cancel',
    isDestructive: true,
  );
}

/// Confirmation dialog for file deletion across all shells.
Future<bool> confirmDeleteFileDialog({
  required BuildContext context,
  required bool isCupertino,
  required bool isFluent,
  required String fileKey,
}) {
  return showAdaptiveConfirmDialog(
    context: context,
    isCupertino: isCupertino,
    isFluent: isFluent,
    dialogKey: const Key('dialog_confirm_delete_file'),
    cancelKey: const Key('btn_cancel_delete_file'),
    confirmKey: const Key('btn_confirm_delete_file'),
    title: 'Delete File',
    message: 'Are you sure you want to delete file "$fileKey"? This action cannot be undone.',
    confirmLabel: 'Delete',
    cancelLabel: 'Cancel',
    isDestructive: true,
  );
}

/// Displays an adaptive dialog to create a new S3 folder segment.
void showExplorerNewFolderDialog({
  required BuildContext context,
  required bool isCupertino,
  required bool isFluent,
  required String currentPrefix,
  required void Function(String fullPath) onFolderConfirmed,
}) {
  final nameCtrl = TextEditingController();

  void submit(BuildContext dialogCtx) {
    final raw = nameCtrl.text
        .trim()
        .replaceAll(RegExp(r'^/+|/+$'), '')
        .replaceAll(RegExp(r'/+'), '/')
        .trim();
    if (raw.isNotEmpty) {
      if (raw.split('/').any((seg) => seg == '.' || seg == '..')) {
        if (dialogCtx.mounted) {
          ScaffoldMessenger.maybeOf(dialogCtx)?.showSnackBar(
            const SnackBar(
              content: Text("Invalid folder name: cannot contain '.' or '..' segments"),
              backgroundColor: Colors.red,
            ),
          );
        }
        return;
      }
      final folderSegment = '$raw/';
      final fullPath = '$currentPrefix$folderSegment';
      try {
        validateObjectKey(key: fullPath);
      } catch (e) {
        if (dialogCtx.mounted) {
          ScaffoldMessenger.maybeOf(dialogCtx)?.showSnackBar(
            SnackBar(content: Text('Invalid folder name: $e'), backgroundColor: Colors.red),
          );
        }
        return;
      }
      Navigator.of(dialogCtx).pop();
      onFolderConfirmed(fullPath);
    }
  }

  if (isCupertino) {
    cupertino.showCupertinoDialog(
      context: context,
      builder: (ctx) => cupertino.CupertinoAlertDialog(
        title: const Text('Create New S3 Folder'),
        content: Padding(
          padding: const EdgeInsets.only(top: 12.0),
          child: cupertino.CupertinoTextField(
            key: const Key('input_new_folder_name'),
            controller: nameCtrl,
            autofocus: true,
            onSubmitted: (_) => submit(ctx),
            placeholder: 'Folder Name (e.g. documents)',
            prefix: currentPrefix.isNotEmpty
                ? Padding(
                    padding: const EdgeInsets.only(left: 6.0),
                    child: Text(
                      currentPrefix,
                      style: const TextStyle(color: cupertino.CupertinoColors.secondaryLabel, fontSize: 13),
                    ),
                  )
                : null,
          ),
        ),
        actions: [
          cupertino.CupertinoDialogAction(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          cupertino.CupertinoDialogAction(
            key: const Key('btn_confirm_create_folder'),
            isDefaultAction: true,
            onPressed: () => submit(ctx),
            child: const Text('Create Folder'),
          ),
        ],
      ),
    );
    return;
  }

  if (isFluent) {
    fluent.showDialog(
      context: context,
      builder: (ctx) => fluent.ContentDialog(
        title: const Text('Create New S3 Folder'),
        content: Padding(
          padding: const EdgeInsets.only(top: 12.0),
          child: fluent.TextBox(
            key: const Key('input_new_folder_name'),
            controller: nameCtrl,
            autofocus: true,
            onSubmitted: (_) => submit(ctx),
            placeholder: 'Folder Name (e.g. documents)',
            prefix: currentPrefix.isNotEmpty
                ? Padding(
                    padding: const EdgeInsets.only(left: 8.0),
                    child: Text(currentPrefix, style: const TextStyle(fontSize: 12, color: Colors.grey)),
                  )
                : null,
          ),
        ),
        actions: [
          fluent.Button(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          fluent.FilledButton(
            key: const Key('btn_confirm_create_folder'),
            onPressed: () => submit(ctx),
            child: const Text('Create Folder'),
          ),
        ],
      ),
    );
    return;
  }

  showDialog(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Semantics(
        header: true,
        child: const Text('Create New S3 Folder'),
      ),
      content: Semantics(
        label: 'Folder name input',
        textField: true,
        child: TextField(
          key: const Key('input_new_folder_name'),
          controller: nameCtrl,
          autofocus: true,
          textInputAction: TextInputAction.done,
          onSubmitted: (_) => submit(ctx),
          decoration: InputDecoration(
            labelText: 'Folder Name',
            hintText: 'e.g. documents or archives',
            prefixText: currentPrefix.isNotEmpty ? currentPrefix : null,
            border: const OutlineInputBorder(),
          ),
        ),
      ),
      actions: [
        TextButton(
          style: TextButton.styleFrom(minimumSize: const Size(64, 48)),
          onPressed: () => Navigator.of(ctx).pop(),
          child: const Text('Cancel'),
        ),
        ElevatedButton(
          key: const Key('btn_confirm_create_folder'),
          style: ElevatedButton.styleFrom(minimumSize: const Size(120, 48)),
          onPressed: () => submit(ctx),
          child: const Text('Create Folder'),
        ),
      ],
    ),
  );
}
