import 'dart:async' show FutureOr, unawaited;

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import 'adaptive_context.dart';

/// Callback invoked when the user submits [showAdaptiveTextInputDialog].
///
/// Returning a non-null callback (or `() {}`) closes the dialog first via
/// `Navigator.of(dialogContext).pop()` (if still the current modal route) and
/// then immediately invokes the returned callback; returning `null` keeps the
/// dialog open and restores keyboard focus to the text input field.
typedef AdaptiveTextInputSubmitCallback = FutureOr<VoidCallback?> Function(
  BuildContext dialogContext,
  String value,
  void Function(String? errorMessage) setErrorMessage,
);

/// Displays a design-system-native single-field text input dialog across
/// Cupertino (`CupertinoAlertDialog`), Fluent (`ContentDialog`), and Material
/// (`AlertDialog`) with deterministic [DialogResourceTracker] disposal,
/// keyboard focus restoration, `PopScope`-guarded re-entrant submission
/// protection, WCAG AAA contrast + live-region error announcements, and
/// `>= 48x48 dp` / `2.0x` text-scaling responsiveness.
Future<void> showAdaptiveTextInputDialog({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  S3NomiSession? session,
  Key? dialogKey,
  required Key inputKey,
  Key? errorTextKey,
  required Key cancelButtonKey,
  required Key confirmButtonKey,
  required String title,
  String? description,
  String? inputSemanticLabel,
  String? materialLabelText,
  String? materialHintText,
  required String placeholderText,
  String? prefixText,
  required String cancelLabel,
  required String confirmLabel,
  required AdaptiveTextInputSubmitCallback onSubmit,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
}) async {
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final resources = DialogResourceTracker();
  final controller = resources.controller;
  final inputFocusNode = resources.focusNode;
  final effectivePrefix = (prefixText != null && prefixText.isNotEmpty)
      ? prefixText
      : null;

  String? errorMessage;
  bool isSubmitting = false;
  bool didClose = false;

  void closeDialogOnce(BuildContext dialogCtx) {
    if (didClose) return;
    didClose = true;
    if (dialogCtx.mounted && (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
      Navigator.of(dialogCtx).pop();
    }
  }

  Future<void> submit(
    BuildContext dialogCtx,
    StateSetter setDialogState,
  ) async {
    if (isSubmitting ||
        didClose ||
        !dialogCtx.mounted ||
        !(ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
      return;
    }
    setDialogState(() => isSubmitting = true);

    VoidCallback? postPopAction;
    try {
      postPopAction = await onSubmit(dialogCtx, controller.text, (err) {
        if (dialogCtx.mounted && !didClose) {
          setDialogState(() => errorMessage = err);
          if (err != null && err.isNotEmpty) {
            AppAccessibility.announce(dialogCtx, err);
          }
        }
      });
    } finally {
      if (dialogCtx.mounted && !didClose) {
        setDialogState(() => isSubmitting = false);
      } else {
        isSubmitting = false;
      }
    }

    if (postPopAction != null) {
      if (dialogCtx.mounted) {
        closeDialogOnce(dialogCtx);
      } else {
        didClose = true;
      }
      postPopAction();
    } else if (!didClose &&
        dialogCtx.mounted &&
        (ModalRoute.of(dialogCtx)?.isCurrent ?? false)) {
      inputFocusNode.requestFocus();
    }
  }

  void clearErrorOnChange(StateSetter setDialogState) {
    if (errorMessage != null && !didClose) {
      setDialogState(() => errorMessage = null);
    }
  }

  Widget wrapNonMaterialInputSemantics(BuildContext dialogCtx, Widget field) {
    if (inputSemanticLabel == null || inputSemanticLabel.isEmpty) {
      return field;
    }
    return Semantics(
      attributedLabel: AppAccessibility.attributed(
        dialogCtx,
        inputSemanticLabel,
      ),
      child: field,
    );
  }

  Widget buildErrorBanner(AdaptiveShellStyle dialogStyle) {
    return Semantics(
      liveRegion: true,
      child: Text(
        errorMessage!,
        key: errorTextKey,
        style: TextStyle(color: dialogStyle.errorForeground, fontSize: 12),
      ),
    );
  }

  try {
    if (style.isCupertino) {
      await cupertino.showCupertinoDialog<void>(
        context: context,
        builder: (ctx) => DialogResourceScope(
          tracker: resources,
          child: StatefulBuilder(
            builder: (ctx, setDialogState) {
              final dialogStyle = AdaptiveShellStyle.of(ctx, isCupertino: true);
              final disabled = isSubmitting || didClose;
              return PopScope(
                canPop: !isSubmitting,
                onPopInvokedWithResult: (didPop, _) {
                  if (didPop) {
                    didClose = true;
                  }
                },
                child: cupertino.CupertinoAlertDialog(
                  key: dialogKey,
                  title: Semantics(header: true, child: Text(title)),
                  content: SingleChildScrollView(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        SizedBox(height: description != null ? 8.0 : 12.0),
                        if (description != null) ...[
                          Text(description),
                          const SizedBox(height: 12.0),
                        ],
                        wrapNonMaterialInputSemantics(
                          ctx,
                          cupertino.CupertinoTextField(
                            key: inputKey,
                            controller: controller,
                            focusNode: inputFocusNode,
                            enabled: !disabled,
                            autofocus: true,
                            textInputAction: TextInputAction.done,
                            onSubmitted: (_) =>
                                unawaited(submit(ctx, setDialogState)),
                            onChanged: (_) =>
                                clearErrorOnChange(setDialogState),
                            placeholder: placeholderText,
                            prefix: effectivePrefix != null
                                ? Padding(
                                    padding: const EdgeInsetsDirectional.only(
                                      start: 6.0,
                                    ),
                                    child: ConstrainedBox(
                                      constraints: const BoxConstraints(
                                        maxWidth: 120,
                                      ),
                                      child: Text(
                                        effectivePrefix,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(
                                          color: cupertino
                                              .CupertinoColors
                                              .secondaryLabel
                                              .resolveFrom(ctx),
                                          fontSize: 13,
                                        ),
                                      ),
                                    ),
                                  )
                                : null,
                          ),
                        ),
                        if (errorMessage != null) ...[
                          const SizedBox(height: 8.0),
                          buildErrorBanner(dialogStyle),
                        ],
                      ],
                    ),
                  ),
                  actions: [
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: cupertino.CupertinoDialogAction(
                        key: cancelButtonKey,
                        onPressed: disabled ? null : () => closeDialogOnce(ctx),
                        child: Text(cancelLabel),
                      ),
                    ),
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: cupertino.CupertinoDialogAction(
                        key: confirmButtonKey,
                        isDefaultAction: true,
                        onPressed: disabled
                            ? null
                            : () => unawaited(submit(ctx, setDialogState)),
                        child: Text(confirmLabel),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
        ),
      );
      return;
    }

    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      await fluent.showDialog<void>(
        context: context,
        builder: (ctx) => DialogResourceScope(
          tracker: resources,
          child: StatefulBuilder(
            builder: (ctx, setDialogState) {
              final dialogStyle = AdaptiveShellStyle.of(ctx, isFluent: true);
              final disabled = isSubmitting || didClose;
              return PopScope(
                canPop: !isSubmitting,
                onPopInvokedWithResult: (didPop, _) {
                  if (didPop) {
                    didClose = true;
                  }
                },
                child: fluent.ContentDialog(
                  key: dialogKey,
                  title: Semantics(
                    header: true,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxHeight: 120),
                      child: SingleChildScrollView(child: Text(title)),
                    ),
                  ),
                  content: SingleChildScrollView(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        if (description != null) ...[
                          Text(description),
                          const SizedBox(height: 12.0),
                        ] else
                          const SizedBox(height: 12.0),
                        wrapNonMaterialInputSemantics(
                          ctx,
                          fluent.TextBox(
                            key: inputKey,
                            controller: controller,
                            focusNode: inputFocusNode,
                            enabled: !disabled,
                            autofocus: true,
                            textInputAction: TextInputAction.done,
                            onSubmitted: (_) =>
                                unawaited(submit(ctx, setDialogState)),
                            onChanged: (_) =>
                                clearErrorOnChange(setDialogState),
                            placeholder: placeholderText,
                            prefix: effectivePrefix != null
                                ? Padding(
                                    padding: const EdgeInsetsDirectional.only(
                                      start: 8.0,
                                    ),
                                    child: ConstrainedBox(
                                      constraints: const BoxConstraints(
                                        maxWidth: 120,
                                      ),
                                      child: Text(
                                        effectivePrefix,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(
                                          fontSize: 12,
                                          color: dialogStyle.mutedTextColor,
                                        ),
                                      ),
                                    ),
                                  )
                                : null,
                          ),
                        ),
                        if (errorMessage != null) ...[
                          const SizedBox(height: 8.0),
                          buildErrorBanner(dialogStyle),
                        ],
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
                        key: cancelButtonKey,
                        onPressed: disabled ? null : () => closeDialogOnce(ctx),
                        child: Text(cancelLabel, textAlign: TextAlign.center),
                      ),
                    ),
                    ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: fluent.FilledButton(
                        key: confirmButtonKey,
                        onPressed: disabled
                            ? null
                            : () => unawaited(submit(ctx, setDialogState)),
                        child: Text(confirmLabel, textAlign: TextAlign.center),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
        ),
      );
      return;
    }

    await showDialog<void>(
      context: context,
      builder: (ctx) => DialogResourceScope(
        tracker: resources,
        child: StatefulBuilder(
          builder: (ctx, setDialogState) {
            final dialogStyle = AdaptiveShellStyle.of(
              ctx,
              isCupertino: false,
              isFluent: false,
            );
            final disabled = isSubmitting || didClose;
            return PopScope(
              canPop: !isSubmitting,
              onPopInvokedWithResult: (didPop, _) {
                if (didPop) {
                  didClose = true;
                }
              },
              child: AlertDialog(
                key: dialogKey,
                scrollable: true,
                title: Semantics(header: true, child: Text(title)),
                content: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (description != null) ...[
                      Text(description),
                      const SizedBox(height: 12.0),
                    ],
                    TextField(
                      key: inputKey,
                      controller: controller,
                      focusNode: inputFocusNode,
                      enabled: !disabled,
                      autofocus: true,
                      textInputAction: TextInputAction.done,
                      onSubmitted: (_) =>
                          unawaited(submit(ctx, setDialogState)),
                      onChanged: (_) => clearErrorOnChange(setDialogState),
                      decoration: InputDecoration(
                        labelText: materialLabelText ?? inputSemanticLabel,
                        hintText: materialHintText ?? placeholderText,
                        prefixText: effectivePrefix,
                        border: const OutlineInputBorder(),
                      ),
                    ),
                    if (errorMessage != null) ...[
                      const SizedBox(height: 8.0),
                      buildErrorBanner(dialogStyle),
                    ],
                  ],
                ),
                actions: [
                  TextButton(
                    key: cancelButtonKey,
                    style: TextButton.styleFrom(
                      minimumSize: const Size(64, 48),
                    ),
                    onPressed: disabled ? null : () => closeDialogOnce(ctx),
                    child: Text(cancelLabel, textAlign: TextAlign.center),
                  ),
                  ElevatedButton(
                    key: confirmButtonKey,
                    style: ElevatedButton.styleFrom(
                      minimumSize: const Size(88, 48),
                    ),
                    onPressed: disabled
                        ? null
                        : () => unawaited(submit(ctx, setDialogState)),
                    child: Text(confirmLabel, textAlign: TextAlign.center),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  } finally {
    resources.disposeIfNeverMounted();
    AppAccessibility.restoreFocus(
      returnFocusNode,
      fallbackFocusNode ?? previousFocus,
    );
  }
}
