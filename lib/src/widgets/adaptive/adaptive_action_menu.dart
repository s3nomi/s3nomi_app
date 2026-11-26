import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import 'adaptive_context.dart';

/// Describes a single action entry inside [showAdaptiveActionMenu].
class AdaptiveActionMenuItem {
  final Key key;
  final String title;
  final String? subtitle;
  final IconData materialIcon;
  final IconData cupertinoIcon;
  final IconData fluentIcon;
  final Color iconColor;
  final Color? cupertinoIconColor;
  final VoidCallback onSelected;

  /// Set to `true` when [onSelected] immediately opens a follow-up modal/dialog
  /// that manages its own focus restoration on dismissal.
  final bool opensSubModal;

  const AdaptiveActionMenuItem({
    required this.key,
    required this.title,
    this.subtitle,
    required this.materialIcon,
    required this.cupertinoIcon,
    required this.fluentIcon,
    required this.iconColor,
    this.cupertinoIconColor,
    required this.onSelected,
    this.opensSubModal = false,
  });
}

/// Presents an adaptive multi-option action menu across Cupertino
/// (`CupertinoActionSheet`), Fluent (`ContentDialog`), and Material
/// (`ModalBottomSheet`) with single-pop route safety, deterministic keyboard
/// focus restoration, `>= 48x48 dp` tap targets, and `375 dp` / `2.0x` WCAG AAA
/// text-scaling responsiveness.
Future<void> showAdaptiveActionMenu({
  required BuildContext context,
  bool? isCupertino,
  bool? isFluent,
  S3NomiSession? session,
  required Key menuKey,
  required String title,
  String? message,
  required List<AdaptiveActionMenuItem> items,
  String? cancelLabel,
  FocusNode? returnFocusNode,
  FocusNode? fallbackFocusNode,
  bool Function()? canRestoreFocus,
}) async {
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final l10n = context.l10n;
  final resolvedCancelLabel = cancelLabel ?? l10n.cancelButton;
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  bool openingSubModal = false;
  bool didClose = false;

  void dismissMenuOnce(BuildContext modalCtx) {
    if (didClose) return;
    didClose = true;
    if (modalCtx.mounted && (ModalRoute.of(modalCtx)?.isCurrent ?? false)) {
      Navigator.of(modalCtx).pop();
    }
  }

  void selectItem(BuildContext modalCtx, AdaptiveActionMenuItem item) {
    if (didClose ||
        !modalCtx.mounted ||
        !(ModalRoute.of(modalCtx)?.isCurrent ?? false)) {
      return;
    }
    openingSubModal = item.opensSubModal;
    dismissMenuOnce(modalCtx);
    item.onSelected();
  }

  Widget wrapMenuPopScope(Widget child) {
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
      await cupertino.showCupertinoModalPopup<void>(
        context: context,
        builder: (ctx) => wrapMenuPopScope(
          cupertino.CupertinoActionSheet(
            key: menuKey,
            title: Semantics(
              header: true,
              child: Text(
                title,
                style: const TextStyle(
                  fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            message: message != null
                ? Text(
                    message,
                    style: const TextStyle(
                      fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                    ),
                  )
                : null,
            actions: [
              for (final item in items)
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: cupertino.CupertinoActionSheetAction(
                    key: item.key,
                    onPressed: () => selectItem(ctx, item),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(
                          item.cupertinoIcon,
                          size: 20,
                          color: item.cupertinoIconColor ?? item.iconColor,
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(item.title, textAlign: TextAlign.center),
                        ),
                      ],
                    ),
                  ),
                ),
            ],
            cancelButton: ConstrainedBox(
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              child: cupertino.CupertinoActionSheetAction(
                isDefaultAction: true,
                onPressed: () => dismissMenuOnce(ctx),
                child: Text(resolvedCancelLabel),
              ),
            ),
          ),
        ),
      );
      return;
    }

    if (style.isFluent && AdaptiveShellStyle.canPresentFluentModal(context)) {
      await fluent.showDialog<void>(
        context: context,
        builder: (ctx) => wrapMenuPopScope(
          fluent.ContentDialog(
            key: menuKey,
            title: Semantics(
              header: true,
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 120),
                child: SingleChildScrollView(
                  child: Text(
                    title,
                    style: const TextStyle(
                      fontFamily: AdaptiveShellStyle.fluentFontFamily,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
              ),
            ),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (final item in items)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 48,
                          minHeight: 48,
                        ),
                        child: fluent.Button(
                          key: item.key,
                          onPressed: () => selectItem(ctx, item),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              vertical: 6,
                              horizontal: 4,
                            ),
                            child: Row(
                              children: [
                                Icon(
                                  item.fluentIcon,
                                  color: item.iconColor,
                                  size: 18,
                                ),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Column(
                                    mainAxisSize: MainAxisSize.min,
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        item.title,
                                        textAlign: TextAlign.start,
                                        style: const TextStyle(
                                          fontFamily: AdaptiveShellStyle
                                              .fluentFontFamily,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                      if (item.subtitle != null) ...[
                                        const SizedBox(height: 2),
                                        Text(
                                          item.subtitle!,
                                          textAlign: TextAlign.start,
                                          style: const TextStyle(
                                            fontFamily: AdaptiveShellStyle
                                                .fluentFontFamily,
                                            fontSize: 12,
                                          ),
                                        ),
                                      ],
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                ],
              ),
            ),
            actions: [
              ConstrainedBox(
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                child: fluent.Button(
                  onPressed: () => dismissMenuOnce(ctx),
                  child: Text(resolvedCancelLabel, textAlign: TextAlign.center),
                ),
              ),
            ],
          ),
        ),
      );
      return;
    }

    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (ctx) => wrapMenuPopScope(
        SafeArea(
          child: SingleChildScrollView(
            child: Column(
              key: menuKey,
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
                  child: Semantics(
                    header: true,
                    child: Text(
                      title,
                      style: const TextStyle(
                        fontWeight: FontWeight.bold,
                        fontSize: 16,
                      ),
                    ),
                  ),
                ),
                const Divider(),
                for (final item in items)
                  ConstrainedBox(
                    constraints: const BoxConstraints(
                      minWidth: 48,
                      minHeight: 48,
                    ),
                    child: ListTile(
                      key: item.key,
                      leading: Icon(item.materialIcon, color: item.iconColor),
                      title: Text(item.title),
                      subtitle: item.subtitle != null
                          ? Text(item.subtitle!)
                          : null,
                      onTap: () => selectItem(ctx, item),
                    ),
                  ),
                const Divider(height: 1),
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: ListTile(
                    leading: const Icon(Icons.close),
                    title: Text(resolvedCancelLabel),
                    onTap: () => dismissMenuOnce(ctx),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  } finally {
    if (!openingSubModal && (canRestoreFocus?.call() ?? true)) {
      AppAccessibility.restoreFocus(
        returnFocusNode,
        fallbackFocusNode ?? previousFocus,
      );
    }
  }
}
