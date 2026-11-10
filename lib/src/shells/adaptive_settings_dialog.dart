import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../views/settings_view.dart';

/// Shows an adaptive modal/drawer for Settings across Material, Cupertino, and Fluent shells.
Future<void> showAdaptiveSettingsSheet({
  required BuildContext context,
  required S3NomiSession session,
  required VoidCallback onThemeChanged,
  required Color backgroundColor,
  bool isCupertino = false,
  bool isFluent = false,
  FocusNode? returnFocusNode,
}) async {
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final l10n = context.l10n;
  final width = MediaQuery.of(context).size.width;
  final isLarge = width >= 720;

  ThemeData resolveDialogTheme(BuildContext ctx) {
    final presetDetails = getPresetDetails(preset: session.getColorPreset());
    final brightness = ThemeColors.resolveBrightness(ctx, session.getThemeMode());
    return ThemeColors.buildMaterialTheme(presetDetails, brightness);
  }

  try {
    if (isLarge) {
      await showGeneralDialog<void>(
        context: context,
        barrierDismissible: true,
        barrierLabel: l10n.dismissSettingsBarrierLabel,
        barrierColor: isCupertino ? CupertinoColors.black.withAlpha(120) : Colors.black54,
        transitionDuration: const Duration(milliseconds: 250),
        pageBuilder: (dialogCtx, anim1, anim2) {
          final dialogTheme = resolveDialogTheme(dialogCtx);
          return Theme(
            data: dialogTheme,
            child: Align(
              alignment: Alignment.centerRight,
              child: Material(
                color: dialogTheme.scaffoldBackgroundColor,
                elevation: 16,
                child: SizedBox(
                  width: 440,
                  height: double.infinity,
                  child: SettingsView(
                    session: session,
                    showHeader: true,
                    onThemeChanged: onThemeChanged,
                    returnFocusNode: previousFocus,
                    onClose: () => Navigator.of(dialogCtx).pop(),
                  ),
                ),
              ),
            ),
          );
        },
        transitionBuilder: (dialogCtx, anim, secondaryAnim, child) {
          return SlideTransition(
            position: Tween<Offset>(
              begin: const Offset(1.0, 0.0),
              end: Offset.zero,
            ).animate(CurvedAnimation(parent: anim, curve: Curves.easeOutCubic)),
            child: child,
          );
        },
      );
    } else if (isCupertino) {
      await showCupertinoModalPopup<void>(
        context: context,
        builder: (modalCtx) {
          final dialogTheme = resolveDialogTheme(modalCtx);
          return Theme(
            data: dialogTheme,
            child: Container(
              height: MediaQuery.of(modalCtx).size.height * 0.85,
              decoration: BoxDecoration(
                color: dialogTheme.scaffoldBackgroundColor,
                borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
              ),
              child: Material(
                type: MaterialType.transparency,
                child: SettingsView(
                  session: session,
                  showHeader: true,
                  onThemeChanged: onThemeChanged,
                  returnFocusNode: previousFocus,
                  onClose: () => Navigator.of(modalCtx).pop(),
                ),
              ),
            ),
          );
        },
      );
    } else if (isFluent) {
      await fluent.showDialog<void>(
        context: context,
        builder: (dialogCtx) {
          final dialogTheme = resolveDialogTheme(dialogCtx);
          final dialogL10n = dialogCtx.l10n;
          return Theme(
            data: dialogTheme,
            child: fluent.ContentDialog(
              title: Text(dialogL10n.settingsAndAppearanceTitle),
              content: SizedBox(
                width: 540,
                height: 520,
                child: Material(
                  type: MaterialType.transparency,
                  child: SettingsView(
                    session: session,
                    showHeader: false,
                    onThemeChanged: onThemeChanged,
                    returnFocusNode: previousFocus,
                    onClose: () => Navigator.of(dialogCtx).pop(),
                  ),
                ),
              ),
              actions: [
                fluent.Button(
                  child: Text(dialogL10n.doneButton),
                  onPressed: () => Navigator.of(dialogCtx).pop(),
                ),
              ],
            ),
          );
        },
      );
    } else {
      await showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        backgroundColor: Colors.transparent,
        builder: (sheetContext) {
          final dialogTheme = resolveDialogTheme(sheetContext);
          return Theme(
            data: dialogTheme,
            child: Container(
              height: MediaQuery.of(sheetContext).size.height * 0.85,
              decoration: BoxDecoration(
                color: dialogTheme.scaffoldBackgroundColor,
                borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
              ),
              child: SettingsView(
                session: session,
                showHeader: true,
                onThemeChanged: onThemeChanged,
                returnFocusNode: previousFocus,
                onClose: () => Navigator.of(sheetContext).pop(),
              ),
            ),
          );
        },
      );
    }
  } finally {
    AppAccessibility.restoreFocus(returnFocusNode, previousFocus);
  }
}
