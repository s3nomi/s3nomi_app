import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart'
    show CupertinoColors, showCupertinoModalPopup;
import 'package:material_ui/material_ui.dart';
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
  VoidCallback? onVaultLocked,
  bool isCupertino = false,
  bool isFluent = false,
  FocusNode? returnFocusNode,
}) async {
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final l10n = context.l10n;
  final width = MediaQuery.of(context).size.width;
  final isLarge = width >= 720;
  final initialThemeMode = session.getThemeMode();
  final initialColorPreset = session.getColorPreset();

  ThemeData resolveDialogTheme(BuildContext ctx) {
    final presetDetails = getPresetDetails(preset: session.getColorPreset());
    final brightness = ThemeColors.resolveBrightness(ctx, session.getThemeMode());
    return ThemeColors.buildMaterialTheme(presetDetails, brightness);
  }

  Color resolveSurfaceColor(ThemeData dialogTheme) {
    final unchanged = session.getThemeMode() == initialThemeMode &&
        session.getColorPreset() == initialColorPreset;
    return unchanged ? backgroundColor : dialogTheme.scaffoldBackgroundColor;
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
          return StatefulBuilder(
            builder: (stateCtx, setModalState) {
              final dialogTheme = resolveDialogTheme(stateCtx);
              final mediaWidth = MediaQuery.sizeOf(stateCtx).width;
              return Theme(
                data: dialogTheme,
                child: Align(
                  alignment: Alignment.centerRight,
                  child: Material(
                    color: resolveSurfaceColor(dialogTheme),
                    elevation: 16,
                    child: SizedBox(
                      width: mediaWidth < 440.0 ? mediaWidth : 440.0,
                      height: double.infinity,
                      child: SettingsView(
                        session: session,
                        showHeader: true,
                        onThemeChanged: () {
                          onThemeChanged();
                          if (stateCtx.mounted) {
                            setModalState(() {});
                          }
                        },
                        onVaultLocked: onVaultLocked,
                        returnFocusNode: previousFocus,
                        onClose: () => Navigator.of(dialogCtx).pop(),
                      ),
                    ),
                  ),
                ),
              );
            },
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
          return StatefulBuilder(
            builder: (stateCtx, setModalState) {
              final dialogTheme = resolveDialogTheme(stateCtx);
              return Theme(
                data: dialogTheme,
                child: Container(
                  height: MediaQuery.of(stateCtx).size.height * 0.85,
                  decoration: BoxDecoration(
                    color: resolveSurfaceColor(dialogTheme),
                    borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
                  ),
                  child: Material(
                    type: MaterialType.transparency,
                    child: SettingsView(
                      session: session,
                      showHeader: true,
                      onThemeChanged: () {
                        onThemeChanged();
                        if (stateCtx.mounted) {
                          setModalState(() {});
                        }
                      },
                      onVaultLocked: onVaultLocked,
                      returnFocusNode: previousFocus,
                      onClose: () => Navigator.of(modalCtx).pop(),
                    ),
                  ),
                ),
              );
            },
          );
        },
      );
    } else if (isFluent) {
      await fluent.showDialog<void>(
        context: context,
        builder: (dialogCtx) {
          return StatefulBuilder(
            builder: (stateCtx, setModalState) {
              final dialogTheme = resolveDialogTheme(stateCtx);
              final mediaSize = MediaQuery.sizeOf(stateCtx);
              final dialogWidth = (mediaSize.width - 32.0).clamp(240.0, 540.0);
              final dialogHeight = (mediaSize.height - 48.0).clamp(240.0, 520.0);
              return Theme(
                data: dialogTheme,
                child: fluent.ContentDialog(
                  content: SizedBox(
                    width: dialogWidth,
                    height: dialogHeight,
                    child: Material(
                      color: resolveSurfaceColor(dialogTheme),
                      child: SettingsView(
                        session: session,
                        showHeader: true,
                        onThemeChanged: () {
                          onThemeChanged();
                          if (stateCtx.mounted) {
                            setModalState(() {});
                          }
                        },
                        onVaultLocked: onVaultLocked,
                        returnFocusNode: previousFocus,
                        onClose: () => Navigator.of(dialogCtx).pop(),
                      ),
                    ),
                  ),
                ),
              );
            },
          );
        },
      );
    } else {
      await showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        backgroundColor: Colors.transparent,
        builder: (sheetContext) {
          return StatefulBuilder(
            builder: (stateCtx, setModalState) {
              final dialogTheme = resolveDialogTheme(stateCtx);
              return Theme(
                data: dialogTheme,
                child: Container(
                  height: MediaQuery.of(stateCtx).size.height * 0.85,
                  decoration: BoxDecoration(
                    color: resolveSurfaceColor(dialogTheme),
                    borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
                  ),
                  child: SettingsView(
                    session: session,
                    showHeader: true,
                    onThemeChanged: () {
                      onThemeChanged();
                      if (stateCtx.mounted) {
                        setModalState(() {});
                      }
                    },
                    onVaultLocked: onVaultLocked,
                    returnFocusNode: previousFocus,
                    onClose: () => Navigator.of(sheetContext).pop(),
                  ),
                ),
              );
            },
          );
        },
      );
    }
  } finally {
    AppAccessibility.restoreFocus(returnFocusNode, previousFocus);
  }
}
