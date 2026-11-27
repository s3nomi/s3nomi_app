import 'package:cupertino_ui/cupertino_ui.dart'
    show CupertinoColors, showCupertinoModalPopup;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';
import '../views/settings_view.dart';
import '../widgets/adaptive/adaptive_context.dart';

/// Builds the reactive [Theme]-wrapped [SettingsView] hosted inside any
/// adaptive drawer, modal sheet, or dialog route.
Widget _buildHostedSettingsView({
  required BuildContext routeContext,
  required S3NomiSession session,
  required VoidCallback onThemeChanged,
  required VoidCallback? onVaultLocked,
  required VoidCallback onClose,
  required ValueChanged<bool> onRoutePopped,
  required FocusNode? previousFocus,
  required Color initialBackgroundColor,
  required AppThemeMode initialThemeMode,
  required AppColorPreset initialColorPreset,
  required Widget Function(
    BuildContext stateContext,
    Color surfaceColor,
    Widget settingsChild,
  )
  chromeBuilder,
}) {
  return PopScope(
    onPopInvokedWithResult: (didPop, _) {
      if (didPop) {
        onRoutePopped(true);
      }
    },
    child: StatefulBuilder(
      builder: (stateCtx, setModalState) {
        final presetDetails = getPresetDetails(
          preset: session.getColorPreset(),
        );
        final brightness = ThemeColors.resolveBrightness(
          stateCtx,
          session.getThemeMode(),
        );
        final dialogTheme = ThemeColors.buildMaterialTheme(
          presetDetails,
          brightness,
        );
        final unchanged =
            session.getThemeMode() == initialThemeMode &&
            session.getColorPreset() == initialColorPreset;
        final surfaceColor = unchanged
            ? initialBackgroundColor
            : dialogTheme.scaffoldBackgroundColor;

        final settingsView = SettingsView(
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
          onClose: onClose,
        );

        return Theme(
          data: dialogTheme,
          child: chromeBuilder(stateCtx, surfaceColor, settingsView),
        );
      },
    ),
  );
}

/// Shows an adaptive modal/drawer for Settings across Material, Cupertino, and Fluent shells.
Future<void> showAdaptiveSettingsSheet({
  required BuildContext context,
  required S3NomiSession session,
  required VoidCallback onThemeChanged,
  required Color backgroundColor,
  VoidCallback? onVaultLocked,
  bool? isCupertino,
  bool? isFluent,
  FocusNode? returnFocusNode,
}) async {
  final style = AdaptiveShellStyle.of(
    context,
    session: session,
    isCupertino: isCupertino,
    isFluent: isFluent,
  );
  final previousFocus = returnFocusNode ?? FocusManager.instance.primaryFocus;
  final l10n = context.l10n;
  final width = MediaQuery.of(context).size.width;
  final isLarge = width >= 720;
  final initialThemeMode = session.getThemeMode();
  final initialColorPreset = session.getColorPreset();
  bool didClose = false;

  void closeSheetOnce(BuildContext routeCtx) {
    if (didClose) return;
    didClose = true;
    if (routeCtx.mounted && (ModalRoute.of(routeCtx)?.isCurrent ?? false)) {
      Navigator.of(routeCtx).pop();
    }
  }

  try {
    if (isLarge) {
      await showGeneralDialog<void>(
        context: context,
        barrierDismissible: true,
        barrierLabel: l10n.dismissSettingsBarrierLabel,
        barrierColor: style.isCupertino
            ? CupertinoColors.black.withAlpha(120)
            : Colors.black54,
        transitionDuration: const Duration(milliseconds: 250),
        pageBuilder: (dialogCtx, anim1, anim2) => _buildHostedSettingsView(
          routeContext: dialogCtx,
          session: session,
          onThemeChanged: onThemeChanged,
          onVaultLocked: onVaultLocked,
          onClose: () => closeSheetOnce(dialogCtx),
          onRoutePopped: (popped) {
            if (popped) didClose = true;
          },
          previousFocus: previousFocus,
          initialBackgroundColor: backgroundColor,
          initialThemeMode: initialThemeMode,
          initialColorPreset: initialColorPreset,
          chromeBuilder: (stateCtx, surfaceColor, settingsChild) {
            final mediaWidth = MediaQuery.sizeOf(stateCtx).width;
            return Align(
              alignment: AlignmentDirectional.centerEnd,
              child: Material(
                color: surfaceColor,
                elevation: 16,
                child: SizedBox(
                  width: mediaWidth < 440.0 ? mediaWidth : 440.0,
                  height: double.infinity,
                  child: settingsChild,
                ),
              ),
            );
          },
        ),
        transitionBuilder: (dialogCtx, anim, secondaryAnim, child) {
          final isRtl = Directionality.of(dialogCtx) == TextDirection.rtl;
          return SlideTransition(
            position:
                Tween<Offset>(
                  begin: Offset(isRtl ? -1.0 : 1.0, 0.0),
                  end: Offset.zero,
                ).animate(
                  CurvedAnimation(parent: anim, curve: Curves.easeOutCubic),
                ),
            child: child,
          );
        },
      );
    } else if (style.isCupertino) {
      await showCupertinoModalPopup<void>(
        context: context,
        builder: (modalCtx) => _buildHostedSettingsView(
          routeContext: modalCtx,
          session: session,
          onThemeChanged: onThemeChanged,
          onVaultLocked: onVaultLocked,
          onClose: () => closeSheetOnce(modalCtx),
          onRoutePopped: (popped) {
            if (popped) didClose = true;
          },
          previousFocus: previousFocus,
          initialBackgroundColor: backgroundColor,
          initialThemeMode: initialThemeMode,
          initialColorPreset: initialColorPreset,
          chromeBuilder: (stateCtx, surfaceColor, settingsChild) {
            return Container(
              height: MediaQuery.of(stateCtx).size.height * 0.85,
              decoration: BoxDecoration(
                color: surfaceColor,
                borderRadius: const BorderRadius.vertical(
                  top: Radius.circular(20),
                ),
              ),
              child: Material(
                type: MaterialType.transparency,
                child: settingsChild,
              ),
            );
          },
        ),
      );
    } else if (style.isFluent &&
        AdaptiveShellStyle.canPresentFluentModal(context)) {
      await fluent.showDialog<void>(
        context: context,
        builder: (dialogCtx) => _buildHostedSettingsView(
          routeContext: dialogCtx,
          session: session,
          onThemeChanged: onThemeChanged,
          onVaultLocked: onVaultLocked,
          onClose: () => closeSheetOnce(dialogCtx),
          onRoutePopped: (popped) {
            if (popped) didClose = true;
          },
          previousFocus: previousFocus,
          initialBackgroundColor: backgroundColor,
          initialThemeMode: initialThemeMode,
          initialColorPreset: initialColorPreset,
          chromeBuilder: (stateCtx, surfaceColor, settingsChild) {
            final mediaSize = MediaQuery.sizeOf(stateCtx);
            final dialogWidth = (mediaSize.width - 32.0).clamp(240.0, 540.0);
            final dialogHeight = (mediaSize.height - 48.0).clamp(240.0, 520.0);
            return fluent.ContentDialog(
              content: SizedBox(
                width: dialogWidth,
                height: dialogHeight,
                child: Material(color: surfaceColor, child: settingsChild),
              ),
            );
          },
        ),
      );
    } else {
      await showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        backgroundColor: Colors.transparent,
        builder: (sheetContext) => _buildHostedSettingsView(
          routeContext: sheetContext,
          session: session,
          onThemeChanged: onThemeChanged,
          onVaultLocked: onVaultLocked,
          onClose: () => closeSheetOnce(sheetContext),
          onRoutePopped: (popped) {
            if (popped) didClose = true;
          },
          previousFocus: previousFocus,
          initialBackgroundColor: backgroundColor,
          initialThemeMode: initialThemeMode,
          initialColorPreset: initialColorPreset,
          chromeBuilder: (stateCtx, surfaceColor, settingsChild) {
            return Container(
              height: MediaQuery.of(stateCtx).size.height * 0.85,
              decoration: BoxDecoration(
                color: surfaceColor,
                borderRadius: const BorderRadius.vertical(
                  top: Radius.circular(20),
                ),
              ),
              child: settingsChild,
            );
          },
        ),
      );
    }
  } finally {
    AppAccessibility.restoreFocus(returnFocusNode, previousFocus);
  }
}
