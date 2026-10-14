import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/cupertino.dart';
import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import '../views/settings_view.dart';

/// Shows an adaptive modal/drawer for Settings across Material, Cupertino, and Fluent shells.
void showAdaptiveSettingsSheet({
  required BuildContext context,
  required S3NomiSession session,
  required VoidCallback onThemeChanged,
  required Color backgroundColor,
  bool isCupertino = false,
  bool isFluent = false,
}) {
  final width = MediaQuery.of(context).size.width;
  final isLarge = width >= 720;

  if (isLarge) {
    showGeneralDialog(
      context: context,
      barrierDismissible: true,
      barrierLabel: 'Dismiss Settings',
      barrierColor: isCupertino ? CupertinoColors.black.withAlpha(120) : Colors.black54,
      transitionDuration: const Duration(milliseconds: 250),
      pageBuilder: (dialogCtx, anim1, anim2) {
        return Align(
          alignment: Alignment.centerRight,
          child: Material(
            color: backgroundColor,
            elevation: 16,
            child: SizedBox(
              width: 440,
              height: double.infinity,
              child: SettingsView(
                session: session,
                showHeader: true,
                onThemeChanged: onThemeChanged,
                onClose: () => Navigator.of(dialogCtx).pop(),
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
    showCupertinoModalPopup(
      context: context,
      builder: (modalCtx) => Container(
        height: MediaQuery.of(modalCtx).size.height * 0.85,
        decoration: BoxDecoration(
          color: backgroundColor,
          borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
        ),
        child: Material(
          type: MaterialType.transparency,
          child: SettingsView(
            session: session,
            showHeader: true,
            onThemeChanged: onThemeChanged,
            onClose: () => Navigator.of(modalCtx).pop(),
          ),
        ),
      ),
    );
  } else if (isFluent) {
    fluent.showDialog(
      context: context,
      builder: (dialogCtx) => fluent.ContentDialog(
        title: const Text('Settings & Appearance'),
        content: SizedBox(
          width: 540,
          height: 520,
          child: Material(
            type: MaterialType.transparency,
            child: SettingsView(
              session: session,
              showHeader: false,
              onThemeChanged: onThemeChanged,
              onClose: () => Navigator.of(dialogCtx).pop(),
            ),
          ),
        ),
        actions: [
          fluent.Button(
            child: const Text('Done'),
            onPressed: () => Navigator.of(dialogCtx).pop(),
          ),
        ],
      ),
    );
  } else {
    showModalBottomSheet(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (sheetContext) => Container(
        height: MediaQuery.of(sheetContext).size.height * 0.85,
        decoration: BoxDecoration(
          color: backgroundColor,
          borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
        ),
        child: SettingsView(
          session: session,
          showHeader: true,
          onThemeChanged: onThemeChanged,
          onClose: () => Navigator.of(sheetContext).pop(),
        ),
      ),
    );
  }
}
