import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/s3nomi_ffi_validators.dart';
import 'adaptive/adaptive_context.dart';

class _MaintenanceBannerPalette {
  final Color background;
  final Color border;
  final Color foreground;
  final Color buttonBackground;
  final Color buttonForeground;

  const _MaintenanceBannerPalette({
    required this.background,
    required this.border,
    required this.foreground,
    required this.buttonBackground,
    required this.buttonForeground,
  });

  /// High-contrast WCAG 2.1 AAA (`>= 7.0:1`) palette for scheduled maintenance notices.
  static _MaintenanceBannerPalette resolve({required bool isDark}) {
    if (isDark) {
      return const _MaintenanceBannerPalette(
        background: Color(0xFF2A1205),
        border: Color(0xFFFDBA74),
        foreground: Color(0xFFFFEDD5),
        buttonBackground: Color(0xFFFED7AA),
        buttonForeground: Color(0xFF1F0B02),
      );
    }
    return const _MaintenanceBannerPalette(
      background: Color(0xFFFFF4E5),
      border: Color(0xFF9A3412),
      foreground: Color(0xFF431407),
      buttonBackground: Color(0xFF7C2D12),
      buttonForeground: Colors.white,
    );
  }
}

/// Strips 7-bit ANSI/ECMA-48 and 8-bit C1 escape sequences, C0/DEL/C1 controls,
/// Unicode bidi overrides/isolates/marks, and zero-width/invisible format chars
/// from server-provided maintenance fields before rendering in UI text or
/// accessibility labels.
String _sanitizeMaintenanceField(String raw) {
  return s3SanitizeUntrustedControlText(
    raw,
    mode: DartControlSanitizeMode.singleLineSpace,
  ).replaceAll(RegExp(r'\s+'), ' ').trim();
}

/// Persistent, non-dismissible scheduled Zulu maintenance banner shared across
/// `MaterialShell`, `CupertinoShell`, and `FluentShell`.
///
/// Renders ONLY when [status] is non-null and `status.state == MaintenanceWindowState.active`.
/// Omits any dismiss/close control so the warning stays continuously visible across clock overrun
/// past `endsAtZulu`, notice acknowledgments, and `502`/`503` gateway outages until the server
/// explicitly announces `all_clear`.
class MaintenanceWindowBanner extends StatelessWidget {
  final MaintenanceWindowStatus? status;
  final AdaptiveShellStyle adaptiveStyle;
  final VoidCallback? onBackUpManifest;
  final bool isBackingUpManifest;

  const MaintenanceWindowBanner({
    super.key,
    required this.status,
    required this.adaptiveStyle,
    this.onBackUpManifest,
    this.isBackingUpManifest = false,
  });

  Widget _buildBackupManifestButton({
    required BuildContext context,
    required AppLocalizations l10n,
    required _MaintenanceBannerPalette palette,
  }) {
    final label = l10n.scheduledMaintenanceBackupManifestButton;
    final onPressed = isBackingUpManifest ? null : onBackUpManifest;
    final textStyle = TextStyle(
      fontFamily: adaptiveStyle.fontFamily,
      fontWeight: FontWeight.w700,
      color: palette.buttonForeground,
    );

    final Widget content = Wrap(
      crossAxisAlignment: WrapCrossAlignment.center,
      spacing: 8,
      runSpacing: 4,
      children: [
        if (isBackingUpManifest)
          SizedBox(
            width: 16,
            height: 16,
            child: adaptiveStyle.isCupertino
                ? cupertino.CupertinoActivityIndicator(
                    color: palette.buttonForeground,
                  )
                : CircularProgressIndicator(
                    strokeWidth: 2,
                    color: palette.buttonForeground,
                  ),
          )
        else
          Icon(
            adaptiveStyle.isCupertino
                ? cupertino.CupertinoIcons.arrow_down_doc_fill
                : adaptiveStyle.isFluent
                ? fluent.FluentIcons.download_document
                : Icons.download_for_offline_outlined,
            size: 18,
            color: palette.buttonForeground,
          ),
        Text(label, softWrap: true, style: textStyle),
      ],
    );

    final Widget button;
    if (adaptiveStyle.isCupertino) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: cupertino.CupertinoButton(
          key: AppKeys.btnBackupManifestMaintenanceBanner,
          color: palette.buttonBackground,
          disabledColor: palette.buttonBackground.withValues(alpha: 0.65),
          borderRadius: BorderRadius.circular(8),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          minimumSize: const Size(48, 48),
          onPressed: onPressed,
          child: content,
        ),
      );
    } else if (adaptiveStyle.isFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: fluent.FilledButton(
          key: AppKeys.btnBackupManifestMaintenanceBanner,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(
              palette.buttonBackground,
            ),
            foregroundColor: fluent.WidgetStateProperty.all(
              palette.buttonForeground,
            ),
            padding: fluent.WidgetStateProperty.all(
              const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            ),
          ),
          onPressed: onPressed,
          child: content,
        ),
      );
    } else {
      button = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
        child: FilledButton(
          key: AppKeys.btnBackupManifestMaintenanceBanner,
          style: FilledButton.styleFrom(
            minimumSize: const Size(48, 48),
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            backgroundColor: palette.buttonBackground,
            foregroundColor: palette.buttonForeground,
          ),
          onPressed: onPressed,
          child: content,
        ),
      );
    }

    return Semantics(
      button: true,
      enabled: onPressed != null,
      excludeSemantics: true,
      onTap: onPressed,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: button,
    );
  }

  @override
  Widget build(BuildContext context) {
    final activeStatus = status;
    if (activeStatus == null ||
        activeStatus.state != MaintenanceWindowState.active) {
      return const SizedBox.shrink();
    }

    final l10n = context.l10n;
    final palette = _MaintenanceBannerPalette.resolve(
      isDark: adaptiveStyle.isDark,
    );
    final startsAt = _sanitizeMaintenanceField(activeStatus.startsAtZulu);
    final endsAt = _sanitizeMaintenanceField(activeStatus.endsAtZulu);
    final summary = _sanitizeMaintenanceField(activeStatus.summary);
    final showSummary =
        summary.isNotEmpty &&
        summary.toLowerCase() !=
            l10n.scheduledMaintenanceBannerTitle.toLowerCase();

    final baseTextStyle = TextStyle(
      fontFamily: adaptiveStyle.fontFamily,
      color: palette.foreground,
      fontSize: 13.5,
      height: 1.35,
    );

    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Semantics(
        container: true,
        liveRegion: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.scheduledMaintenanceBannerSemanticLabel(startsAt, endsAt),
        ),
        child: Container(
          key: AppKeys.bannerScheduledMaintenance,
          width: double.infinity,
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: palette.background,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: palette.border, width: 1.5),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Icon(
                      adaptiveStyle.isCupertino
                          ? cupertino
                                .CupertinoIcons
                                .exclamationmark_triangle_fill
                          : adaptiveStyle.isFluent
                          ? fluent.FluentIcons.warning
                          : Icons.warning_amber_rounded,
                      size: 20,
                      color: palette.foreground,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      l10n.scheduledMaintenanceBannerTitle,
                      softWrap: true,
                      style: baseTextStyle.copyWith(
                        fontSize: 15,
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                l10n.scheduledMaintenanceWindowRange(startsAt, endsAt),
                key: AppKeys.textScheduledMaintenanceWindow,
                softWrap: true,
                style: baseTextStyle.copyWith(fontWeight: FontWeight.w700),
              ),
              if (showSummary) ...[
                const SizedBox(height: 6),
                Text(
                  summary,
                  key: AppKeys.textScheduledMaintenanceSummary,
                  softWrap: true,
                  style: baseTextStyle,
                ),
              ],
              const SizedBox(height: 8),
              Text(
                l10n.scheduledMaintenanceBackupReminder,
                key: AppKeys.textScheduledMaintenanceBackupReminder,
                softWrap: true,
                style: baseTextStyle.copyWith(fontWeight: FontWeight.w600),
              ),
              const SizedBox(height: 6),
              Text(
                l10n.scheduledMaintenancePersistentNote,
                softWrap: true,
                style: baseTextStyle.copyWith(
                  fontSize: 12.5,
                  fontStyle: FontStyle.italic,
                ),
              ),
              if (onBackUpManifest != null) ...[
                const SizedBox(height: 12),
                Wrap(
                  alignment: WrapAlignment.start,
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    _buildBackupManifestButton(
                      context: context,
                      l10n: l10n,
                      palette: palette,
                    ),
                  ],
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
