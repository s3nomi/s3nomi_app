import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart'
    show TargetPlatform, defaultTargetPlatform, kIsWeb;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';
import '../../utils/s3nomi_ffi_validators.dart' show isRustFfiReady;
import '../../widgets/adaptive/adaptive_context.dart';
import '../connection/keyless_onboarding_card.dart';
import 'guardian_safety_net_wizard.dart';
import 'settings_category.dart';

/// Upload durability mode (`Fast` vs `Sync`), Privacy Proxy Read (`38.1.3`),
/// Bucket Versioning selector (`38.2`), Sovereign Recovery Manifest export +
/// custom Autonomi bootstrap multiaddrs (`34.4`), and Vault Lock / Forget
/// Credentials controls for `SettingsView` (`30.18`).
class SettingsVaultSecuritySection extends StatelessWidget {
  final S3NomiSession? session;
  final bool currentFastMode;
  final bool sharesEligible;
  final ShareableUploadPreference shareableUploadPreference;
  final ValueChanged<ShareableUploadPreference>?
  onShareableUploadPreferenceChanged;
  final bool allowEnterpriseOsRoots;
  final bool privacyProxyRead;
  final CommitVerificationDisposition? latestCommitDisposition;
  final BucketVersioningMode bucketVersioningMode;
  final bool isBucketVersioningEnabled;
  final bool isUpdatingBucketVersioning;
  final bool hasVaultKey;
  final bool canExportSealedManifest;
  final bool canExportNdjsonManifest;
  final bool isExportingManifest;
  final TextEditingController? customBootstrapController;
  final ValueChanged<bool> onFastModeChanged;
  final ValueChanged<bool>? onAllowEnterpriseOsRootsChanged;
  final ValueChanged<bool>? onPrivacyProxyReadChanged;
  final ValueChanged<BucketVersioningMode>? onBucketVersioningModeChanged;
  final VoidCallback onLockVault;
  final VoidCallback? onForgetCredentials;
  final VoidCallback? onExportSealedManifest;
  final VoidCallback? onExportNdjsonManifest;
  final VoidCallback? onSaveCustomBootstrapSeeds;
  final VoidCallback? onClearCustomBootstrapSeeds;
  final ReleaseAttestationInfo? releaseAttestationInfo;
  final UpdateCheckReport? updateCheckReport;
  final String? updateCheckError;
  final bool isCheckingForUpdates;
  final VoidCallback? onCheckForUpdates;
  final VoidCallback? onInstallVerifiedApkUpdate;
  final bool isInstallingApkUpdate;
  final String? apkUpdateStatusMessage;
  final bool apkUpdateStatusIsError;
  final TargetPlatform? targetPlatformOverride;
  final ObjectPathEncryptionMode objectPathEncryptionMode;
  final ValueChanged<ObjectPathEncryptionMode>?
  onObjectPathEncryptionModeChanged;
  final String? visualVaultFingerprint;
  final ActiveBucketDataMapPosture? datamapEncryptionPosture;
  final SettingsCategory? categoryFilter;
  final bool? isWebPlatform;

  const SettingsVaultSecuritySection({
    super.key,
    this.session,
    required this.currentFastMode,
    this.sharesEligible = false,
    this.shareableUploadPreference = ShareableUploadPreference.ask,
    this.onShareableUploadPreferenceChanged,
    this.allowEnterpriseOsRoots = false,
    this.privacyProxyRead = false,
    this.latestCommitDisposition,
    this.bucketVersioningMode = BucketVersioningMode.unversioned,
    this.isBucketVersioningEnabled = false,
    this.isUpdatingBucketVersioning = false,
    required this.hasVaultKey,
    this.canExportSealedManifest = false,
    this.canExportNdjsonManifest = false,
    this.isExportingManifest = false,
    this.customBootstrapController,
    required this.onFastModeChanged,
    this.onAllowEnterpriseOsRootsChanged,
    this.onPrivacyProxyReadChanged,
    this.onBucketVersioningModeChanged,
    required this.onLockVault,
    this.onForgetCredentials,
    this.onExportSealedManifest,
    this.onExportNdjsonManifest,
    this.onSaveCustomBootstrapSeeds,
    this.onClearCustomBootstrapSeeds,
    this.releaseAttestationInfo,
    this.updateCheckReport,
    this.updateCheckError,
    this.isCheckingForUpdates = false,
    this.onCheckForUpdates,
    this.onInstallVerifiedApkUpdate,
    this.isInstallingApkUpdate = false,
    this.apkUpdateStatusMessage,
    this.apkUpdateStatusIsError = false,
    this.targetPlatformOverride,
    this.objectPathEncryptionMode = ObjectPathEncryptionMode.encryptedSiv,
    this.onObjectPathEncryptionModeChanged,
    this.visualVaultFingerprint,
    this.datamapEncryptionPosture,
    this.categoryFilter,
    this.isWebPlatform,
  });

  Widget _buildVersioningOption({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required Key optionKey,
    required BucketVersioningMode mode,
    required String label,
    required bool isDark,
    required bool isEnabled,
  }) {
    final selected = bucketVersioningMode == mode;
    final bg = selected
        ? (isDark ? const Color(0xFF0B192C) : const Color(0xFFE0F2FE))
        : (isDark ? const Color(0xFF0F172A) : const Color(0xFFFFFFFF));
    final fg = selected
        ? (isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E))
        : (isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A));
    final borderColor = selected
        ? (isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1))
        : Theme.of(context).colorScheme.outlineVariant;
    final effectiveOnTap =
        (isEnabled &&
            !isUpdatingBucketVersioning &&
            onBucketVersioningModeChanged != null)
        ? () => onBucketVersioningModeChanged!(mode)
        : null;
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;

    final Widget rowContent = Padding(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Icon(
              style.isCupertino
                  ? (selected
                        ? cupertino.CupertinoIcons.check_mark_circled_solid
                        : cupertino.CupertinoIcons.circle)
                  : (useFluent
                        ? (selected
                              ? fluent.FluentIcons.radio_btn_on
                              : fluent.FluentIcons.radio_btn_off)
                        : (selected
                              ? Icons.radio_button_checked
                              : Icons.radio_button_unchecked)),
              size: useFluent ? 18 : 20,
              color: fg,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              label,
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                color: fg,
                fontWeight: selected ? FontWeight.bold : FontWeight.w500,
                fontSize:
                    Theme.of(context).textTheme.bodyMedium?.fontSize ?? 14,
              ),
            ),
          ),
        ],
      ),
    );

    final Widget interactiveControl;
    if (style.isCupertino) {
      interactiveControl = Container(
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: borderColor, width: selected ? 1.5 : 1.0),
        ),
        child: cupertino.CupertinoButton(
          key: optionKey,
          minimumSize: const Size(48, 48),
          padding: EdgeInsets.zero,
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(10),
          onPressed: effectiveOnTap,
          child: rowContent,
        ),
      );
    } else if (useFluent) {
      interactiveControl = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          key: optionKey,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(bg),
            foregroundColor: fluent.WidgetStateProperty.all(fg),
            padding: fluent.WidgetStateProperty.all(EdgeInsets.zero),
            shape: fluent.WidgetStateProperty.all(
              RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
                side: BorderSide(
                  color: borderColor,
                  width: selected ? 1.5 : 1.0,
                ),
              ),
            ),
          ),
          onPressed: effectiveOnTap,
          child: rowContent,
        ),
      );
    } else {
      interactiveControl = Material(
        color: bg,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: borderColor, width: selected ? 1.5 : 1.0),
        ),
        child: InkWell(
          key: optionKey,
          borderRadius: BorderRadius.circular(10),
          onTap: effectiveOnTap,
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: rowContent,
          ),
        ),
      );
    }

    return Semantics(
      button: true,
      selected: selected,
      enabled: effectiveOnTap != null,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: Opacity(
        opacity: isEnabled ? 1.0 : 0.55,
        child: interactiveControl,
      ),
    );
  }

  static String _formatFingerprintPrefix(String hex) {
    final trimmed = hex.trim();
    if (trimmed.length <= 16) return trimmed;
    return '${trimmed.substring(0, 16)}…';
  }

  static ActiveBucketDataMapPosture? _safeReadDatamapPosture(
    S3NomiSession? session,
  ) {
    if (session == null || session.isDisposed || !isRustFfiReady) {
      return null;
    }
    try {
      return session.activeBucketDatamapPosture();
    } catch (_) {
      return null;
    }
  }

  Widget _buildDatamapEncryptionPostureSection({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required ThemeData theme,
    required bool isDark,
    required ActiveBucketDataMapPosture posture,
  }) {
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final Color bg;
    final Color fg;
    final Color border;
    final IconData icon;
    final String title;
    final String subtitle;

    switch (posture.mode) {
      case DataMapEncryptionPostureMode.tenantSealed:
        bg = isDark ? const Color(0xFF052E16) : const Color(0xFFECFDF5);
        fg = isDark ? const Color(0xFFBBF7D0) : const Color(0xFF065F46);
        border = isDark ? const Color(0xFF4ADE80) : const Color(0xFF047857);
        icon = style.isCupertino
            ? cupertino.CupertinoIcons.lock_shield_fill
            : (useFluent
                  ? fluent.FluentIcons.shield_solid
                  : Icons.verified_user_outlined);
        title = l10n.datamapEncryptionTenantSealedTitle;
        subtitle = l10n.datamapEncryptionTenantSealedSubtitle;
      case DataMapEncryptionPostureMode.gatewayInterop:
        bg = isDark ? const Color(0xFF422006) : const Color(0xFFFFFBEB);
        fg = isDark ? const Color(0xFFFDE68A) : const Color(0xFF78350F);
        border = isDark ? const Color(0xFFFBBF24) : const Color(0xFFB45309);
        icon = style.isCupertino
            ? cupertino.CupertinoIcons.exclamationmark_triangle_fill
            : (useFluent
                  ? fluent.FluentIcons.warning
                  : Icons.warning_amber_rounded);
        title = l10n.datamapEncryptionGatewayInteropTitle;
        subtitle = l10n.datamapEncryptionGatewayInteropSubtitle;
      case DataMapEncryptionPostureMode.unconfigured:
        bg = isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF);
        fg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
        border = isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1);
        icon = style.isCupertino
            ? cupertino.CupertinoIcons.lock_circle
            : (useFluent ? fluent.FluentIcons.lock : Icons.lock_outline);
        title = l10n.datamapEncryptionSectionTitle;
        subtitle = l10n.datamapEncryptionUnconfiguredSubtitle;
      case DataMapEncryptionPostureMode.unkeyed:
        bg = isDark ? const Color(0xFF1E293B) : const Color(0xFFF8FAFC);
        fg = isDark ? const Color(0xFFE2E8F0) : const Color(0xFF1E293B);
        border = isDark ? const Color(0xFF64748B) : const Color(0xFF475569);
        icon = style.isCupertino
            ? cupertino.CupertinoIcons.lock
            : (useFluent ? fluent.FluentIcons.lock : Icons.lock_outline);
        title = l10n.datamapEncryptionSectionTitle;
        subtitle = l10n.datamapEncryptionUnkeyedSubtitle;
    }

    final shortFp = posture.keyFingerprintShort?.trim();
    final fpLabel = (shortFp != null && shortFp.isNotEmpty)
        ? l10n.datamapEncryptionFingerprintLabel(
            _formatFingerprintPrefix(shortFp),
          )
        : null;

    final innerContent = Padding(
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Semantics(
            container: true,
            liveRegion: true,
            attributedLabel: AppAccessibility.attributed(context, title),
            child: Container(
              key: AppKeys.badgeDatamapEncryptionPosture,
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: bg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: border, width: 1.5),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.only(top: 2),
                    child: Icon(icon, size: 20, color: fg),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      title,
                      softWrap: true,
                      style: TextStyle(
                        fontFamily: style.fontFamily,
                        color: fg,
                        fontWeight: FontWeight.bold,
                        fontSize: theme.textTheme.titleSmall?.fontSize ?? 14,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),
          Text(
            subtitle,
            softWrap: true,
            style: theme.textTheme.bodySmall?.copyWith(
              fontFamily: style.fontFamily,
            ),
          ),
          if (fpLabel != null) ...[
            const SizedBox(height: 8),
            Text(
              fpLabel,
              softWrap: true,
              style: TextStyle(
                fontFamily: 'NotoSansMono',
                fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                color: isDark
                    ? const Color(0xFFE2E8F0)
                    : const Color(0xFF1E293B),
              ),
            ),
          ],
        ],
      ),
    );

    final Widget card;
    if (style.isCupertino) {
      card = Container(
        key: AppKeys.cardDatamapEncryptionPosture,
        width: double.infinity,
        decoration: BoxDecoration(
          color: isDark ? const Color(0xFF0F172A) : const Color(0xFFFFFFFF),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: theme.colorScheme.outlineVariant),
        ),
        child: innerContent,
      );
    } else if (useFluent) {
      card = fluent.Card(
        key: AppKeys.cardDatamapEncryptionPosture,
        padding: EdgeInsets.zero,
        borderRadius: BorderRadius.circular(8),
        child: innerContent,
      );
    } else {
      card = Card(
        key: AppKeys.cardDatamapEncryptionPosture,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: BorderSide(color: theme.colorScheme.outlineVariant),
        ),
        child: innerContent,
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Semantics(
          header: true,
          child: Text(
            l10n.datamapEncryptionSectionTitle,
            softWrap: true,
            style: theme.textTheme.titleMedium?.copyWith(
              fontFamily: style.fontFamily,
              fontWeight: FontWeight.bold,
            ),
          ),
        ),
        const SizedBox(height: 8),
        card,
      ],
    );
  }

  Widget _buildStatusNoticeBox({
    required BuildContext context,
    required Key boxKey,
    required IconData icon,
    required String message,
    required Color bg,
    required Color fg,
    required Color border,
    required AdaptiveShellStyle style,
    required ThemeData theme,
  }) {
    return Semantics(
      container: true,
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(context, message),
      child: Container(
        key: boxKey,
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: border, width: 1.5),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Icon(icon, size: 20, color: fg),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                message,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.fontFamily,
                  color: fg,
                  fontWeight: FontWeight.bold,
                  fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildCheckForUpdatesButton({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required ThemeData theme,
    required bool isDark,
  }) {
    final label = isCheckingForUpdates
        ? l10n.checkingForUpdatesButton
        : l10n.checkForUpdatesButton;
    final bg = isDark ? const Color(0xFF0B192C) : const Color(0xFFE0F2FE);
    final fg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
    final border = isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1);
    final effectiveOnPressed =
        (!isCheckingForUpdates &&
            !isInstallingApkUpdate &&
            onCheckForUpdates != null)
        ? onCheckForUpdates
        : null;
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;

    final Widget inner = Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (isCheckingForUpdates)
          SizedBox(
            width: 16,
            height: 16,
            child: CircularProgressIndicator(
              strokeWidth: 2,
              valueColor: AlwaysStoppedAnimation<Color>(fg),
            ),
          )
        else
          Icon(
            style.isCupertino
                ? cupertino.CupertinoIcons.arrow_down_circle
                : (useFluent
                      ? fluent.FluentIcons.sync_occurence
                      : Icons.verified_user_outlined),
            size: 18,
            color: fg,
          ),
        const SizedBox(width: 8),
        Flexible(
          child: Text(
            label,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              color: fg,
              fontWeight: FontWeight.bold,
              fontSize: theme.textTheme.bodyMedium?.fontSize ?? 14,
            ),
          ),
        ),
      ],
    );

    final Widget control;
    if (style.isCupertino) {
      control = Container(
        decoration: BoxDecoration(
          color: bg,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: border, width: 1.5),
        ),
        child: cupertino.CupertinoButton(
          key: AppKeys.btnCheckForUpdates,
          minimumSize: const Size(160, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(10),
          onPressed: effectiveOnPressed,
          child: inner,
        ),
      );
    } else if (useFluent) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 160, minHeight: 48),
        child: fluent.Button(
          key: AppKeys.btnCheckForUpdates,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(bg),
            foregroundColor: fluent.WidgetStateProperty.all(fg),
            padding: fluent.WidgetStateProperty.all(
              const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            ),
            shape: fluent.WidgetStateProperty.all(
              RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
                side: BorderSide(color: border, width: 1.5),
              ),
            ),
          ),
          onPressed: effectiveOnPressed,
          child: inner,
        ),
      );
    } else {
      control = OutlinedButton(
        key: AppKeys.btnCheckForUpdates,
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(160, 48),
          backgroundColor: bg,
          foregroundColor: fg,
          side: BorderSide(color: border, width: 1.5),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
          ),
        ),
        onPressed: effectiveOnPressed,
        child: inner,
      );
    }

    return Semantics(
      button: true,
      enabled: effectiveOnPressed != null,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: control,
    );
  }

  Widget _buildInstallVerifiedApkUpdateButton({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required ThemeData theme,
    required bool isDark,
  }) {
    final label = isInstallingApkUpdate
        ? l10n.installingVerifiedApkUpdateButton
        : l10n.installVerifiedApkUpdateButton;
    final bg = isDark ? const Color(0xFF0B192C) : const Color(0xFFE0F2FE);
    final fg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
    final border = isDark ? const Color(0xFF38BDF8) : const Color(0xFF0369A1);
    final effectiveOnPressed =
        (!isInstallingApkUpdate &&
            !isCheckingForUpdates &&
            onInstallVerifiedApkUpdate != null)
        ? onInstallVerifiedApkUpdate
        : null;
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;

    final Widget inner = Row(
      mainAxisSize: MainAxisSize.min,
      mainAxisAlignment: MainAxisAlignment.center,
      children: [
        if (isInstallingApkUpdate)
          SizedBox(
            width: 16,
            height: 16,
            child: CircularProgressIndicator(
              strokeWidth: 2,
              valueColor: AlwaysStoppedAnimation<Color>(fg),
            ),
          )
        else
          Icon(
            style.isCupertino
                ? cupertino.CupertinoIcons.arrow_down_circle
                : (useFluent
                      ? fluent.FluentIcons.download
                      : Icons.system_update_alt_outlined),
            size: 18,
            color: fg,
          ),
        const SizedBox(width: 8),
        Flexible(
          child: Text(
            label,
            softWrap: true,
            style: TextStyle(
              fontFamily: style.fontFamily,
              color: fg,
              fontWeight: FontWeight.bold,
              fontSize: theme.textTheme.bodyMedium?.fontSize ?? 14,
            ),
          ),
        ),
      ],
    );

    final Widget control;
    if (style.isCupertino) {
      control = ConstrainedBox(
        constraints: const BoxConstraints(minHeight: 48),
        child: Container(
          width: double.infinity,
          decoration: BoxDecoration(
            color: bg,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: border, width: 1.5),
          ),
          child: cupertino.CupertinoButton(
            key: AppKeys.btnInstallVerifiedApkUpdate,
            minimumSize: const Size(160, 48),
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
            color: Colors.transparent,
            borderRadius: BorderRadius.circular(10),
            onPressed: effectiveOnPressed,
            child: inner,
          ),
        ),
      );
    } else if (useFluent) {
      control = SizedBox(
        width: double.infinity,
        child: ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 160, minHeight: 48),
          child: fluent.Button(
            key: AppKeys.btnInstallVerifiedApkUpdate,
            style: fluent.ButtonStyle(
              backgroundColor: fluent.WidgetStateProperty.all(bg),
              foregroundColor: fluent.WidgetStateProperty.all(fg),
              padding: fluent.WidgetStateProperty.all(
                const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              ),
              shape: fluent.WidgetStateProperty.all(
                RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(6),
                  side: BorderSide(color: border, width: 1.5),
                ),
              ),
            ),
            onPressed: effectiveOnPressed,
            child: inner,
          ),
        ),
      );
    } else {
      control = SizedBox(
        width: double.infinity,
        child: ConstrainedBox(
          constraints: const BoxConstraints(minHeight: 48),
          child: OutlinedButton(
            key: AppKeys.btnInstallVerifiedApkUpdate,
            style: OutlinedButton.styleFrom(
              minimumSize: const Size(160, 48),
              backgroundColor: bg,
              foregroundColor: fg,
              disabledBackgroundColor: bg,
              disabledForegroundColor: fg,
              side: BorderSide(color: border, width: 1.5),
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(10),
              ),
            ),
            onPressed: effectiveOnPressed,
            child: inner,
          ),
        ),
      );
    }

    return Semantics(
      button: true,
      enabled: effectiveOnPressed != null,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: control,
    );
  }

  Widget _buildUpdateCheckResultCard({
    required BuildContext context,
    required UpdateCheckReport report,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required ThemeData theme,
    required bool isDark,
  }) {
    final surfaceBg = isDark
        ? const Color(0xFF0F172A)
        : const Color(0xFFFFFFFF);
    final primaryFg = isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final secondaryFg = isDark
        ? const Color(0xFFE2E8F0)
        : const Color(0xFF1E293B);
    final successBg = isDark
        ? const Color(0xFF052E16)
        : const Color(0xFFECFDF5);
    final successFg = isDark
        ? const Color(0xFFA7F3D0)
        : const Color(0xFF064E3B);
    final successBorder = isDark
        ? const Color(0xFF34D399)
        : const Color(0xFF047857);
    final infoBg = isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF);
    final infoFg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
    final infoBorder = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);
    final warningBg = isDark
        ? const Color(0xFF271A06)
        : const Color(0xFFFFFBEB);
    final warningFg = isDark
        ? const Color(0xFFFDE68A)
        : const Color(0xFF5C2808);
    final warningBorder = isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);
    final errorBg = isDark ? const Color(0xFF2A0A0A) : const Color(0xFFFEF2F2);
    final errorFg = isDark ? const Color(0xFFFECACA) : const Color(0xFF7F1D1D);
    final errorBorder = isDark
        ? const Color(0xFFF87171)
        : const Color(0xFFB91C1C);

    final trimmedTargetDigest = report.targetBlake3Hex?.trim() ?? '';
    final hasTargetArtifact = trimmedTargetDigest.isNotEmpty;
    final hasActionableUpdate = report.updateAvailable && hasTargetArtifact;
    final hasTargetlessManifestAdvance =
        report.updateAvailable && !hasTargetArtifact;
    final statusTitle = hasActionableUpdate
        ? l10n.updateAvailableTitle(report.latestVersion)
        : l10n.updateUpToDateTitle(report.compiledVersion);

    final (
      Color witnessBg,
      Color witnessFg,
      Color witnessBorder,
      IconData witnessIcon,
      String witnessLabel,
    ) = switch (report.witnessDisposition) {
      UpdateWitnessDisposition.verifiedP2P => (
        successBg,
        successFg,
        successBorder,
        Icons.verified_outlined,
        l10n.updateWitnessVerifiedP2pBadge,
      ),
      UpdateWitnessDisposition.unverifiedNoUdp => (
        warningBg,
        warningFg,
        warningBorder,
        Icons.wifi_off_outlined,
        l10n.updateWitnessUnverifiedNoUdpBadge,
      ),
      UpdateWitnessDisposition.skippedPrivacyProxy => (
        infoBg,
        infoFg,
        infoBorder,
        Icons.vpn_lock_outlined,
        l10n.updateWitnessSkippedPrivacyProxyBadge,
      ),
    };

    final targetName =
        (report.targetFilename != null &&
            report.targetFilename!.trim().isNotEmpty)
        ? report.targetFilename!.trim()
        : report.targetKey;

    final statusBorderColor = report.currentEpochRevoked
        ? errorBorder
        : hasActionableUpdate
        ? infoBorder
        : hasTargetlessManifestAdvance
        ? warningBorder
        : successBorder;
    final (IconData statusIcon, Color statusIconColor) = hasActionableUpdate
        ? (Icons.system_update_alt_outlined, infoFg)
        : hasTargetlessManifestAdvance
        ? (Icons.info_outline, warningFg)
        : (Icons.check_circle_outline, successFg);

    return Semantics(
      container: true,
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(context, statusTitle),
      child: Container(
        key: AppKeys.cardUpdateCheckResult,
        width: double.infinity,
        padding: const EdgeInsets.all(14),
        decoration: BoxDecoration(
          color: surfaceBg,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: statusBorderColor, width: 1.5),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(statusIcon, size: 20, color: statusIconColor),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    statusTitle,
                    softWrap: true,
                    style: TextStyle(
                      fontFamily: style.fontFamily,
                      color: primaryFg,
                      fontWeight: FontWeight.bold,
                      fontSize: theme.textTheme.titleSmall?.fontSize ?? 14,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text(
              l10n.updateManifestSeqLabel(
                '${report.latestMonotonicSeq}',
                '${report.minAllowedSeq}',
              ),
              softWrap: true,
              style: TextStyle(
                fontFamily: style.fontFamily,
                color: secondaryFg,
                fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
              ),
            ),
            if (hasTargetArtifact) ...[
              const SizedBox(height: 6),
              Text(
                l10n.updateTargetBlake3Label(targetName, trimmedTargetDigest),
                key: AppKeys.textUpdateTargetDigest,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.monoFontFamily,
                  color: primaryFg,
                  fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                ),
              ),
            ],
            const SizedBox(height: 10),
            _buildStatusNoticeBox(
              context: context,
              boxKey: AppKeys.badgeUpdateWitnessDisposition,
              icon: witnessIcon,
              message: witnessLabel,
              bg: witnessBg,
              fg: witnessFg,
              border: witnessBorder,
              style: style,
              theme: theme,
            ),
            if (report.currentEpochRevoked) ...[
              const SizedBox(height: 10),
              _buildStatusNoticeBox(
                context: context,
                boxKey: AppKeys.bannerUpdateEpochRevoked,
                icon: Icons.gpp_bad_outlined,
                message: l10n.updateCurrentEpochRevokedBanner,
                bg: errorBg,
                fg: errorFg,
                border: errorBorder,
                style: style,
                theme: theme,
              ),
            ],
            if (report.staleManifestWarning != null) ...[
              const SizedBox(height: 10),
              _buildStatusNoticeBox(
                context: context,
                boxKey: AppKeys.bannerUpdateManifestStaleWarning,
                icon: Icons.warning_amber_rounded,
                message: l10n.updateManifestStaleWarningBanner(
                  report.codebergMirrorUrl,
                ),
                bg: warningBg,
                fg: warningFg,
                border: warningBorder,
                style: style,
                theme: theme,
              ),
            ],
            if (hasActionableUpdate) ...[
              const SizedBox(height: 10),
              Text(
                l10n.updateManualConfirmInstallNote,
                softWrap: true,
                style: TextStyle(
                  fontFamily: style.fontFamily,
                  color: secondaryFg,
                  fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                ),
              ),
            ],
            if (!(isWebPlatform ?? kIsWeb) &&
                (targetPlatformOverride ?? defaultTargetPlatform) ==
                    TargetPlatform.android &&
                hasActionableUpdate &&
                (report.targetFilename?.trim().toLowerCase().endsWith('.apk') ??
                    false) &&
                onInstallVerifiedApkUpdate != null) ...[
              const SizedBox(height: 12),
              _buildInstallVerifiedApkUpdateButton(
                context: context,
                l10n: l10n,
                style: style,
                theme: theme,
                isDark: isDark,
              ),
              if (apkUpdateStatusMessage != null &&
                  apkUpdateStatusMessage!.trim().isNotEmpty) ...[
                const SizedBox(height: 10),
                _buildStatusNoticeBox(
                  context: context,
                  boxKey: AppKeys.bannerApkUpdateInstallStatus,
                  icon: apkUpdateStatusIsError
                      ? Icons.error_outline
                      : Icons.system_update_alt_outlined,
                  message: apkUpdateStatusMessage!,
                  bg: apkUpdateStatusIsError ? errorBg : infoBg,
                  fg: apkUpdateStatusIsError ? errorFg : infoFg,
                  border: apkUpdateStatusIsError ? errorBorder : infoBorder,
                  style: style,
                  theme: theme,
                ),
              ],
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildSoftwareUpdatesSection({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required ThemeData theme,
    required bool isDark,
    required ReleaseAttestationInfo attestation,
  }) {
    final surfaceBg = isDark
        ? const Color(0xFF0F172A)
        : const Color(0xFFFFFFFF);
    final primaryFg = isDark
        ? const Color(0xFFF8FAFC)
        : const Color(0xFF0F172A);
    final secondaryFg = isDark
        ? const Color(0xFFE2E8F0)
        : const Color(0xFF1E293B);
    final infoBg = isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF);
    final infoFg = isDark ? const Color(0xFFBAE6FD) : const Color(0xFF0C4A6E);
    final infoBorder = isDark
        ? const Color(0xFF38BDF8)
        : const Color(0xFF0369A1);
    final errorBg = isDark ? const Color(0xFF2A0A0A) : const Color(0xFFFEF2F2);
    final errorFg = isDark ? const Color(0xFFFECACA) : const Color(0xFF7F1D1D);
    final errorBorder = isDark
        ? const Color(0xFFF87171)
        : const Color(0xFFB91C1C);

    final effectiveIsWeb = isWebPlatform ?? kIsWeb;
    final isNativeUpdaterSupported =
        !effectiveIsWeb && attestation.updaterSupported;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 24),
        Semantics(
          header: true,
          child: Text(
            l10n.softwareUpdatesSectionTitle,
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.bold,
              fontFamily: style.fontFamily,
            ),
          ),
        ),
        const SizedBox(height: 8),
        if (!isNativeUpdaterSupported)
          _buildStatusNoticeBox(
            context: context,
            boxKey: AppKeys.cardSoftwareUpdatesAttestation,
            icon: Icons.verified_outlined,
            message: effectiveIsWeb
                ? l10n.webOriginAttestedUpdateNotice(
                    attestation.compiledVersion,
                  )
                : l10n.storeManagedUpdateNotice(attestation.compiledVersion),
            bg: infoBg,
            fg: infoFg,
            border: infoBorder,
            style: style,
            theme: theme,
          )
        else ...[
          Container(
            key: AppKeys.cardSoftwareUpdatesAttestation,
            width: double.infinity,
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: surfaceBg,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: theme.colorScheme.outlineVariant),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l10n.compiledReleaseVersionSeqLabel(
                    attestation.compiledVersion,
                    '${attestation.compiledMonotonicSeq}',
                  ),
                  key: AppKeys.textCompiledReleaseAttestation,
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    color: primaryFg,
                    fontWeight: FontWeight.bold,
                    fontSize: theme.textTheme.titleSmall?.fontSize ?? 14,
                  ),
                ),
                if (attestation.rootCompositeBlake3Hex.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    l10n.releaseRootFingerprintLabel(
                      _formatFingerprintPrefix(
                        attestation.rootCompositeBlake3Hex,
                      ),
                    ),
                    softWrap: true,
                    style: TextStyle(
                      fontFamily: style.monoFontFamily,
                      color: secondaryFg,
                      fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                    ),
                  ),
                ],
                const SizedBox(height: 6),
                Text(
                  l10n.updatesRequireUserConfirmationNote,
                  softWrap: true,
                  style: TextStyle(
                    fontFamily: style.fontFamily,
                    color: secondaryFg,
                    fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                  ),
                ),
                const SizedBox(height: 12),
                _buildCheckForUpdatesButton(
                  context: context,
                  l10n: l10n,
                  style: style,
                  theme: theme,
                  isDark: isDark,
                ),
              ],
            ),
          ),
          if (updateCheckError != null &&
              updateCheckError!.trim().isNotEmpty) ...[
            const SizedBox(height: 10),
            _buildStatusNoticeBox(
              context: context,
              boxKey: AppKeys.bannerUpdateCheckError,
              icon: Icons.error_outline,
              message: updateCheckError!,
              bg: errorBg,
              fg: errorFg,
              border: errorBorder,
              style: style,
              theme: theme,
            ),
          ],
          if (updateCheckReport != null) ...[
            const SizedBox(height: 10),
            _buildUpdateCheckResultCard(
              context: context,
              report: updateCheckReport!,
              l10n: l10n,
              style: style,
              theme: theme,
              isDark: isDark,
            ),
          ],
        ],
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = AdaptiveShellStyle.of(context);
    final isDark = style.isDark;
    final showPrivacyProxyBadge = privacyProxyRead;
    final showUnverifiedNoUdpLabel =
        !privacyProxyRead &&
        latestCommitDisposition ==
            CommitVerificationDisposition.committedUnverifiedNoUdp;
    final warningBg = isDark
        ? const Color(0xFF271A06)
        : const Color(0xFFFFFBEB);
    final warningFg = isDark
        ? const Color(0xFFFDE68A)
        : const Color(0xFF5C2808);
    final warningBorder = isDark
        ? const Color(0xFFFBBF24)
        : const Color(0xFFB45309);

    final effectiveAttestation =
        releaseAttestationInfo ??
        (isRustFfiReady ? compiledReleaseAttestationInfo() : null);
    final fingerprintWords = visualVaultFingerprint?.trim();

    bool includes(SettingsCategory category) =>
        categoryFilter == null || categoryFilter == category;

    final sections = <Widget>[];
    void addSection(Widget child) {
      if (sections.isNotEmpty) {
        sections.add(const SizedBox(height: 24));
      }
      sections.add(child);
    }

    if (includes(SettingsCategory.security)) {
      addSection(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (fingerprintWords != null && fingerprintWords.isNotEmpty) ...[
              VisualVaultFingerprintBadge(
                words: fingerprintWords,
                style: style,
              ),
              const SizedBox(height: 16),
            ],
            ObjectPathEncryptionModeSelector(
              selectorKey: AppKeys.selectorSettingsPathEncryptionMode,
              sivOptionKey: AppKeys.btnSettingsPathModeSiv,
              cleartextOptionKey: AppKeys.btnSettingsPathModeCleartext,
              selectedMode: objectPathEncryptionMode,
              isEnabled: onObjectPathEncryptionModeChanged != null,
              onChanged: onObjectPathEncryptionModeChanged,
            ),
          ],
        ),
      );
    }

    if (includes(SettingsCategory.storage)) {
      addSection(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              header: true,
              child: Text(
                l10n.defaultUploadDurabilityTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 8),
            Card(
              elevation: 0,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: SwitchListTile.adaptive(
                key: AppKeys.settingsFastModeToggle,
                title: Text(
                  currentFastMode ? l10n.fastModeLabel : l10n.syncModeLabel,
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.bold,
                  ),
                ),
                subtitle: Text(
                  l10n.defaultUploadDurabilitySubtitle,
                  style: theme.textTheme.bodySmall,
                ),
                value: currentFastMode,
                onChanged: onFastModeChanged,
              ),
            ),
            if (sharesEligible) ...[
              const SizedBox(height: 16),
              Semantics(
                header: true,
                child: Text(
                  l10n.shareableUploadPreferenceSectionTitle,
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ),
              const SizedBox(height: 6),
              Text(
                l10n.shareableUploadPreferenceSectionSubtitle,
                style: theme.textTheme.bodySmall,
              ),
              const SizedBox(height: 8),
              Card(
                key: AppKeys.settingsShareableUploadPreferenceCard,
                elevation: 0,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(12),
                  side: BorderSide(color: theme.colorScheme.outlineVariant),
                ),
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final option
                          in const <
                            ({ShareableUploadPreference pref, Key key})
                          >[
                            (
                              pref: ShareableUploadPreference.ask,
                              key: AppKeys.btnShareablePrefAsk,
                            ),
                            (
                              pref: ShareableUploadPreference.always,
                              key: AppKeys.btnShareablePrefAlways,
                            ),
                            (
                              pref: ShareableUploadPreference.never,
                              key: AppKeys.btnShareablePrefNever,
                            ),
                          ])
                        () {
                          final selected =
                              shareableUploadPreference == option.pref;
                          final label = switch (option.pref) {
                            ShareableUploadPreference.ask =>
                              l10n.shareableUploadPrefAskLabel,
                            ShareableUploadPreference.always =>
                              l10n.shareableUploadPrefAlwaysLabel,
                            ShareableUploadPreference.never =>
                              l10n.shareableUploadPrefNeverLabel,
                          };
                          final bg = selected
                              ? theme.colorScheme.primaryContainer
                              : theme.colorScheme.surfaceContainerLow;
                          final fg = selected
                              ? theme.colorScheme.onPrimaryContainer
                              : theme.colorScheme.onSurfaceVariant;
                          final border = selected
                              ? theme.colorScheme.primary
                              : theme.colorScheme.outlineVariant;
                          return Semantics(
                            button: true,
                            selected: selected,
                            attributedLabel: AppAccessibility.attributed(
                              context,
                              label,
                            ),
                            child: Material(
                              color: bg,
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(10),
                                side: BorderSide(
                                  color: border,
                                  width: selected ? 1.5 : 1,
                                ),
                              ),
                              child: InkWell(
                                key: option.key,
                                borderRadius: BorderRadius.circular(10),
                                onTap:
                                    onShareableUploadPreferenceChanged == null
                                    ? null
                                    : () => onShareableUploadPreferenceChanged!(
                                        option.pref,
                                      ),
                                child: ConstrainedBox(
                                  constraints: const BoxConstraints(
                                    minHeight: 48,
                                  ),
                                  child: Padding(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 14,
                                      vertical: 10,
                                    ),
                                    child: Row(
                                      mainAxisSize: MainAxisSize.min,
                                      children: [
                                        Icon(
                                          selected
                                              ? Icons.radio_button_checked
                                              : Icons.radio_button_unchecked,
                                          size: 18,
                                          color: fg,
                                        ),
                                        const SizedBox(width: 8),
                                        Flexible(
                                          child: Text(
                                            label,
                                            style: theme.textTheme.labelLarge
                                                ?.copyWith(
                                                  color: fg,
                                                  fontWeight: selected
                                                      ? FontWeight.bold
                                                      : FontWeight.w500,
                                                ),
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          );
                        }(),
                    ],
                  ),
                ),
              ),
            ],
          ],
        ),
      );
    }

    if (includes(SettingsCategory.security)) {
      final effectiveDatamapPosture =
          datamapEncryptionPosture ?? _safeReadDatamapPosture(session);
      if (effectiveDatamapPosture != null) {
        addSection(
          _buildDatamapEncryptionPostureSection(
            context: context,
            l10n: l10n,
            style: style,
            theme: theme,
            isDark: isDark,
            posture: effectiveDatamapPosture,
          ),
        );
      }
      addSection(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              header: true,
              child: Text(
                l10n.privacyProxyReadSectionTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 8),
            Card(
              elevation: 0,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 48),
                child: SwitchListTile.adaptive(
                  key: AppKeys.settingsPrivacyProxyReadToggle,
                  title: Text(
                    l10n.privacyProxyReadToggleTitle,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  subtitle: Text(
                    l10n.privacyProxyReadToggleSubtitle,
                    style: theme.textTheme.bodySmall,
                  ),
                  value: privacyProxyRead,
                  onChanged: onPrivacyProxyReadChanged,
                ),
              ),
            ),
            if (showPrivacyProxyBadge) ...[
              const SizedBox(height: 10),
              Semantics(
                container: true,
                liveRegion: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.privacyProxyReadActiveBadge,
                ),
                child: Container(
                  key: AppKeys.badgePrivacyProxyReadActive,
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                  decoration: BoxDecoration(
                    color: isDark
                        ? const Color(0xFF0B192C)
                        : const Color(0xFFF0F9FF),
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(
                      color: isDark
                          ? const Color(0xFF38BDF8)
                          : const Color(0xFF0369A1),
                      width: 1.5,
                    ),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        Icons.vpn_lock_outlined,
                        size: 20,
                        color: isDark
                            ? const Color(0xFFBAE6FD)
                            : const Color(0xFF0C4A6E),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          l10n.privacyProxyReadActiveBadge,
                          style: TextStyle(
                            color: isDark
                                ? const Color(0xFFBAE6FD)
                                : const Color(0xFF0C4A6E),
                            fontWeight: FontWeight.bold,
                            fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ] else if (showUnverifiedNoUdpLabel) ...[
              const SizedBox(height: 6),
              Text(
                l10n.commitUnverifiedNoUdpLabel,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: isDark
                      ? const Color(0xFFE2E8F0)
                      : const Color(0xFF1E293B),
                ),
              ),
            ],
          ],
        ),
      );
    }

    if (includes(SettingsCategory.storage)) {
      addSection(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              header: true,
              child: Text(
                l10n.bucketVersioningSectionTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 8),
            Column(
              key: AppKeys.settingsBucketVersioningSelector,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _buildVersioningOption(
                  context: context,
                  style: style,
                  optionKey: AppKeys.btnVersioningUnversioned,
                  mode: BucketVersioningMode.unversioned,
                  label: l10n.versioningModeUnversionedTitle,
                  isDark: isDark,
                  isEnabled: isBucketVersioningEnabled,
                ),
                const SizedBox(height: 8),
                _buildVersioningOption(
                  context: context,
                  style: style,
                  optionKey: AppKeys.btnVersioningEconomicCoalesced,
                  mode: BucketVersioningMode.economicCoalesced,
                  label: l10n.versioningModeEconomicCoalescedTitle,
                  isDark: isDark,
                  isEnabled: isBucketVersioningEnabled,
                ),
                const SizedBox(height: 8),
                _buildVersioningOption(
                  context: context,
                  style: style,
                  optionKey: AppKeys.btnVersioningStrictS3,
                  mode: BucketVersioningMode.strictS3,
                  label: l10n.versioningModeStrictS3Title,
                  isDark: isDark,
                  isEnabled: isBucketVersioningEnabled,
                ),
              ],
            ),
          ],
        ),
      );
    }

    if (includes(SettingsCategory.security)) {
      addSection(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              header: true,
              child: Text(
                l10n.enterpriseOsRootsSectionTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 8),
            Card(
              elevation: 0,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(12),
                side: BorderSide(color: theme.colorScheme.outlineVariant),
              ),
              child: ConstrainedBox(
                constraints: const BoxConstraints(minHeight: 48),
                child: SwitchListTile.adaptive(
                  key: AppKeys.settingsAllowEnterpriseOsRootsToggle,
                  title: Text(
                    l10n.allowEnterpriseOsRootsTitle,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  subtitle: Text(
                    l10n.allowEnterpriseOsRootsSubtitle,
                    style: theme.textTheme.bodySmall,
                  ),
                  value: allowEnterpriseOsRoots,
                  onChanged: onAllowEnterpriseOsRootsChanged,
                ),
              ),
            ),
            if (allowEnterpriseOsRoots) ...[
              const SizedBox(height: 10),
              Semantics(
                container: true,
                liveRegion: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.tlsInspectionActiveWarningBadge,
                ),
                child: Container(
                  key: AppKeys.badgeTlsInspectionActiveWarning,
                  width: double.infinity,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 10,
                  ),
                  decoration: BoxDecoration(
                    color: warningBg,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: warningBorder, width: 1.5),
                  ),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(
                        Icons.warning_amber_rounded,
                        size: 20,
                        color: warningFg,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Text(
                          l10n.tlsInspectionActiveWarningBadge,
                          style: TextStyle(
                            color: warningFg,
                            fontWeight: FontWeight.bold,
                            fontSize: theme.textTheme.bodySmall?.fontSize ?? 12,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
            const SizedBox(height: 24),
            Semantics(
              header: true,
              child: Text(
                l10n.credentialPersistenceSectionTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.lockVaultSemantic,
                  ),
                  child: OutlinedButton(
                    key: AppKeys.btnSettingsLockVault,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(140, 48),
                    ),
                    onPressed: hasVaultKey ? onLockVault : null,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(Icons.lock_clock_outlined, size: 18),
                        const SizedBox(width: 8),
                        Flexible(child: Text(l10n.lockVaultButton)),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      );
    }

    if (includes(SettingsCategory.recovery)) {
      addSection(
        Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            FamilySafetyNetSettingsCard(session: session),
            if (GuardianSetupWizardDialog.isHeldSharesDrawerEnabled) ...[
              const SizedBox(height: 16),
              FamilySharesHeldSettingsCard(session: session),
            ],
            const SizedBox(height: 24),
            Semantics(
              header: true,
              child: Text(
                l10n.recoveryManifestSectionTitle,
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
            const SizedBox(height: 4),
            Text(
              l10n.recoveryManifestSectionHelper,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 10),
            Wrap(
              spacing: 10,
              runSpacing: 10,
              children: [
                Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.exportSealedManifestButton,
                  ),
                  child: OutlinedButton(
                    key: AppKeys.btnExportSealedRecoveryManifest,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(160, 48),
                    ),
                    onPressed:
                        (canExportSealedManifest &&
                            !isExportingManifest &&
                            onExportSealedManifest != null)
                        ? onExportSealedManifest
                        : null,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(
                          Icons.enhanced_encryption_outlined,
                          size: 18,
                        ),
                        const SizedBox(width: 8),
                        Flexible(child: Text(l10n.exportSealedManifestButton)),
                      ],
                    ),
                  ),
                ),
                Semantics(
                  button: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.exportNdjsonManifestButton,
                  ),
                  child: OutlinedButton(
                    key: AppKeys.btnExportNdjsonRecoveryManifest,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(160, 48),
                    ),
                    onPressed:
                        (canExportNdjsonManifest &&
                            !isExportingManifest &&
                            onExportNdjsonManifest != null)
                        ? onExportNdjsonManifest
                        : null,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(Icons.file_download_outlined, size: 18),
                        const SizedBox(width: 8),
                        Flexible(child: Text(l10n.exportNdjsonManifestButton)),
                      ],
                    ),
                  ),
                ),
              ],
            ),
            if (customBootstrapController != null) ...[
              const SizedBox(height: 14),
              Semantics(
                textField: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.customOobBootstrapFieldLabel,
                ),
                child: TextField(
                  key: AppKeys.inputCustomOobBootstrapSeeds,
                  controller: customBootstrapController,
                  minLines: 2,
                  maxLines: 4,
                  decoration: InputDecoration(
                    labelText: l10n.customOobBootstrapFieldLabel,
                    hintText: l10n.customOobBootstrapFieldHint,
                    hintMaxLines: 2,
                    border: const OutlineInputBorder(),
                  ),
                ),
              ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                children: [
                  Semantics(
                    button: true,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      '${l10n.addUpper} ${l10n.customOobBootstrapFieldLabel}',
                    ),
                    child: OutlinedButton(
                      key: AppKeys.btnSaveCustomOobBootstrapSeeds,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(120, 48),
                      ),
                      onPressed: onSaveCustomBootstrapSeeds,
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.check_circle_outline, size: 18),
                          const SizedBox(width: 8),
                          Flexible(child: Text(l10n.addUpper)),
                        ],
                      ),
                    ),
                  ),
                  Semantics(
                    button: true,
                    attributedLabel: AppAccessibility.attributed(
                      context,
                      '${l10n.deleteButton} ${l10n.customOobBootstrapFieldLabel}',
                    ),
                    child: OutlinedButton(
                      key: AppKeys.btnClearCustomOobBootstrapSeeds,
                      style: OutlinedButton.styleFrom(
                        minimumSize: const Size(120, 48),
                      ),
                      onPressed: onClearCustomBootstrapSeeds,
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.delete_outline, size: 18),
                          const SizedBox(width: 8),
                          Flexible(child: Text(l10n.deleteButton)),
                        ],
                      ),
                    ),
                  ),
                ],
              ),
            ],
          ],
        ),
      );
    }

    if (includes(SettingsCategory.diagnostics) &&
        effectiveAttestation != null) {
      addSection(
        _buildSoftwareUpdatesSection(
          context: context,
          l10n: l10n,
          style: style,
          theme: theme,
          isDark: isDark,
          attestation: effectiveAttestation,
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: sections,
    );
  }
}
