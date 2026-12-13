import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Upload durability mode (`Fast` vs `Sync`), Privacy Proxy Read (`38.1.3`),
/// Bucket Versioning selector (`38.2`), Sovereign Recovery Manifest export +
/// custom Autonomi bootstrap multiaddrs (`34.4`), and Vault Lock / Forget
/// Credentials controls for `SettingsView` (`30.18`).
class SettingsVaultSecuritySection extends StatelessWidget {
  final bool currentFastMode;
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
  final VoidCallback onForgetCredentials;
  final VoidCallback? onExportSealedManifest;
  final VoidCallback? onExportNdjsonManifest;
  final VoidCallback? onSaveCustomBootstrapSeeds;
  final VoidCallback? onClearCustomBootstrapSeeds;

  const SettingsVaultSecuritySection({
    super.key,
    required this.currentFastMode,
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
    required this.onForgetCredentials,
    this.onExportSealedManifest,
    this.onExportNdjsonManifest,
    this.onSaveCustomBootstrapSeeds,
    this.onClearCustomBootstrapSeeds,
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

    return Column(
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
        const SizedBox(height: 24),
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
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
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
              color: isDark ? const Color(0xFFE2E8F0) : const Color(0xFF1E293B),
            ),
          ),
        ],
        const SizedBox(height: 24),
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
        const SizedBox(height: 24),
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
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              decoration: BoxDecoration(
                color: warningBg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: warningBorder, width: 1.5),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(Icons.warning_amber_rounded, size: 20, color: warningFg),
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
            Semantics(
              button: true,
              attributedLabel: AppAccessibility.attributed(
                context,
                l10n.forgetCredentialsSemantic,
              ),
              child: OutlinedButton(
                key: AppKeys.btnSettingsForgetCredentials,
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(160, 48),
                  foregroundColor: theme.colorScheme.error,
                ),
                onPressed: onForgetCredentials,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(Icons.delete_forever_outlined, size: 18),
                    const SizedBox(width: 8),
                    Flexible(child: Text(l10n.forgetCredentialsButton)),
                  ],
                ),
              ),
            ),
          ],
        ),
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
                    const Icon(Icons.enhanced_encryption_outlined, size: 18),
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
    );
  }
}
