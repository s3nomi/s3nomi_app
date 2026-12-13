import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../utils/accessibility.dart';
import '../../widgets/adaptive/adaptive_context.dart';

/// Upload durability mode (`Fast` vs `Sync`), Sovereign Recovery Manifest
/// export + custom Autonomi bootstrap multiaddrs (`34.4`), and Vault Lock /
/// Forget Credentials controls for `SettingsView` (`30.18`).
class SettingsVaultSecuritySection extends StatelessWidget {
  final bool currentFastMode;
  final bool allowEnterpriseOsRoots;
  final bool hasVaultKey;
  final bool canExportSealedManifest;
  final bool canExportNdjsonManifest;
  final bool isExportingManifest;
  final TextEditingController? customBootstrapController;
  final ValueChanged<bool> onFastModeChanged;
  final ValueChanged<bool>? onAllowEnterpriseOsRootsChanged;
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
    required this.hasVaultKey,
    this.canExportSealedManifest = false,
    this.canExportNdjsonManifest = false,
    this.isExportingManifest = false,
    this.customBootstrapController,
    required this.onFastModeChanged,
    this.onAllowEnterpriseOsRootsChanged,
    required this.onLockVault,
    required this.onForgetCredentials,
    this.onExportSealedManifest,
    this.onExportNdjsonManifest,
    this.onSaveCustomBootstrapSeeds,
    this.onClearCustomBootstrapSeeds,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final isDark = AdaptiveShellStyle.resolveIsDark(context);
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
