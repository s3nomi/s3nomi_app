import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../utils/accessibility.dart';

/// Upload durability mode (`Fast` vs `Sync`) and Vault Lock / Forget Credentials
/// controls for `SettingsView` (`30.18`).
class SettingsVaultSecuritySection extends StatelessWidget {
  final bool currentFastMode;
  final bool hasVaultKey;
  final ValueChanged<bool> onFastModeChanged;
  final VoidCallback onLockVault;
  final VoidCallback onForgetCredentials;

  const SettingsVaultSecuritySection({
    super.key,
    required this.currentFastMode,
    required this.hasVaultKey,
    required this.onFastModeChanged,
    required this.onLockVault,
    required this.onForgetCredentials,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);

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
      ],
    );
  }
}
