import 'package:flutter/foundation.dart' show ValueListenable, kIsWeb;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';

/// OS Keychain credential persistence toggles and Lock Vault / Forget Credentials
/// action card for `ConnectionView` (`30.18`).
class KeychainPersistenceCard extends StatelessWidget {
  final S3NomiSession session;
  final bool rememberCredentials;
  final bool rememberVaultKey;
  final bool isBusy;
  final ValueListenable<bool> hasPassphraseTextListenable;
  final ValueListenable<bool> hasCredentialTextListenable;
  final ValueListenable<bool>? isHydratingKeychainListenable;
  final ValueChanged<bool> onRememberCredentialsChanged;
  final ValueChanged<bool> onRememberVaultKeyChanged;
  final VoidCallback onLockVault;
  final VoidCallback onForgetCredentials;

  const KeychainPersistenceCard({
    super.key,
    required this.session,
    required this.rememberCredentials,
    required this.rememberVaultKey,
    required this.isBusy,
    required this.hasPassphraseTextListenable,
    required this.hasCredentialTextListenable,
    this.isHydratingKeychainListenable,
    required this.onRememberCredentialsChanged,
    required this.onRememberVaultKeyChanged,
    required this.onLockVault,
    required this.onForgetCredentials,
  });

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final keychainSupported = AppPersistenceService.instance
        .isOsKeychainSupported();

    return Card(
      key: AppKeys.cardKeychainPersistence,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: theme.colorScheme.outlineVariant),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14.0),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              header: true,
              child: Row(
                children: [
                  Icon(
                    Icons.vpn_key_outlined,
                    size: 18,
                    color: theme.colorScheme.primary,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.credentialPersistenceSectionTitle,
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            if (isHydratingKeychainListenable != null)
              ValueListenableBuilder<bool>(
                valueListenable: isHydratingKeychainListenable!,
                builder: (hydratingCtx, isHydrating, _) {
                  if (!isHydrating) return const SizedBox.shrink();
                  final isDark =
                      Theme.of(hydratingCtx).brightness == Brightness.dark;
                  final fg = isDark
                      ? Colors.lightBlue.shade100
                      : const Color(0xFF1E3A8A);
                  final bg = Colors.blue.withAlpha(isDark ? 30 : 20);
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Semantics(
                      liveRegion: true,
                      attributedLabel: AppAccessibility.attributed(
                        hydratingCtx,
                        l10n.keychainHydratingBannerLabel,
                      ),
                      child: Container(
                        key: AppKeys.bannerKeychainHydrating,
                        padding: const EdgeInsets.symmetric(
                          horizontal: 10,
                          vertical: 8,
                        ),
                        decoration: BoxDecoration(
                          color: bg,
                          borderRadius: BorderRadius.circular(8),
                          border: Border.all(color: fg),
                        ),
                        child: Row(
                          children: [
                            SizedBox(
                              width: 16,
                              height: 16,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: fg,
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(
                                l10n.keychainHydratingBannerLabel,
                                style: TextStyle(
                                  fontSize: 12,
                                  fontWeight: FontWeight.w600,
                                  color: fg,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  );
                },
              ),
            if (keychainSupported) ...[
              SwitchListTile.adaptive(
                key: AppKeys.switchRememberCredentials,
                contentPadding: EdgeInsets.zero,
                title: Text(
                  l10n.rememberCredentialsTitle,
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                subtitle: Text(
                  l10n.rememberCredentialsSubtitle,
                  style: const TextStyle(fontSize: 12),
                ),
                value: rememberCredentials,
                onChanged: isBusy ? null : onRememberCredentialsChanged,
              ),
              SwitchListTile.adaptive(
                key: AppKeys.switchRememberVaultKey,
                contentPadding: EdgeInsets.zero,
                title: Text(
                  l10n.rememberVaultKeyTitle,
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                subtitle: Text(
                  l10n.rememberVaultKeySubtitle,
                  style: const TextStyle(fontSize: 12),
                ),
                value: rememberVaultKey,
                onChanged: (!rememberCredentials || isBusy)
                    ? null
                    : onRememberVaultKeyChanged,
              ),
            ] else ...[
              Container(
                key: AppKeys.noticeKeychainUnavailable,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainerHighest.withAlpha(
                    80,
                  ),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      Icons.info_outline,
                      size: 18,
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        kIsWeb
                            ? l10n.webKeychainUnavailableNotice
                            : l10n.desktopKeychainUnavailableNotice,
                        style: TextStyle(
                          fontSize: 12,
                          color: theme.colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 12),
            ListenableBuilder(
              listenable: Listenable.merge(<Listenable>[
                hasPassphraseTextListenable,
                hasCredentialTextListenable,
              ]),
              builder: (context, _) {
                final sessionHasKey =
                    !session.isDisposed && session.hasVaultKey();
                final canLockVault =
                    sessionHasKey || hasPassphraseTextListenable.value;
                final canForgetCreds =
                    canLockVault ||
                    hasCredentialTextListenable.value ||
                    rememberCredentials;
                return Wrap(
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
                        key: AppKeys.btnLockVault,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(140, 48),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 10,
                          ),
                        ),
                        onPressed: (!canLockVault || isBusy)
                            ? null
                            : onLockVault,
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
                        key: AppKeys.btnForgetCredentials,
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(160, 48),
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 10,
                          ),
                          foregroundColor: theme.colorScheme.error,
                        ),
                        onPressed: (!canForgetCreds || isBusy)
                            ? null
                            : onForgetCredentials,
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
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}
