import 'dart:async';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart' show ValueListenable, kIsWeb;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'vault_posture_panels.dart';

export 'vault_posture_panels.dart'
    show
        ColdRecoveryKitPosturePanel,
        PickedColdRecoveryKitFile,
        SaveCompleteRecoveryKitGateCard,
        SealedLocalProfilePosturePanel;

/// High-assurance Local Vault Security Posture selector (Cold Recovery Kit /
/// Sealed Local Profile `.s3nomi-profile.v3` / Ephemeral RAM-Only) and
/// Lock Vault / Forget Credentials card for `ConnectionView` (`33.1`).
class KeychainPersistenceCard extends StatelessWidget {
  @visibleForTesting
  static Future<PickedColdRecoveryKitFile?> Function()?
  debugColdKitPickerOverride;

  final S3NomiSession session;
  final VaultUnlockPosture unlockPosture;
  final bool allowLowEntropyTabletPin;
  final bool lowEntropyPinWarningActive;
  final bool webSealedProfileConsent;
  final bool hasSavedSealedProfile;
  final bool rememberCredentials;
  final bool rememberVaultKey;
  final bool isBusy;
  final ValueListenable<bool> hasPassphraseTextListenable;
  final ValueListenable<bool> hasCredentialTextListenable;
  final ValueListenable<bool> canSaveSealedProfileListenable;
  final ValueListenable<bool>? isHydratingKeychainListenable;
  final ValueChanged<VaultUnlockPosture> onUnlockPostureChanged;
  final ValueChanged<bool> onAllowLowEntropyTabletPinChanged;
  final ValueChanged<bool> onWebSealedProfileConsentChanged;
  final Future<void> Function(String kitPath)? onImportColdKitPath;
  final Future<void> Function(Uint8List kitBytes)? onImportColdKitBytes;
  final Future<void> Function(String bip39Phrase)? onUnlockWithBip39;
  final Future<void> Function(List<Uint8List> shareInputs)?
  onUnlockWithGuardianShares;
  final Future<void> Function(String localPassphrase) onUnlockSealedProfile;
  final Future<bool> Function(String localPassphrase) onSealAndSaveLocalProfile;
  final Future<void> Function() onWipeSealedLocalProfile;
  final void Function(String message)? onPostureLocalError;
  final VoidCallback? onJumpToImportKit;
  final VoidCallback? onJumpToRecovery;
  final ValueChanged<bool> onRememberCredentialsChanged;
  final ValueChanged<bool> onRememberVaultKeyChanged;
  final VoidCallback onLockVault;
  final VoidCallback onForgetCredentials;

  const KeychainPersistenceCard({
    super.key,
    required this.session,
    required this.unlockPosture,
    required this.allowLowEntropyTabletPin,
    required this.lowEntropyPinWarningActive,
    required this.webSealedProfileConsent,
    required this.hasSavedSealedProfile,
    this.rememberCredentials = false,
    this.rememberVaultKey = false,
    required this.isBusy,
    required this.hasPassphraseTextListenable,
    required this.hasCredentialTextListenable,
    required this.canSaveSealedProfileListenable,
    this.isHydratingKeychainListenable,
    required this.onUnlockPostureChanged,
    required this.onAllowLowEntropyTabletPinChanged,
    required this.onWebSealedProfileConsentChanged,
    this.onImportColdKitPath,
    this.onImportColdKitBytes,
    this.onUnlockWithBip39,
    this.onUnlockWithGuardianShares,
    required this.onUnlockSealedProfile,
    required this.onSealAndSaveLocalProfile,
    required this.onWipeSealedLocalProfile,
    this.onPostureLocalError,
    this.onJumpToImportKit,
    this.onJumpToRecovery,
    required this.onRememberCredentialsChanged,
    required this.onRememberVaultKeyChanged,
    required this.onLockVault,
    required this.onForgetCredentials,
  });

  Widget _buildPostureOption({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Key optionKey,
    required VaultUnlockPosture value,
    required String title,
    required String subtitle,
    Widget? expandedChild,
  }) {
    final theme = Theme.of(context);
    final selected = unlockPosture == value;
    final Color accentColor;
    final Color borderColor;
    final Color bgColor;
    final Color titleColor;
    final Color subtitleColor;

    if (style.isCupertino || useFluent) {
      accentColor = style.isDark
          ? const Color(0xFF7DD3FC)
          : const Color(0xFF0C4A6E);
      borderColor = selected
          ? accentColor
          : (style.isDark ? const Color(0xFF475569) : const Color(0xFFCBD5E1));
      bgColor = selected
          ? (style.isDark ? const Color(0xFF0B192C) : const Color(0xFFF0F9FF))
          : Colors.transparent;
      titleColor = style.isDark
          ? const Color(0xFFF8FAFC)
          : const Color(0xFF0F172A);
      subtitleColor = style.mutedTextColor;
    } else {
      accentColor = theme.colorScheme.primary;
      borderColor = selected ? accentColor : theme.colorScheme.outlineVariant;
      bgColor = selected
          ? accentColor.withAlpha(style.isDark ? 24 : 14)
          : Colors.transparent;
      titleColor = theme.colorScheme.onSurface;
      subtitleColor = theme.colorScheme.onSurfaceVariant;
    }

    final IconData radioIcon;
    if (style.isCupertino) {
      radioIcon = selected
          ? cupertino.CupertinoIcons.check_mark_circled_solid
          : cupertino.CupertinoIcons.circle;
    } else if (useFluent) {
      radioIcon = selected
          ? fluent.FluentIcons.radio_btn_on
          : fluent.FluentIcons.radio_btn_off;
    } else {
      radioIcon = selected
          ? Icons.radio_button_checked
          : Icons.radio_button_unchecked;
    }

    final rowContent = ConstrainedBox(
      constraints: const BoxConstraints(minHeight: 48),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Padding(
              padding: const EdgeInsets.only(top: 2),
              child: Icon(
                radioIcon,
                size: 20,
                color: selected ? accentColor : subtitleColor,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    title,
                    style: TextStyle(
                      fontSize: 13.5,
                      fontWeight: FontWeight.w600,
                      color: titleColor,
                      fontFamily: style.fontFamily,
                    ),
                  ),
                  const SizedBox(height: 3),
                  Text(
                    subtitle,
                    style: TextStyle(
                      fontSize: 12,
                      color: subtitleColor,
                      fontFamily: style.fontFamily,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );

    final Widget tappableHeader = Semantics(
      inMutuallyExclusiveGroup: true,
      checked: selected,
      button: true,
      enabled: !isBusy,
      attributedLabel: AppAccessibility.attributed(context, title),
      child: (style.isCupertino || useFluent)
          ? GestureDetector(
              key: optionKey,
              behavior: HitTestBehavior.opaque,
              onTap: isBusy ? null : () => onUnlockPostureChanged(value),
              child: rowContent,
            )
          : InkWell(
              key: optionKey,
              borderRadius: BorderRadius.circular(10),
              onTap: isBusy ? null : () => onUnlockPostureChanged(value),
              child: rowContent,
            ),
    );

    final column = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        tappableHeader,
        if (selected && expandedChild != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
            child: expandedChild,
          ),
      ],
    );

    if (style.isCupertino || useFluent) {
      return Container(
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: BorderRadius.circular(useFluent ? 6 : 10),
          border: Border.all(color: borderColor, width: selected ? 1.5 : 1.0),
        ),
        child: column,
      );
    }

    return Material(
      color: bgColor,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(10),
        side: BorderSide(color: borderColor, width: selected ? 1.5 : 1.0),
      ),
      clipBehavior: Clip.antiAlias,
      child: column,
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final keychainSupported = AppPersistenceService.instance
        .isOsKeychainSupported();
    final headerIcon = style.isCupertino
        ? cupertino.CupertinoIcons.lock_shield
        : (useFluent ? fluent.FluentIcons.permissions : Icons.vpn_key_outlined);
    final headerAccent = (style.isCupertino || useFluent)
        ? (style.isDark ? const Color(0xFF7DD3FC) : const Color(0xFF0C4A6E))
        : theme.colorScheme.primary;
    final headerTitleColor = (style.isCupertino || useFluent)
        ? (style.isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A))
        : theme.colorScheme.onSurface;
    final infoIcon = style.isCupertino
        ? cupertino.CupertinoIcons.info
        : (useFluent ? fluent.FluentIcons.info : Icons.info_outline);
    final noticeBg = (style.isCupertino || useFluent)
        ? (style.isDark ? const Color(0xFF1E293B) : const Color(0xFFF1F5F9))
        : theme.colorScheme.surfaceContainerHighest.withAlpha(80);
    final noticeFg = (style.isCupertino || useFluent)
        ? style.mutedTextColor
        : theme.colorScheme.onSurfaceVariant;

    return buildAdaptivePostureCard(
      context: context,
      style: style,
      useFluent: useFluent,
      cardKey: AppKeys.cardKeychainPersistence,
      padding: const EdgeInsets.all(14.0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Semantics(
            header: true,
            child: Row(
              children: [
                Icon(headerIcon, size: 18, color: headerAccent),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    l10n.vaultPostureSectionTitle,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.bold,
                      color: headerTitleColor,
                      fontFamily: style.fontFamily,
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
                final Widget spinner;
                if (style.isCupertino) {
                  spinner = const cupertino.CupertinoActivityIndicator();
                } else if (useFluent) {
                  spinner = const SizedBox(
                    width: 16,
                    height: 16,
                    child: fluent.ProgressRing(strokeWidth: 2),
                  );
                } else {
                  spinner = SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2, color: fg),
                  );
                }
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
                          spinner,
                          const SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              l10n.keychainHydratingBannerLabel,
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: fg,
                                fontFamily: style.fontFamily,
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
            buildAdaptivePostureSwitchRow(
              context: context,
              style: style,
              useFluent: useFluent,
              switchKey: AppKeys.switchRememberCredentials,
              title: l10n.rememberCredentialsTitle,
              subtitle: l10n.rememberCredentialsSubtitle,
              value: rememberCredentials,
              onChanged: isBusy ? null : onRememberCredentialsChanged,
            ),
            buildAdaptivePostureSwitchRow(
              context: context,
              style: style,
              useFluent: useFluent,
              switchKey: AppKeys.switchRememberVaultKey,
              title: l10n.rememberVaultKeyTitle,
              subtitle: l10n.rememberVaultKeySubtitle,
              value: rememberVaultKey,
              onChanged: (!rememberCredentials || isBusy)
                  ? null
                  : onRememberVaultKeyChanged,
            ),
          ] else ...[
            Container(
              key: AppKeys.noticeKeychainUnavailable,
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: noticeBg,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Icon(infoIcon, size: 18, color: noticeFg),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      kIsWeb
                          ? l10n.webKeychainUnavailableNotice
                          : l10n.desktopKeychainUnavailableNotice,
                      style: TextStyle(
                        fontSize: 12,
                        color: noticeFg,
                        fontFamily: style.fontFamily,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
          const SizedBox(height: 12),
          _buildPostureOption(
            context: context,
            style: style,
            useFluent: useFluent,
            optionKey: AppKeys.radioPostureColdKit,
            value: VaultUnlockPosture.coldKitOrGuardian,
            title: l10n.vaultPostureColdKitTitle,
            subtitle: l10n.vaultPostureColdKitSubtitle,
            expandedChild: (onJumpToImportKit == null &&
                    onJumpToRecovery == null)
                ? null
                : Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      if (onJumpToImportKit != null)
                        buildAdaptivePostureButton(
                          context: context,
                          style: style,
                          useFluent: useFluent,
                          buttonKey: const ValueKey(
                            'btn_posture_jump_import_kit',
                          ),
                          label: l10n.onboardingOptionImportKitTitle,
                          materialIcon: Icons.vpn_key_outlined,
                          cupertinoIcon: cupertino.CupertinoIcons.doc_text,
                          fluentIcon: fluent.FluentIcons.permissions,
                          onPressed: isBusy ? null : onJumpToImportKit,
                        ),
                      if (onJumpToRecovery != null)
                        buildAdaptivePostureButton(
                          context: context,
                          style: style,
                          useFluent: useFluent,
                          buttonKey: const ValueKey(
                            'btn_posture_jump_recovery',
                          ),
                          label: l10n.connectionTabRecovery,
                          materialIcon: Icons.restore_outlined,
                          cupertinoIcon: cupertino.CupertinoIcons.shield,
                          fluentIcon: fluent.FluentIcons.shield,
                          onPressed: isBusy ? null : onJumpToRecovery,
                        ),
                    ],
                  ),
          ),
          const SizedBox(height: 8),
          _buildPostureOption(
            context: context,
            style: style,
            useFluent: useFluent,
            optionKey: AppKeys.radioPostureSealedProfile,
            value: VaultUnlockPosture.sealedLocalProfile,
            title: l10n.vaultPostureSealedProfileTitle,
            subtitle: l10n.vaultPostureSealedProfileSubtitle,
            expandedChild: SealedLocalProfilePosturePanel(
              session: session,
              isBusy: isBusy,
              canSaveSealedProfileListenable: canSaveSealedProfileListenable,
              allowLowEntropyTabletPin: allowLowEntropyTabletPin,
              lowEntropyPinWarningActive: lowEntropyPinWarningActive,
              webSealedProfileConsent: webSealedProfileConsent,
              hasSavedSealedProfile: hasSavedSealedProfile,
              onAllowLowEntropyTabletPinChanged:
                  onAllowLowEntropyTabletPinChanged,
              onWebSealedProfileConsentChanged:
                  onWebSealedProfileConsentChanged,
              onUnlockSealedProfile: onUnlockSealedProfile,
              onSealAndSaveLocalProfile: onSealAndSaveLocalProfile,
              onWipeSealedLocalProfile: onWipeSealedLocalProfile,
            ),
          ),
          const SizedBox(height: 8),
          _buildPostureOption(
            context: context,
            style: style,
            useFluent: useFluent,
            optionKey: AppKeys.radioPostureEphemeral,
            value: VaultUnlockPosture.ephemeralRamOnly,
            title: l10n.vaultPostureEphemeralTitle,
            subtitle: l10n.vaultPostureEphemeralSubtitle,
          ),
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
                  canLockVault || hasCredentialTextListenable.value;
              return Wrap(
                spacing: 10,
                runSpacing: 10,
                children: [
                  buildAdaptivePostureButton(
                    context: context,
                    style: style,
                    useFluent: useFluent,
                    buttonKey: AppKeys.btnLockVault,
                    label: l10n.lockVaultButton,
                    semanticLabel: l10n.lockVaultSemantic,
                    materialIcon: Icons.lock_clock_outlined,
                    cupertinoIcon: cupertino.CupertinoIcons.lock,
                    fluentIcon: fluent.FluentIcons.lock,
                    onPressed: (!canLockVault || isBusy) ? null : onLockVault,
                  ),
                  buildAdaptivePostureButton(
                    context: context,
                    style: style,
                    useFluent: useFluent,
                    buttonKey: AppKeys.btnForgetCredentials,
                    label: l10n.forgetCredentialsButton,
                    semanticLabel: l10n.forgetCredentialsSemantic,
                    materialIcon: Icons.delete_forever_outlined,
                    cupertinoIcon: cupertino.CupertinoIcons.trash,
                    fluentIcon: fluent.FluentIcons.delete,
                    onPressed: (!canForgetCreds || isBusy)
                        ? null
                        : onForgetCredentials,
                    destructive: true,
                  ),
                ],
              );
            },
          ),
        ],
      ),
    );
  }
}
