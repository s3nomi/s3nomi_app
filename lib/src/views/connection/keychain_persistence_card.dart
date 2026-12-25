import 'dart:async';
import 'dart:typed_data';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart' show ValueListenable, kIsWeb;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'vault_posture_panels.dart';

export 'vault_posture_panels.dart'
    show
        ColdRecoveryKitPosturePanel,
        PickedColdRecoveryKitFile,
        SaveCompleteRecoveryKitGateCard,
        SealedLocalProfilePanelMode,
        SealedLocalProfilePosturePanel;

/// Active vault session & Sealed Local Profile (`.s3nomi-profile.v3`)
/// resealing / unlock card for `ConnectionView`.
///
/// - When [isActiveSession] is `true`, shows Sealed Local Profile resealing
///   controls (for any unlocked server session or decrypted offline manifest
///   recovery session) plus Lock Vault / Exit Recovery / Forget Credentials.
/// - When [isActiveSession] is `false` (logged out / relocked), shows ONLY the
///   unlock-only Sealed Local Profile card if [hasSavedSealedProfile] is `true`,
///   or a minimal wipe-feedback / typed-credentials action row otherwise.
class KeychainPersistenceCard extends StatelessWidget {
  @visibleForTesting
  static Future<PickedColdRecoveryKitFile?> Function()?
  debugColdKitPickerOverride;

  final S3NomiSession session;
  final VaultUnlockPosture unlockPosture;
  final bool isActiveSession;
  final bool isManifestRecoveryActive;
  final bool allowLowEntropyTabletPin;
  final bool lowEntropyPinWarningActive;
  final bool webSealedProfileConsent;
  final bool hasSavedSealedProfile;
  final String? sealedProfileWipeMessage;
  final bool sealedProfileWipeSucceeded;
  final VoidCallback? onDismissSealedProfileWipeFeedback;
  final bool isBusy;
  final ValueListenable<bool> hasPassphraseTextListenable;
  final ValueListenable<bool> hasCredentialTextListenable;
  final ValueListenable<bool> canSaveSealedProfileListenable;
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
  final VoidCallback? onExitOfflineRecovery;
  final VoidCallback onLockVault;
  final VoidCallback onForgetCredentials;

  const KeychainPersistenceCard({
    super.key,
    required this.session,
    required this.unlockPosture,
    this.isActiveSession = false,
    this.isManifestRecoveryActive = false,
    required this.allowLowEntropyTabletPin,
    required this.lowEntropyPinWarningActive,
    required this.webSealedProfileConsent,
    required this.hasSavedSealedProfile,
    this.sealedProfileWipeMessage,
    this.sealedProfileWipeSucceeded = false,
    this.onDismissSealedProfileWipeFeedback,
    required this.isBusy,
    required this.hasPassphraseTextListenable,
    required this.hasCredentialTextListenable,
    required this.canSaveSealedProfileListenable,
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
    this.onExitOfflineRecovery,
    required this.onLockVault,
    required this.onForgetCredentials,
  });

  Widget _buildSessionActions({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required AppLocalizations l10n,
  }) {
    return ListenableBuilder(
      listenable: Listenable.merge(<Listenable>[
        hasPassphraseTextListenable,
        hasCredentialTextListenable,
      ]),
      builder: (context, _) {
        final sessionHasKey = !session.isDisposed && session.hasVaultKey();
        final canLockVault =
            isActiveSession ||
            sessionHasKey ||
            hasPassphraseTextListenable.value;
        final canForgetCreds =
            canLockVault || hasCredentialTextListenable.value;
        if (!isActiveSession && !canLockVault && !canForgetCreds) {
          return const SizedBox.shrink();
        }
        return Wrap(
          spacing: 10,
          runSpacing: 10,
          children: [
            if (isActiveSession && isManifestRecoveryActive)
              buildAdaptivePostureButton(
                context: context,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnExitOfflineRecoveryFromConnection,
                label: l10n.exitOfflineRecoveryButton,
                materialIcon: Icons.exit_to_app_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.arrow_uturn_left,
                fluentIcon: fluent.FluentIcons.leave,
                onPressed: isBusy
                    ? null
                    : (onExitOfflineRecovery ?? onLockVault),
              ),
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
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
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

    if (!isActiveSession && !hasSavedSealedProfile) {
      return ListenableBuilder(
        listenable: Listenable.merge(<Listenable>[
          hasPassphraseTextListenable,
          hasCredentialTextListenable,
        ]),
        builder: (context, _) {
          final hasTyped =
              hasPassphraseTextListenable.value ||
              hasCredentialTextListenable.value;
          final hasFeedback = sealedProfileWipeMessage != null;
          if (!hasTyped && !hasFeedback) {
            return const SizedBox.shrink();
          }
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (hasFeedback) ...[
                buildSealedProfileWipeFeedbackBanner(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  message: sealedProfileWipeMessage!,
                  succeeded: sealedProfileWipeSucceeded,
                  onDismiss: onDismissSealedProfileWipeFeedback,
                ),
                if (hasTyped) const SizedBox(height: 12),
              ],
              if (hasTyped)
                _buildSessionActions(
                  context: context,
                  style: style,
                  useFluent: useFluent,
                  l10n: l10n,
                ),
            ],
          );
        },
      );
    }

    final sessionHasKey = !session.isDisposed && session.hasVaultKey();
    final panelKey = isActiveSession
        ? AppKeys.panelActiveVaultSession
        : AppKeys.panelUnlockSavedLocalProfile;
    final titleText = isActiveSession
        ? l10n.activeVaultSessionTitle
        : l10n.vaultPostureSealedProfileTitle;
    final subtitleText = isActiveSession
        ? (isManifestRecoveryActive
              ? l10n.activeManifestRecoverySessionSubtitle
              : l10n.vaultPostureSectionTitle)
        : l10n.vaultPostureSealedProfileSubtitle;

    return buildAdaptivePostureCard(
      context: context,
      style: style,
      useFluent: useFluent,
      cardKey: AppKeys.cardKeychainPersistence,
      padding: const EdgeInsets.all(14.0),
      child: KeyedSubtree(
        key: panelKey,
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
                      titleText,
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
            const SizedBox(height: 6),
            Text(
              subtitleText,
              softWrap: true,
              style: TextStyle(
                fontSize: 12.5,
                color: noticeFg,
                fontFamily: style.fontFamily,
              ),
            ),
            const SizedBox(height: 8),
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
            if (isActiveSession ? sessionHasKey : hasSavedSealedProfile) ...[
              const SizedBox(height: 8),
              SealedLocalProfilePosturePanel(
                session: session,
                mode: isActiveSession
                    ? SealedLocalProfilePanelMode.resealOnly
                    : SealedLocalProfilePanelMode.unlockOnly,
                isBusy: isBusy,
                canSaveSealedProfileListenable: canSaveSealedProfileListenable,
                allowLowEntropyTabletPin: allowLowEntropyTabletPin,
                lowEntropyPinWarningActive: lowEntropyPinWarningActive,
                webSealedProfileConsent: webSealedProfileConsent,
                hasSavedSealedProfile: hasSavedSealedProfile,
                wipeFeedbackMessage: sealedProfileWipeMessage,
                wipeFeedbackSucceeded: sealedProfileWipeSucceeded,
                onDismissWipeFeedback: onDismissSealedProfileWipeFeedback,
                onAllowLowEntropyTabletPinChanged:
                    onAllowLowEntropyTabletPinChanged,
                onWebSealedProfileConsentChanged:
                    onWebSealedProfileConsentChanged,
                onUnlockSealedProfile: onUnlockSealedProfile,
                onSealAndSaveLocalProfile: onSealAndSaveLocalProfile,
                onWipeSealedLocalProfile: onWipeSealedLocalProfile,
              ),
            ],
            const SizedBox(height: 12),
            _buildSessionActions(
              context: context,
              style: style,
              useFluent: useFluent,
              l10n: l10n,
            ),
          ],
        ),
      ),
    );
  }
}
