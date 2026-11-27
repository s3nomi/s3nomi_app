import 'package:material_ui/material_ui.dart';

import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/app_persistence.dart';

/// Shared Lock Vault and Forget Credentials persistence & session actions used
/// across [ConnectionView] (`ConnectionAuthController`) and [SettingsView].
abstract final class VaultSessionActions {
  /// Locks the active vault in [session] and wipes any persisted OS Keychain
  /// derived vault key via [AppPersistenceService].
  static Future<void> lockVaultSession(
    S3NomiSession session, {
    AppPersistenceService? persistence,
  }) async {
    if (session.isDisposed) return;
    await (persistence ?? AppPersistenceService.instance).lockVault(session);
  }

  /// Wipes S3 credentials, passphrase, and derived vault key from [session]
  /// and OS Keychain via [AppPersistenceService].
  static Future<void> forgetCredentialsSession(
    S3NomiSession session, {
    AppPersistenceService? persistence,
  }) async {
    if (session.isDisposed) return;
    await (persistence ?? AppPersistenceService.instance).forgetAllCredentials(
      session,
    );
  }

  /// Locks the active vault from a mounted UI context, checks [shouldCommitUi]
  /// after persistence completes (guarding against mid-flight session swaps),
  /// announces completion to assistive technologies, and notifies [onVaultLocked].
  static Future<String?> lockVaultWithFeedback({
    required BuildContext context,
    required S3NomiSession session,
    bool Function()? shouldCommitUi,
    VoidCallback? onAfterPersistence,
    VoidCallback? onVaultLocked,
  }) async {
    if (session.isDisposed) return null;
    await lockVaultSession(session);
    if (shouldCommitUi != null && !shouldCommitUi()) return null;
    onAfterPersistence?.call();
    if (!context.mounted) return null;
    final msg = context.l10n.vaultLockedAnnouncement;
    AppAccessibility.announce(context, msg);
    onVaultLocked?.call();
    return msg;
  }

  /// Wipes all persisted and in-memory credentials from a mounted UI context,
  /// checks [shouldCommitUi] after persistence completes (guarding against
  /// mid-flight session swaps), announces completion, and notifies [onVaultLocked].
  static Future<String?> forgetCredentialsWithFeedback({
    required BuildContext context,
    required S3NomiSession session,
    bool Function()? shouldCommitUi,
    VoidCallback? onAfterPersistence,
    VoidCallback? onVaultLocked,
  }) async {
    if (session.isDisposed) return null;
    await forgetCredentialsSession(session);
    if (shouldCommitUi != null && !shouldCommitUi()) return null;
    onAfterPersistence?.call();
    if (!context.mounted) return null;
    final msg = context.l10n.credentialsForgottenAnnouncement;
    AppAccessibility.announce(context, msg);
    onVaultLocked?.call();
    return msg;
  }
}
