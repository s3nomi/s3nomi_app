import 'dart:async';

import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/deep_link_bridge.dart';
import '../../utils/platform_io.dart';
import '../../utils/s3nomi_ffi_validators.dart' show isRustFfiReady;
import '../../utils/secret_screen_protection.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import '../../widgets/maintenance_window_banner.dart';
import '../explorer/explorer_catalog_controller.dart';
import '../explorer/explorer_dialogs.dart';
import '../explorer/explorer_notices_and_rescue.dart';
import '../settings/guardian_safety_net_wizard.dart';
import 'connection_auth_controller.dart';
import 'connection_tab.dart';
import 'dev_local_server_sandbox_card.dart';
import 'guardian_recovery_sheet.dart';
import 'keychain_persistence_card.dart';
import 'keyless_onboarding_card.dart';
import 'offline_oob_recovery_card.dart';
import 'open_shared_link_card.dart';
import 'vault_posture_panels.dart';

class ConnectionView extends StatefulWidget {
  final S3NomiSession session;
  final VoidCallback onConnected;
  final VoidCallback? onOfflineRecoveryMounted;
  final VoidCallback? onExitOfflineRecovery;
  final VoidCallback? onVaultLocked;
  final int securityRevision;
  final int focusSealedProfileUnlockRevision;
  final bool isShellSessionAuthenticated;
  final bool? enableDevServerOverride;
  final bool? initialAdvancedManualExpanded;
  final ConnectionTab? initialTab;
  final bool enableAutoPairingPollTimer;
  final ValueChanged<BuildContext>? onOpenGuardianSetupWizard;

  /// Optional test hook invoked once per top-level form build to verify zero
  /// full-form rebuilds on keystrokes (`30.18`).
  @visibleForTesting
  final VoidCallback? onFormBuilt;

  /// Compile-time check for `--dart-define=S3NOMI_ENABLE_DEV_SERVER=...` (`29.9`).
  static const bool hasDevServerEnvFlag = bool.hasEnvironment(
    'S3NOMI_ENABLE_DEV_SERVER',
  );
  static const bool enableDevServerFromEnv = bool.fromEnvironment(
    'S3NOMI_ENABLE_DEV_SERVER',
  );

  @visibleForTesting
  static bool? debugDevServerEnabledOverride;

  /// Resolves whether the developer-only local `s3nomi --devnet` sandbox launcher should be shown (`29.9`).
  static bool resolveShowDevLocalServerLauncher({
    required bool isWeb,
    required TargetPlatform platform,
    required bool isDebugMode,
    required bool hasEnvFlag,
    required bool envFlagValue,
    required bool binariesAvailable,
    bool? override,
  }) {
    if (isWeb) return false;
    switch (platform) {
      case TargetPlatform.android:
      case TargetPlatform.iOS:
      case TargetPlatform.fuchsia:
        return false;
      case TargetPlatform.linux:
      case TargetPlatform.macOS:
      case TargetPlatform.windows:
        break;
    }
    if (override != null) return override;
    if (hasEnvFlag) return envFlagValue;
    return isDebugMode && binariesAvailable;
  }

  /// Queries whether the developer local server launcher is enabled on the active runtime/platform.
  static bool isDevLocalServerLauncherEnabledForCurrentPlatform({
    bool? override,
  }) {
    final platform = defaultTargetPlatform;
    var binariesAvailable = false;
    if (!kIsWeb &&
        (platform == TargetPlatform.linux ||
            platform == TargetPlatform.macOS ||
            platform == TargetPlatform.windows)) {
      try {
        binariesAvailable = areLocalS3NomiDevBinariesAvailable();
      } catch (_) {
        binariesAvailable = false;
      }
    }
    return resolveShowDevLocalServerLauncher(
      isWeb: kIsWeb,
      platform: platform,
      isDebugMode: kDebugMode,
      hasEnvFlag: hasDevServerEnvFlag,
      envFlagValue: enableDevServerFromEnv,
      binariesAvailable: binariesAvailable,
      override: override ?? debugDevServerEnabledOverride,
    );
  }

  const ConnectionView({
    super.key,
    required this.session,
    required this.onConnected,
    this.onOfflineRecoveryMounted,
    this.onExitOfflineRecovery,
    this.onVaultLocked,
    this.securityRevision = 0,
    this.focusSealedProfileUnlockRevision = 0,
    this.isShellSessionAuthenticated = false,
    this.enableDevServerOverride,
    this.initialAdvancedManualExpanded,
    this.initialTab,
    this.enableAutoPairingPollTimer = true,
    this.onOpenGuardianSetupWizard,
    this.onFormBuilt,
  });

  @override
  State<ConnectionView> createState() => _ConnectionViewState();
}

class _ConnectionViewState extends State<ConnectionView> {
  late final ConnectionAuthController _auth;
  final FocusNode _confirmPassphraseFocusNode = FocusNode(
    debugLabel: 'input_confirm_passphrase',
  );
  final FocusNode _startLocalServerFocusNode = FocusNode(
    debugLabel: 'btn_start_local_server',
  );
  final FocusNode _resetLocalDevSandboxFocusNode = FocusNode(
    debugLabel: 'btn_reset_local_dev_sandbox',
  );
  final FocusNode _localUnlockPassphraseFocusNode = FocusNode(
    debugLabel: 'input_local_unlock_passphrase',
  );
  BuildContext? _unlockPanelScrollContext;
  BuildContext? _connVaultPassphraseCardContext;
  bool _isRescuingLapsedSubscription = false;
  bool _isGuardianSheetOpen = false;
  MaintenanceWindowStatus? _probedMaintenanceWindow;
  Timer? _maintenanceProbeDebounce;
  int _maintenanceProbeGeneration = 0;
  String _lastObservedEndpoint = '';
  late ConnectionTab _selectedTab;
  final ScrollController _scrollController = ScrollController();
  String? _lastAutoScrolledError;
  late final ValueNotifier<KeylessOnboardingOption> _onboardingOptionNotifier =
      ValueNotifier<KeylessOnboardingOption>(
        KeylessOnboardingCard.resolveDefaultOnboardingOption(
          platform: defaultTargetPlatform,
          isWeb: kIsWeb,
          maxTouchPoints: getWebNavigatorMaxTouchPoints(),
        ),
      );

  bool get _shouldShowDevLocalServerLauncher {
    return ConnectionView.resolveShowDevLocalServerLauncher(
      isWeb: kIsWeb,
      platform: defaultTargetPlatform,
      isDebugMode: kDebugMode,
      hasEnvFlag: ConnectionView.hasDevServerEnvFlag,
      envFlagValue: ConnectionView.enableDevServerFromEnv,
      binariesAvailable: _auth.devBinariesAvailable,
      override:
          widget.enableDevServerOverride ??
          ConnectionView.debugDevServerEnabledOverride,
    );
  }

  @override
  void initState() {
    super.initState();
    _pendingShareDeepLink = OpenSharedLinkCard.resolveStartupShareDeepLink();
    _selectedTab =
        widget.initialTab ??
        (widget.initialAdvancedManualExpanded == true
            ? ConnectionTab.advanced
            : ConnectionTab.signIn);
    if ((kIsWeb ||
            (!widget.session.isSharesEligible() &&
                _pendingShareDeepLink == null)) &&
        _selectedTab == ConnectionTab.sharedLink) {
      _selectedTab = ConnectionTab.signIn;
    }
    _auth = ConnectionAuthController(
      session: widget.session,
      enableAutoPairingPollTimer: widget.enableAutoPairingPollTimer,
      initialTabIsAdvanced: _selectedTab == ConnectionTab.advanced,
    );
    _auth.addListener(_onAuthChangedForErrorScroll);
    _lastObservedEndpoint = _resolveCandidateMaintenanceEndpoint();
    _auth.endpointCtrl.addListener(_onEndpointChangedForMaintenance);
    _syncCachedMaintenanceWindow();
    DeepLinkBridge.instance.pendingUri.addListener(_onPendingDeepLink);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _onPendingDeepLink();
      if (mounted) {
        unawaited(_probeMaintenanceWindow());
      }
    });
    if (widget.focusSealedProfileUnlockRevision > 0) {
      if (!_isShowingActiveAuthenticatedSession()) {
        _selectedTab = ConnectionTab.signIn;
      }
      _scheduleFocusSealedProfileUnlock();
    }
  }

  void _scheduleFocusSealedProfileUnlock() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final unlockCtx = _unlockPanelScrollContext;
      final connCtx = _connVaultPassphraseCardContext;
      final targetCtx = (unlockCtx != null && unlockCtx.mounted)
          ? unlockCtx
          : (connCtx != null && connCtx.mounted)
          ? connCtx
          : null;
      if (targetCtx != null) {
        unawaited(
          Scrollable.ensureVisible(
            targetCtx,
            duration: const Duration(milliseconds: 250),
            curve: Curves.easeOut,
            alignment: 0.15,
          ),
        );
      } else if (_scrollController.hasClients) {
        unawaited(
          _scrollController.animateTo(
            0,
            duration: const Duration(milliseconds: 250),
            curve: Curves.easeOut,
          ),
        );
      }
      if (_localUnlockPassphraseFocusNode.canRequestFocus &&
          _localUnlockPassphraseFocusNode.context != null) {
        _localUnlockPassphraseFocusNode.requestFocus();
      }
    });
  }

  static final RegExp _opaqueBase32QrTokenRegex = RegExp(
    r'^[A-Za-z2-7]{128,}$',
  );

  String? _pendingShareDeepLink;
  void _onPendingDeepLink() {
    if (!mounted) return;
    final uri = DeepLinkBridge.instance.pendingUri.value;
    if (uri == null || uri.isEmpty) return;
    final trimmed = uri.trim();
    final lower = trimmed.toLowerCase();
    if (lower.startsWith('s3nomi://share/') && !kIsWeb) {
      final consumed = DeepLinkBridge.instance.consumePendingUri();
      if (consumed != null) {
        setState(() {
          _pendingShareDeepLink = consumed;
          _selectedTab = ConnectionTab.sharedLink;
        });
      }
    } else if (lower.startsWith('s3nomi://claim/')) {
      final consumed = DeepLinkBridge.instance.consumePendingUri();
      if (consumed != null) {
        setState(() {
          _selectedTab = ConnectionTab.signIn;
          _onboardingOptionNotifier.value = KeylessOnboardingOption.importKit;
        });
        unawaited(
          _auth.importOnboardingClaimQr(
            rawQrInput: consumed,
            resolveL10n: () => context.l10n,
            isMounted: () => mounted,
            announce: _announceIfMounted,
            onConnected: widget.onConnected,
          ),
        );
      }
    } else if (lower.startsWith('s3nomi://guardian/')) {
      final consumed = DeepLinkBridge.instance.consumePendingUri();
      if (consumed != null) {
        setState(() {
          _selectedTab = ConnectionTab.recovery;
        });
        unawaited(
          _auth.stageGuardianShareText(
            rawShareText: consumed,
            resolveL10n: () => context.l10n,
            isMounted: () => mounted,
            announce: _announceIfMounted,
            onConnected: widget.onConnected,
            onOfflineRecoveryMounted:
                widget.onOfflineRecoveryMounted ?? widget.onConnected,
          ),
        );
      }
    } else if (_opaqueBase32QrTokenRegex.hasMatch(trimmed)) {
      final consumed = DeepLinkBridge.instance.consumePendingUri();
      if (consumed != null) {
        final token = consumed.trim();
        if (isRustFfiReady && isValidGuardianShareText(input: token)) {
          _maintenanceProbeDebounce?.cancel();
          _maintenanceProbeGeneration++;
          setState(() {
            _selectedTab = ConnectionTab.recovery;
          });
          unawaited(
            _auth.stageGuardianShareText(
              rawShareText: token,
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announceIfMounted,
              onConnected: widget.onConnected,
              onOfflineRecoveryMounted:
                  widget.onOfflineRecoveryMounted ?? widget.onConnected,
            ),
          );
        } else {
          setState(() {
            _selectedTab = ConnectionTab.signIn;
            _onboardingOptionNotifier.value = KeylessOnboardingOption.importKit;
          });
          unawaited(
            _auth.importOnboardingClaimQr(
              rawQrInput: token,
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announceIfMounted,
              onConnected: widget.onConnected,
            ),
          );
        }
      }
    }
  }

  void _onAuthChangedForErrorScroll() {
    final msg = _auth.statusMessage;
    final isError =
        msg != null && !_auth.isSuccess && !_auth.isConfirmPromptBanner;
    if (!isError) {
      _lastAutoScrolledError = null;
      return;
    }
    if (msg == _lastAutoScrolledError) return;
    _lastAutoScrolledError = msg;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scrollController.hasClients) return;
      if (_scrollController.offset > 0) {
        unawaited(
          _scrollController.animateTo(
            0,
            duration: const Duration(milliseconds: 250),
            curve: Curves.easeOut,
          ),
        );
      }
    });
  }

  @override
  void didUpdateWidget(ConnectionView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final sessionChanged = widget.session != oldWidget.session;
    final changed =
        sessionChanged || widget.securityRevision != oldWidget.securityRevision;
    _auth.syncWithWidgetUpdate(
      nextSession: widget.session,
      sessionOrRevisionChanged: changed,
    );
    if (sessionChanged || (changed && !widget.session.isSharesEligible())) {
      _pendingShareDeepLink = OpenSharedLinkCard.resolveStartupShareDeepLink();
    }
    if (widget.initialTab != oldWidget.initialTab &&
        widget.initialTab != null) {
      _selectedTab = widget.initialTab!;
      if ((kIsWeb ||
              (!widget.session.isSharesEligible() &&
                  _pendingShareDeepLink == null)) &&
          _selectedTab == ConnectionTab.sharedLink) {
        _selectedTab = ConnectionTab.signIn;
      }
    } else if (widget.initialAdvancedManualExpanded !=
            oldWidget.initialAdvancedManualExpanded &&
        widget.initialAdvancedManualExpanded != null) {
      _selectedTab = widget.initialAdvancedManualExpanded!
          ? ConnectionTab.advanced
          : ConnectionTab.signIn;
    } else if (widget.initialTab == null &&
        widget.initialAdvancedManualExpanded == null &&
        sessionChanged) {
      _selectedTab = ConnectionTab.signIn;
    }
    if (_selectedTab == ConnectionTab.sharedLink &&
        (kIsWeb ||
            (!widget.session.isSharesEligible() &&
                _pendingShareDeepLink == null))) {
      _selectedTab = ConnectionTab.signIn;
    }
    final unlockFocusRequested =
        widget.focusSealedProfileUnlockRevision !=
            oldWidget.focusSealedProfileUnlockRevision &&
        widget.focusSealedProfileUnlockRevision > 0;
    if (unlockFocusRequested) {
      if (!_isShowingActiveAuthenticatedSession()) {
        _selectedTab = ConnectionTab.signIn;
      }
      _scheduleFocusSealedProfileUnlock();
    }
    _auth.setActiveConnectionTabIsAdvanced(
      _selectedTab == ConnectionTab.advanced,
    );
    if (sessionChanged) {
      _lastObservedEndpoint = _resolveCandidateMaintenanceEndpoint();
      _syncCachedMaintenanceWindow();
      unawaited(_probeMaintenanceWindow());
    }
  }

  @override
  void dispose() {
    _maintenanceProbeDebounce?.cancel();
    _auth.endpointCtrl.removeListener(_onEndpointChangedForMaintenance);
    DeepLinkBridge.instance.pendingUri.removeListener(_onPendingDeepLink);
    _auth.removeListener(_onAuthChangedForErrorScroll);
    _auth.dispose();
    _scrollController.dispose();
    _confirmPassphraseFocusNode.dispose();
    _startLocalServerFocusNode.dispose();
    _resetLocalDevSandboxFocusNode.dispose();
    _localUnlockPassphraseFocusNode.dispose();
    _onboardingOptionNotifier.dispose();
    super.dispose();
  }

  void _announceIfMounted(String message) {
    if (mounted) {
      AppAccessibility.announce(context, message);
    }
  }

  Future<void> _openGuardianRecoverySheet(
    GuardianRecoveryWorkflow initialWorkflow,
  ) async {
    if (!mounted ||
        _auth.isBusy ||
        _isGuardianSheetOpen ||
        widget.session.isDisposed) {
      return;
    }
    _isGuardianSheetOpen = true;
    _maintenanceProbeDebounce?.cancel();
    _maintenanceProbeGeneration++;
    final style = context.adaptiveStyleFor(session: widget.session);
    var didClose = false;

    void closeModal(BuildContext modalCtx) {
      if (didClose) return;
      didClose = true;
      if (modalCtx.mounted && (ModalRoute.of(modalCtx)?.isCurrent ?? false)) {
        Navigator.of(modalCtx).pop();
      }
    }

    Widget buildSheet(BuildContext modalCtx) => GuardianRecoverySheet(
      session: widget.session,
      controller: _auth,
      initialWorkflow: initialWorkflow,
      onConnected: widget.onConnected,
      onOfflineRecoveryMounted: widget.onOfflineRecoveryMounted,
      onCloseSheet: () => closeModal(modalCtx),
    );

    try {
      if (style.isCupertino) {
        await cupertino.showCupertinoDialog<void>(
          context: context,
          barrierDismissible: true,
          builder: (dialogCtx) {
            final mediaSize = MediaQuery.sizeOf(dialogCtx);
            final maxHeight = (mediaSize.height - 32.0).clamp(240.0, 720.0);
            return SafeArea(
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 16,
                ),
                child: Center(
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      maxWidth: 560,
                      maxHeight: maxHeight,
                    ),
                    child: cupertino.CupertinoPopupSurface(
                      child: buildSheet(dialogCtx),
                    ),
                  ),
                ),
              ),
            );
          },
        );
      } else if (style.isFluent &&
          AdaptiveShellStyle.canPresentFluentModal(context)) {
        await fluent.showDialog<void>(
          context: context,
          barrierDismissible: true,
          builder: (dialogCtx) {
            final mediaSize = MediaQuery.sizeOf(dialogCtx);
            final maxHeight = (mediaSize.height * 0.78).clamp(240.0, 680.0);
            return fluent.ContentDialog(
              constraints: const BoxConstraints(maxWidth: 560),
              content: ConstrainedBox(
                constraints: BoxConstraints(maxHeight: maxHeight),
                child: buildSheet(dialogCtx),
              ),
            );
          },
        );
      } else {
        await showDialog<void>(
          context: context,
          barrierDismissible: true,
          builder: (dialogCtx) {
            final mediaSize = MediaQuery.sizeOf(dialogCtx);
            final maxHeight = (mediaSize.height - 32.0).clamp(240.0, 740.0);
            return Dialog(
              insetPadding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 16,
              ),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(style.isFluent ? 8 : 16),
              ),
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: 560,
                  maxHeight: maxHeight,
                ),
                child: buildSheet(dialogCtx),
              ),
            );
          },
        );
      }
    } finally {
      _isGuardianSheetOpen = false;
    }
  }

  Widget _buildGuardianEntryActions({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnOpenGuardianRecoverySheet,
          label: l10n.recoverVaultWithFamilyButton,
          materialIcon: Icons.group_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.person_2_fill,
          fluentIcon: fluent.FluentIcons.people,
          onPressed: _auth.isBusy
              ? null
              : () => unawaited(
                  _openGuardianRecoverySheet(
                    GuardianRecoveryWorkflow.phoneCall,
                  ),
                ),
          fullWidth: true,
        ),
        const SizedBox(height: 10),
        buildAdaptivePostureButton(
          context: context,
          style: style,
          useFluent: useFluent,
          buttonKey: AppKeys.btnOpenGuardianHelperSheet,
          label: l10n.helpFamilyMemberRecoverButton,
          materialIcon: Icons.send_outlined,
          cupertinoIcon: cupertino.CupertinoIcons.paperplane,
          fluentIcon: fluent.FluentIcons.send,
          onPressed: _auth.isBusy
              ? null
              : () => unawaited(
                  _openGuardianRecoverySheet(
                    GuardianRecoveryWorkflow.helperSend,
                  ),
                ),
          fullWidth: true,
        ),
      ],
    );
  }

  void _generateQuantumSafePassphrase() {
    _auth.generateAndApplyQuantumSafePassphrase(
      resolveL10n: () => context.l10n,
      announce: _announceIfMounted,
    );
  }

  Future<void> _copyGeneratedPassphrase(
    BuildContext context,
    AppLocalizations l10n,
    String copyLabel,
  ) async {
    final text = _auth.passphraseCtrl.text;
    if (text.isEmpty || _auth.isBusy || !mounted) return;
    await Clipboard.setData(ClipboardData(text: text));
    if (!context.mounted) return;
    AppAccessibility.announce(
      context,
      '$copyLabel — ${l10n.masterPassphraseLabel}',
    );
  }

  String _resolveCandidateMaintenanceEndpoint() {
    final ctrlEndpoint = _auth.endpointCtrl.text.trim();
    if (ctrlEndpoint.isNotEmpty) return ctrlEndpoint;
    if (widget.session.isDisposed) return '';
    try {
      return widget.session.getConfig().endpoint.trim();
    } on NoSuchMethodError {
      return '';
    } catch (_) {
      return '';
    }
  }

  static MaintenanceWindowStatus? _safeCachedMaintenanceWindow(
    S3NomiSession session,
    String candidateEndpoint,
  ) {
    if (candidateEndpoint.isNotEmpty) {
      try {
        return S3NomiSession.maintenanceWindowForEndpoint(
          endpoint: candidateEndpoint,
        );
      } catch (_) {
        // Fall through to session lookup when bindings/cache aren't available.
      }
    }
    if (session.isDisposed) return null;
    try {
      return session.currentMaintenanceWindow();
    } on NoSuchMethodError {
      return null;
    } catch (_) {
      return null;
    }
  }

  void _syncCachedMaintenanceWindow({bool notify = false}) {
    final endpoint = _resolveCandidateMaintenanceEndpoint();
    final next = _safeCachedMaintenanceWindow(widget.session, endpoint);
    if (_probedMaintenanceWindow != next) {
      if (notify && mounted) {
        setState(() {
          _probedMaintenanceWindow = next;
        });
      } else {
        _probedMaintenanceWindow = next;
      }
    }
  }

  bool get _shouldSuppressMaintenanceNetworkProbe {
    final s = widget.session;
    if (s.isDisposed) return true;
    if (_selectedTab == ConnectionTab.recovery || _isGuardianSheetOpen) {
      return true;
    }
    try {
      if (s.isOobRecoveryOnly()) return true;
    } on NoSuchMethodError {
      // Ignore partial fake sessions in unit tests.
    }
    try {
      if (s.hasPendingGuardianOfflineManifest()) return true;
    } on NoSuchMethodError {
      // Ignore partial fake sessions in unit tests.
    }
    return false;
  }

  void _onEndpointChangedForMaintenance() {
    final nextEndpoint = _resolveCandidateMaintenanceEndpoint();
    if (nextEndpoint == _lastObservedEndpoint) return;
    _maintenanceProbeGeneration++;
    _lastObservedEndpoint = nextEndpoint;
    _syncCachedMaintenanceWindow(notify: true);
    _maintenanceProbeDebounce?.cancel();
    if (_shouldSuppressMaintenanceNetworkProbe) return;
    final parsed = Uri.tryParse(nextEndpoint);
    if (parsed == null ||
        !parsed.hasAuthority ||
        (parsed.scheme != 'https' && parsed.scheme != 'http')) {
      return;
    }
    _maintenanceProbeDebounce = Timer(const Duration(milliseconds: 400), () {
      if (mounted && !_shouldSuppressMaintenanceNetworkProbe) {
        unawaited(_probeMaintenanceWindow(endpointOverride: nextEndpoint));
      }
    });
  }

  Future<void> _probeMaintenanceWindow({String? endpointOverride}) async {
    if (!mounted || _shouldSuppressMaintenanceNetworkProbe) {
      _maintenanceProbeDebounce?.cancel();
      return;
    }
    final targetSession = widget.session;
    final targetEndpoint =
        (endpointOverride ?? _resolveCandidateMaintenanceEndpoint()).trim();
    if (targetEndpoint.isEmpty) return;
    final gen = ++_maintenanceProbeGeneration;
    try {
      final result = await targetSession.probeMaintenanceWindow(
        endpointOverride: targetEndpoint,
      );
      if (!mounted ||
          gen != _maintenanceProbeGeneration ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }
      final currentEndpoint = _resolveCandidateMaintenanceEndpoint();
      if (currentEndpoint != targetEndpoint) {
        return;
      }
      final resolved =
          result ?? _safeCachedMaintenanceWindow(targetSession, targetEndpoint);
      if (_probedMaintenanceWindow != resolved) {
        setState(() {
          _probedMaintenanceWindow = resolved;
        });
      }
    } on NoSuchMethodError {
      return;
    } catch (_) {
      // Best-effort pre-unlock probe: ignore offline/network errors and keep sticky state.
      if (!mounted ||
          gen != _maintenanceProbeGeneration ||
          !identical(widget.session, targetSession) ||
          targetSession.isDisposed) {
        return;
      }
      _syncCachedMaintenanceWindow(notify: true);
    }
  }

  Future<void> _verifyConnection() async {
    try {
      await _auth.verifyConnection(
        resolveL10n: () => context.l10n,
        isMounted: () => mounted,
        announce: _announceIfMounted,
        onConnected: widget.onConnected,
        onRequestConfirmPassphraseFocus:
            _confirmPassphraseFocusNode.requestFocus,
      );
    } finally {
      if (mounted) {
        _syncCachedMaintenanceWindow(notify: true);
        unawaited(_probeMaintenanceWindow());
      }
    }
  }

  Future<void> _startLocalServer() async {
    try {
      await _auth.startLocalServer(
        resolveL10n: () => context.l10n,
        isMounted: () => mounted,
        announce: _announceIfMounted,
        onConnected: widget.onConnected,
        onRequestConfirmPassphraseFocus:
            _confirmPassphraseFocusNode.requestFocus,
      );
    } finally {
      if (mounted) {
        _syncCachedMaintenanceWindow(notify: true);
      }
    }
    if (mounted &&
        _selectedTab != ConnectionTab.advanced &&
        (_auth.awaitingNewVaultConfirmation ||
            _auth.accessKeyCtrl.text.trim().isNotEmpty ||
            _auth.secretKeyCtrl.text.trim().isNotEmpty)) {
      setState(() => _selectedTab = ConnectionTab.advanced);
    }
  }

  Future<void> _handlePreLapsedRescue() async {
    if (_isRescuingLapsedSubscription ||
        _auth.isBusy ||
        !mounted ||
        widget.session.isDisposed) {
      return;
    }
    final capturedSession = widget.session;
    final existingBucket = capturedSession.currentBucket().trim();
    final cfg = _auth.buildConfig(
      persistToSession: false,
      targetSession: capturedSession,
    );
    final nextCfg = ConnectionConfig(
      endpoint: cfg.endpoint,
      tenant: cfg.tenant,
      bucket: cfg.bucket.isNotEmpty ? cfg.bucket : existingBucket,
      accessKey: cfg.accessKey,
      secretKey: cfg.secretKey,
      passphrase: cfg.passphrase,
    );
    if (ConnectionAuthController.wouldMutateSessionAuthOrContext(
      capturedSession,
      nextCfg,
    )) {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        capturedSession,
      );
    }
    capturedSession.updateConfig(config: nextCfg);
    if (!capturedSession.isDisposed) {
      try {
        capturedSession.setObjectPathEncryptionMode(
          mode: _auth.objectPathEncryptionMode,
        );
      } catch (_) {}
    }
    setState(() => _isRescuingLapsedSubscription = true);
    try {
      final ok = await executeLapsedManifestRescue(
        context: context,
        session: capturedSession,
        shouldCommitUi: () =>
            mounted && identical(widget.session, capturedSession),
      );
      if (!ok || !mounted || !identical(widget.session, capturedSession)) {
        return;
      }
      _auth.clearSubscriptionLapsedRescueState();
      (widget.onOfflineRecoveryMounted ?? widget.onConnected)();
    } finally {
      if (mounted) {
        setState(() => _isRescuingLapsedSubscription = false);
      }
    }
  }

  Future<void> _confirmAndResetLocalDevSandbox() async {
    if (_auth.isBusy) return;
    final targetSession = _auth.session;
    if (targetSession.isDisposed) return;
    final opEpoch = _auth.sessionEpoch;
    final tracked = targetSession.getSpawnedServer();
    if (tracked == null) return;
    final l10n = context.l10n;
    final port = tracked.port;
    final style = context.adaptiveStyleFor(session: targetSession);
    final confirmed = await showAdaptiveConfirmDialog(
      context: context,
      isCupertino: style.isCupertino,
      isFluent: style.isFluent,
      dialogKey: AppKeys.dialogResetLocalDevSandbox,
      cancelKey: AppKeys.btnCancelResetDevSandbox,
      confirmKey: AppKeys.btnConfirmResetDevSandbox,
      title: l10n.resetLocalDevSandboxDialogTitle,
      message: l10n.resetLocalDevSandboxDialogBody(port),
      confirmLabel: l10n.resetLocalDevSandboxConfirmButton,
      cancelLabel: l10n.cancelButton,
      isDestructive: true,
      returnFocusNode: _resetLocalDevSandboxFocusNode,
      fallbackFocusNode: _startLocalServerFocusNode,
    );
    if (!confirmed || !mounted) return;
    final didReset = _auth.completeResetLocalDevSandbox(
      expectedSession: targetSession,
      expectedEpoch: opEpoch,
      port: port,
      l10n: context.l10n,
    );
    if (!didReset) return;
    AppAccessibility.restoreFocus(_startLocalServerFocusNode);
    if (_auth.statusMessage != null) {
      AppAccessibility.announce(context, _auth.statusMessage!);
    }
  }

  Widget _buildObscurableSecretField({
    required Key fieldKey,
    required Key toggleKey,
    required TextEditingController controller,
    FocusNode? focusNode,
    required bool isShown,
    required VoidCallback onToggleVisibility,
    required String fieldSemanticLabel,
    required String labelText,
    String? helperText,
    required IconData prefixIcon,
    required String showSemanticLabel,
    required String hideSemanticLabel,
    required String showTooltip,
    required String hideTooltip,
    required TextInputAction textInputAction,
    ValueChanged<String>? onSubmitted,
  }) {
    return Stack(
      alignment: AlignmentDirectional.centerEnd,
      children: [
        Semantics(
          attributedLabel: AppAccessibility.attributed(
            context,
            fieldSemanticLabel,
          ),
          textField: true,
          obscured: !isShown,
          child: TextField(
            key: fieldKey,
            controller: controller,
            focusNode: focusNode,
            obscureText: !isShown,
            enableSuggestions: false,
            autocorrect: false,
            textInputAction: textInputAction,
            onSubmitted: onSubmitted,
            decoration: InputDecoration(
              labelText: labelText,
              border: const OutlineInputBorder(),
              prefixIcon: Icon(prefixIcon),
              helperText: helperText,
              helperMaxLines: 2,
              suffixIcon: const SizedBox(width: 48, height: 48),
            ),
          ),
        ),
        PositionedDirectional(
          top: 4,
          end: 4,
          child: Semantics(
            button: true,
            attributedLabel: AppAccessibility.attributed(
              context,
              isShown ? hideSemanticLabel : showSemanticLabel,
            ),
            child: IconButton(
              key: toggleKey,
              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
              tooltip: isShown ? hideTooltip : showTooltip,
              icon: Icon(
                isShown
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined,
              ),
              onPressed: onToggleVisibility,
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildScopedEndpointWarning(AppLocalizations l10n) {
    return ValueListenableBuilder<TextEditingValue>(
      valueListenable: _auth.endpointCtrl,
      builder: (warnCtx, endpointValue, _) {
        if (!_auth.isCleartextRemoteHttpEndpoint(endpointValue.text)) {
          return const SizedBox.shrink();
        }
        final isDark = Theme.of(warnCtx).brightness == Brightness.dark;
        final warnFg = isDark ? Colors.redAccent.shade100 : Colors.red.shade900;
        return Padding(
          padding: const EdgeInsets.only(top: 8),
          child: Semantics(
            liveRegion: true,
            child: Container(
              key: AppKeys.insecureEndpointWarning,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              decoration: BoxDecoration(
                color: Colors.red.withAlpha(25),
                borderRadius: BorderRadius.circular(6),
                border: Border.all(color: warnFg),
              ),
              child: Row(
                children: [
                  Icon(Icons.gpp_bad_outlined, color: warnFg, size: 20),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      l10n.insecureEndpointWarning,
                      style: TextStyle(
                        fontSize: 12,
                        color: warnFg,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  Widget _buildScopedConfirmMatchBadge(AppLocalizations l10n) {
    return ValueListenableBuilder<TextEditingValue>(
      valueListenable: _auth.passphraseCtrl,
      builder: (context, primaryVal, _) {
        return ValueListenableBuilder<TextEditingValue>(
          valueListenable: _auth.confirmPassphraseCtrl,
          builder: (matchCtx, confirmVal, _) {
            final isDark = Theme.of(matchCtx).brightness == Brightness.dark;
            final confirmText = confirmVal.text;
            final primaryText = primaryVal.text;
            final isPending = confirmText.isEmpty;
            final isMatch = !isPending && confirmText == primaryText;
            final Color badgeColor = isPending
                ? (isDark ? Colors.amber.shade200 : Colors.amber.shade900)
                : (isMatch
                      ? (isDark
                            ? Colors.greenAccent.shade200
                            : Colors.green.shade900)
                      : (isDark
                            ? Colors.redAccent.shade100
                            : Colors.red.shade900));
            final String badgeText = isPending
                ? l10n.confirmPassphrasePendingBadge
                : (isMatch
                      ? l10n.passphrasesMatchBadge
                      : l10n.passphrasesMismatchBadge);
            return Align(
              alignment: AlignmentDirectional.centerStart,
              child: Container(
                key: AppKeys.passphraseConfirmMatchBadge,
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: badgeColor.withAlpha(30),
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(color: badgeColor),
                ),
                child: Text(
                  badgeText,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.bold,
                    color: badgeColor,
                  ),
                ),
              ),
            );
          },
        );
      },
    );
  }

  Widget _buildAdaptiveFullWidthActionButton({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required bool useFluent,
    required Key buttonKey,
    required String label,
    required String semanticLabel,
    required IconData materialIcon,
    required IconData cupertinoIcon,
    required IconData fluentIcon,
    required Color foregroundColor,
    required Color backgroundColor,
    required Color borderColor,
    required VoidCallback? onPressed,
  }) {
    final childRow = Row(
      mainAxisAlignment: MainAxisAlignment.center,
      children: [
        Icon(
          style.isCupertino
              ? cupertinoIcon
              : (useFluent ? fluentIcon : materialIcon),
          size: useFluent ? 16 : 18,
          color: foregroundColor,
        ),
        const SizedBox(width: 8),
        Flexible(
          child: Text(
            label,
            textAlign: TextAlign.center,
            style: TextStyle(
              fontWeight: FontWeight.w600,
              color: foregroundColor,
              fontFamily: style.fontFamily,
            ),
          ),
        ),
      ],
    );

    final Widget button;
    if (style.isCupertino) {
      button = Container(
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: borderColor),
        ),
        child: cupertino.CupertinoButton(
          key: buttonKey,
          minimumSize: const Size(48, 48),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          color: backgroundColor,
          borderRadius: BorderRadius.circular(10),
          onPressed: onPressed,
          child: childRow,
        ),
      );
    } else if (useFluent) {
      button = ConstrainedBox(
        constraints: const BoxConstraints(
          minWidth: double.infinity,
          minHeight: 48,
        ),
        child: fluent.Button(
          key: buttonKey,
          style: fluent.ButtonStyle(
            backgroundColor: fluent.WidgetStateProperty.all(backgroundColor),
            foregroundColor: fluent.WidgetStateProperty.all(foregroundColor),
            padding: fluent.WidgetStateProperty.all(
              const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            ),
            shape: fluent.WidgetStateProperty.all(
              RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(4),
                side: BorderSide(color: borderColor),
              ),
            ),
          ),
          onPressed: onPressed,
          child: childRow,
        ),
      );
    } else {
      button = OutlinedButton(
        key: buttonKey,
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(double.infinity, 48),
          visualDensity: VisualDensity.standard,
          tapTargetSize: MaterialTapTargetSize.padded,
          backgroundColor: backgroundColor,
          foregroundColor: foregroundColor,
          side: BorderSide(color: borderColor),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
        ),
        onPressed: onPressed,
        child: childRow,
      );
    }

    return Semantics(
      button: true,
      attributedLabel: AppAccessibility.attributed(context, semanticLabel),
      child: button,
    );
  }

  Widget _buildQuantumSafePassphraseActions(
    BuildContext context,
    AppLocalizations l10n,
  ) {
    final style = context.adaptiveStyleFor(session: widget.session);
    final useFluent =
        style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
    final btnFg = style.isDark
        ? const Color(0xFF99F6E4)
        : const Color(0xFF0F4C46);
    final btnBg = style.isDark
        ? const Color(0xFF0B2E2B)
        : const Color(0xFFF0FDFA);
    final btnBorder = style.isDark
        ? const Color(0xFF2DD4BF)
        : const Color(0xFF0F766E);
    final copyLabel =
        Localizations.of<MaterialLocalizations>(
          context,
          MaterialLocalizations,
        )?.copyButtonLabel ??
        l10n.masterPassphraseLabel;

    final generateButton = _buildAdaptiveFullWidthActionButton(
      context: context,
      style: style,
      useFluent: useFluent,
      buttonKey: AppKeys.btnGenerateQuantumSafePassphrase,
      label: l10n.generateQuantumSafePassphraseButton,
      semanticLabel: l10n.generateQuantumSafePassphraseSemantic,
      materialIcon: Icons.auto_awesome_outlined,
      cupertinoIcon: cupertino.CupertinoIcons.sparkles,
      fluentIcon: fluent.FluentIcons.permissions,
      foregroundColor: btnFg,
      backgroundColor: btnBg,
      borderColor: btnBorder,
      onPressed: _auth.isBusy ? null : _generateQuantumSafePassphrase,
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        generateButton,
        ValueListenableBuilder<bool>(
          valueListenable: _auth.hasGeneratedPassphraseListenable,
          builder: (copyCtx, hasGenerated, _) {
            if (!hasGenerated) return const SizedBox.shrink();
            final copyFg = style.successForeground;
            final copyBg = style.isDark
                ? const Color(0xFF0C291B)
                : const Color(0xFFECFDF5);
            final copyBorder = style.isDark
                ? const Color(0xFF4ADE80)
                : const Color(0xFF15803D);
            return Padding(
              padding: const EdgeInsets.only(top: 8),
              child: _buildAdaptiveFullWidthActionButton(
                context: copyCtx,
                style: style,
                useFluent: useFluent,
                buttonKey: AppKeys.btnCopyGeneratedPassphrase,
                label: copyLabel,
                semanticLabel: '$copyLabel — ${l10n.masterPassphraseLabel}',
                materialIcon: Icons.copy_outlined,
                cupertinoIcon: cupertino.CupertinoIcons.doc_on_doc,
                fluentIcon: fluent.FluentIcons.copy,
                foregroundColor: copyFg,
                backgroundColor: copyBg,
                borderColor: copyBorder,
                onPressed: _auth.isBusy
                    ? null
                    : () => unawaited(
                        _copyGeneratedPassphrase(copyCtx, l10n, copyLabel),
                      ),
              ),
            );
          },
        ),
      ],
    );
  }

  Widget _buildPqMarginBadge(
    BuildContext context,
    AppLocalizations l10n,
    AdaptiveShellStyle style,
    String rawPassphrase,
  ) {
    final margin = _auth.estimatePqMarginCached(rawPassphrase);
    final Color fgColor;
    final Color bgColor;
    final Color borderColor;
    final IconData iconData;
    final String label;

    switch (margin.tier) {
      case PassphrasePqMarginTier.below80Bits:
        fgColor = style.isDark
            ? const Color(0xFFFECACA)
            : const Color(0xFF7F1D1D);
        bgColor = style.isDark
            ? const Color(0xFF2A1215)
            : const Color(0xFFFEF2F2);
        borderColor = style.isDark
            ? const Color(0xFFF87171)
            : const Color(0xFFB91C1C);
        iconData = style.isCupertino
            ? cupertino.CupertinoIcons.exclamationmark_shield
            : (style.isFluent
                  ? fluent.FluentIcons.warning
                  : Icons.gpp_maybe_outlined);
        label = l10n.pqMarginBelowThresholdLabel(margin.groverPqBits);
      case PassphrasePqMarginTier.moderate80To127Bits:
        fgColor = style.isDark
            ? const Color(0xFFFFE082)
            : const Color(0xFF5C2808);
        bgColor = style.isDark
            ? const Color(0xFF2B210B)
            : const Color(0xFFFFFBEB);
        borderColor = style.isDark
            ? const Color(0xFFFBBF24)
            : const Color(0xFFB45309);
        iconData = style.isCupertino
            ? cupertino.CupertinoIcons.shield
            : (style.isFluent
                  ? fluent.FluentIcons.shield
                  : Icons.shield_outlined);
        label = l10n.pqMarginModerateLabel(margin.groverPqBits);
      case PassphrasePqMarginTier.quantumSafe128Plus:
        fgColor = style.isDark
            ? const Color(0xFF86EFAC)
            : const Color(0xFF0A4719);
        bgColor = style.isDark
            ? const Color(0xFF0C291B)
            : const Color(0xFFECFDF5);
        borderColor = style.isDark
            ? const Color(0xFF4ADE80)
            : const Color(0xFF15803D);
        iconData = style.isCupertino
            ? cupertino.CupertinoIcons.checkmark_shield
            : (style.isFluent
                  ? fluent.FluentIcons.verified_brand
                  : Icons.verified_user_outlined);
        label = l10n.pqMarginQuantumSafeLabel(margin.groverPqBits);
    }

    return Semantics(
      liveRegion: true,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: Container(
        key: AppKeys.badgePassphrasePqMargin,
        width: double.infinity,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        decoration: BoxDecoration(
          color: bgColor,
          borderRadius: style.pillBorderRadius,
          border: Border.all(color: borderColor),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Padding(
              padding: const EdgeInsets.only(top: 1),
              child: Icon(iconData, size: 16, color: fgColor),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                label,
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: fgColor,
                  fontFamily: style.fontFamily,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildScopedPassphraseStrengthSection(AppLocalizations l10n) {
    return ValueListenableBuilder<TextEditingValue>(
      valueListenable: _auth.passphraseCtrl,
      builder: (context, passphraseVal, _) {
        return ValueListenableBuilder<bool>(
          valueListenable: _auth.canPreservePrederivedKeyListenable,
          builder: (strengthCtx, _, _) {
            final style = strengthCtx.adaptiveStyleFor(session: widget.session);
            final isDark = style.isDark;
            final mutedText = isDark
                ? Colors.grey.shade300
                : Colors.grey.shade800;
            final rawPassphrase = passphraseVal.text;
            final usingPrederivedKey =
                rawPassphrase.trim().isEmpty &&
                _auth.computeCanPreservePrederivedKey();

            Color color;
            String label;
            String localizedFeedback;
            if (usingPrederivedKey) {
              color = isDark
                  ? Colors.greenAccent.shade200
                  : Colors.green.shade900;
              label = l10n.passphraseVaultKeyReady;
              localizedFeedback = l10n.passphraseFeedbackKeychainReady;
            } else {
              final strength = _auth.evaluateStrengthCached(rawPassphrase);
              switch (strength.rating) {
                case PassphraseRating.weak:
                  color = isDark
                      ? Colors.redAccent.shade100
                      : Colors.red.shade900;
                  label = l10n.passphraseStrengthWeak;
                  localizedFeedback = rawPassphrase.trim().isEmpty
                      ? l10n.passphraseFeedbackEmpty
                      : l10n.passphraseFeedbackWeak;
                case PassphraseRating.fair:
                  color = isDark
                      ? Colors.amber.shade200
                      : Colors.amber.shade900;
                  label = l10n.passphraseStrengthFair;
                  localizedFeedback = l10n.passphraseFeedbackFair;
                case PassphraseRating.good:
                  color = isDark
                      ? Colors.lightBlueAccent.shade100
                      : Colors.blue.shade900;
                  label = l10n.passphraseStrengthGood;
                  localizedFeedback = l10n.passphraseFeedbackGood;
                case PassphraseRating.strong:
                  color = isDark
                      ? Colors.greenAccent.shade200
                      : Colors.green.shade900;
                  label = l10n.passphraseStrengthStrong;
                  localizedFeedback = l10n.passphraseFeedbackStrong;
              }
            }

            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Container(
                      key: AppKeys.passphraseStrengthBadge,
                      padding: const EdgeInsets.symmetric(
                        horizontal: 8,
                        vertical: 4,
                      ),
                      decoration: BoxDecoration(
                        color: color.withAlpha(30),
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: color),
                      ),
                      child: Text(
                        label,
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.bold,
                          color: color,
                        ),
                      ),
                    ),
                    Text(
                      localizedFeedback,
                      style: TextStyle(fontSize: 12, color: mutedText),
                    ),
                  ],
                ),
                if (rawPassphrase.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  _buildPqMarginBadge(strengthCtx, l10n, style, rawPassphrase),
                ],
              ],
            );
          },
        );
      },
    );
  }

  Widget _buildStatusBanner(BuildContext context, AppLocalizations l10n) {
    final msg = _auth.statusMessage;
    if (msg == null) return const SizedBox.shrink();
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final statusFg = _auth.isSuccess
        ? (isDark ? Colors.greenAccent.shade200 : Colors.green.shade900)
        : (_auth.isConfirmPromptBanner
              ? (isDark ? Colors.amber.shade200 : const Color(0xFF78350F))
              : (isDark ? Colors.redAccent.shade100 : Colors.red.shade900));
    final statusBg = _auth.isSuccess
        ? Colors.green.withAlpha(30)
        : (_auth.isConfirmPromptBanner
              ? Colors.amber.withAlpha(30)
              : Colors.red.withAlpha(30));
    final statusIcon = _auth.isSuccess
        ? Icons.check_circle
        : (_auth.isConfirmPromptBanner
              ? Icons.verified_user_outlined
              : Icons.error_outline);

    return Padding(
      padding: const EdgeInsets.only(top: 20),
      child: Semantics(
        liveRegion: true,
        attributedLabel: AppAccessibility.attributed(
          context,
          l10n.gatewayConnectionStatusSemantic(msg),
        ),
        child: Container(
          key: AppKeys.statusBanner,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: statusBg,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: statusFg),
          ),
          child: Row(
            children: [
              Icon(statusIcon, color: statusFg),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  msg,
                  style: TextStyle(
                    color: statusFg,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildSecurityEpochDowngradeBanner(
    BuildContext context,
    AppLocalizations l10n,
  ) {
    if (!_auth.securityEpochDowngradeDetected) {
      return const SizedBox.shrink();
    }
    final style = context.adaptiveStyleFor(session: widget.session);
    final errFg = style.errorForeground;
    final errBg = Colors.red.withAlpha(style.isDark ? 36 : 24);
    return Padding(
      padding: const EdgeInsets.only(bottom: 16),
      child: Semantics(
        liveRegion: true,
        child: Container(
          key: AppKeys.bannerSecurityEpochDowngrade,
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: errBg,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: errFg, width: 1.5),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(Icons.gpp_bad_outlined, color: errFg, size: 22),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  l10n.errorProfileSecurityEpochDowngrade,
                  style: TextStyle(
                    fontSize: 12.5,
                    fontWeight: FontWeight.w600,
                    color: errFg,
                  ),
                ),
              ),
              const SizedBox(width: 6),
              IconButton(
                key: AppKeys.btnDismissSecurityEpochDowngrade,
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                tooltip: l10n.cancelButton,
                icon: Icon(Icons.close, color: errFg),
                onPressed: () =>
                    unawaited(_auth.dismissSecurityEpochDowngradeWarning()),
              ),
            ],
          ),
        ),
      ),
    );
  }

  void _selectTab(ConnectionTab tab) {
    if (_selectedTab == tab) return;
    setState(() => _selectedTab = tab);
    _auth.setActiveConnectionTabIsAdvanced(tab == ConnectionTab.advanced);
    if (_shouldSuppressMaintenanceNetworkProbe) {
      _maintenanceProbeDebounce?.cancel();
      _maintenanceProbeGeneration++;
    } else if (tab == ConnectionTab.signIn || tab == ConnectionTab.advanced) {
      unawaited(_probeMaintenanceWindow());
    }
  }

  Widget _buildConnectionTabBar({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
  }) {
    final theme = Theme.of(context);
    final tabs = <({ConnectionTab tab, Key key, IconData icon, String label})>[
      (
        tab: ConnectionTab.signIn,
        key: AppKeys.connectionTabSignIn,
        icon: Icons.login_outlined,
        label: l10n.connectionTabSignIn,
      ),
      (
        tab: ConnectionTab.advanced,
        key: AppKeys.connectionTabAdvanced,
        icon: Icons.tune_outlined,
        label: l10n.connectionTabAdvanced,
      ),
      (
        tab: ConnectionTab.recovery,
        key: AppKeys.connectionTabRecovery,
        icon: Icons.restore_outlined,
        label: l10n.connectionTabRecovery,
      ),
      if (!kIsWeb &&
          (widget.session.isSharesEligible() || _pendingShareDeepLink != null))
        (
          tab: ConnectionTab.sharedLink,
          key: AppKeys.connectionTabSharedLink,
          icon: Icons.link_outlined,
          label: l10n.connectionTabSharedLink,
        ),
    ];

    return Wrap(
      spacing: 8,
      runSpacing: 8,
      alignment: WrapAlignment.center,
      children: [
        for (final item in tabs)
          _buildConnectionTabChip(
            context: context,
            theme: theme,
            style: style,
            tab: item.tab,
            chipKey: item.key,
            icon: item.icon,
            label: item.label,
          ),
      ],
    );
  }

  Widget _buildConnectionTabChip({
    required BuildContext context,
    required ThemeData theme,
    required AdaptiveShellStyle style,
    required ConnectionTab tab,
    required Key chipKey,
    required IconData icon,
    required String label,
  }) {
    final isSelected = _selectedTab == tab;
    final bgColor = isSelected
        ? theme.colorScheme.primaryContainer
        : theme.colorScheme.surfaceContainerLow;
    final fgColor = isSelected
        ? theme.colorScheme.onPrimaryContainer
        : theme.colorScheme.onSurfaceVariant;
    final borderColor = isSelected
        ? theme.colorScheme.primary
        : theme.colorScheme.outlineVariant;

    return Semantics(
      button: true,
      selected: isSelected,
      attributedLabel: AppAccessibility.attributed(context, label),
      child: Material(
        color: bgColor,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: BorderSide(color: borderColor, width: isSelected ? 1.5 : 1),
        ),
        child: InkWell(
          key: chipKey,
          borderRadius: BorderRadius.circular(20),
          onTap: () => _selectTab(tab),
          child: ConstrainedBox(
            constraints: const BoxConstraints(minHeight: 48),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(icon, size: 18, color: fgColor),
                  const SizedBox(width: 6),
                  Flexible(
                    child: Text(
                      label,
                      style: theme.textTheme.labelLarge?.copyWith(
                        color: fgColor,
                        fontFamily: style.fontFamily,
                        fontWeight: isSelected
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
  }

  Widget _buildCardSectionHeader({
    required BuildContext context,
    required AdaptiveShellStyle style,
    required IconData icon,
    required String title,
  }) {
    final theme = Theme.of(context);
    final isDark = style.isDark;
    final fg = (style.isCupertino || style.isFluent)
        ? (isDark ? const Color(0xFFF8FAFC) : const Color(0xFF0F172A))
        : theme.colorScheme.onSurface;
    final accent = (style.isCupertino || style.isFluent)
        ? (isDark ? const Color(0xFF7DD3FC) : const Color(0xFF0C4A6E))
        : theme.colorScheme.primary;

    return Semantics(
      header: true,
      child: Row(
        children: [
          Icon(icon, size: 18, color: accent),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              title,
              style: theme.textTheme.titleSmall?.copyWith(
                fontWeight: FontWeight.bold,
                color: fg,
                fontFamily: style.fontFamily,
              ),
            ),
          ),
        ],
      ),
    );
  }

  static bool _safeIsGatewaySessionActive(S3NomiSession s) {
    if (s.isDisposed) return false;
    try {
      return s.isGatewaySessionActive();
    } on NoSuchMethodError {
      return false;
    }
  }

  static bool _safeIsOobRecoveryOnly(S3NomiSession s) {
    if (s.isDisposed) return false;
    try {
      return s.isOobRecoveryOnly();
    } on NoSuchMethodError {
      return false;
    }
  }

  bool _isShowingActiveAuthenticatedSession() {
    final isAuthenticatedGatewaySession =
        (widget.isShellSessionAuthenticated ||
            _auth.hasAuthenticatedGatewaySession) &&
        _safeIsGatewaySessionActive(widget.session);
    final isManifestRecoveryLoggedIn = _safeIsOobRecoveryOnly(widget.session);
    final sessionHasVaultKey =
        !widget.session.isDisposed && widget.session.hasVaultKey();
    final hasBlockingPostUnlockGate =
        _auth.awaitingRecoveryKitBackup ||
        _auth.awaitingInitialProfileSeal ||
        _auth.resealProfileAfterRotationRecommended ||
        _auth.awaitingConnVaultPassphrase;
    return ((isAuthenticatedGatewaySession &&
                (sessionHasVaultKey || !_auth.hasSavedSealedProfile)) ||
            isManifestRecoveryLoggedIn) &&
        !hasBlockingPostUnlockGate;
  }

  Widget _buildKeychainPersistenceCard({
    required BuildContext context,
    required bool isActiveSession,
    required bool isManifestRecoveryActive,
  }) {
    if (isActiveSession) {
      _unlockPanelScrollContext = null;
    }
    final card = KeychainPersistenceCard(
      session: widget.session,
      unlockPosture: _auth.unlockPosture,
      isActiveSession: isActiveSession,
      isManifestRecoveryActive: isManifestRecoveryActive,
      allowLowEntropyTabletPin: _auth.allowLowEntropyTabletPin,
      lowEntropyPinWarningActive: _auth.lowEntropyPinWarningActive,
      webSealedProfileConsent: _auth.webSealedProfileConsent,
      hasSavedSealedProfile: _auth.hasSavedSealedProfile,
      sealedProfileWipeMessage: _auth.sealedProfileWipeMessage,
      sealedProfileWipeSucceeded: _auth.sealedProfileWipeSucceeded,
      onDismissSealedProfileWipeFeedback: _auth.clearSealedProfileWipeFeedback,
      isBusy: _auth.isBusy,
      hasPassphraseTextListenable: _auth.hasPassphraseTextListenable,
      hasCredentialTextListenable: _auth.hasCredentialTextListenable,
      canSaveSealedProfileListenable: _auth.canSaveSealedProfileListenable,
      onUnlockPostureChanged: _auth.setUnlockPosture,
      onAllowLowEntropyTabletPinChanged: _auth.setAllowLowEntropyTabletPin,
      onWebSealedProfileConsentChanged: (consented) =>
          unawaited(_auth.setWebSealedProfileConsent(consented)),
      onJumpToImportKit: () =>
          _onboardingOptionNotifier.value = KeylessOnboardingOption.importKit,
      onJumpToRecovery: () => _selectTab(ConnectionTab.recovery),
      onExitOfflineRecovery: widget.onExitOfflineRecovery,
      onUnlockSealedProfile: (localPassphrase) =>
          _auth.unlockSealedLocalProfile(
            localPassphrase: localPassphrase,
            resolveL10n: () => context.l10n,
            isMounted: () => mounted,
            announce: _announceIfMounted,
            onConnected: widget.onConnected,
          ),
      onSealAndSaveLocalProfile: (localPassphrase) =>
          _auth.sealAndSaveLocalProfile(
            localPassphrase: localPassphrase,
            resolveL10n: () => context.l10n,
            isMounted: () => mounted,
            announce: _announceIfMounted,
          ),
      onWipeSealedLocalProfile: () => _auth.wipeSealedLocalProfile(
        resolveL10n: () => context.l10n,
        announce: _announceIfMounted,
      ),
      onLockVault: () =>
          _auth.lockVault(context, onVaultLocked: widget.onVaultLocked),
      onForgetCredentials: () =>
          _auth.forgetCredentials(context, onVaultLocked: widget.onVaultLocked),
      localUnlockPassphraseFocusNode: isActiveSession
          ? null
          : _localUnlockPassphraseFocusNode,
    );
    if (isActiveSession) {
      return card;
    }
    return Builder(
      builder: (unlockCtx) {
        _unlockPanelScrollContext = unlockCtx;
        return card;
      },
    );
  }

  Widget _buildSignInTab({
    required BuildContext context,
    required AppLocalizations l10n,
  }) {
    if (!_auth.awaitingConnVaultPassphrase) {
      _connVaultPassphraseCardContext = null;
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (_auth.awaitingConnVaultPassphrase)
          Builder(
            builder: (cardCtx) {
              _connVaultPassphraseCardContext = cardCtx;
              return ConnVaultPassphraseSetupCard(
                session: widget.session,
                bucket: _auth.connImportedBucket,
                endpoint: _auth.connImportedEndpoint,
                unlockPosture: _auth.unlockPosture,
                allowLowEntropyTabletPin: _auth.allowLowEntropyTabletPin,
                saveProfile: _auth.connSaveProfile,
                isProbing: _auth.isProbingConnVaultStatus,
                probeStatus: _auth.connVaultProbeStatus,
                probeFailed: _auth.connVaultProbeFailed,
                isBusy: _auth.isBusy,
                onAllowLowEntropyTabletPinChanged:
                    _auth.setAllowLowEntropyTabletPin,
                onSaveProfileChanged: _auth.setConnSaveProfile,
                onSubmit: (passphrase, confirmPassphrase) =>
                    _auth.submitConnVaultPassphraseSetup(
                      passphrase: passphrase,
                      confirmPassphrase: confirmPassphrase,
                      resolveL10n: () => context.l10n,
                      isMounted: () => mounted,
                      announce: _announceIfMounted,
                      onConnected: widget.onConnected,
                    ),
                onCancel: _auth.cancelConnVaultPassphraseSetup,
              );
            },
          )
        else ...[
          KeylessOnboardingCard(
            session: widget.session,
            isBusy: _auth.isBusy,
            isStartingPairing: _auth.isStartingPairing,
            isPollingPairing: _auth.isPollingPairing,
            activePairingInfo: _auth.activePairingInfo,
            pairingRemainingSeconds: _auth.pairingRemainingSeconds,
            clipboardScrubbedNoticeVisible:
                _auth.clipboardScrubbedNoticeVisible,
            onImportClaimQr: (rawQrInput) async {
              final trimmed = rawQrInput.trim();
              if (isRustFfiReady && isValidGuardianShareText(input: trimmed)) {
                _maintenanceProbeDebounce?.cancel();
                _maintenanceProbeGeneration++;
                setState(() {
                  _selectedTab = ConnectionTab.recovery;
                });
                await _auth.stageGuardianShareText(
                  rawShareText: trimmed,
                  resolveL10n: () => context.l10n,
                  isMounted: () => mounted,
                  announce: _announceIfMounted,
                  onConnected: widget.onConnected,
                  onOfflineRecoveryMounted:
                      widget.onOfflineRecoveryMounted ?? widget.onConnected,
                );
                return;
              }
              await _auth.importOnboardingClaimQr(
                rawQrInput: rawQrInput,
                resolveL10n: () => context.l10n,
                isMounted: () => mounted,
                announce: _announceIfMounted,
                onConnected: widget.onConnected,
              );
            },
            onImportClaimQrLumaFrame: (frame) =>
                _auth.importOnboardingClaimQrLumaFrame(
                  frame: frame,
                  resolveL10n: () => context.l10n,
                  isMounted: () => mounted,
                  announce: _announceIfMounted,
                  onConnected: widget.onConnected,
                ),
            onTryImportClaimQrLumaFrame: (frame, {isCancelled}) =>
                _auth.tryImportOnboardingClaimQrLumaFrame(
                  frame: frame,
                  resolveL10n: () => context.l10n,
                  isMounted: () => mounted,
                  announce: _announceIfMounted,
                  onConnected: widget.onConnected,
                  isCancelled: isCancelled,
                ),
            onImportKitPath: (kitPath) => _auth.importOnboardingKitPath(
              kitPath: kitPath,
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announceIfMounted,
              onConnected: widget.onConnected,
            ),
            onImportKitBytes: (kitBytes) => _auth.importOnboardingKitFileBytes(
              kitBytes: kitBytes,
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announceIfMounted,
              onConnected: widget.onConnected,
            ),
            onPasteSetupTokenBytes: (tokenBytes) =>
                _auth.importOnboardingPastedTokenBytes(
                  kitBytes: tokenBytes,
                  resolveL10n: () => context.l10n,
                  isMounted: () => mounted,
                  announce: _announceIfMounted,
                  onConnected: widget.onConnected,
                ),
            onImportGuardianClaimBytes: (claimBytes) =>
                _auth.importGuardianClaimBytes(
                  claimBytes: claimBytes,
                  resolveL10n: () => context.l10n,
                  isMounted: () => mounted,
                  announce: _announceIfMounted,
                  onConnected: widget.onConnected,
                ),
            onUnlockWithBip39: (phrase) => _auth.unlockWithBip39(
              bip39Phrase: phrase,
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announceIfMounted,
              onConnected: widget.onConnected,
            ),
            onStartPairingSession: (siteOrigin) =>
                _auth.startPairingCodeSession(
                  siteOrigin: siteOrigin,
                  resolveL10n: () => context.l10n,
                  isMounted: () => mounted,
                  announce: _announceIfMounted,
                  onConnected: widget.onConnected,
                ),
            onPollPairingNow: () => _auth.pollPairingSlotNow(
              resolveL10n: () => context.l10n,
              isMounted: () => mounted,
              announce: _announceIfMounted,
              onConnected: widget.onConnected,
            ),
            onCancelPairingSession: () => _auth.cancelPairingCodeSession(
              resolveL10n: () => context.l10n,
              announce: _announceIfMounted,
            ),
            onClipboardScrubbed: _auth.markClipboardScrubbedNotice,
            onLocalError: (msg) =>
                _auth.reportPostureError(msg, _announceIfMounted),
            optionNotifier: _onboardingOptionNotifier,
          ),
          const SizedBox(height: 16),
          _buildKeychainPersistenceCard(
            context: context,
            isActiveSession: false,
            isManifestRecoveryActive: false,
          ),
        ],
      ],
    );
  }

  Widget _buildAdvancedTab({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    return KeyedSubtree(
      key: AppKeys.cardAdvancedManualEntry,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          buildAdaptivePostureCard(
            context: context,
            style: style,
            useFluent: useFluent,
            cardKey: AppKeys.cardAdvancedGatewayCredentials,
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _buildCardSectionHeader(
                  context: context,
                  style: style,
                  icon: Icons.dns_outlined,
                  title: l10n.advancedGatewayCredentialsTitle,
                ),
                const SizedBox(height: 14),
                Semantics(
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.endpointUrlSemantic,
                  ),
                  textField: true,
                  child: TextField(
                    key: AppKeys.inputEndpoint,
                    controller: _auth.endpointCtrl,
                    textInputAction: TextInputAction.next,
                    decoration: InputDecoration(
                      labelText: l10n.endpointUrlLabel,
                      border: const OutlineInputBorder(),
                      prefixIcon: const Icon(Icons.link),
                    ),
                  ),
                ),
                _buildScopedEndpointWarning(l10n),
                const SizedBox(height: 14),
                Row(
                  children: [
                    Expanded(
                      child: Semantics(
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          l10n.tenantIdSemantic,
                        ),
                        textField: true,
                        child: TextField(
                          key: AppKeys.inputTenant,
                          controller: _auth.tenantCtrl,
                          textInputAction: TextInputAction.next,
                          decoration: InputDecoration(
                            labelText: l10n.tenantIdLabel,
                            border: const OutlineInputBorder(),
                            prefixIcon: const Icon(Icons.person_outline),
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Semantics(
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          l10n.defaultBucketSemantic,
                        ),
                        textField: true,
                        child: TextField(
                          key: AppKeys.inputBucket,
                          controller: _auth.bucketCtrl,
                          textInputAction: TextInputAction.next,
                          decoration: InputDecoration(
                            labelText: l10n.defaultBucketLabel,
                            border: const OutlineInputBorder(),
                            prefixIcon: const Icon(Icons.folder_outlined),
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                Semantics(
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.awsAccessKeySemantic,
                  ),
                  textField: true,
                  child: TextField(
                    key: AppKeys.inputAccessKey,
                    controller: _auth.accessKeyCtrl,
                    textInputAction: TextInputAction.next,
                    decoration: InputDecoration(
                      labelText: l10n.awsAccessKeyLabel,
                      border: const OutlineInputBorder(),
                      prefixIcon: const Icon(Icons.key),
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                _buildObscurableSecretField(
                  fieldKey: AppKeys.inputSecretKey,
                  toggleKey: AppKeys.btnToggleSecretKeyVisibility,
                  controller: _auth.secretKeyCtrl,
                  isShown: _auth.showSecretKey,
                  onToggleVisibility: () {
                    final shown = _auth.toggleSecretKeyVisibility();
                    AppAccessibility.announce(
                      context,
                      shown
                          ? l10n.secretKeyVisibleAnnouncement
                          : l10n.secretKeyHiddenAnnouncement,
                    );
                  },
                  fieldSemanticLabel: l10n.awsSecretKeySemantic,
                  labelText: l10n.awsSecretKeyLabel,
                  prefixIcon: Icons.lock_outline,
                  showSemanticLabel: l10n.showSecretKeySemantic,
                  hideSemanticLabel: l10n.hideSecretKeySemantic,
                  showTooltip: l10n.showSecretKeyTooltip,
                  hideTooltip: l10n.hideSecretKeyTooltip,
                  textInputAction: TextInputAction.next,
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),
          buildAdaptivePostureCard(
            context: context,
            style: style,
            useFluent: useFluent,
            cardKey: AppKeys.cardAdvancedVaultPassphrase,
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _buildCardSectionHeader(
                  context: context,
                  style: style,
                  icon: Icons.security_outlined,
                  title: l10n.advancedVaultPassphraseTitle,
                ),
                const SizedBox(height: 14),
                _buildObscurableSecretField(
                  fieldKey: AppKeys.inputPassphrase,
                  toggleKey: AppKeys.btnTogglePassphraseVisibility,
                  controller: _auth.passphraseCtrl,
                  isShown: _auth.showPassphrase,
                  onToggleVisibility: () {
                    final shown = _auth.togglePassphraseVisibility();
                    AppAccessibility.announce(
                      context,
                      shown
                          ? l10n.passphraseVisibleAnnouncement
                          : l10n.passphraseHiddenAnnouncement,
                    );
                  },
                  fieldSemanticLabel: l10n.masterPassphraseSemantic,
                  labelText: l10n.masterPassphraseLabel,
                  helperText: l10n.masterPassphraseHelper,
                  prefixIcon: Icons.security,
                  showSemanticLabel: l10n.showPassphraseSemantic,
                  hideSemanticLabel: l10n.hidePassphraseSemantic,
                  showTooltip: l10n.showPassphraseTooltip,
                  hideTooltip: l10n.hidePassphraseTooltip,
                  textInputAction: _auth.awaitingNewVaultConfirmation
                      ? TextInputAction.next
                      : TextInputAction.done,
                  onSubmitted: (_) {
                    if (_auth.awaitingNewVaultConfirmation) {
                      _confirmPassphraseFocusNode.requestFocus();
                    } else {
                      unawaited(_verifyConnection());
                    }
                  },
                ),
                const SizedBox(height: 10),
                _buildQuantumSafePassphraseActions(context, l10n),
                if (_auth.awaitingNewVaultConfirmation) ...[
                  const SizedBox(height: 14),
                  _buildObscurableSecretField(
                    fieldKey: AppKeys.inputConfirmPassphrase,
                    toggleKey: AppKeys.btnToggleConfirmPassphraseVisibility,
                    controller: _auth.confirmPassphraseCtrl,
                    focusNode: _confirmPassphraseFocusNode,
                    isShown: _auth.showConfirmPassphrase,
                    onToggleVisibility: () {
                      final shown = _auth.toggleConfirmPassphraseVisibility();
                      AppAccessibility.announce(
                        context,
                        shown
                            ? l10n.confirmPassphraseVisibleAnnouncement
                            : l10n.confirmPassphraseHiddenAnnouncement,
                      );
                    },
                    fieldSemanticLabel: l10n.confirmMasterPassphraseSemantic,
                    labelText: l10n.confirmMasterPassphraseLabel,
                    helperText: l10n.confirmMasterPassphraseHelper,
                    prefixIcon: Icons.verified_user_outlined,
                    showSemanticLabel: l10n.showConfirmPassphraseSemantic,
                    hideSemanticLabel: l10n.hideConfirmPassphraseSemantic,
                    showTooltip: l10n.showPassphraseTooltip,
                    hideTooltip: l10n.hidePassphraseTooltip,
                    textInputAction: TextInputAction.done,
                    onSubmitted: (_) => _verifyConnection(),
                  ),
                  const SizedBox(height: 8),
                  _buildScopedConfirmMatchBadge(l10n),
                ],
                const SizedBox(height: 8),
                _buildScopedPassphraseStrengthSection(l10n),
                const SizedBox(height: 16),
                ObjectPathEncryptionModeSelector(
                  selectorKey: AppKeys.selectorConnectionPathEncryptionMode,
                  sivOptionKey: AppKeys.btnConnectionPathModeSiv,
                  cleartextOptionKey: AppKeys.btnConnectionPathModeCleartext,
                  selectedMode: _auth.objectPathEncryptionMode,
                  isEnabled: !_auth.isBusy,
                  onChanged: _auth.setObjectPathEncryptionMode,
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),
          Semantics(
            key: AppKeys.btnConnect,
            button: true,
            attributedLabel: AppAccessibility.attributed(
              context,
              _auth.isConnecting
                  ? l10n.connectingToGatewaySemantic
                  : (_auth.awaitingNewVaultConfirmation
                        ? l10n.confirmAndInitializeVaultSemantic
                        : l10n.connectToGatewaySemantic),
            ),
            child: ElevatedButton(
              style: ElevatedButton.styleFrom(
                minimumSize: const Size(double.infinity, 48),
                visualDensity: VisualDensity.standard,
                tapTargetSize: MaterialTapTargetSize.padded,
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 12,
                ),
              ),
              onPressed: _auth.isBusy ? null : _verifyConnection,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  _auth.isConnecting
                      ? const SizedBox(
                          width: 18,
                          height: 18,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : Icon(
                          _auth.awaitingNewVaultConfirmation
                              ? Icons.verified_user_outlined
                              : Icons.login,
                        ),
                  const SizedBox(width: 8),
                  Flexible(
                    child: Text(
                      _auth.awaitingNewVaultConfirmation
                          ? l10n.confirmAndInitializeVaultButton
                          : l10n.connectToGatewayButton,
                      textAlign: TextAlign.center,
                    ),
                  ),
                ],
              ),
            ),
          ),
          if (_auth.isSubscriptionLapsedRescueAvailable &&
              !widget.session.isDisposed &&
              !widget.session.isOobRecoveryOnly()) ...[
            const SizedBox(height: 12),
            ExplorerLapsedSubscriptionRescueBanner(
              adaptiveStyle: context.adaptiveStyleFor(session: widget.session),
              isRescuing: _isRescuingLapsedSubscription,
              onRescue: () => unawaited(_handlePreLapsedRescue()),
            ),
          ],
          if (_shouldShowDevLocalServerLauncher) ...[
            const SizedBox(height: 16),
            DevLocalServerSandboxCard(
              session: widget.session,
              hasTrackedServerListenable: _auth.hasTrackedServerListenable,
              isStartingServer: _auth.isStartingServer,
              isBusy: _auth.isBusy,
              startButtonFocusNode: _startLocalServerFocusNode,
              resetButtonFocusNode: _resetLocalDevSandboxFocusNode,
              onStartLocalServer: _startLocalServer,
              onResetLocalDevSandbox: _confirmAndResetLocalDevSandbox,
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildRecoveryTab({
    required BuildContext context,
    required AppLocalizations l10n,
    required AdaptiveShellStyle style,
    required bool useFluent,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _buildGuardianEntryActions(
          context: context,
          l10n: l10n,
          style: style,
          useFluent: useFluent,
        ),
        const SizedBox(height: 16),
        OfflineOobRecoveryCard(
          session: widget.session,
          isBusy: _auth.isBusy,
          hasSavedSealedProfile: _auth.hasSavedSealedProfile,
          onRecoveryMounted:
              widget.onOfflineRecoveryMounted ?? widget.onConnected,
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: _auth,
      builder: (context, _) {
        widget.onFormBuilt?.call();
        final l10n = context.l10n;
        final style = context.adaptiveStyleFor(session: widget.session);
        final useFluent =
            style.isFluent && fluent.FluentTheme.maybeOf(context) != null;
        final visualFingerprint = _auth.visualVaultFingerprint;
        final protectManualSecrets =
            _selectedTab == ConnectionTab.advanced &&
            (_auth.showSecretKey ||
                _auth.showPassphrase ||
                (_auth.awaitingNewVaultConfirmation &&
                    _auth.showConfirmPassphrase));
        return SecretScreenProtectionScope(
          enabled: protectManualSecrets,
          child: SingleChildScrollView(
            key: AppKeys.viewConnection,
            controller: _scrollController,
            padding: const EdgeInsets.fromLTRB(24, 24, 24, 100),
            child: Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 600),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    MaintenanceWindowBanner(
                      status:
                          _safeCachedMaintenanceWindow(
                            widget.session,
                            _resolveCandidateMaintenanceEndpoint(),
                          ) ??
                          _probedMaintenanceWindow,
                      adaptiveStyle: style,
                    ),
                    _buildSecurityEpochDowngradeBanner(context, l10n),
                    if (_auth.awaitingRecoveryKitBackup) ...[
                      SaveCompleteRecoveryKitGateCard(
                        session: widget.session,
                        isBusy: _auth.isBusy,
                        onConfirmAndUnlock: () =>
                            _auth.confirmRecoveryKitBackupAndConnect(
                              resolveL10n: () => context.l10n,
                              isMounted: () => mounted,
                              announce: _announceIfMounted,
                              onConnected: widget.onConnected,
                            ),
                      ),
                      const SizedBox(height: 20),
                    ],
                    if (_auth.awaitingInitialProfileSeal) ...[
                      InitialProfileSealPromptBanner(
                        session: widget.session,
                        isBusy: _auth.isBusy,
                        allowLowEntropyTabletPin:
                            _auth.allowLowEntropyTabletPin,
                        webSealedProfileConsent: _auth.webSealedProfileConsent,
                        onAllowLowEntropyTabletPinChanged:
                            _auth.setAllowLowEntropyTabletPin,
                        onWebSealedProfileConsentChanged:
                            _auth.setWebSealedProfileConsent,
                        onConfirmSeal: (localPassphrase) =>
                            _auth.confirmInitialProfileSealAndConnect(
                              localPassphrase: localPassphrase,
                              resolveL10n: () => context.l10n,
                              isMounted: () => mounted,
                              announce: _announceIfMounted,
                              onConnected: widget.onConnected,
                            ),
                        onSkipSeal: () =>
                            _auth.skipInitialProfileSealAndConnect(
                              resolveL10n: () => context.l10n,
                              isMounted: () => mounted,
                              announce: _announceIfMounted,
                              onConnected: widget.onConnected,
                            ),
                      ),
                      const SizedBox(height: 20),
                    ],
                    if (_auth.resealProfileAfterRotationRecommended) ...[
                      ResealProfileAfterRotationBanner(
                        session: widget.session,
                        isBusy: _auth.isBusy,
                        onConfirmReseal: (localPassphrase) =>
                            _auth.confirmResealProfileAfterRotation(
                              localPassphrase: localPassphrase,
                              resolveL10n: () => context.l10n,
                              isMounted: () => mounted,
                              announce: _announceIfMounted,
                              onConnected: widget.onConnected,
                            ),
                      ),
                      const SizedBox(height: 20),
                    ],
                    if (_auth.restoredViaGuardianRescue) ...[
                      PostGuardianRestoreStolenDeviceBanner(
                        session: widget.session,
                        isBusy: _auth.isBusy,
                        isDeactivated: _auth.stolenDeviceAccessDeactivated,
                        onDeactivateOldDevice: () =>
                            _auth.deactivateStolenDeviceAccess(
                              localeCode: l10n.localeName,
                              resolveL10n: () => context.l10n,
                              isMounted: () => mounted,
                              announce: _announceIfMounted,
                            ),
                        onOpenSupersedeWizard: () {
                          if (widget.onOpenGuardianSetupWizard != null) {
                            widget.onOpenGuardianSetupWizard!(context);
                          } else {
                            unawaited(
                              showGuardianSetupWizardDialog(
                                context: context,
                                session: widget.session,
                              ),
                            );
                          }
                        },
                        onDismiss: () => _auth.dismissStolenDeviceBanner(
                          onConnected: widget.onConnected,
                        ),
                      ),
                      const SizedBox(height: 20),
                    ],
                    Semantics(
                      header: true,
                      child: Column(
                        children: [
                          Semantics(
                            image: true,
                            attributedLabel: AppAccessibility.attributed(
                              context,
                              l10n.zeroKnowledgeShieldIconSemantic,
                            ),
                            child: const Icon(
                              Icons.shield_outlined,
                              size: 64,
                              color: Colors.blueAccent,
                            ),
                          ),
                          const SizedBox(height: 12),
                          Text(
                            l10n.connectionHeaderTitle,
                            textAlign: TextAlign.center,
                            style: const TextStyle(
                              fontSize: 24,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            l10n.connectionHeaderSubtitle,
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              color:
                                  Theme.of(context).brightness ==
                                      Brightness.dark
                                  ? Colors.grey.shade300
                                  : Colors.grey.shade800,
                            ),
                          ),
                        ],
                      ),
                    ),
                    if (visualFingerprint != null) ...[
                      const SizedBox(height: 16),
                      VisualVaultFingerprintBadge(
                        words: visualFingerprint,
                        style: style,
                      ),
                    ],
                    _buildStatusBanner(context, l10n),
                    const SizedBox(height: 20),
                    Builder(
                      builder: (context) {
                        final isManifestRecoveryLoggedIn =
                            _safeIsOobRecoveryOnly(widget.session);
                        final showActiveLoggedInVaultView =
                            _isShowingActiveAuthenticatedSession();
                        if (showActiveLoggedInVaultView) {
                          return _buildKeychainPersistenceCard(
                            context: context,
                            isActiveSession: true,
                            isManifestRecoveryActive:
                                isManifestRecoveryLoggedIn,
                          );
                        }
                        return Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            _buildConnectionTabBar(
                              context: context,
                              l10n: l10n,
                              style: style,
                            ),
                            const SizedBox(height: 16),
                            KeyedSubtree(
                              key: AppKeys.connectionTabContent(_selectedTab),
                              child: switch (_selectedTab) {
                                ConnectionTab.signIn => _buildSignInTab(
                                  context: context,
                                  l10n: l10n,
                                ),
                                ConnectionTab.advanced => _buildAdvancedTab(
                                  context: context,
                                  l10n: l10n,
                                  style: style,
                                  useFluent: useFluent,
                                ),
                                ConnectionTab.recovery => _buildRecoveryTab(
                                  context: context,
                                  l10n: l10n,
                                  style: style,
                                  useFluent: useFluent,
                                ),
                                ConnectionTab.sharedLink =>
                                  (kIsWeb ||
                                          (!widget.session.isSharesEligible() &&
                                              _pendingShareDeepLink == null))
                                      ? const SizedBox.shrink()
                                      : OpenSharedLinkCard(
                                          session: widget.session,
                                          isBusy: _auth.isBusy,
                                          initialShareLink:
                                              _pendingShareDeepLink,
                                        ),
                              },
                            ),
                          ],
                        );
                      },
                    ),
                  ],
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}
