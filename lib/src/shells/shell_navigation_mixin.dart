import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:material_ui/material_ui.dart' show ScaffoldMessenger, SnackBar;

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/app_persistence.dart';
import '../utils/diagnostic_logger.dart';
import '../utils/multipart_housekeeping.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/explorer/explorer_catalog_controller.dart';
import '../views/explorer/explorer_dialogs.dart';
import '../widgets/adaptive/adaptive_text_input_dialog.dart';
import '../widgets/adaptive/shell_chrome_widgets.dart';

/// Shared state, navigation controller, IndexedStack view wiring, and bucket
/// lifecycle orchestration for [MaterialShell], [CupertinoShell], and [FluentShell].
mixin ShellNavigationMixin<T extends StatefulWidget> on State<T> {
  S3NomiSession get shellSession;

  int currentIndex = 0;
  String selectedBucket = '';
  int connectionRevision = 0;
  int explorerRevision = 0;
  int focusSealedProfileUnlockRevision = 0;
  bool isShellSessionAuthenticated = false;
  ObjectMetadata? inspectingItem;
  bool _isDeletingBucket = false;

  final FocusNode settingsButtonFocusNode = FocusNode(
    debugLabel: 'open_settings_button',
  );
  final FocusNode bucketDropdownFocusNode = FocusNode(
    debugLabel: 'dropdown_bucket',
  );
  final FocusNode addBucketFocusNode = FocusNode(debugLabel: 'btn_add_bucket');
  final FocusNode deleteBucketFocusNode = FocusNode(
    debugLabel: 'btn_delete_bucket',
  );

  int get activeNavIndex => inspectingItem != null ? 1 : currentIndex;

  bool get isShellGatewayActive =>
      !shellSession.isDisposed &&
      (shellSession.isGatewaySessionActive() ||
          shellSession.isOobRecoveryOnly());

  bool get isShellReadOnlyOobRecovery =>
      !shellSession.isDisposed && shellSession.isOobRecoveryOnly();

  bool get isShellTlsInspectionActive =>
      !shellSession.isDisposed && shellSession.allowEnterpriseOsRoots();

  void notifyShellThemeOrSecurityChanged(VoidCallback parentCallback) {
    if (mounted) {
      setState(() {});
    }
    parentCallback();
  }

  void handleOfflineOobRecoveryMounted() {
    if (!mounted) return;
    if (!shellSession.isDisposed) {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        shellSession,
        cancelRustTransfers: false,
        scrubOobCaches: false,
      );
    }
    setState(() {
      isShellSessionAuthenticated = true;
      inspectingItem = null;
      selectedBucket = shellSession.currentBucket();
      explorerRevision++;
      currentIndex = 1;
    });
  }

  void handleExitOfflineOobRecovery() {
    if (!mounted) return;
    var needsPersistenceHydration = false;
    if (!shellSession.isDisposed) {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        shellSession,
      );
      AppPersistenceService.clearGatewaySessionAuthenticated(shellSession);
      shellSession.exitOfflineManifestRecovery();
      needsPersistenceHydration = shellSession
          .getConfig()
          .endpoint
          .trim()
          .isEmpty;
    } else {
      scrubPlatformOobWebCaches();
    }
    setState(() {
      isShellSessionAuthenticated = false;
      inspectingItem = null;
      selectedBucket = shellSession.isDisposed
          ? ''
          : shellSession.currentBucket();
      explorerRevision++;
      connectionRevision++;
      currentIndex = 0;
    });
    if (needsPersistenceHydration && !shellSession.isDisposed) {
      final targetSession = shellSession;
      unawaited(
        AppPersistenceService.instance
            .restorePreferencesIntoSession(targetSession)
            .then((_) {
              if (!mounted ||
                  targetSession.isDisposed ||
                  !identical(shellSession, targetSession)) {
                return;
              }
              if (targetSession.getConfig().endpoint.trim().isNotEmpty) {
                setState(() {
                  selectedBucket = targetSession.currentBucket();
                  connectionRevision++;
                });
              }
            }),
      );
    }
    AppAccessibility.announce(
      context,
      context.l10n.offlineRecoveryExitedAnnouncement,
    );
  }

  void handleShellVaultLocked() {
    if (!mounted) return;
    if (!shellSession.isDisposed) {
      ExplorerCatalogController.prepareSessionForCredentialMutation(
        shellSession,
      );
    } else {
      scrubPlatformOobWebCaches();
    }
    AppPersistenceService.clearGatewaySessionAuthenticated(shellSession);
    final needsPersistenceHydration =
        !shellSession.isDisposed &&
        shellSession.getConfig().endpoint.trim().isEmpty;
    setState(() {
      isShellSessionAuthenticated = false;
      inspectingItem = null;
      selectedBucket = shellSession.isDisposed
          ? ''
          : shellSession.currentBucket();
      explorerRevision++;
      connectionRevision++;
      currentIndex = 0;
    });
    if (needsPersistenceHydration && !shellSession.isDisposed) {
      final targetSession = shellSession;
      unawaited(
        AppPersistenceService.instance
            .restorePreferencesIntoSession(targetSession)
            .then((_) {
              if (!mounted ||
                  targetSession.isDisposed ||
                  !identical(shellSession, targetSession)) {
                return;
              }
              if (targetSession.getConfig().endpoint.trim().isNotEmpty) {
                setState(() {
                  selectedBucket = targetSession.currentBucket();
                  connectionRevision++;
                });
              }
            }),
      );
    }
  }

  String resolveSelectedBucket(List<String> buckets) {
    final current = shellSession.currentBucket();
    return buckets.contains(selectedBucket)
        ? selectedBucket
        : (buckets.contains(current) ? current : buckets.first);
  }

  bool _isSessionAuthenticatedForShell(S3NomiSession session) {
    if (session.isDisposed) return false;
    return session.isOobRecoveryOnly() ||
        (AppPersistenceService.isGatewaySessionAuthenticated(session) &&
            session.isGatewaySessionActive());
  }

  @override
  void initState() {
    super.initState();
    selectedBucket = shellSession.currentBucket();
    isShellSessionAuthenticated = _isSessionAuthenticatedForShell(shellSession);
  }

  void syncShellSessionOnUpdate(S3NomiSession oldSession) {
    final sessionChanged = !identical(oldSession, shellSession);
    if (sessionChanged) {
      connectionRevision++;
      isShellSessionAuthenticated = _isSessionAuthenticatedForShell(
        shellSession,
      );
    }
    if (sessionChanged ||
        !shellSession.listBuckets().contains(selectedBucket)) {
      final nextBucket = shellSession.currentBucket();
      if (sessionChanged || nextBucket != selectedBucket) {
        inspectingItem = null;
      }
      selectedBucket = nextBucket;
    }
  }

  @override
  void dispose() {
    settingsButtonFocusNode.dispose();
    bucketDropdownFocusNode.dispose();
    addBucketFocusNode.dispose();
    deleteBucketFocusNode.dispose();
    super.dispose();
  }

  void onShellNavigationSelect(BuildContext context, int index) {
    ScaffoldMessenger.maybeOf(context)?.clearSnackBars();
    final l10n = context.l10n;
    setState(() {
      inspectingItem = null;
      selectedBucket = shellSession.currentBucket();
      currentIndex = index;
    });
    final names = [l10n.navConnectionVault, l10n.navStorageExplorer];
    if (index < names.length && mounted) {
      AppAccessibility.announce(
        context,
        l10n.navigatedToAnnouncement(names[index]),
      );
    }
  }

  void selectBucketFromShell(BuildContext homeContext, String bucketName) {
    final l10n = homeContext.l10n;
    shellSession.selectBucket(name: bucketName);
    final active = shellSession.currentBucket();
    unawaited(AppPersistenceService.instance.persistActiveBucket(active));
    // Opportunistically sweep stale (>24h) multipart uploads left behind in
    // the newly selected bucket (`32.8`). The shared coordinator dedupes by
    // `(endpoint, bucket)` with an in-flight guard and cooldown, and swallows
    // 404/501/offline errors so bucket switching UX is never disrupted.
    unawaited(
      MultipartHousekeepingCoordinator.instance.maybeSweep(
        shellSession,
        bucket: active,
      ),
    );
    setState(() {
      inspectingItem = null;
      selectedBucket = active;
    });
    AppAccessibility.announce(
      homeContext,
      l10n.switchedToBucketAnnouncement(bucketName),
    );
  }

  void handleRequireUnlockFromExplorer() {
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)?.clearSnackBars();
    setState(() {
      inspectingItem = null;
      selectedBucket = shellSession.isDisposed
          ? ''
          : shellSession.currentBucket();
      focusSealedProfileUnlockRevision++;
      currentIndex = 0;
    });
  }

  Widget buildShellIndexedStack() {
    final stack = IndexedStack(
      index: inspectingItem != null ? 2 : currentIndex,
      children: [
        ConnectionView(
          session: shellSession,
          securityRevision: connectionRevision,
          focusSealedProfileUnlockRevision: focusSealedProfileUnlockRevision,
          isShellSessionAuthenticated: isShellSessionAuthenticated,
          onVaultLocked: handleShellVaultLocked,
          onOfflineRecoveryMounted: handleOfflineOobRecoveryMounted,
          onExitOfflineRecovery: handleExitOfflineOobRecovery,
          onConnected: () {
            AppPersistenceService.markGatewaySessionAuthenticated(shellSession);
            setState(() {
              isShellSessionAuthenticated = true;
              inspectingItem = null;
              selectedBucket = shellSession.currentBucket();
              connectionRevision++;
              explorerRevision++;
              currentIndex = 1;
            });
          },
        ),
        BucketExplorerView(
          key: AppKeys.explorerViewInstance(
            connectionRevision + explorerRevision,
          ),
          session: shellSession,
          isActive: inspectingItem == null && currentIndex == 1,
          selectedBucket: selectedBucket.isNotEmpty ? selectedBucket : null,
          onExitOfflineRecovery: handleExitOfflineOobRecovery,
          onRequireUnlock: handleRequireUnlockFromExplorer,
          onBucketsUpdated: () {
            if (mounted) {
              setState(() {
                final nextBucket = shellSession.currentBucket();
                if (nextBucket != selectedBucket) {
                  inspectingItem = null;
                }
                selectedBucket = nextBucket;
              });
            }
          },
          onInspectDurability: (item) {
            setState(() {
              inspectingItem = item;
            });
          },
        ),
        if (inspectingItem != null)
          DurabilityInspectorView(
            item: inspectingItem,
            onBack: () {
              setState(() {
                inspectingItem = null;
              });
            },
          ),
      ],
    );
    if (!isShellTlsInspectionActive) {
      return stack;
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const ShellTlsInspectionActiveBanner(),
        Expanded(child: stack),
      ],
    );
  }

  /// Displays the adaptive Add Storage Bucket dialog across Material, Cupertino, and Fluent.
  Future<void> showShellAddBucketDialog(
    BuildContext homeContext, {
    required AppDesignSystem designSystem,
  }) {
    if (isShellReadOnlyOobRecovery) return Future.value();
    final l10n = homeContext.l10n;
    return showAdaptiveTextInputDialog(
      context: homeContext,
      isCupertino: designSystem == AppDesignSystem.cupertino,
      isFluent: designSystem == AppDesignSystem.fluent,
      dialogKey: AppKeys.dialogAddBucket,
      inputKey: AppKeys.inputNewBucketName,
      errorTextKey: AppKeys.textAddBucketError,
      cancelButtonKey: AppKeys.btnCancelAddBucket,
      confirmButtonKey: AppKeys.btnConfirmAddBucket,
      title: l10n.addStorageBucketTitle,
      description: l10n.lazyBucketProvisioningHint,
      inputSemanticLabel: l10n.bucketNameLabel,
      materialLabelText: l10n.bucketNameLabel,
      placeholderText: l10n.bucketNameHint,
      cancelLabel: l10n.cancelUpper,
      confirmLabel: l10n.addUpper,
      returnFocusNode: addBucketFocusNode,
      onSubmit: (dialogContext, rawValue, setErrorMessage) async {
        final dialogL10n = dialogContext.l10n;
        final candidate = rawValue.trim();
        try {
          validateBucketName(name: candidate);
        } catch (e) {
          setErrorMessage(S3nomiErrorFormatter.format(e, dialogL10n));
          return null;
        }
        if (shellSession.listBuckets().contains(candidate)) {
          setErrorMessage(dialogL10n.bucketAlreadyExistsError(candidate));
          return null;
        }
        try {
          final added = await shellSession.addBucket(name: candidate);
          if (!added) {
            if (dialogContext.mounted) {
              setErrorMessage(
                dialogContext.l10n.bucketAlreadyExistsError(candidate),
              );
            }
            return null;
          }
        } catch (e, st) {
          AppDiagnosticLogger.instance.recordOperationalError(
            e,
            source: 'bucket_create',
            stackTrace: st,
          );
          if (dialogContext.mounted) {
            setErrorMessage(S3nomiErrorFormatter.format(e, dialogContext.l10n));
          }
          return null;
        }
        return () {
          if (!mounted) return;
          final nextSelected = shellSession.currentBucket();
          unawaited(
            AppPersistenceService.instance.persistActiveBucket(nextSelected),
          );
          setState(() {
            inspectingItem = null;
            selectedBucket = nextSelected;
          });
          if (homeContext.mounted) {
            final homeL10n = homeContext.l10n;
            ScaffoldMessenger.of(homeContext)
              ..removeCurrentSnackBar()
              ..showSnackBar(
                SnackBar(
                  key: AppKeys.snackbarBucketAdded,
                  content: Text(homeL10n.bucketAddedSnackbar(candidate)),
                ),
              );
            AppAccessibility.announce(
              homeContext,
              homeL10n.bucketAddedAnnouncement(candidate),
            );
          }
        };
      },
    );
  }

  /// Displays the adaptive Delete Bucket confirmation dialog and executes bucket deletion.
  Future<void> showShellDeleteBucketDialog(
    BuildContext homeContext,
    String bucketName, {
    required AppDesignSystem designSystem,
  }) async {
    if (_isDeletingBucket || isShellReadOnlyOobRecovery) return;
    final l10n = homeContext.l10n;
    final confirmed = await showAdaptiveConfirmDialog(
      context: homeContext,
      isCupertino: designSystem == AppDesignSystem.cupertino,
      isFluent: designSystem == AppDesignSystem.fluent,
      dialogKey: AppKeys.dialogDeleteBucket,
      cancelKey: AppKeys.btnCancelDeleteBucket,
      confirmKey: AppKeys.btnConfirmDeleteBucket,
      title: l10n.deleteBucketTitle(bucketName),
      message: l10n.deleteBucketConfirmMessage(bucketName),
      confirmLabel: l10n.deleteUpper,
      cancelLabel: l10n.cancelUpper,
      isDestructive: true,
      returnFocusNode: deleteBucketFocusNode,
      fallbackFocusNode: addBucketFocusNode,
    );
    if (!confirmed || !mounted || _isDeletingBucket) return;
    _isDeletingBucket = true;
    try {
      final deleted = await shellSession.deleteBucket(name: bucketName);
      if (!mounted) return;
      if (deleted) {
        final nextBucket = shellSession.currentBucket();
        unawaited(
          AppPersistenceService.instance.persistActiveBucket(nextBucket),
        );
        unawaited(AppPersistenceService.instance.persistVaultEpochState());
        // Opportunistically sweep stale multipart uploads in the fallback
        // bucket the shell switched to after deletion (`32.11`); the shared
        // coordinator's cooldown/in-flight guard dedupes with other triggers.
        unawaited(
          MultipartHousekeepingCoordinator.instance.maybeSweep(
            shellSession,
            bucket: nextBucket,
          ),
        );
        setState(() {
          inspectingItem = null;
          selectedBucket = nextBucket;
        });
        AppAccessibility.restoreFocus(
          deleteBucketFocusNode,
          addBucketFocusNode,
        );
        if (homeContext.mounted) {
          final homeL10n = homeContext.l10n;
          ScaffoldMessenger.of(homeContext)
            ..removeCurrentSnackBar()
            ..showSnackBar(
              SnackBar(
                key: AppKeys.snackbarBucketDeleted,
                content: Text(homeL10n.bucketDeletedSnackbar(bucketName)),
              ),
            );
          AppAccessibility.announce(
            homeContext,
            homeL10n.bucketDeletedAnnouncement(bucketName),
          );
        }
      } else if (homeContext.mounted) {
        final homeL10n = homeContext.l10n;
        ScaffoldMessenger.of(homeContext)
          ..removeCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarBucketDeleteError,
              content: Text(
                homeL10n.bucketDeleteGatewayFailedSnackbar(bucketName),
              ),
            ),
          );
        AppAccessibility.announce(
          homeContext,
          homeL10n.bucketDeleteGatewayFailedAnnouncement(bucketName),
        );
      }
    } catch (e, st) {
      AppDiagnosticLogger.instance.recordOperationalError(
        e,
        source: 'bucket_delete',
        stackTrace: st,
      );
      if (mounted && homeContext.mounted) {
        final homeL10n = homeContext.l10n;
        final cleanErr = S3nomiErrorFormatter.format(e, homeL10n);
        ScaffoldMessenger.of(homeContext)
          ..removeCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarBucketDeleteError,
              content: Text(
                homeL10n.bucketDeleteFailedWithReasonSnackbar(
                  bucketName,
                  cleanErr,
                ),
              ),
            ),
          );
        AppAccessibility.announce(
          homeContext,
          homeL10n.bucketDeleteFailedWithReasonAnnouncement(
            bucketName,
            cleanErr,
          ),
        );
      }
    } finally {
      _isDeletingBucket = false;
    }
  }
}
