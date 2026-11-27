import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:material_ui/material_ui.dart' show ScaffoldMessenger, SnackBar;

import '../constants/widget_keys.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/app_persistence.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/explorer/explorer_dialogs.dart';
import '../views/secure_code_view.dart';
import '../widgets/adaptive/adaptive_text_input_dialog.dart';

/// Shared state, navigation controller, IndexedStack view wiring, and bucket
/// lifecycle orchestration for [MaterialShell], [CupertinoShell], and [FluentShell].
mixin ShellNavigationMixin<T extends StatefulWidget> on State<T> {
  S3NomiSession get shellSession;

  int currentIndex = 0;
  String selectedBucket = '';
  int connectionRevision = 0;
  ObjectMetadata? inspectingItem;
  SecureCodeTarget? drmTarget;
  String? drmFilePath;
  String? drmTitle;
  String? drmBucket;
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

  bool get isShellGatewayActive => shellSession.isGatewaySessionActive();

  void handleShellVaultLocked() {
    if (!mounted) return;
    setState(() {
      inspectingItem = null;
      drmTarget = null;
      drmFilePath = null;
      drmTitle = null;
      drmBucket = null;
      selectedBucket = shellSession.currentBucket();
      connectionRevision++;
      currentIndex = 0;
    });
  }

  String resolveSelectedBucket(List<String> buckets) {
    final current = shellSession.currentBucket();
    return buckets.contains(selectedBucket)
        ? selectedBucket
        : (buckets.contains(current) ? current : buckets.first);
  }

  @override
  void initState() {
    super.initState();
    selectedBucket = shellSession.currentBucket();
  }

  void syncShellSessionOnUpdate(S3NomiSession oldSession) {
    final sessionChanged = !identical(oldSession, shellSession);
    if (sessionChanged) {
      connectionRevision++;
    }
    if (sessionChanged ||
        !shellSession.listBuckets().contains(selectedBucket)) {
      final nextBucket = shellSession.currentBucket();
      if (sessionChanged || nextBucket != selectedBucket) {
        inspectingItem = null;
        _clearActiveDrmPreviewOnBucketChange();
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
      drmTarget = null;
      drmFilePath = null;
      drmTitle = null;
      drmBucket = null;
      selectedBucket = shellSession.currentBucket();
      currentIndex = index;
    });
    final names = [
      l10n.navConnectionVault,
      l10n.navStorageExplorer,
      l10n.navCodeVault,
    ];
    if (index < names.length && mounted) {
      AppAccessibility.announce(
        context,
        l10n.navigatedToAnnouncement(names[index]),
      );
    }
  }

  void _clearActiveDrmPreviewOnBucketChange() {
    if (drmTarget != null ||
        drmBucket != null ||
        drmFilePath != null ||
        drmTitle != null) {
      drmTarget = null;
      drmFilePath = null;
      drmTitle = null;
      drmBucket = null;
      if (currentIndex == 2) {
        currentIndex = 1;
      }
    }
  }

  void selectBucketFromShell(BuildContext homeContext, String bucketName) {
    final l10n = homeContext.l10n;
    shellSession.selectBucket(name: bucketName);
    final active = shellSession.currentBucket();
    unawaited(AppPersistenceService.instance.persistActiveBucket(active));
    setState(() {
      inspectingItem = null;
      _clearActiveDrmPreviewOnBucketChange();
      selectedBucket = active;
    });
    AppAccessibility.announce(
      homeContext,
      l10n.switchedToBucketAnnouncement(bucketName),
    );
  }

  Widget buildShellIndexedStack() {
    return IndexedStack(
      index: inspectingItem != null ? 3 : currentIndex,
      children: [
        ConnectionView(
          session: shellSession,
          securityRevision: connectionRevision,
          onVaultLocked: handleShellVaultLocked,
          onConnected: () {
            setState(() {
              inspectingItem = null;
              _clearActiveDrmPreviewOnBucketChange();
              selectedBucket = shellSession.currentBucket();
              connectionRevision++;
              currentIndex = 1;
            });
          },
        ),
        BucketExplorerView(
          key: AppKeys.explorerViewInstance(connectionRevision),
          session: shellSession,
          isActive: inspectingItem == null && currentIndex == 1,
          selectedBucket: selectedBucket.isNotEmpty ? selectedBucket : null,
          onBucketsUpdated: () {
            if (mounted) {
              setState(() {
                final nextBucket = shellSession.currentBucket();
                if (nextBucket != selectedBucket) {
                  inspectingItem = null;
                  _clearActiveDrmPreviewOnBucketChange();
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
          onOpenCodeVault:
              ({
                SecureCodeTarget? target,
                String? filePath,
                String? title,
                String? bucket,
              }) {
                setState(() {
                  drmTarget = target;
                  drmFilePath = filePath;
                  drmTitle = title;
                  drmBucket = bucket ?? shellSession.currentBucket();
                  inspectingItem = null;
                  currentIndex = 2;
                });
              },
        ),
        SecureCodeView(
          session: shellSession,
          target: drmTarget,
          initialFilePath: drmFilePath,
          customTitle: drmTitle,
          initialBucket: drmBucket,
          onBack: () {
            setState(() {
              drmTarget = null;
              drmFilePath = null;
              drmTitle = null;
              drmBucket = null;
              currentIndex = 1;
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
  }

  /// Displays the adaptive Add Storage Bucket dialog across Material, Cupertino, and Fluent.
  Future<void> showShellAddBucketDialog(
    BuildContext homeContext, {
    required AppDesignSystem designSystem,
  }) {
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
        } catch (e) {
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
            _clearActiveDrmPreviewOnBucketChange();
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
    if (_isDeletingBucket) return;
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
        setState(() {
          inspectingItem = null;
          _clearActiveDrmPreviewOnBucketChange();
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
    } catch (e) {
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
