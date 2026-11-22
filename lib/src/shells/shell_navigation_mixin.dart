import 'dart:async';
import 'package:material_ui/material_ui.dart' show ScaffoldMessenger, SnackBar;
import 'package:flutter/widgets.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/app_persistence.dart';
import '../views/bucket_explorer_view.dart';
import '../views/connection_view.dart';
import '../views/durability_inspector_view.dart';
import '../views/secure_code_view.dart';

/// Shared state, navigation controller, IndexedStack view wiring, and bucket
/// lifecycle orchestration for [MaterialShell], [CupertinoShell], and [FluentShell].
mixin ShellNavigationMixin<T extends StatefulWidget> on State<T> {
  S3NomiSession get shellSession;

  int currentIndex = 0;
  String selectedBucket = '';
  int connectionRevision = 0;
  ObjectMetadata? inspectingItem;
  String? drmFilePath;
  String? drmTitle;
  String? drmBucket;

  final FocusNode settingsButtonFocusNode = FocusNode(debugLabel: 'open_settings_button');
  final FocusNode bucketDropdownFocusNode = FocusNode(debugLabel: 'dropdown_bucket');
  final FocusNode addBucketFocusNode = FocusNode(debugLabel: 'btn_add_bucket');
  final FocusNode deleteBucketFocusNode = FocusNode(debugLabel: 'btn_delete_bucket');

  int get activeNavIndex => inspectingItem != null ? 1 : currentIndex;

  bool get isShellGatewayActive => shellSession.isGatewaySessionActive();

  void handleShellVaultLocked() {
    if (!mounted) return;
    setState(() {
      inspectingItem = null;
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
    if (sessionChanged || !shellSession.listBuckets().contains(selectedBucket)) {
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
    if (drmBucket != null || drmFilePath != null || drmTitle != null) {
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
          key: ValueKey('explorer_$connectionRevision'),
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
          onOpenCodeVault: ({String? filePath, String? title, String? bucket}) {
            setState(() {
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
          initialFilePath: drmFilePath,
          customTitle: drmTitle,
          initialBucket: drmBucket,
          onBack: () {
            setState(() {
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

  static String cleanRustError(Object error) {
    var raw = error.toString().trim();
    if (raw.startsWith('AnyhowException(') && raw.endsWith(')')) {
      raw = raw.substring('AnyhowException('.length, raw.length - 1);
    } else if (raw.startsWith('AnyhowException(')) {
      raw = raw.substring('AnyhowException('.length);
    }
    return raw.trim();
  }

  /// Validates and submits a new bucket from the shell's Add Bucket dialog.
  Future<void> submitAddBucketDialog({
    required BuildContext homeContext,
    required BuildContext dialogContext,
    required TextEditingController controller,
    required FocusNode inputFocusNode,
    required void Function(String? error) setErrorMessage,
    required bool Function() isSubmitting,
    required void Function(bool value) setSubmitting,
  }) async {
    if (isSubmitting()) return;
    final l10n = dialogContext.l10n;
    final candidate = controller.text.trim();
    try {
      validateBucketName(name: candidate);
    } catch (e) {
      setErrorMessage(cleanRustError(e));
      inputFocusNode.requestFocus();
      return;
    }
    if (shellSession.listBuckets().contains(candidate)) {
      setErrorMessage(l10n.bucketAlreadyExistsError(candidate));
      inputFocusNode.requestFocus();
      return;
    }
    setSubmitting(true);
    try {
      final added = await shellSession.addBucket(name: candidate);
      if (!added) {
        setSubmitting(false);
        if (dialogContext.mounted) {
          setErrorMessage(l10n.bucketAlreadyExistsError(candidate));
          inputFocusNode.requestFocus();
        }
        return;
      }
    } catch (e) {
      setSubmitting(false);
      if (dialogContext.mounted) {
        setErrorMessage(cleanRustError(e));
        inputFocusNode.requestFocus();
      }
      return;
    }
    if (dialogContext.mounted) {
      Navigator.of(dialogContext).pop();
    }
    if (!mounted) return;
    final nextSelected = shellSession.currentBucket();
    unawaited(AppPersistenceService.instance.persistActiveBucket(nextSelected));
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
            key: const Key('snackbar_bucket_added'),
            content: Text(homeL10n.bucketAddedSnackbar(candidate)),
          ),
        );
      AppAccessibility.announce(
        homeContext,
        homeL10n.bucketAddedAnnouncement(candidate),
      );
    }
  }

  /// Executes bucket deletion after confirmation in the shell's Delete Bucket dialog.
  Future<void> confirmDeleteBucketDialog({
    required BuildContext homeContext,
    required BuildContext dialogContext,
    required String bucketName,
    required bool Function() isSubmitting,
    required void Function(bool value) setSubmitting,
  }) async {
    if (isSubmitting()) return;
    setSubmitting(true);
    Navigator.of(dialogContext).pop();
    try {
      final deleted = await shellSession.deleteBucket(name: bucketName);
      if (!mounted) return;
      if (deleted) {
        final nextBucket = shellSession.currentBucket();
        unawaited(AppPersistenceService.instance.persistActiveBucket(nextBucket));
        setState(() {
          inspectingItem = null;
          _clearActiveDrmPreviewOnBucketChange();
          selectedBucket = nextBucket;
        });
        AppAccessibility.restoreFocus(deleteBucketFocusNode, addBucketFocusNode);
        if (homeContext.mounted) {
          final homeL10n = homeContext.l10n;
          ScaffoldMessenger.of(homeContext)
            ..removeCurrentSnackBar()
            ..showSnackBar(
              SnackBar(
                key: const Key('snackbar_bucket_deleted'),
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
              key: const Key('snackbar_bucket_delete_error'),
              content: Text(homeL10n.bucketDeleteGatewayFailedSnackbar(bucketName)),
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
        final cleanErr = cleanRustError(e);
        ScaffoldMessenger.of(homeContext)
          ..removeCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_bucket_delete_error'),
              content: Text(
                homeL10n.bucketDeleteFailedWithReasonSnackbar(bucketName, cleanErr),
              ),
            ),
          );
        AppAccessibility.announce(
          homeContext,
          homeL10n.bucketDeleteFailedWithReasonAnnouncement(bucketName, cleanErr),
        );
      }
    }
  }
}
