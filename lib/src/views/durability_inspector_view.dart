import 'package:material_ui/material_ui.dart';

import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import '../utils/s3nomi_ffi_validators.dart';
import '../constants/widget_keys.dart';

class DurabilityInspectorView extends StatefulWidget {
  final ObjectMetadata? item;
  final VoidCallback onBack;
  final FocusNode? returnFocusNode;

  const DurabilityInspectorView({
    super.key,
    required this.item,
    required this.onBack,
    this.returnFocusNode,
  });

  @override
  State<DurabilityInspectorView> createState() =>
      _DurabilityInspectorViewState();
}

class _DurabilityInspectorViewState extends State<DurabilityInspectorView> {
  final FocusNode _backButtonFocusNode = FocusNode(
    debugLabel: 'btn_back_durability',
  );
  FocusNode? _previousFocusNode;

  @override
  void initState() {
    super.initState();
    _previousFocusNode =
        widget.returnFocusNode ??
        AppAccessibility.consumeTriggerFocus() ??
        FocusManager.instance.primaryFocus;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _backButtonFocusNode.canRequestFocus) {
        _backButtonFocusNode.requestFocus();
      }
    });
  }

  void _handleBack({bool announce = false}) {
    if (announce && mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.returningToBucketExplorerAnnouncement,
      );
    }
    widget.onBack();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    _backButtonFocusNode.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final item = widget.item;
    if (item == null) {
      return SingleChildScrollView(
        key: AppKeys.viewDurabilityInspector,
        padding: const EdgeInsets.fromLTRB(24, 24, 24, 100),
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 700),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Focus(
                      skipTraversal: true,
                      child: Semantics(
                        key: AppKeys.btnBackDurability,
                        button: true,
                        attributedLabel: AppAccessibility.attributed(
                          context,
                          l10n.backToBucketExplorerSemantic,
                        ),
                        child: IconButton(
                          focusNode: _backButtonFocusNode,
                          icon: const Icon(Icons.arrow_back),
                          tooltip: l10n.backToBucketExplorerTooltip,
                          constraints: const BoxConstraints(
                            minWidth: 48,
                            minHeight: 48,
                          ),
                          onPressed: () => _handleBack(announce: true),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Semantics(
                        header: true,
                        child: Text(
                          l10n.durabilityInspectorTitle,
                          style: const TextStyle(
                            fontSize: 22,
                            fontWeight: FontWeight.bold,
                          ),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 32),
                Semantics(
                  container: true,
                  attributedLabel: AppAccessibility.attributed(
                    context,
                    l10n.noObjectSelectedCardSemantic,
                  ),
                  child: Card(
                    elevation: 1,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(16),
                    ),
                    child: Padding(
                      padding: const EdgeInsets.all(32.0),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(
                            Icons.analytics_outlined,
                            size: 64,
                            color: Colors.teal,
                          ),
                          const SizedBox(height: 16),
                          Text(
                            l10n.noObjectSelectedTitle,
                            style: const TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            l10n.noObjectSelectedDescription,
                            textAlign: TextAlign.center,
                            style: TextStyle(
                              color:
                                  Theme.of(context).brightness ==
                                      Brightness.dark
                                  ? Colors.grey.shade300
                                  : Colors.grey.shade800,
                              fontSize: 14,
                            ),
                          ),
                          const SizedBox(height: 24),
                          FilledButton.icon(
                            key: AppKeys.btnBackToExplorerEmpty,
                            style: FilledButton.styleFrom(
                              visualDensity: VisualDensity.standard,
                              tapTargetSize: MaterialTapTargetSize.padded,
                              minimumSize: const Size(48, 48),
                            ),
                            onPressed: () => _handleBack(announce: true),
                            icon: const Icon(Icons.folder_open),
                            label: Text(l10n.returnToStorageExplorerButton),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      );
    }

    final currentItem = item;
    final trimmedDataMap = currentItem.dataMap.trim();
    final isCommitted = s3IsCommittedDatamap(currentItem.dataMap);
    final String dataMapDisplay;
    if (isCommitted) {
      dataMapDisplay = trimmedDataMap;
    } else if (trimmedDataMap == 'spooled') {
      dataMapDisplay = l10n.datamapPendingSpooled;
    } else {
      dataMapDisplay = l10n.datamapPendingIngestion;
    }
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final pendingFg = isDark ? Colors.amber.shade300 : const Color(0xFF78350F);
    final pendingBorder = isDark
        ? Colors.amber.shade400
        : Colors.amber.shade700;

    return SingleChildScrollView(
      key: AppKeys.viewDurabilityInspector,
      padding: const EdgeInsets.fromLTRB(24, 24, 24, 100),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 700),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  Focus(
                    skipTraversal: true,
                    child: Semantics(
                      key: AppKeys.btnBackDurability,
                      button: true,
                      attributedLabel: AppAccessibility.attributed(
                        context,
                        l10n.backToBucketExplorerSemantic,
                      ),
                      child: IconButton(
                        focusNode: _backButtonFocusNode,
                        icon: const Icon(Icons.arrow_back),
                        tooltip: l10n.backToBucketExplorerTooltip,
                        constraints: const BoxConstraints(
                          minWidth: 48,
                          minHeight: 48,
                        ),
                        onPressed: () => _handleBack(announce: true),
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Semantics(
                      header: true,
                      child: Text(
                        l10n.durabilityInspectorObjectTitle(currentItem.key),
                        style: const TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.bold,
                        ),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Semantics(
                container: true,
                attributedLabel: AppAccessibility.attributed(
                  context,
                  l10n.durabilityCoordinatesCardSemantic(currentItem.key),
                ),
                child: Card(
                  elevation: 2,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.all(20.0),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Semantics(
                          header: true,
                          child: Row(
                            children: [
                              const Icon(
                                Icons.hub_outlined,
                                color: Colors.teal,
                              ),
                              const SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  l10n.autonomiCoordinatesHeader,
                                  style: const TextStyle(
                                    fontSize: 16,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                        const Divider(height: 24),
                        _buildCoordinateRow(
                          l10n.datamapRootHashLabel,
                          dataMapDisplay,
                          AppKeys.textCoordDatamap,
                        ),
                        const SizedBox(height: 12),
                        _buildCoordinateRow(
                          l10n.spoolBatchOffsetLabel,
                          l10n.bytesCountValue('${currentItem.batchOffset}'),
                          AppKeys.textCoordOffset,
                        ),
                        const SizedBox(height: 12),
                        _buildCoordinateRow(
                          l10n.constituentFileLengthLabel,
                          l10n.bytesCountValue(
                            '${currentItem.fileLength > BigInt.zero ? currentItem.fileLength : currentItem.sizeBytes}',
                          ),
                          AppKeys.textCoordLength,
                        ),
                        const SizedBox(height: 20),
                        if (isCommitted)
                          Semantics(
                            key: AppKeys.bannerSwarmVerified,
                            attributedLabel: AppAccessibility.attributed(
                              context,
                              l10n.swarmVerifiedSemantic,
                            ),
                            child: Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: Colors.teal.withAlpha(20),
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(
                                  color: isDark
                                      ? Colors.tealAccent.shade200
                                      : Colors.teal.shade900,
                                ),
                              ),
                              child: Row(
                                children: [
                                  Icon(
                                    Icons.verified,
                                    color: isDark
                                        ? Colors.tealAccent.shade200
                                        : Colors.teal.shade900,
                                  ),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Text(
                                      l10n.swarmVerifiedBanner,
                                      style: TextStyle(
                                        color: isDark
                                            ? Colors.tealAccent.shade200
                                            : Colors.teal.shade900,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          )
                        else
                          Semantics(
                            key: AppKeys.bannerSwarmPending,
                            attributedLabel: AppAccessibility.attributed(
                              context,
                              l10n.swarmPendingSemantic,
                            ),
                            child: Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: Colors.amber.withAlpha(30),
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: pendingBorder),
                              ),
                              child: Row(
                                children: [
                                  Icon(Icons.hourglass_top, color: pendingFg),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Text(
                                      l10n.swarmPendingBanner,
                                      style: TextStyle(
                                        color: pendingFg,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                      ],
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildCoordinateRow(String label, String value, Key key) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Semantics(
      key: key,
      attributedLabel: AppAccessibility.attributed(context, '$label $value'),
      readOnly: true,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            label,
            style: TextStyle(
              fontSize: 12,
              color: isDark ? Colors.grey.shade300 : Colors.grey.shade800,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 4),
          SelectableText(
            value,
            style: const TextStyle(
              fontSize: 14,
              fontFamily: 'monospace',
              fontWeight: FontWeight.w500,
            ),
          ),
        ],
      ),
    );
  }
}
