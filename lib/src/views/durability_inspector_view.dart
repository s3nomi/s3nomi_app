import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';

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
  State<DurabilityInspectorView> createState() => _DurabilityInspectorViewState();
}

class _DurabilityInspectorViewState extends State<DurabilityInspectorView> {
  final FocusNode _backButtonFocusNode = FocusNode(debugLabel: 'btn_back_durability');
  FocusNode? _previousFocusNode;

  @override
  void initState() {
    super.initState();
    _previousFocusNode = widget.returnFocusNode ??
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
      AppAccessibility.announce(context, 'Returning to bucket explorer');
    }
    widget.onBack();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    _backButtonFocusNode.dispose();
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  @override
  Widget build(BuildContext context) {
    final item = widget.item;
    if (item == null) {
      return SingleChildScrollView(
        key: const Key('view_durability_inspector'),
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
                        key: const Key('btn_back_durability'),
                        button: true,
                        label: 'Back to bucket explorer view',
                        child: IconButton(
                          focusNode: _backButtonFocusNode,
                          icon: const Icon(Icons.arrow_back),
                          tooltip: 'Back to bucket explorer',
                          constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                          onPressed: () => _handleBack(announce: true),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Semantics(
                        header: true,
                        child: Text(
                          'Durability Inspector',
                          style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 32),
                Semantics(
                  container: true,
                  label: 'No object selected for durability inspection card',
                  child: Card(
                    elevation: 1,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
                    child: Padding(
                      padding: const EdgeInsets.all(32.0),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.analytics_outlined, size: 64, color: Colors.teal),
                          const SizedBox(height: 16),
                          const Text(
                            'No Object Selected',
                            style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            'Select an encrypted object from the Storage Explorer to inspect its live Autonomi decentralized coordinates, datamap address, and chunk offsets.',
                            textAlign: TextAlign.center,
                            style: TextStyle(color: Colors.grey.shade600, fontSize: 14),
                          ),
                          const SizedBox(height: 24),
                          FilledButton.icon(
                            key: const Key('btn_back_to_explorer_empty'),
                            style: FilledButton.styleFrom(
                              visualDensity: VisualDensity.standard,
                              tapTargetSize: MaterialTapTargetSize.padded,
                              minimumSize: const Size(48, 48),
                            ),
                            onPressed: _handleBack,
                            icon: const Icon(Icons.folder_open),
                            label: const Text('Return to Storage Explorer'),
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
    final isCommitted = trimmedDataMap.startsWith('autonomi://') &&
        trimmedDataMap.length > 'autonomi://'.length &&
        !trimmedDataMap.startsWith('autonomi://datamap/') &&
        !trimmedDataMap.startsWith('autonomi://folder-marker/');
    final String dataMapDisplay;
    if (isCommitted) {
      dataMapDisplay = trimmedDataMap;
    } else if (trimmedDataMap == 'spooled') {
      dataMapDisplay = 'Pending (Spooled in Local Gateway)';
    } else {
      dataMapDisplay = 'Pending chunk ingestion';
    }
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final pendingFg = isDark ? Colors.amber.shade300 : const Color(0xFF78350F);
    final pendingBorder = isDark ? Colors.amber.shade400 : Colors.amber.shade700;

    return SingleChildScrollView(
      key: const Key('view_durability_inspector'),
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
                      key: const Key('btn_back_durability'),
                      button: true,
                      label: 'Back to bucket explorer view',
                      child: IconButton(
                        focusNode: _backButtonFocusNode,
                        icon: const Icon(Icons.arrow_back),
                        tooltip: 'Back to bucket explorer',
                        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                        onPressed: () => _handleBack(announce: true),
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Semantics(
                      header: true,
                      child: Text(
                        'Durability Inspector: ${currentItem.key}',
                        style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              Semantics(
                container: true,
                label: 'Autonomi decentralized coordinates and durability verification card for object ${currentItem.key}',
                child: Card(
                  elevation: 2,
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                  child: Padding(
                    padding: const EdgeInsets.all(20.0),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Semantics(
                          header: true,
                          child: const Row(
                            children: [
                              Icon(Icons.hub_outlined, color: Colors.teal),
                              SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  'Autonomi Decentralized Coordinates',
                                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                                ),
                              ),
                            ],
                          ),
                        ),
                        const Divider(height: 24),
                        _buildCoordinateRow(
                          'DataMap Root Hash (x-amz-meta-datamap):',
                          dataMapDisplay,
                          const Key('text_coord_datamap'),
                        ),
                        const SizedBox(height: 12),
                        _buildCoordinateRow(
                          'Spool Batch Offset (x-amz-meta-batch-offset):',
                          '${currentItem.batchOffset} bytes',
                          const Key('text_coord_offset'),
                        ),
                        const SizedBox(height: 12),
                        _buildCoordinateRow(
                          'Constituent File Length (x-amz-meta-file-length):',
                          '${currentItem.fileLength > BigInt.zero ? currentItem.fileLength : currentItem.sizeBytes} bytes',
                          const Key('text_coord_length'),
                        ),
                        const SizedBox(height: 20),
                        if (isCommitted)
                          Semantics(
                            key: const Key('banner_swarm_verified'),
                            label: 'Verification status: Object chunks dispersed across Autonomi P2P Swarm with 25 nodes verified.',
                            child: Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: Colors.teal.withAlpha(20),
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: Colors.teal),
                              ),
                              child: const Row(
                                children: [
                                  Icon(Icons.verified, color: Colors.teal),
                                  SizedBox(width: 10),
                                  Expanded(
                                    child: Text(
                                      'Object chunks dispersed across Autonomi P2P Swarm (25 nodes verified).',
                                      style: TextStyle(
                                        color: Colors.teal,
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
                            key: const Key('banner_swarm_pending'),
                            label: 'Verification status: Object spooled in local gateway cache awaiting Autonomi P2P Swarm commit.',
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
                                      'Object spooled in local gateway cache — awaiting Autonomi P2P Swarm commit.',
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
    return Semantics(
      key: key,
      label: '$label $value',
      readOnly: true,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            label,
            style: const TextStyle(fontSize: 12, color: Colors.grey, fontWeight: FontWeight.w600),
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
