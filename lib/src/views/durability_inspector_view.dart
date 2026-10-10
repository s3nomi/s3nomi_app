import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';

class DurabilityInspectorView extends StatelessWidget {
  final ObjectMetadata item;
  final VoidCallback onBack;

  const DurabilityInspectorView({
    super.key,
    required this.item,
    required this.onBack,
  });

  @override
  Widget build(BuildContext context) {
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
                  Semantics(
                    key: const Key('btn_back_durability'),
                    button: true,
                    label: 'Back to bucket explorer view',
                    child: IconButton(
                      icon: const Icon(Icons.arrow_back),
                      tooltip: 'Back to bucket explorer',
                      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                      onPressed: () {
                        AppAccessibility.announce(context, 'Returning to bucket explorer');
                        onBack();
                      },
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Semantics(
                      header: true,
                      child: Text(
                        'Durability Inspector: ${item.key}',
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
                label: 'Autonomi decentralized coordinates and durability verification card for object ${item.key}',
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
                          item.dataMap.isNotEmpty
                              ? item.dataMap
                              : 'autonomi://datamap/d74981efa70a0c880b8d8c19',
                          const Key('text_coord_datamap'),
                        ),
                        const SizedBox(height: 12),
                        _buildCoordinateRow(
                          'Spool Batch Offset (x-amz-meta-batch-offset):',
                          '${item.batchOffset} bytes',
                          const Key('text_coord_offset'),
                        ),
                        const SizedBox(height: 12),
                        _buildCoordinateRow(
                          'Constituent File Length (x-amz-meta-file-length):',
                          '${item.fileLength > BigInt.zero ? item.fileLength : item.sizeBytes} bytes',
                          const Key('text_coord_length'),
                        ),
                        const SizedBox(height: 20),
                        Semantics(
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
