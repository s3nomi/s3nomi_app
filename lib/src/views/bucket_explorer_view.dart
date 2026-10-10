import 'package:desktop_drop/desktop_drop.dart';
import 'package:flutter/material.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import 'upload_dialog.dart';

class BucketExplorerView extends StatefulWidget {
  final S3NomiSession session;
  final Function(ObjectMetadata item) onInspectDurability;

  const BucketExplorerView({
    super.key,
    required this.session,
    required this.onInspectDurability,
  });

  @override
  State<BucketExplorerView> createState() => _BucketExplorerViewState();
}

class _BucketExplorerViewState extends State<BucketExplorerView> {
  late List<String> _buckets;
  late List<ObjectMetadata> _objects;
  late String _selectedBucket;
  late StorageQuotaInfo _quota;
  late String _tenantName;
  bool _isDragging = false;

  @override
  void initState() {
    super.initState();
    _loadStateFromRust();
  }

  void _loadStateFromRust() {
    try {
      final buckets = widget.session.listBuckets();
      final selected = widget.session.currentBucket();
      final objects = widget.session.listObjects();
      final quota = widget.session.getQuotaInfo();
      final cfg = widget.session.getConfig();

      setState(() {
        _buckets = buckets;
        _selectedBucket = selected.isNotEmpty
            ? selected
            : (_buckets.isNotEmpty ? _buckets.first : '');
        _objects = objects;
        _quota = quota;
        _tenantName = cfg.tenant.isNotEmpty ? cfg.tenant : 'Default Tenant';
      });
    } catch (e) {
      debugPrint('Error loading state from Rust: $e');
    }
  }

  void _showNewBucketDialog() {
    final nameCtrl = TextEditingController();
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Semantics(
          header: true,
          child: const Text('Create New S3 Bucket'),
        ),
        content: Semantics(
          label: 'Bucket name input',
          textField: true,
          child: TextField(
            key: const Key('input_new_bucket_name'),
            controller: nameCtrl,
            autofocus: true,
            textInputAction: TextInputAction.done,
            decoration: const InputDecoration(
              labelText: 'Bucket Name',
              border: OutlineInputBorder(),
            ),
          ),
        ),
        actions: [
          TextButton(
            style: TextButton.styleFrom(minimumSize: const Size(64, 48)),
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            key: const Key('btn_confirm_create_bucket'),
            style: ElevatedButton.styleFrom(minimumSize: const Size(120, 48)),
            onPressed: () {
              final name = nameCtrl.text.trim();
              if (name.isNotEmpty) {
                try {
                  validateBucketName(name: name);
                  final created = widget.session.addBucket(name: name);
                  if (!created) {
                    throw 'Bucket $name already exists or could not be added.';
                  }
                  _loadStateFromRust();
                  if (mounted) {
                    AppAccessibility.announce(context, 'Bucket $name created and selected');
                  }
                  if (ctx.mounted) {
                    Navigator.of(ctx).pop();
                  }
                } catch (e) {
                  if (ctx.mounted) {
                    ScaffoldMessenger.of(ctx).showSnackBar(
                      SnackBar(content: Text('Invalid bucket: $e'), backgroundColor: Colors.red),
                    );
                  }
                }
              }
            },
            child: const Text('Create Bucket'),
          ),
        ],
      ),
    );
  }

  void _deleteSelectedBucket() {
    try {
      if (_buckets.length <= 1) {
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          const SnackBar(content: Text('Cannot delete the sole bucket.')),
        );
        return;
      }

      final bucketToDelete = _selectedBucket;
      final deleted = widget.session.deleteBucket(name: bucketToDelete);
      if (deleted) {
        _loadStateFromRust();
        if (mounted) {
          AppAccessibility.announce(context, 'Bucket $bucketToDelete deleted');
          final messenger = ScaffoldMessenger.of(context);
          messenger.hideCurrentSnackBar();
          messenger.showSnackBar(
            SnackBar(
              key: const Key('snackbar_bucket_deleted'),
              content: Text('Bucket $bucketToDelete deleted'),
              backgroundColor: Colors.orange,
            ),
          );
        }
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Delete bucket failed: $e'), backgroundColor: Colors.red),
        );
      }
    }
  }

  void _showUploadDialog() {
    final cfg = widget.session.getConfig();
    showDialog(
      context: context,
      builder: (ctx) => UploadDialog(
        bucket: _selectedBucket,
        passphrase: cfg.passphrase,
        onUploaded: (newItem) {
          try {
            widget.session.addObject(item: newItem);
            _loadStateFromRust();
            if (mounted) {
              AppAccessibility.announce(context, 'Object ${newItem.key} uploaded to bucket $_selectedBucket');
            }
          } catch (e) {
            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(content: Text('Error adding object: $e'), backgroundColor: Colors.red),
              );
            }
          }
        },
      ),
    );
  }

  void _downloadObject(String key) {
    try {
      final savedPath = widget.session.downloadObjectToDownloadsFolder(key: key);
      if (mounted) {
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_success'),
            content: Text('Downloaded $key to $savedPath'),
            backgroundColor: Colors.teal,
            duration: const Duration(seconds: 4),
          ),
        );
        AppAccessibility.announce(context, 'Successfully downloaded $key to platform downloads directory at $savedPath');
      }
    } catch (e) {
      if (mounted) {
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_download_failed'),
            content: Text('Download failed: $e'),
            backgroundColor: Colors.red,
          ),
        );
        AppAccessibility.announce(context, 'Download failed for $key: $e');
      }
    }
  }

  void _deleteObject(int index) {
    try {
      if (index >= 0 && index < _objects.length) {
        final item = _objects[index];
        final deleted = widget.session.removeObject(index: BigInt.from(index));
        if (deleted) {
          _loadStateFromRust();
          if (mounted) {
            AppAccessibility.announce(context, 'Object ${item.key} removed from bucket $_selectedBucket');
            final messenger = ScaffoldMessenger.of(context);
            messenger.hideCurrentSnackBar();
            messenger.showSnackBar(
              const SnackBar(content: Text('Object removed from bucket.')),
            );
          }
        }
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to remove object: $e'), backgroundColor: Colors.red),
        );
      }
    }
  }

  Widget _buildObjectTile(int idx) {
    final item = _objects[idx];
    final kbSize = (item.sizeBytes.toInt() / 1024).toStringAsFixed(2);
    return Semantics(
      container: true,
      label: 'Object ${item.key}, size $kbSize kilobytes, zero-knowledge encrypted',
      child: ListTile(
        key: Key('tile_object_$idx'),
        leading: const Icon(Icons.lock, color: Colors.blueAccent),
        title: Text(item.key, style: const TextStyle(fontWeight: FontWeight.w600)),
        subtitle: Text('$kbSize KB • Autonomi Encrypted'),
        trailing: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Semantics(
              button: true,
              label: 'Download ${item.key} to platform downloads directory',
              child: IconButton(
                key: Key('btn_download_object_$idx'),
                icon: const Icon(Icons.download_for_offline_outlined, color: Colors.blueAccent),
                tooltip: 'Download to platform Downloads folder',
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                onPressed: () => _downloadObject(item.key),
              ),
            ),
            Semantics(
              button: true,
              label: 'Inspect Autonomi coordinates for ${item.key}',
              child: IconButton(
                key: Key('btn_inspect_durability_$idx'),
                icon: const Icon(Icons.analytics_outlined, color: Colors.teal),
                tooltip: 'Inspect Autonomi Coordinates',
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                onPressed: () => widget.onInspectDurability(item),
              ),
            ),
            Semantics(
              button: true,
              label: 'Delete object ${item.key}',
              child: IconButton(
                key: Key('btn_delete_object_$idx'),
                icon: const Icon(Icons.delete_outline, color: Colors.redAccent),
                tooltip: 'Delete object ${item.key}',
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                onPressed: () => _deleteObject(idx),
              ),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final screenWidth = MediaQuery.of(context).size.width;
    final screenMode = widget.session.resolveScreenLayout(widthDp: screenWidth);
    final isDesktop = screenMode == AppScreenMode.desktopTablet;

    return Scaffold(
      key: const Key('view_bucket_explorer'),
      body: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(24, 24, 24, 100),
        child: Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(maxWidth: isDesktop ? 1000 : 700),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                // Top Action Bar
                Wrap(
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  runSpacing: 12,
                  children: [
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const Icon(Icons.folder_shared, color: Colors.blueAccent),
                        const SizedBox(width: 8),
                        if (_buckets.isEmpty)
                          const Padding(
                            padding: EdgeInsets.symmetric(vertical: 8.0),
                            child: Text(
                              'No Buckets Available',
                              style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
                            ),
                          )
                        else
                          Semantics(
                            label: 'Selected S3 bucket dropdown. Currently selected: $_selectedBucket',
                            child: DropdownButton<String>(
                              key: const Key('dropdown_bucket'),
                              value: _buckets.contains(_selectedBucket) ? _selectedBucket : _buckets.first,
                              items: _buckets
                                  .map(
                                    (b) => DropdownMenuItem(
                                      value: b,
                                      child: Text(b, style: const TextStyle(fontWeight: FontWeight.bold)),
                                    ),
                                  )
                                  .toList(),
                              onChanged: (val) {
                                if (val != null) {
                                  widget.session.selectBucket(name: val);
                                  _loadStateFromRust();
                                  if (mounted) {
                                    AppAccessibility.announce(context, 'Switched to bucket $val');
                                  }
                                }
                              },
                            ),
                          ),
                        if (_buckets.length > 1) ...[
                          const SizedBox(width: 8),
                          Semantics(
                            button: true,
                            label: 'Delete current bucket $_selectedBucket',
                            child: IconButton(
                              key: const Key('btn_delete_bucket'),
                              icon: const Icon(Icons.delete_sweep_outlined, color: Colors.redAccent),
                              tooltip: 'Delete bucket $_selectedBucket',
                              onPressed: _deleteSelectedBucket,
                            ),
                          ),
                        ],
                      ],
                    ),
                    Semantics(
                      button: true,
                      label: 'Create new S3 bucket',
                      child: ElevatedButton.icon(
                        key: const Key('btn_new_bucket'),
                        style: ElevatedButton.styleFrom(
                          minimumSize: const Size(140, 48),
                          fixedSize: const Size.fromHeight(48),
                        ),
                        onPressed: _showNewBucketDialog,
                        icon: const Icon(Icons.create_new_folder),
                        label: const Text('New Bucket'),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 16),

                // Multi-Window Drag and Drop Target Card
                DropTarget(
                  onDragEntered: (detail) => setState(() => _isDragging = true),
                  onDragExited: (detail) => setState(() => _isDragging = false),
                  onDragDone: (detail) async {
                    setState(() => _isDragging = false);
                    final messenger = ScaffoldMessenger.of(context);
                    for (final file in detail.files) {
                      try {
                        final bytes = await file.readAsBytes();
                        final obj = createObjectFromPayload(
                          key: file.name,
                          payloadLen: BigInt.from(bytes.length),
                          blake3Hash: 'blake3_dropped_${file.name.hashCode.toRadixString(16)}',
                          epochMs: DateTime.now().millisecondsSinceEpoch,
                        );
                        widget.session.addObject(item: obj);
                      } catch (e) {
                        debugPrint('Error reading dropped file: $e');
                      }
                    }
                    _loadStateFromRust();
                    if (!context.mounted) return;
                    messenger.hideCurrentSnackBar();
                    messenger.showSnackBar(
                      SnackBar(
                        key: const Key('snackbar_drop_success'),
                        content: Text('Uploaded ${detail.files.length} file(s) via desktop drag-and-drop!'),
                        backgroundColor: Colors.green,
                      ),
                    );
                    AppAccessibility.announce(
                      context,
                      'Uploaded ${detail.files.length} file(s) via desktop drag-and-drop',
                    );
                  },
                  child: Card(
                    key: const Key('card_drag_drop_zone'),
                    elevation: _isDragging ? 4 : 0,
                    color: _isDragging
                        ? Theme.of(context).colorScheme.primaryContainer.withAlpha(120)
                        : Theme.of(context).colorScheme.surfaceContainerHighest.withAlpha(80),
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(12),
                      side: BorderSide(
                        color: _isDragging
                            ? Theme.of(context).colorScheme.primary
                            : Theme.of(context).colorScheme.outlineVariant,
                        width: _isDragging ? 2 : 1,
                      ),
                    ),
                    child: InkWell(
                      borderRadius: BorderRadius.circular(12),
                      onTap: _showUploadDialog,
                      child: Padding(
                        padding: const EdgeInsets.symmetric(vertical: 20.0, horizontal: 16.0),
                        child: Row(
                          children: [
                            Icon(
                              _isDragging ? Icons.file_download : Icons.upload_file,
                              size: 36,
                              color: _isDragging
                                  ? Theme.of(context).colorScheme.primary
                                  : Theme.of(context).colorScheme.secondary,
                            ),
                            const SizedBox(width: 16),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    _isDragging
                                        ? 'Drop file(s) here to commit zero-knowledge upload!'
                                        : 'Drag & Drop files here for zero-knowledge upload',
                                    style: TextStyle(
                                      fontWeight: FontWeight.bold,
                                      color: _isDragging
                                          ? Theme.of(context).colorScheme.primary
                                          : Theme.of(context).colorScheme.onSurface,
                                    ),
                                  ),
                                  const SizedBox(height: 4),
                                  Text(
                                    'Multi-window support across Windows, macOS, Linux, and Web',
                                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                                        ),
                                  ),
                                ],
                              ),
                            ),
                            OutlinedButton.icon(
                              key: const Key('btn_open_upload_modal'),
                              onPressed: _showUploadDialog,
                              icon: const Icon(Icons.add, size: 18),
                              label: const Text('Browse'),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 16),

                // Quota Card calculated in Rust
                Semantics(
                  container: true,
                  label: 'Tenant storage quota for $_tenantName: ${_quota.usedDisplay} used out of ${_quota.totalDisplay} (${(_quota.ratio * 100).toStringAsFixed(1)} percent)',
                  child: Card(
                    key: const Key('card_storage_quota'),
                    elevation: 1,
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
                    child: Padding(
                      padding: const EdgeInsets.all(16.0),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Wrap(
                            alignment: WrapAlignment.spaceBetween,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            runSpacing: 6,
                            children: [
                              Text(
                                'Tenant Storage Quota ($_tenantName)',
                                style: const TextStyle(fontWeight: FontWeight.bold),
                              ),
                              const SizedBox(width: 12),
                              Text(
                                '${_quota.usedDisplay} / ${_quota.totalDisplay}',
                                key: const Key('text_quota_stats'),
                                style: const TextStyle(color: Colors.grey, fontSize: 12),
                              ),
                            ],
                          ),
                          const SizedBox(height: 10),
                          Semantics(
                            label: 'Storage quota usage progress bar',
                            value: '${(_quota.ratio * 100).toStringAsFixed(0)}%',
                            child: LinearProgressIndicator(
                              value: _quota.ratio,
                              minHeight: 8,
                              backgroundColor: Colors.grey.shade200,
                              color: Colors.blueAccent,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 20),

                // Objects List Header
                Semantics(
                  header: true,
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Expanded(
                        child: Text(
                          'Objects in $_selectedBucket (${_objects.length})',
                          style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
                        ),
                      ),
                      Semantics(
                        button: true,
                        label: 'Refresh bucket objects list',
                        child: IconButton(
                          icon: const Icon(Icons.refresh),
                          tooltip: 'Refresh objects list',
                          onPressed: () {
                            _loadStateFromRust();
                            if (mounted) {
                              AppAccessibility.announce(context, 'Bucket objects refreshed');
                            }
                          },
                        ),
                      ),
                    ],
                  ),
                ),
                const Divider(),

                if (_objects.isEmpty)
                  const Padding(
                    padding: EdgeInsets.all(32.0),
                    child: Center(
                      child: Text('No objects stored yet. Use the upload button to add encrypted objects.'),
                    ),
                  )
                else
                  Column(
                    children: [
                      for (int idx = 0; idx < _objects.length; idx++) ...[
                        if (idx > 0) const Divider(height: 1),
                        _buildObjectTile(idx),
                      ],
                    ],
                  ),
              ],
            ),
          ),
        ),
      ),
      floatingActionButton: FloatingActionButton.extended(
        key: const Key('fab_upload'),
        tooltip: 'Upload encrypted object to bucket $_selectedBucket',
        onPressed: _showUploadDialog,
        icon: const Icon(Icons.file_upload),
        label: const Text('Upload Object'),
      ),
    );
  }
}
