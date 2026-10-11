import 'dart:async';
import 'dart:io';
import 'package:desktop_drop/desktop_drop.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import '../rust/api/client.dart';
import '../utils/accessibility.dart';
import 'secure_code_view.dart';
import 'upload_dialog.dart';

typedef BucketExplorerView = StorageExplorerView;

class UploadingFolderItem {
  final String key;
  double progress;
  Timer? timer;
  String status;
  ObjectMetadata? resultMeta;

  UploadingFolderItem({
    required this.key,
    this.progress = 0.08,
    this.status = 'Synchronizing with Autonomi...',
  });
}

class PulsingProgressBar extends StatefulWidget {
  final double value;

  const PulsingProgressBar({super.key, required this.value});

  @override
  State<PulsingProgressBar> createState() => _PulsingProgressBarState();
}

class _PulsingProgressBarState extends State<PulsingProgressBar>
    with SingleTickerProviderStateMixin {
  late AnimationController _controller;
  late Animation<double> _pulseAnimation;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 900),
    )..repeat(reverse: true);
    _pulseAnimation = Tween<double>(begin: 0.45, end: 1.0).animate(
      CurvedAnimation(parent: _controller, curve: Curves.easeInOut),
    );
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return AnimatedBuilder(
      animation: _pulseAnimation,
      builder: (context, child) {
        return Opacity(
          opacity: _pulseAnimation.value,
          child: ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              key: const Key('progress_sync_upload'),
              value: widget.value.clamp(0.0, 1.0),
              minHeight: 6,
              backgroundColor: theme.colorScheme.surfaceContainerHighest,
              valueColor: AlwaysStoppedAnimation<Color>(
                theme.colorScheme.primary,
              ),
            ),
          ),
        );
      },
    );
  }
}

class StorageExplorerView extends StatefulWidget {
  final S3NomiSession session;
  final Function(ObjectMetadata item) onInspectDurability;
  final Function({String? filePath, String? code, String? title})? onOpenCodeVault;

  const StorageExplorerView({
    super.key,
    required this.session,
    required this.onInspectDurability,
    this.onOpenCodeVault,
  });

  @override
  State<StorageExplorerView> createState() => _StorageExplorerViewState();
}

class _StorageExplorerViewState extends State<StorageExplorerView> {
  late List<String> _buckets;
  List<String> _subfolders = [];
  List<ObjectMetadata> _files = [];
  String _currentPrefix = '';
  late String _selectedBucket;
  late StorageQuotaInfo _quota;
  late String _tenantName;
  bool _isDragging = false;
  final List<UploadingFolderItem> _uploadingFolders = [];

  @override
  void initState() {
    super.initState();
    _loadStateFromRust();
  }

  @override
  void dispose() {
    for (final item in _uploadingFolders) {
      item.timer?.cancel();
    }
    _uploadingFolders.clear();
    super.dispose();
  }

  void _loadStateFromRust() {
    try {
      try {
        widget.session.syncFromGateway();
      } catch (_) {}
      final buckets = widget.session.listBuckets();
      final selected = widget.session.currentBucket();
      final listing = widget.session.listFoldersAndFiles(prefix: _currentPrefix);
      final quota = widget.session.getQuotaInfo();
      final cfg = widget.session.getConfig();

      setState(() {
        _buckets = buckets;
        _selectedBucket = selected.isNotEmpty
            ? selected
            : (_buckets.isNotEmpty ? _buckets.first : '');
        _subfolders = listing.subfolders;
        _files = listing.files;
        _quota = quota;
        _tenantName = cfg.tenant.isNotEmpty ? cfg.tenant : 'Default Tenant';
      });
    } catch (e) {
      debugPrint('Error loading state from Rust: $e');
    }
  }

  void _navigateIntoFolder(String folder) {
    setState(() {
      _currentPrefix = folder;
    });
    _loadStateFromRust();
    if (mounted) {
      AppAccessibility.announce(context, 'Navigated into folder $folder');
    }
  }

  void _navigateUp() {
    if (_currentPrefix.isEmpty) return;
    String stripped = _currentPrefix.endsWith('/')
        ? _currentPrefix.substring(0, _currentPrefix.length - 1)
        : _currentPrefix;
    int lastSlash = stripped.lastIndexOf('/');
    String parentPrefix = lastSlash >= 0 ? stripped.substring(0, lastSlash + 1) : '';
    setState(() {
      _currentPrefix = parentPrefix;
    });
    _loadStateFromRust();
    if (mounted) {
      AppAccessibility.announce(
        context,
        parentPrefix.isEmpty ? 'Navigated up to root' : 'Navigated up to $parentPrefix',
      );
    }
  }

  void _navigateToPrefix(String prefix) {
    setState(() {
      _currentPrefix = prefix;
    });
    _loadStateFromRust();
    if (mounted) {
      AppAccessibility.announce(
        context,
        prefix.isEmpty ? 'Navigated to bucket root' : 'Navigated to $prefix',
      );
    }
  }

  void _openSecureCodeVault({String? filePath, String? code, String? title}) {
    if (widget.onOpenCodeVault != null) {
      widget.onOpenCodeVault!(filePath: filePath, code: code, title: title);
      return;
    }
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (ctx) => SecureCodeView(
          session: widget.session,
          initialFilePath: filePath,
          initialCode: code,
          customTitle: title,
          onBack: () => Navigator.of(ctx).pop(),
        ),
      ),
    );
  }

  void _previewObjectSecureDrm(ObjectMetadata item) {
    _openSecureCodeVault(
      title: 'DRM Secure Preview: ${item.key}',
    );
  }

  void _showNewFolderDialog() {
    final nameCtrl = TextEditingController();
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Semantics(
          header: true,
          child: const Text('Create New S3 Folder'),
        ),
        content: Semantics(
          label: 'Folder name input',
          textField: true,
          child: TextField(
            key: const Key('input_new_folder_name'),
            controller: nameCtrl,
            autofocus: true,
            textInputAction: TextInputAction.done,
            decoration: InputDecoration(
              labelText: 'Folder Name',
              hintText: 'e.g. documents or archives',
              prefixText: _currentPrefix.isNotEmpty ? _currentPrefix : null,
              border: const OutlineInputBorder(),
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
            key: const Key('btn_confirm_create_folder'),
            style: ElevatedButton.styleFrom(minimumSize: const Size(120, 48)),
            onPressed: () {
              final raw = nameCtrl.text.trim();
              if (raw.isNotEmpty) {
                final folderSegment = raw.endsWith('/') ? raw : '$raw/';
                final fullPath = '$_currentPrefix$folderSegment';
                try {
                  validateObjectKey(key: fullPath);
                } catch (e) {
                  if (ctx.mounted) {
                    ScaffoldMessenger.of(ctx).showSnackBar(
                      SnackBar(content: Text('Invalid folder name: $e'), backgroundColor: Colors.red),
                    );
                  }
                  return;
                }
                Navigator.of(ctx).pop();
                _startSyncFolderUpload(fullPath);
              }
            },
            child: const Text('Create Folder'),
          ),
        ],
      ),
    );
  }

  Future<void> _startSyncFolderUpload(String fullPath) async {
    final cleanPath = fullPath.endsWith('/') ? fullPath : '$fullPath/';
    if (cleanPath.trim().isEmpty) return;

    if (_subfolders.contains(cleanPath) ||
        _uploadingFolders.any((u) => u.key == cleanPath)) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Folder already exists or is syncing.')),
        );
      }
      return;
    }

    final item = UploadingFolderItem(key: cleanPath);
    setState(() {
      _uploadingFolders.add(item);
    });

    item.timer = Timer.periodic(const Duration(milliseconds: 50), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }
      setState(() {
        if (item.progress < 0.50) {
          item.progress += 0.06;
        } else if (item.progress < 0.75) {
          item.progress += 0.03;
        } else if (item.progress < 0.88) {
          item.progress += 0.015;
        } else if (item.progress < 0.92) {
          item.progress += 0.004;
        }
      });
    });

    try {
      await Future.delayed(const Duration(milliseconds: 350));

      final meta = widget.session.uploadObject(
        key: cleanPath,
        rawBytes: Uint8List(0),
      );

      if (meta.dataMap.isEmpty) {
        throw 'No datamap returned from put_object_sync';
      }

      item.timer?.cancel();
      item.timer = null;

      if (mounted) {
        setState(() {
          item.progress = 1.0;
          item.status = 'Datamap confirmed: ${meta.dataMap}';
          item.resultMeta = meta;
        });
      }

      await Future.delayed(const Duration(milliseconds: 180));

      if (mounted) {
        setState(() {
          _uploadingFolders.remove(item);
        });
        _loadStateFromRust();
        AppAccessibility.announce(
          context,
          'Folder $cleanPath created with confirmed datamap ${meta.dataMap}',
        );
      }
    } catch (e) {
      item.timer?.cancel();
      item.timer = null;
      if (mounted) {
        setState(() {
          _uploadingFolders.remove(item);
        });
        _loadStateFromRust();
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Failed to sync folder: $e'),
            backgroundColor: Colors.red,
          ),
        );
      }
    }
  }

  void _deleteFolder(String folderPrefix) {
    try {
      final count = widget.session.deleteFolder(folderPrefix: folderPrefix);
      _loadStateFromRust();
      if (mounted) {
        AppAccessibility.announce(context, 'Folder $folderPrefix and $count items deleted');
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            key: const Key('snackbar_folder_deleted'),
            content: Text('Folder $folderPrefix deleted ($count items removed)'),
            backgroundColor: Colors.orange,
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Delete folder failed: $e'), backgroundColor: Colors.red),
        );
      }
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
                  _currentPrefix = '';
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
        _currentPrefix = '';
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
        session: widget.session,
        bucket: _selectedBucket,
        prefix: _currentPrefix,
        passphrase: cfg.passphrase,
        onUploaded: (newItem) {
          try {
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

  Future<void> _uploadBytes(String targetKey, Uint8List rawBytes) async {
    validateObjectKey(key: targetKey);
    widget.session.uploadObject(
      key: targetKey,
      rawBytes: rawBytes,
    );
  }

  Future<int> _uploadDirectoryRecursive(String dirPath, String baseDirName) async {
    final dir = Directory(dirPath);
    if (!dir.existsSync()) return 0;

    final rootFolderKey = '$_currentPrefix$baseDirName/';
    final item = UploadingFolderItem(key: rootFolderKey);
    setState(() {
      _uploadingFolders.add(item);
    });

    item.timer = Timer.periodic(const Duration(milliseconds: 50), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }
      setState(() {
        if (item.progress < 0.50) {
          item.progress += 0.06;
        } else if (item.progress < 0.75) {
          item.progress += 0.03;
        } else if (item.progress < 0.88) {
          item.progress += 0.015;
        } else if (item.progress < 0.92) {
          item.progress += 0.004;
        }
      });
    });

    int uploadedCount = 0;
    try {
      final entities = dir.listSync(recursive: true);
      for (final entity in entities) {
        final relPath = entity.path.substring(dirPath.length).replaceAll(r'\', '/');
        final cleanRelPath = relPath.startsWith('/') ? relPath.substring(1) : relPath;
        if (cleanRelPath.isEmpty) continue;

        if (entity is Directory) {
          final folderKey = '$_currentPrefix$baseDirName/$cleanRelPath/';
          widget.session.uploadObject(
            key: folderKey,
            rawBytes: Uint8List(0),
          );
        } else if (entity is File) {
          final fileKey = '$_currentPrefix$baseDirName/$cleanRelPath';
          try {
            final bytes = entity.readAsBytesSync();
            await _uploadBytes(fileKey, bytes);
            uploadedCount++;
          } catch (e) {
            debugPrint('Error uploading file $fileKey: $e');
          }
        }
      }

      await Future.delayed(const Duration(milliseconds: 300));
      final rootMeta = widget.session.uploadObject(
        key: rootFolderKey,
        rawBytes: Uint8List(0),
      );

      item.timer?.cancel();
      item.timer = null;
      if (mounted) {
        setState(() {
          item.progress = 1.0;
          item.status = 'Datamap confirmed: ${rootMeta.dataMap}';
          item.resultMeta = rootMeta;
        });
      }
      await Future.delayed(const Duration(milliseconds: 180));
    } finally {
      item.timer?.cancel();
      item.timer = null;
      if (mounted) {
        setState(() {
          _uploadingFolders.remove(item);
        });
        _loadStateFromRust();
      }
    }

    return uploadedCount;
  }

  Future<void> _pickFiles() async {
    try {
      final files = await FilePicker.pickFiles();
      if (files.isEmpty) return;

      int count = 0;
      for (final file in files) {
        final bytes = await file.xFile.readAsBytes();
        final targetKey = '$_currentPrefix${file.name}';
        await _uploadBytes(targetKey, bytes);
        count++;
      }

      _loadStateFromRust();
      if (mounted && count > 0) {
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: Text('Uploaded $count file(s) into "$_currentPrefix"'),
            backgroundColor: Colors.green,
          ),
        );
        AppAccessibility.announce(context, 'Uploaded $count file(s) into current directory');
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('File picker upload error: $e'), backgroundColor: Colors.red),
        );
      }
    }
  }

  Future<void> _pickFolder() async {
    try {
      final selectedDirectory = await FilePicker.getDirectoryPath();
      if (selectedDirectory == null) return;

      final dir = Directory(selectedDirectory);
      if (!await dir.exists()) return;

      final baseDirName = dir.uri.pathSegments.where((s) => s.isNotEmpty).last;
      final count = await _uploadDirectoryRecursive(dir.path, baseDirName);

      _loadStateFromRust();
      if (mounted && count > 0) {
        final messenger = ScaffoldMessenger.of(context);
        messenger.hideCurrentSnackBar();
        messenger.showSnackBar(
          SnackBar(
            content: Text('Uploaded folder "$baseDirName" ($count files) into "$_currentPrefix"'),
            backgroundColor: Colors.green,
          ),
        );
        AppAccessibility.announce(context, 'Uploaded folder $baseDirName with $count files');
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Folder picker upload error: $e'), backgroundColor: Colors.red),
        );
      }
    }
  }

  void _openUploadPickerMenu() {
    showModalBottomSheet(
      context: context,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (ctx) => SafeArea(
        child: Wrap(
          key: const Key('sheet_upload_picker'),
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
              child: Text(
                'Upload to ${_currentPrefix.isEmpty ? _selectedBucket : "$_selectedBucket/$_currentPrefix"}',
                style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
              ),
            ),
            const Divider(),
            ListTile(
              key: const Key('btn_pick_files'),
              leading: const Icon(Icons.upload_file, color: Colors.blueAccent),
              title: const Text('Upload File(s)'),
              subtitle: const Text('Pick one or more files from your device to upload'),
              onTap: () {
                Navigator.of(ctx).pop();
                _pickFiles();
              },
            ),
            ListTile(
              key: const Key('btn_pick_folder'),
              leading: const Icon(Icons.drive_folder_upload, color: Colors.amber),
              title: const Text('Upload Folder'),
              subtitle: const Text('Pick an entire directory to upload recursively'),
              onTap: () {
                Navigator.of(ctx).pop();
                _pickFolder();
              },
            ),
            ListTile(
              key: const Key('btn_open_custom_payload'),
              leading: const Icon(Icons.security, color: Colors.teal),
              title: const Text('Cryptographic Payload Studio'),
              subtitle: const Text('Live Shannon entropy gauge, ChaCha20 encryption & slicing'),
              onTap: () {
                Navigator.of(ctx).pop();
                _showUploadDialog();
              },
            ),
          ],
        ),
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
      if (index >= 0 && index < _files.length) {
        final item = _files[index];
        final all = widget.session.listObjects();
        final globalIdx = all.indexWhere((o) => o.key == item.key);
        if (globalIdx >= 0) {
          final deleted = widget.session.removeObject(index: BigInt.from(globalIdx));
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
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Failed to remove object: $e'), backgroundColor: Colors.red),
        );
      }
    }
  }

  IconData _getFileIcon(String key) {
    final lower = key.toLowerCase();
    if (lower.endsWith('.txt') || lower.endsWith('.md') || lower.endsWith('.doc')) {
      return Icons.description_outlined;
    } else if (lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.svg')) {
      return Icons.image_outlined;
    } else if (lower.endsWith('.json') || lower.endsWith('.yaml') || lower.endsWith('.xml')) {
      return Icons.data_object_outlined;
    } else if (lower.endsWith('.zip') || lower.endsWith('.tar') || lower.endsWith('.gz')) {
      return Icons.folder_zip_outlined;
    } else {
      return Icons.lock;
    }
  }

  Widget _buildBreadcrumbs() {
    final segments = <MapEntry<String, String>>[];
    if (_currentPrefix.isNotEmpty) {
      final parts = _currentPrefix.split('/').where((p) => p.isNotEmpty).toList();
      String accumulated = '';
      for (final p in parts) {
        accumulated += '$p/';
        segments.add(MapEntry(p, accumulated));
      }
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: Theme.of(context).colorScheme.surfaceContainerHighest.withAlpha(50),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Theme.of(context).colorScheme.outlineVariant),
      ),
      child: Row(
        children: [
          if (_currentPrefix.isNotEmpty)
            Semantics(
              button: true,
              label: 'Navigate to parent folder',
              child: IconButton(
                key: const Key('btn_navigate_up'),
                icon: const Icon(Icons.arrow_upward, size: 20),
                tooltip: 'Up to parent folder',
                constraints: const BoxConstraints(minWidth: 40, minHeight: 40),
                onPressed: _navigateUp,
              ),
            ),
          InkWell(
            key: const Key('crumb_root'),
            onTap: () => _navigateToPrefix(''),
            borderRadius: BorderRadius.circular(4),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(Icons.inventory_2_outlined, size: 18, color: Colors.blueAccent),
                  const SizedBox(width: 4),
                  Text(
                    _selectedBucket.isNotEmpty ? _selectedBucket : 'root',
                    style: TextStyle(
                      fontWeight: _currentPrefix.isEmpty ? FontWeight.bold : FontWeight.normal,
                      color: _currentPrefix.isEmpty
                          ? Theme.of(context).colorScheme.primary
                          : Theme.of(context).colorScheme.onSurface,
                    ),
                  ),
                ],
              ),
            ),
          ),
          for (final seg in segments) ...[
            const Icon(Icons.chevron_right, size: 16, color: Colors.grey),
            InkWell(
              key: Key('crumb_${seg.key}'),
              onTap: () => _navigateToPrefix(seg.value),
              borderRadius: BorderRadius.circular(4),
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
                child: Text(
                  seg.key,
                  style: TextStyle(
                    fontWeight: seg.value == _currentPrefix ? FontWeight.bold : FontWeight.normal,
                    color: seg.value == _currentPrefix
                        ? Theme.of(context).colorScheme.primary
                        : Theme.of(context).colorScheme.onSurface,
                  ),
                ),
              ),
            ),
          ],
          const Spacer(),
          Semantics(
            button: true,
            label: 'Create new folder inside current prefix',
            child: OutlinedButton.icon(
              key: const Key('btn_new_folder'),
              style: OutlinedButton.styleFrom(
                minimumSize: const Size(120, 36),
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
              ),
              onPressed: _showNewFolderDialog,
              icon: const Icon(Icons.create_new_folder_outlined, size: 16),
              label: const Text('New Folder'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildUploadingFolderTile(UploadingFolderItem item) {
    final displayName = item.key.startsWith(_currentPrefix)
        ? item.key.substring(_currentPrefix.length)
        : item.key;
    final percent = (item.progress * 100).clamp(0, 100).toInt();

    return Semantics(
      container: true,
      label: 'Syncing folder $displayName with Autonomi network. Progress $percent percent. ${item.status}',
      child: Container(
        key: Key('tile_uploading_folder_${item.key}'),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        decoration: BoxDecoration(
          color: Theme.of(context).colorScheme.primaryContainer.withAlpha(30),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
            color: Theme.of(context).colorScheme.primary.withAlpha(80),
          ),
        ),
        margin: const EdgeInsets.symmetric(vertical: 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const SizedBox(
                  width: 24,
                  height: 24,
                  child: CircularProgressIndicator(strokeWidth: 2.5),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        displayName,
                        style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15),
                      ),
                      Text(
                        'Autonomi Network Sync ($percent%) • ${item.status}',
                        style: TextStyle(
                          fontSize: 12,
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                  decoration: BoxDecoration(
                    color: Theme.of(context).colorScheme.primary.withAlpha(40),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(
                    'Syncing',
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.bold,
                      color: Theme.of(context).colorScheme.primary,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            PulsingProgressBar(value: item.progress),
          ],
        ),
      ),
    );
  }

  Widget _buildFolderTile(int idx, String folder) {
    final displayName = folder.startsWith(_currentPrefix)
        ? folder.substring(_currentPrefix.length)
        : folder;

    return Semantics(
      container: true,
      button: true,
      label: 'Folder $displayName. Tap to open folder.',
      child: ListTile(
        key: Key('tile_folder_$idx'),
        leading: const Icon(Icons.folder, color: Colors.amber, size: 28),
        title: Text(
          displayName,
          style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 15),
        ),
        subtitle: Text(
          'Folder • S3 Path-style prefix ($folder)',
          style: const TextStyle(fontSize: 12),
        ),
        onTap: () => _navigateIntoFolder(folder),
        trailing: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Semantics(
              button: true,
              label: 'Delete folder $displayName and its contents',
              child: IconButton(
                key: Key('btn_delete_folder_$idx'),
                icon: const Icon(Icons.delete_outline, color: Colors.redAccent),
                tooltip: 'Delete folder $displayName',
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                onPressed: () => _deleteFolder(folder),
              ),
            ),
            const Icon(Icons.chevron_right, color: Colors.grey),
          ],
        ),
      ),
    );
  }

  Widget _buildObjectTile(int idx) {
    final item = _files[idx];
    final displayName = item.getDisplayName(prefix: _currentPrefix);
    final kbSize = (item.sizeBytes.toInt() / 1024).toStringAsFixed(2);
    final icon = _getFileIcon(item.key);

    return Semantics(
      container: true,
      label: 'Object $displayName, key ${item.key}, size $kbSize kilobytes, zero-knowledge encrypted',
      child: ListTile(
        key: Key('tile_object_$idx'),
        leading: Icon(icon, color: Colors.blueAccent),
        title: Text(displayName, style: const TextStyle(fontWeight: FontWeight.w600)),
        subtitle: Text('$kbSize KB • Autonomi Encrypted • ${item.key}'),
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
              label: 'Secure DRM preview for ${item.key}',
              child: IconButton(
                key: Key('btn_secure_preview_$idx'),
                icon: const Icon(Icons.shield_outlined, color: Colors.indigoAccent),
                tooltip: 'Secure DRM Preview',
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                onPressed: () => _previewObjectSecureDrm(item),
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
      key: const Key('view_storage_explorer'),
      body: SingleChildScrollView(
        key: const Key('view_bucket_explorer'),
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
                                  _currentPrefix = '';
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
                    Semantics(
                      button: true,
                      label: 'Open S3nomi Code Vault anti-exfiltration DRM viewer',
                      child: OutlinedButton.icon(
                        key: const Key('btn_open_code_vault'),
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(160, 48),
                          fixedSize: const Size.fromHeight(48),
                        ),
                        onPressed: () => _openSecureCodeVault(),
                        icon: const Icon(Icons.shield_outlined, color: Colors.blueAccent),
                        label: const Text('Code Vault (DRM)'),
                      ),
                    ),
                  ],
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

                // In-place Storage Contents Drag and Drop Target
                DropTarget(
                  onDragEntered: (detail) => setState(() => _isDragging = true),
                  onDragExited: (detail) => setState(() => _isDragging = false),
                  onDragDone: (detail) async {
                    setState(() => _isDragging = false);
                    final messenger = ScaffoldMessenger.of(context);
                    int uploadedCount = 0;
                    for (final xfile in detail.files) {
                      try {
                        if (xfile.path.isNotEmpty && Directory(xfile.path).existsSync()) {
                          final dir = Directory(xfile.path);
                          final baseDirName = dir.uri.pathSegments.where((s) => s.isNotEmpty).last;
                          final count = await _uploadDirectoryRecursive(dir.path, baseDirName);
                          uploadedCount += count;
                        } else {
                          Uint8List bytes;
                          if (xfile.path.isNotEmpty && File(xfile.path).existsSync()) {
                            bytes = await File(xfile.path).readAsBytes();
                          } else {
                            bytes = await xfile.readAsBytes();
                          }
                          final targetKey = '$_currentPrefix${xfile.name}';
                          await _uploadBytes(targetKey, bytes);
                          uploadedCount++;
                        }
                      } catch (e) {
                        debugPrint('Error reading dropped item: $e');
                      }
                    }
                    _loadStateFromRust();
                    if (!context.mounted) return;
                    messenger.hideCurrentSnackBar();
                    messenger.showSnackBar(
                      SnackBar(
                        key: const Key('snackbar_drop_success'),
                        content: Text('Uploaded $uploadedCount item(s) directly into "${_currentPrefix.isEmpty ? 'root' : _currentPrefix}"!'),
                        backgroundColor: Colors.green,
                      ),
                    );
                    AppAccessibility.announce(
                      context,
                      'Uploaded $uploadedCount item(s) via drag-and-drop into ${_currentPrefix.isEmpty ? "root" : _currentPrefix}',
                    );
                  },
                  child: AnimatedContainer(
                    duration: const Duration(milliseconds: 200),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(
                        color: _isDragging
                            ? Theme.of(context).colorScheme.primary
                            : Colors.transparent,
                        width: _isDragging ? 2.5 : 1.0,
                      ),
                      color: _isDragging
                          ? Theme.of(context).colorScheme.primaryContainer.withAlpha(40)
                          : Colors.transparent,
                    ),
                    padding: const EdgeInsets.all(6.0),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (_isDragging)
                          Container(
                            padding: const EdgeInsets.symmetric(vertical: 12),
                            margin: const EdgeInsets.only(bottom: 12),
                            decoration: BoxDecoration(
                              color: Theme.of(context).colorScheme.primaryContainer.withAlpha(140),
                              borderRadius: BorderRadius.circular(8),
                            ),
                            child: Row(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(Icons.file_download, color: Theme.of(context).colorScheme.primary),
                                const SizedBox(width: 8),
                                Text(
                                  'Drop to upload into ${_currentPrefix.isEmpty ? "root" : _currentPrefix}',
                                  style: TextStyle(
                                    fontWeight: FontWeight.bold,
                                    color: Theme.of(context).colorScheme.primary,
                                  ),
                                ),
                              ],
                            ),
                          ),

                        // S3 Path-style Breadcrumbs Bar
                        _buildBreadcrumbs(),
                        const SizedBox(height: 16),

                        // Storage Contents List Header
                        Semantics(
                          header: true,
                          child: Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Expanded(
                                child: Text(
                                  _currentPrefix.isEmpty
                                      ? 'Root Contents in $_selectedBucket (${_subfolders.length} folders, ${_files.length} files)'
                                      : 'Contents in $_selectedBucket/$_currentPrefix (${_subfolders.length} folders, ${_files.length} files)',
                                  style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
                                ),
                              ),
                              Semantics(
                                button: true,
                                label: 'Refresh storage objects list',
                                child: IconButton(
                                  icon: const Icon(Icons.refresh),
                                  tooltip: 'Refresh objects list',
                                  onPressed: () {
                                    _loadStateFromRust();
                                    if (mounted) {
                                      AppAccessibility.announce(context, 'Storage objects refreshed');
                                    }
                                  },
                                ),
                              ),
                            ],
                          ),
                        ),
                        const Divider(),

                        if (_subfolders.isEmpty && _files.isEmpty && _uploadingFolders.isEmpty)
                          const Padding(
                            padding: EdgeInsets.all(32.0),
                            child: Center(
                              child: Text('This folder is empty. Drag and drop files/folders here or use the Upload button below.'),
                            ),
                          )
                        else
                          Column(
                            children: [
                              for (final uploading in _uploadingFolders) ...[
                                _buildUploadingFolderTile(uploading),
                                const SizedBox(height: 6),
                              ],
                              for (int idx = 0; idx < _subfolders.length; idx++) ...[
                                if (idx > 0 || _uploadingFolders.isNotEmpty) const Divider(height: 1),
                                _buildFolderTile(idx, _subfolders[idx]),
                              ],
                              if ((_subfolders.isNotEmpty || _uploadingFolders.isNotEmpty) && _files.isNotEmpty)
                                const Divider(height: 8, thickness: 1),
                              for (int idx = 0; idx < _files.length; idx++) ...[
                                if (idx > 0 || _subfolders.isNotEmpty || _uploadingFolders.isNotEmpty) const Divider(height: 1),
                                _buildObjectTile(idx),
                              ],
                            ],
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
      floatingActionButton: FloatingActionButton.extended(
        key: const Key('fab_upload'),
        tooltip: 'Upload to bucket $_selectedBucket',
        onPressed: _openUploadPickerMenu,
        icon: const Icon(Icons.file_upload),
        label: const Text('Upload'),
      ),
    );
  }
}
