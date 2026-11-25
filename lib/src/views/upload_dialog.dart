import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:material_ui/material_ui.dart';

import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';
import '../utils/accessibility.dart';
import '../utils/android_saf_bridge.dart';
import '../utils/apple_storage_bridge.dart';
import '../utils/platform_io.dart';
import '../utils/s3nomi_error_formatter.dart';

class UploadDialog extends StatefulWidget {
  final String bucket;
  final String prefix;
  final S3NomiSession session;
  final Function(ObjectMetadata item) onUploaded;
  final FocusNode? returnFocusNode;

  const UploadDialog({
    super.key,
    required this.bucket,
    this.prefix = '',
    required this.session,
    required this.onUploaded,
    this.returnFocusNode,
  });

  @override
  State<UploadDialog> createState() => _UploadDialogState();
}

class _UploadDialogState extends State<UploadDialog> {
  late final TextEditingController _keyCtrl;
  final _keyFocusNode = FocusNode();
  final _browseButtonFocusNode = FocusNode();
  FocusNode? _previousFocusNode;
  final _contentCtrl = TextEditingController(
    text:
        'This is plaintext company data that must never be sent in the clear.',
  );
  final _localFileCtrl = TextEditingController();

  S3NomiPayload? _payload;
  double _entropy = 0.0;
  bool _isEntropyValid = false;
  bool _isEncrypted = false;
  bool _isExternalPayloadLoaded = false;
  bool _isPickingFile = false;
  bool _isPreparingCrypto = false;
  bool _isUploading = false;
  String? _blake3Hash;
  String? _sliceInfo;

  bool get _isBusy => _isUploading || _isPreparingCrypto || _isPickingFile;

  int get _maxPayloadStudioBytes => S3NomiPayload.maxBufferBytes().toInt();

  @override
  void initState() {
    super.initState();
    _previousFocusNode =
        widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
    final defaultKey = widget.prefix.isNotEmpty
        ? (widget.prefix.endsWith('/')
              ? '${widget.prefix}confidential_document.txt'
              : '${widget.prefix}/confidential_document.txt')
        : 'confidential_document.txt';
    _keyCtrl = TextEditingController(text: defaultKey);
    _recomputePayload();
  }

  void _closeDialog() {
    if (_isUploading && !widget.session.isDisposed) {
      widget.session.cancelActiveTransfers();
    }
    Navigator.of(context).pop();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    if (_isUploading || _isPreparingCrypto || _isPickingFile) {
      if (_isUploading && !widget.session.isDisposed) {
        widget.session.cancelActiveTransfers();
      }
    } else {
      final prev = _payload;
      _payload = null;
      if (prev != null && !prev.isDisposed) {
        prev.dispose();
      }
    }
    _keyCtrl.dispose();
    _keyFocusNode.dispose();
    _browseButtonFocusNode.dispose();
    _contentCtrl.dispose();
    _localFileCtrl.dispose();
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  void _disposePayloadOnUnmount() {
    final prev = _payload;
    _payload = null;
    if (prev != null && !prev.isDisposed) {
      prev.dispose();
    }
  }

  void _replacePayload(S3NomiPayload nextPayload) {
    final prev = _payload;
    _payload = nextPayload;
    if (prev != null && !identical(prev, nextPayload) && !prev.isDisposed) {
      prev.dispose();
    }
  }

  Future<bool> _encryptPayloadEnvelope(S3NomiPayload payload) async {
    if (!widget.session.hasCachedVaultKey() && !isFlutterTestEnvironment()) {
      await widget.session.warmVaultKey();
    }
    if (!mounted || widget.session.isDisposed || payload.isDisposed) {
      return false;
    }
    widget.session.encryptPayloadEnvelope(payload: payload);
    return true;
  }

  void _showPayloadTooLargeError(String fileName, int sizeBytes) {
    if (!mounted) return;
    final l10n = context.l10n;
    final maxMb = _maxPayloadStudioBytes ~/ (1024 * 1024);
    final actualMb = (sizeBytes / (1024 * 1024)).ceil();
    final effectiveMb = actualMb <= maxMb ? maxMb + 1 : actualMb;
    final msg = l10n.payloadStudioFileTooLargeError(
      fileName,
      effectiveMb,
      maxMb,
    );
    AppAccessibility.announce(context, msg);
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          key: const Key('snackbar_local_file_error'),
          content: Text(msg),
          backgroundColor: Colors.red,
        ),
      );
  }

  void _commitLoadedFilePayload({
    required S3NomiPayload payload,
    required String fileName,
    required String displayPathOrName,
  }) {
    final l10n = context.l10n;
    final fullKey = widget.prefix.isNotEmpty
        ? (widget.prefix.endsWith('/')
              ? '${widget.prefix}$fileName'
              : '${widget.prefix}/$fileName')
        : fileName;
    final len = payload.len().toInt();
    final entropy = payload.computeEntropy();
    final valid = payload.isEntropyValid();
    final hash = payload.blake3Digest();

    setState(() {
      _replacePayload(payload);
      _isExternalPayloadLoaded = true;
      _localFileCtrl.text = displayPathOrName;
      _keyCtrl.text = fullKey;
      _contentCtrl.text = l10n.zeroCopyFileLoadedPlaceholder(len, fileName);
      _entropy = entropy;
      _isEntropyValid = valid;
      _isEncrypted = false;
      _blake3Hash = hash;
      _sliceInfo = null;
    });

    if (mounted) {
      AppAccessibility.announce(
        context,
        l10n.loadedFileAnnouncement(
          fileName,
          len,
          hash.length > 12 ? hash.substring(0, 12) : hash,
        ),
      );
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(
            key: const Key('snackbar_local_file_loaded'),
            content: Text(l10n.loadedFileSnackbar(fileName, len)),
            backgroundColor: Colors.teal,
          ),
        );
    }
  }

  void _recomputePayload() {
    if (_isBusy || _isExternalPayloadLoaded) return;
    final bytes = Uint8List.fromList(utf8.encode(_contentCtrl.text));
    if (bytes.length > _maxPayloadStudioBytes) {
      final overLen = bytes.length;
      bytes.fillRange(0, bytes.length, 0);
      _showPayloadTooLargeError('text', overLen);
      return;
    }

    final S3NomiPayload payload;
    try {
      payload = S3NomiPayload.fromBytesChecked(data: bytes);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
    final entropy = payload.computeEntropy();
    final valid = payload.isEntropyValid();
    final hash = payload.blake3Digest();

    setState(() {
      _replacePayload(payload);
      _entropy = entropy;
      _isEncrypted = false;
      _isEntropyValid = valid;
      _blake3Hash = hash;
      _sliceInfo = null;
    });
  }

  void _clearExternalPayload() {
    if (_isBusy) return;
    setState(() {
      _isExternalPayloadLoaded = false;
      _contentCtrl.clear();
      _sliceInfo = null;
    });
    _recomputePayload();
  }

  Future<void> _generateRandomPayload() async {
    if (_isBusy) return;
    final l10n = context.l10n;
    S3NomiPayload? payload;
    setState(() {
      _isPreparingCrypto = true;
    });
    try {
      payload = S3NomiPayload.randomBytes(len: BigInt.from(4096));
      final encryptedOk = await _encryptPayloadEnvelope(payload);
      if (!encryptedOk || !mounted) {
        if (!payload.isDisposed) {
          payload.dispose();
        }
        payload = null;
        return;
      }
      final entropy = payload.computeEntropy();
      final valid = payload.isEntropyValid();
      final hash = payload.blake3Digest();
      final committed = payload;
      payload = null;

      setState(() {
        _replacePayload(committed);
        _isExternalPayloadLoaded = true;
        _contentCtrl.text = l10n.randomPayloadPlaceholder;
        _entropy = entropy;
        _isEntropyValid = valid;
        _isEncrypted = true;
        _blake3Hash = hash;
        _sliceInfo = null;
        _isPreparingCrypto = false;
      });
      if (mounted) {
        AppAccessibility.announce(
          context,
          l10n.generatedRandomPayloadAnnouncement(entropy.toStringAsFixed(4)),
        );
      }
    } catch (e) {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
      }
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_encryption_error'),
              content: Text(
                l10n.failedGenerateRandomBytesError(
                  S3nomiErrorFormatter.format(e, l10n),
                ),
              ),
              backgroundColor: Colors.red,
            ),
          );
      }
    } finally {
      if (mounted) {
        if (_isPreparingCrypto) {
          setState(() {
            _isPreparingCrypto = false;
          });
        }
      } else {
        _isPreparingCrypto = false;
        _disposePayloadOnUnmount();
      }
    }
  }

  Future<Uint8List?> _readBoundedStreamBytes(
    Stream<List<int>> stream, {
    required String fileName,
    required int maxBytes,
  }) async {
    final chunks = <Uint8List>[];
    int total = 0;
    bool exceeded = false;
    try {
      await for (final seg in stream) {
        if (seg.isEmpty) continue;
        total += seg.length;
        if (total > maxBytes) {
          exceeded = true;
          break;
        }
        chunks.add(Uint8List.fromList(seg));
      }
      if (exceeded) {
        _showPayloadTooLargeError(fileName, total);
        return null;
      }
      final merged = Uint8List(total);
      int offset = 0;
      for (final c in chunks) {
        merged.setRange(offset, offset + c.length, c);
        offset += c.length;
      }
      return merged;
    } finally {
      for (final c in chunks) {
        c.fillRange(0, c.length, 0);
      }
    }
  }

  Future<void> _browseLocalFile() async {
    if (_isBusy) return;
    final l10n = context.l10n;
    final maxBytes = _maxPayloadStudioBytes;
    setState(() {
      _isPickingFile = true;
    });

    S3NomiPayload? payload;
    String? pickedPathForScrub;
    try {
      if (kIsWeb) {
        final webPicked = await pickFilesForUploadOnWeb(allowMultiple: false);
        if (!mounted || webPicked == null || webPicked.isEmpty) {
          return;
        }
        final webFile = webPicked.first;
        final fileName = webFile.relPath;
        if (webFile.sizeBytes > maxBytes) {
          _showPayloadTooLargeError(fileName, webFile.sizeBytes);
          return;
        }
        final bytes = await _readBoundedStreamBytes(
          webFile.openRead(0, webFile.sizeBytes),
          fileName: fileName,
          maxBytes: maxBytes,
        );
        if (bytes == null) return;
        try {
          if (!mounted) return;
          payload = S3NomiPayload.fromBytesChecked(data: bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
        final committed = payload;
        payload = null;
        _isPickingFile = false;
        _commitLoadedFilePayload(
          payload: committed,
          fileName: fileName,
          displayPathOrName: fileName,
        );
        return;
      }

      final picked = await FilePicker.pickFile(
        dialogTitle: l10n.browseLocalFileDialogTitle,
      );
      if (picked == null) {
        return;
      }
      pickedPathForScrub = picked.path;
      if (!mounted) {
        return;
      }

      final rawPath = picked.path;
      final fallbackParts = (rawPath ?? '')
          .split(RegExp(r'[/\\]'))
          .where((p) => p.isNotEmpty)
          .toList();
      final fileName = picked.name.isNotEmpty
          ? picked.name
          : (fallbackParts.isNotEmpty ? fallbackParts.last : 'payload.bin');

      final syncLen = picked.lengthSync();
      if (syncLen != null && syncLen > maxBytes) {
        _showPayloadTooLargeError(fileName, syncLen);
        return;
      }

      String displayPathOrName = fileName;
      if (rawPath != null && rawPath.isNotEmpty) {
        final diskLen = localFileLengthSync(rawPath);
        if (diskLen > maxBytes) {
          _showPayloadTooLargeError(fileName, diskLen);
          return;
        }
        payload = S3NomiPayload.fromFile(filePath: rawPath);
        final normPath = rawPath.replaceAll('\\', '/');
        final isMobilePickerTemp =
            (AndroidSafBridge.isAndroidPlatform &&
                normPath.contains('/file_picker/')) ||
            (AppleStorageBridge.isIOSPlatform &&
                normPath.contains('/flutter_file_picker/'));
        displayPathOrName = isMobilePickerTemp ? fileName : rawPath;
      } else {
        final asyncLen = await picked.length();
        if (!mounted) return;
        if (asyncLen != null && asyncLen > maxBytes) {
          _showPayloadTooLargeError(fileName, asyncLen);
          return;
        }
        final bytes = await _readBoundedStreamBytes(
          picked.readAsByteStream(),
          fileName: fileName,
          maxBytes: maxBytes,
        );
        if (bytes == null) return;
        try {
          if (!mounted) return;
          payload = S3NomiPayload.fromBytesChecked(data: bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
      }

      if (!mounted) return;
      final committed = payload;
      payload = null;
      _isPickingFile = false;
      _commitLoadedFilePayload(
        payload: committed,
        fileName: fileName,
        displayPathOrName: displayPathOrName,
      );
    } catch (e) {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
        payload = null;
      }
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_local_file_error'),
              content: Text(
                context.l10n.errorReadingFile(
                  S3nomiErrorFormatter.format(e, context.l10n),
                ),
              ),
              backgroundColor: Colors.red,
            ),
          );
      }
    } finally {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
      }
      if (pickedPathForScrub != null && pickedPathForScrub.isNotEmpty) {
        await AndroidSafBridge.wipeAndClearAndroidPickedFiles(<String?>[
          pickedPathForScrub,
        ]);
        await AppleStorageBridge.wipeAndClearIOSPickedFiles(<String?>[
          pickedPathForScrub,
        ]);
      }
      if (mounted) {
        if (_isPickingFile) {
          setState(() {
            _isPickingFile = false;
          });
        }
        AppAccessibility.restoreFocus(_browseButtonFocusNode, null);
      } else {
        _isPickingFile = false;
        _disposePayloadOnUnmount();
      }
    }
  }

  void _loadLocalFile() {
    if (_isBusy) return;
    final l10n = context.l10n;
    final filePath = _localFileCtrl.text;
    if (filePath.trim().isEmpty) return;
    final maxBytes = _maxPayloadStudioBytes;
    S3NomiPayload? payload;
    try {
      if (!localFileExistsSync(filePath)) {
        if (mounted) {
          ScaffoldMessenger.of(context)
            ..hideCurrentSnackBar()
            ..showSnackBar(
              SnackBar(
                key: const Key('snackbar_local_file_error'),
                content: Text(l10n.fileNotFoundError(filePath)),
                backgroundColor: Colors.red,
              ),
            );
        }
        return;
      }
      final parts = filePath
          .split(RegExp(r'[/\\]'))
          .where((p) => p.isNotEmpty)
          .toList();
      final fileName = parts.isNotEmpty ? parts.last : filePath;

      final diskLen = localFileLengthSync(filePath);
      if (diskLen > maxBytes) {
        _showPayloadTooLargeError(fileName, diskLen);
        return;
      }

      if (kIsWeb) {
        final bytes = readLocalFileBytesSync(filePath);
        try {
          if (bytes.length > maxBytes) {
            _showPayloadTooLargeError(fileName, bytes.length);
            return;
          }
          payload = S3NomiPayload.fromBytesChecked(data: bytes);
        } finally {
          bytes.fillRange(0, bytes.length, 0);
        }
      } else {
        payload = S3NomiPayload.fromFile(filePath: filePath);
      }
      final committed = payload;
      payload = null;
      _commitLoadedFilePayload(
        payload: committed,
        fileName: fileName,
        displayPathOrName: filePath,
      );
    } catch (e) {
      if (payload != null && !payload.isDisposed) {
        payload.dispose();
      }
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_local_file_error'),
              content: Text(
                l10n.errorReadingFile(S3nomiErrorFormatter.format(e, l10n)),
              ),
              backgroundColor: Colors.red,
            ),
          );
      }
    }
  }

  Future<bool> _performEncryptInPlace() async {
    if (_payload == null || _payload!.isDisposed) return false;
    if (_isEncrypted) return true;
    final l10n = context.l10n;
    final targetPayload = _payload!;

    try {
      final encryptedOk = await _encryptPayloadEnvelope(targetPayload);
      if (!encryptedOk ||
          !mounted ||
          !identical(_payload, targetPayload) ||
          targetPayload.isDisposed) {
        return false;
      }
      final entropy = targetPayload.computeEntropy();
      final valid = targetPayload.isEntropyValid();
      final hash = targetPayload.blake3Digest();

      setState(() {
        _isEncrypted = true;
        _entropy = entropy;
        _isEntropyValid = valid;
        _blake3Hash = hash;
        _sliceInfo = null;
      });
      if (mounted) {
        AppAccessibility.announce(
          context,
          l10n.payloadEncryptedAnnouncement(entropy.toStringAsFixed(4)),
        );
      }
      return true;
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_encryption_error'),
              content: Text(
                l10n.encryptionErrorSnackbar(
                  S3nomiErrorFormatter.format(e, l10n),
                ),
              ),
              backgroundColor: Colors.red,
            ),
          );
      }
      return false;
    }
  }

  Future<void> _encryptInPlace() async {
    if (_isBusy || _payload == null || _isEncrypted) return;
    setState(() {
      _isPreparingCrypto = true;
    });
    try {
      await _performEncryptInPlace();
    } finally {
      if (mounted) {
        setState(() {
          _isPreparingCrypto = false;
        });
      } else {
        _isPreparingCrypto = false;
        _disposePayloadOnUnmount();
      }
    }
  }

  void _sliceChunkTest() {
    if (_isBusy || _payload == null) return;
    final l10n = context.l10n;
    S3NomiPayload? chunk;
    try {
      chunk = _payload!.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(256),
      );
      final chunkHash = chunk.blake3Digest();
      chunk.dispose();
      chunk = null;
      final prefix = chunkHash.length > 12
          ? chunkHash.substring(0, 12)
          : chunkHash;
      final info = l10n.createdOpaqueChunkInfo(prefix);
      setState(() {
        _sliceInfo = info;
      });
      if (mounted) {
        AppAccessibility.announce(context, info);
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(info)));
      }
    } catch (e) {
      if (chunk != null && !chunk.isDisposed) {
        chunk.dispose();
      }
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              l10n.chunkSlicingError(S3nomiErrorFormatter.format(e, l10n)),
            ),
            backgroundColor: Colors.red,
          ),
        );
      }
    }
  }

  Future<void> _submitUpload() async {
    if (_isBusy) return;
    final l10n = context.l10n;
    if (!_isEntropyValid || _payload == null) {
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();
      messenger.showSnackBar(
        SnackBar(
          key: const Key('snackbar_entropy_warning'),
          content: Text(l10n.cannotUploadLowEntropySnackbar),
          backgroundColor: Colors.red,
        ),
      );
      return;
    }

    final rawKey = _keyCtrl.text;
    final key = rawKey.replaceFirst(RegExp(r'^/+'), '');
    try {
      validateObjectKey(key: rawKey);
      validateObjectKey(key: key);
      if (key.endsWith('/')) {
        throw const S3nomiError(
          code: S3nomiErrorCode.invalidObjectKey,
          message:
              'Object key cannot end with "/" when uploading a file payload',
        );
      }
      if (key == '.s3nomi-vault-canary.v3') {
        throw const S3nomiError(
          code: S3nomiErrorCode.invalidObjectKey,
          message: "Reserved system key '.s3nomi-vault-canary.v3' cannot be modified directly",
        );
      }
    } catch (e) {
      final cleanErr = S3nomiErrorFormatter.format(e, l10n);
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();
      messenger.showSnackBar(
        SnackBar(
          key: const Key('snackbar_invalid_object_key'),
          content: Text(l10n.invalidObjectKeySnackbar(cleanErr)),
          backgroundColor: Colors.red,
        ),
      );
      _keyFocusNode.requestFocus();
      return;
    }

    if (!widget.session.hasVaultKey()) {
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();
      messenger.showSnackBar(
        SnackBar(
          key: const Key('snackbar_encryption_error'),
          content: Text(
            l10n.encryptionErrorSnackbar(l10n.missingPassphraseError),
          ),
          backgroundColor: Colors.red,
        ),
      );
      return;
    }

    setState(() {
      _isUploading = true;
    });

    try {
      if (!_isEncrypted) {
        final encrypted = await _performEncryptInPlace();
        if (!encrypted ||
            !mounted ||
            !_isEncrypted ||
            !_isEntropyValid ||
            _payload == null ||
            _payload!.isDisposed) {
          if (mounted) {
            setState(() {
              _isUploading = false;
            });
          }
          return;
        }
      }

      final item = await widget.session.uploadPayload(
        key: key,
        payload: _payload!,
        bucket: widget.bucket,
      );

      if (!mounted) return;
      _isUploading = false;
      widget.onUploaded(item);
      if (mounted) {
        _closeDialog();
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _isUploading = false;
        });
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            key: const Key('snackbar_upload_error'),
            content: Text(
              context.l10n.uploadPreparationFailedSnackbar(
                S3nomiErrorFormatter.format(e, context.l10n),
              ),
            ),
            backgroundColor: Colors.red,
          ),
        );
      }
    } finally {
      if (!mounted) {
        _isUploading = false;
        _disposePayloadOnUnmount();
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return Dialog(
      key: const Key('dialog_upload'),
      backgroundColor: Colors.transparent,
      insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 24),
      child: Material(
        color: Theme.of(context).colorScheme.surface,
        elevation: 12,
        shadowColor: Colors.black54,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: BorderSide(
            color: Theme.of(context).colorScheme.outlineVariant,
            width: 1,
          ),
        ),
        clipBehavior: Clip.antiAlias,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 650),
          child: Padding(
            padding: const EdgeInsets.all(24.0),
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Expanded(
                        child: Semantics(
                          header: true,
                          child: Text(
                            l10n.uploadObjectToBucketTitle(widget.bucket),
                            style: const TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.bold,
                            ),
                          ),
                        ),
                      ),
                      Semantics(
                        button: true,
                        label: l10n.closeUploadDialogSemantic,
                        child: IconButton(
                          key: const Key('btn_close_upload_dialog'),
                          icon: const Icon(Icons.close),
                          tooltip: l10n.closeDialogTooltip,
                          constraints: const BoxConstraints(
                            minWidth: 48,
                            minHeight: 48,
                          ),
                          onPressed: _closeDialog,
                        ),
                      ),
                    ],
                  ),
                  const Divider(),
                  const SizedBox(height: 12),
                  Semantics(
                    label: l10n.objectKeyNameSemantic,
                    textField: true,
                    child: TextField(
                      key: const Key('input_object_name'),
                      controller: _keyCtrl,
                      focusNode: _keyFocusNode,
                      enabled: !_isBusy,
                      textInputAction: TextInputAction.next,
                      decoration: InputDecoration(
                        labelText: l10n.objectKeyNameLabel,
                        helperText: l10n.objectKeyMetadataWarningHelper,
                        helperMaxLines: 5,
                        border: const OutlineInputBorder(),
                        prefixIcon: const Icon(
                          Icons.insert_drive_file_outlined,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  Semantics(
                    label: l10n.payloadDataSemantic,
                    textField: true,
                    child: TextField(
                      key: const Key('input_payload_content'),
                      controller: _contentCtrl,
                      enabled: !_isBusy,
                      readOnly: _isExternalPayloadLoaded,
                      maxLines: 3,
                      textInputAction: TextInputAction.done,
                      onChanged: (_) => _recomputePayload(),
                      decoration: InputDecoration(
                        labelText: l10n.payloadDataLabel,
                        border: const OutlineInputBorder(),
                        suffixIcon: _isExternalPayloadLoaded
                            ? IconButton(
                                key: const Key('btn_clear_external_payload'),
                                tooltip: l10n.clearExternalPayloadTooltip,
                                constraints: const BoxConstraints(
                                  minWidth: 48,
                                  minHeight: 48,
                                ),
                                icon: const Icon(Icons.clear),
                                onPressed: _isBusy
                                    ? null
                                    : _clearExternalPayload,
                              )
                            : null,
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),

                  // Local File Loader (native browse picker + manual path input across all platforms)
                  LayoutBuilder(
                    builder: (loaderCtx, loaderConstraints) {
                      final scaledFont = MediaQuery.textScalerOf(loaderCtx)
                          .scale(14.0);
                      final stackFieldAboveButtons =
                          loaderConstraints.maxWidth < 520 || scaledFont > 18.0;
                      final stackButtonsVertically =
                          loaderConstraints.maxWidth < 360 || scaledFont > 20.0;
                      final buttonMinHeight = stackFieldAboveButtons
                          ? 48.0
                          : 56.0;

                      final pathField = Semantics(
                        label: l10n.loadLocalFileSemantic,
                        textField: true,
                        child: TextField(
                          key: const Key('input_local_file_path'),
                          controller: _localFileCtrl,
                          enabled: !_isBusy,
                          textInputAction: TextInputAction.done,
                          onSubmitted: _isBusy ? null : (_) => _loadLocalFile(),
                          decoration: InputDecoration(
                            labelText: l10n.localFilePathLabel,
                            hintText: l10n.localFilePathHint,
                            border: const OutlineInputBorder(),
                            prefixIcon: const Icon(Icons.folder_open),
                          ),
                        ),
                      );
                      final browseButton = Semantics(
                        button: true,
                        label: l10n.browseLocalFileSemantic,
                        child: OutlinedButton(
                          key: const Key('btn_browse_local_file'),
                          focusNode: _browseButtonFocusNode,
                          style: OutlinedButton.styleFrom(
                            minimumSize: Size(120, buttonMinHeight),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 14,
                              vertical: 10,
                            ),
                          ),
                          onPressed: _isBusy ? null : _browseLocalFile,
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.folder_open_outlined),
                              const SizedBox(width: 8),
                              Flexible(child: Text(l10n.browseFileButton)),
                            ],
                          ),
                        ),
                      );
                      final loadButton = Semantics(
                        button: true,
                        label: l10n.loadLocalFileActionSemantic,
                        child: ElevatedButton(
                          key: const Key('btn_load_local_file'),
                          style: ElevatedButton.styleFrom(
                            minimumSize: Size(120, buttonMinHeight),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 16,
                              vertical: 10,
                            ),
                          ),
                          onPressed: _isBusy ? null : _loadLocalFile,
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.file_open),
                              const SizedBox(width: 8),
                              Flexible(child: Text(l10n.loadFileButton)),
                            ],
                          ),
                        ),
                      );

                      if (stackFieldAboveButtons) {
                        return Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            pathField,
                            const SizedBox(height: 8),
                            if (stackButtonsVertically) ...[
                              browseButton,
                              const SizedBox(height: 8),
                              loadButton,
                            ] else
                              Row(
                                children: [
                                  Expanded(child: browseButton),
                                  const SizedBox(width: 8),
                                  Expanded(child: loadButton),
                                ],
                              ),
                          ],
                        );
                      }
                      return Row(
                        children: [
                          Expanded(child: pathField),
                          const SizedBox(width: 8),
                          browseButton,
                          const SizedBox(width: 8),
                          loadButton,
                        ],
                      );
                    },
                  ),
                  const SizedBox(height: 16),

                  // Live Entropy Meter
                  Builder(
                    builder: (gaugeCtx) {
                      final isDark =
                          Theme.of(gaugeCtx).brightness == Brightness.dark;
                      final validFg = isDark
                          ? Colors.greenAccent.shade200
                          : Colors.green.shade900;
                      final warnFg = isDark
                          ? Colors.orangeAccent.shade100
                          : Colors.deepOrange.shade900;
                      return Semantics(
                        container: true,
                        liveRegion: true,
                        label: l10n.entropyInspectionSemantic(
                          _entropy.toStringAsFixed(4),
                          _isEntropyValid
                              ? l10n.entropyCompliantSemanticSuffix
                              : l10n.entropyWarningSemanticSuffix,
                        ),
                        child: Container(
                          key: const Key('entropy_gauge'),
                          padding: const EdgeInsets.all(16),
                          decoration: BoxDecoration(
                            color: _isEntropyValid
                                ? Colors.green.withAlpha(25)
                                : Colors.orange.withAlpha(25),
                            borderRadius: BorderRadius.circular(12),
                            border: Border.all(
                              color: _isEntropyValid ? validFg : warnFg,
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Wrap(
                                alignment: WrapAlignment.spaceBetween,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                runSpacing: 4,
                                children: [
                                  Text(
                                    l10n.shannonEntropyInspectionLabel,
                                    style: const TextStyle(
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                  Text(
                                    l10n.entropyBitsPerByteValue(
                                      _entropy.toStringAsFixed(4),
                                    ),
                                    key: const Key('entropy_value_text'),
                                    style: TextStyle(
                                      fontWeight: FontWeight.bold,
                                      color: _isEntropyValid ? validFg : warnFg,
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 8),
                              Semantics(
                                label: l10n.entropyProgressMeterSemantic,
                                value:
                                    '${((_entropy / 8.0) * 100).toStringAsFixed(0)}%',
                                child: LinearProgressIndicator(
                                  key: const Key('entropy_progress_bar'),
                                  value: (_entropy / 8.0).clamp(0.0, 1.0),
                                  backgroundColor: Colors.grey.shade300,
                                  color: _isEntropyValid ? validFg : warnFg,
                                  minHeight: 10,
                                ),
                              ),
                              const SizedBox(height: 12),
                              if (!_isEntropyValid)
                                Row(
                                  key: const Key('entropy_warning_badge'),
                                  children: [
                                    Icon(
                                      Icons.warning_amber_rounded,
                                      color: warnFg,
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        l10n.entropyBelowThresholdWarning,
                                        style: TextStyle(
                                          color: warnFg,
                                          fontSize: 12,
                                        ),
                                      ),
                                    ),
                                  ],
                                )
                              else
                                Row(
                                  key: const Key('entropy_success_badge'),
                                  children: [
                                    Icon(Icons.check_circle, color: validFg),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        l10n.entropyCompliantSuccess,
                                        style: TextStyle(
                                          color: validFg,
                                          fontSize: 12,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                            ],
                          ),
                        ),
                      );
                    },
                  ),
                  const SizedBox(height: 16),

                  // Cryptographic Controls
                  Wrap(
                    spacing: 12,
                    runSpacing: 12,
                    children: [
                      Semantics(
                        button: true,
                        label: l10n.encryptInRustSemantic,
                        child: ElevatedButton(
                          key: const Key('btn_encrypt'),
                          style: ElevatedButton.styleFrom(
                            minimumSize: const Size(180, 48),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 16,
                              vertical: 10,
                            ),
                          ),
                          onPressed: _isBusy ? null : _encryptInPlace,
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.enhanced_encryption),
                              const SizedBox(width: 8),
                              Flexible(child: Text(l10n.encryptInRustButton)),
                            ],
                          ),
                        ),
                      ),
                      Semantics(
                        button: true,
                        label: l10n.generateRandomBinarySemantic,
                        child: OutlinedButton(
                          key: const Key('btn_generate_random'),
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(180, 48),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 16,
                              vertical: 10,
                            ),
                          ),
                          onPressed: _isBusy ? null : _generateRandomPayload,
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.casino_outlined),
                              const SizedBox(width: 8),
                              Flexible(
                                child: Text(l10n.generateRandomBinaryButton),
                              ),
                            ],
                          ),
                        ),
                      ),
                      Semantics(
                        button: true,
                        label: l10n.sliceOpaqueChunkSemantic,
                        child: OutlinedButton(
                          key: const Key('btn_slice_chunk'),
                          style: OutlinedButton.styleFrom(
                            minimumSize: const Size(180, 48),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 16,
                              vertical: 10,
                            ),
                          ),
                          onPressed: _isBusy ? null : _sliceChunkTest,
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.content_cut),
                              const SizedBox(width: 8),
                              Flexible(
                                child: Text(l10n.sliceOpaqueChunkButton),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                  if (_sliceInfo != null) ...[
                    const SizedBox(height: 12),
                    Semantics(
                      label: _sliceInfo!,
                      child: Text(
                        _sliceInfo!,
                        key: const Key('text_slice_chunk_info'),
                        style: TextStyle(
                          fontSize: 12,
                          color: Theme.of(context).brightness == Brightness.dark
                              ? Colors.tealAccent.shade200
                              : Colors.teal.shade800,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                  const SizedBox(height: 20),
                  if (_blake3Hash != null)
                    Semantics(
                      label: l10n.payloadBlake3HashSemantic(_blake3Hash!),
                      child: Text(
                        l10n.blake3HashLabel(_blake3Hash!),
                        key: const Key('text_blake3_hash'),
                        style: TextStyle(
                          fontSize: 11,
                          fontFamily: 'monospace',
                          color: Theme.of(context).brightness == Brightness.dark
                              ? Colors.grey.shade300
                              : Colors.grey.shade800,
                        ),
                      ),
                    ),
                  const SizedBox(height: 16),
                  Wrap(
                    alignment: WrapAlignment.end,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: 12,
                    runSpacing: 8,
                    children: [
                      Semantics(
                        button: true,
                        label: l10n.cancelUploadSemantic,
                        child: TextButton(
                          key: const Key('btn_cancel_upload'),
                          style: TextButton.styleFrom(
                            minimumSize: const Size(80, 48),
                          ),
                          onPressed: _closeDialog,
                          child: Text(l10n.cancelButton),
                        ),
                      ),
                      Semantics(
                        button: true,
                        label: _isEntropyValid
                            ? l10n.commitUploadSemantic
                            : l10n.cannotUploadEntropyBelowThresholdSemantic,
                        child: ElevatedButton(
                          key: const Key('btn_submit_upload'),
                          onPressed: (_isEntropyValid && !_isBusy)
                              ? _submitUpload
                              : null,
                          style: ElevatedButton.styleFrom(
                            minimumSize: const Size(160, 48),
                            padding: const EdgeInsets.symmetric(
                              horizontal: 16,
                              vertical: 10,
                            ),
                            backgroundColor: Colors.blueAccent,
                            foregroundColor: Colors.white,
                          ),
                          child: Row(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              const Icon(Icons.cloud_upload),
                              const SizedBox(width: 8),
                              Flexible(child: Text(l10n.commitUploadButton)),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
