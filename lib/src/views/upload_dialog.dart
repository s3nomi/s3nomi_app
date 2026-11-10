import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:flutter/material.dart';
import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../rust/api/payload.dart';
import '../utils/accessibility.dart';

class UploadDialog extends StatefulWidget {
  final String bucket;
  final String prefix;
  final String? passphrase;
  final S3NomiSession session;
  final Function(ObjectMetadata item) onUploaded;
  final FocusNode? returnFocusNode;

  const UploadDialog({
    super.key,
    required this.bucket,
    this.prefix = '',
    this.passphrase,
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
  FocusNode? _previousFocusNode;
  final _contentCtrl = TextEditingController(
    text: 'This is plaintext company data that must never be sent in the clear.',
  );
  final _localFileCtrl = TextEditingController();

  S3NomiPayload? _payload;
  double _entropy = 0.0;
  bool _isEntropyValid = false;
  bool _isEncrypted = false;
  bool _isExternalPayloadLoaded = false;
  bool _isUploading = false;
  String? _blake3Hash;
  String? _sliceInfo;

  @override
  void initState() {
    super.initState();
    _previousFocusNode = widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
    final defaultKey = widget.prefix.isNotEmpty
        ? (widget.prefix.endsWith('/') ? '${widget.prefix}confidential_document.txt' : '${widget.prefix}/confidential_document.txt')
        : 'confidential_document.txt';
    _keyCtrl = TextEditingController(text: defaultKey);
    _recomputePayload();
  }

  void _closeDialog() {
    Navigator.of(context).pop();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    _keyCtrl.dispose();
    _keyFocusNode.dispose();
    _contentCtrl.dispose();
    _localFileCtrl.dispose();
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  void _encryptPayloadEnvelope(S3NomiPayload payload) {
    if (widget.passphrase != null && widget.passphrase!.trim().isNotEmpty) {
      payload.encryptEnvelope(passphrase: widget.passphrase!);
      return;
    }
    widget.session.encryptPayloadEnvelope(payload: payload);
  }

  void _recomputePayload() {
    if (_isExternalPayloadLoaded) return;
    final bytes = Uint8List.fromList(utf8.encode(_contentCtrl.text));

    final payload = S3NomiPayload(data: bytes);
    final entropy = payload.computeEntropy();
    final valid = payload.isEntropyValid();
    final hash = payload.blake3Digest();

    setState(() {
      _payload = payload;
      _entropy = entropy;
      _isEncrypted = false;
      _isEntropyValid = valid;
      _blake3Hash = hash;
    });
  }

  void _clearExternalPayload() {
    setState(() {
      _isExternalPayloadLoaded = false;
      _contentCtrl.clear();
    });
    _recomputePayload();
  }

  void _generateRandomPayload() {
    final l10n = context.l10n;
    try {
      final payload = S3NomiPayload.randomBytes(len: BigInt.from(4096));
      _encryptPayloadEnvelope(payload);
      final entropy = payload.computeEntropy();
      final valid = payload.isEntropyValid();
      final hash = payload.blake3Digest();

      setState(() {
        _payload = payload;
        _isExternalPayloadLoaded = true;
        _contentCtrl.text = l10n.randomPayloadPlaceholder;
        _entropy = entropy;
        _isEntropyValid = valid;
        _isEncrypted = true;
        _blake3Hash = hash;
      });
      if (mounted) {
        AppAccessibility.announce(
          context,
          l10n.generatedRandomPayloadAnnouncement(entropy.toStringAsFixed(4)),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_encryption_error'),
              content: Text(l10n.failedGenerateRandomBytesError('$e')),
              backgroundColor: Colors.red,
            ),
          );
      }
    }
  }

  void _loadLocalFile() {
    final l10n = context.l10n;
    final filePath = _localFileCtrl.text.trim();
    if (filePath.isEmpty) return;
    try {
      final file = File(filePath);
      if (!file.existsSync()) {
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
      final parts = filePath.split(RegExp(r'[/\\]')).where((p) => p.isNotEmpty).toList();
      final fileName = parts.isNotEmpty ? parts.last : filePath;

      final fullKey = widget.prefix.isNotEmpty
          ? (widget.prefix.endsWith('/') ? '${widget.prefix}$fileName' : '${widget.prefix}/$fileName')
          : fileName;

      final payload = S3NomiPayload.fromFile(filePath: filePath);
      final len = payload.len().toInt();
      final entropy = payload.computeEntropy();
      final valid = payload.isEntropyValid();
      final hash = payload.blake3Digest();

      setState(() {
        _payload = payload;
        _isExternalPayloadLoaded = true;
        _keyCtrl.text = fullKey;
        _contentCtrl.text = l10n.zeroCopyFileLoadedPlaceholder(len, fileName);
        _entropy = entropy;
        _isEntropyValid = valid;
        _isEncrypted = false;
        _blake3Hash = hash;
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
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_local_file_error'),
              content: Text(l10n.errorReadingFile('$e')),
              backgroundColor: Colors.red,
            ),
          );
      }
    }
  }

  void _encryptInPlace() {
    if (_payload == null || _isEncrypted) return;
    final l10n = context.l10n;

    try {
      _encryptPayloadEnvelope(_payload!);
      final entropy = _payload!.computeEntropy();
      final valid = _payload!.isEntropyValid();
      final hash = _payload!.blake3Digest();

      setState(() {
        _isEncrypted = true;
        _entropy = entropy;
        _isEntropyValid = valid;
        _blake3Hash = hash;
      });
      if (mounted) {
        AppAccessibility.announce(
          context,
          l10n.payloadEncryptedAnnouncement(entropy.toStringAsFixed(4)),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: const Key('snackbar_encryption_error'),
              content: Text(l10n.encryptionErrorSnackbar('$e')),
              backgroundColor: Colors.red,
            ),
          );
      }
    }
  }

  void _sliceChunkTest() {
    if (_payload == null) return;
    final l10n = context.l10n;
    try {
      final chunk = _payload!.sliceChunk(
        offset: BigInt.from(0),
        length: BigInt.from(256),
      );
      final chunkHash = chunk.blake3Digest();
      final prefix = chunkHash.length > 12 ? chunkHash.substring(0, 12) : chunkHash;
      final info = l10n.createdOpaqueChunkInfo(prefix);
      setState(() {
        _sliceInfo = info;
      });
      if (mounted) {
        AppAccessibility.announce(context, info);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(info)),
        );
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(l10n.chunkSlicingError('$e')), backgroundColor: Colors.red),
        );
      }
    }
  }

  Future<void> _submitUpload() async {
    if (_isUploading) return;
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
    final key = rawKey.trim();
    try {
      validateObjectKey(key: rawKey);
      validateObjectKey(key: key);
    } catch (e) {
      final messenger = ScaffoldMessenger.of(context);
      messenger.hideCurrentSnackBar();
      messenger.showSnackBar(
        SnackBar(
          key: const Key('snackbar_invalid_object_key'),
          content: Text(l10n.invalidObjectKeySnackbar('$e')),
          backgroundColor: Colors.red,
        ),
      );
      _keyFocusNode.requestFocus();
      return;
    }

    if (!_isEncrypted) {
      _encryptInPlace();
      if (!_isEncrypted || !_isEntropyValid) return;
    }

    setState(() {
      _isUploading = true;
    });

    try {
      final item = await widget.session.uploadPayload(
        key: key,
        payload: _payload!,
      );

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
            content: Text(context.l10n.uploadPreparationFailedSnackbar('$e')),
            backgroundColor: Colors.red,
          ),
        );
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
                          style: const TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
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
                        constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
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
                    textInputAction: TextInputAction.next,
                    decoration: InputDecoration(
                      labelText: l10n.objectKeyNameLabel,
                      border: const OutlineInputBorder(),
                      prefixIcon: const Icon(Icons.insert_drive_file_outlined),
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
                              constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                              icon: const Icon(Icons.clear),
                              onPressed: _clearExternalPayload,
                            )
                          : null,
                    ),
                  ),
                ),
                const SizedBox(height: 16),

                // Local File Loader (handles arbitrary files and paths)
                Semantics(
                  label: l10n.loadLocalFileSemantic,
                  child: Row(
                    children: [
                      Expanded(
                        child: TextField(
                          key: const Key('input_local_file_path'),
                          controller: _localFileCtrl,
                          decoration: InputDecoration(
                            labelText: l10n.localFilePathLabel,
                            hintText: l10n.localFilePathHint,
                            border: const OutlineInputBorder(),
                            prefixIcon: const Icon(Icons.folder_open),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      ElevatedButton.icon(
                        key: const Key('btn_load_local_file'),
                        style: ElevatedButton.styleFrom(minimumSize: const Size(120, 56)),
                        onPressed: _loadLocalFile,
                        icon: const Icon(Icons.file_open),
                        label: Text(l10n.loadFileButton),
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 16),

                // Live Entropy Meter
                Semantics(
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
                        color: _isEntropyValid ? Colors.green : Colors.orange,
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
                              style: const TextStyle(fontWeight: FontWeight.bold),
                            ),
                            Text(
                              l10n.entropyBitsPerByteValue(_entropy.toStringAsFixed(4)),
                              key: const Key('entropy_value_text'),
                              style: TextStyle(
                                fontWeight: FontWeight.bold,
                                color: _isEntropyValid ? Colors.green : Colors.deepOrange,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 8),
                        Semantics(
                          label: l10n.entropyProgressMeterSemantic,
                          value: '${((_entropy / 8.0) * 100).toStringAsFixed(0)}%',
                          child: LinearProgressIndicator(
                            key: const Key('entropy_progress_bar'),
                            value: (_entropy / 8.0).clamp(0.0, 1.0),
                            backgroundColor: Colors.grey.shade300,
                            color: _isEntropyValid ? Colors.green : Colors.deepOrange,
                            minHeight: 10,
                          ),
                        ),
                        const SizedBox(height: 12),
                        if (!_isEntropyValid)
                          Row(
                            key: const Key('entropy_warning_badge'),
                            children: [
                              const Icon(Icons.warning_amber_rounded, color: Colors.deepOrange),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  l10n.entropyBelowThresholdWarning,
                                  style: const TextStyle(color: Colors.deepOrange, fontSize: 12),
                                ),
                              ),
                            ],
                          )
                        else
                          Row(
                            key: const Key('entropy_success_badge'),
                            children: [
                              const Icon(Icons.check_circle, color: Colors.green),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  l10n.entropyCompliantSuccess,
                                  style: const TextStyle(color: Colors.green, fontSize: 12),
                                ),
                              ),
                            ],
                          ),
                      ],
                    ),
                  ),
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
                      child: ElevatedButton.icon(
                        key: const Key('btn_encrypt'),
                        style: ElevatedButton.styleFrom(
                          minimumSize: const Size(180, 48),
                        ),
                        onPressed: _encryptInPlace,
                        icon: const Icon(Icons.enhanced_encryption),
                        label: Text(l10n.encryptInRustButton),
                      ),
                    ),
                    Semantics(
                      button: true,
                      label: l10n.generateRandomBinarySemantic,
                      child: OutlinedButton.icon(
                        key: const Key('btn_generate_random'),
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(180, 48),
                        ),
                        onPressed: _generateRandomPayload,
                        icon: const Icon(Icons.casino_outlined),
                        label: Text(l10n.generateRandomBinaryButton),
                      ),
                    ),
                    Semantics(
                      button: true,
                      label: l10n.sliceOpaqueChunkSemantic,
                      child: OutlinedButton.icon(
                        key: const Key('btn_slice_chunk'),
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(180, 48),
                        ),
                        onPressed: _sliceChunkTest,
                        icon: const Icon(Icons.content_cut),
                        label: Text(l10n.sliceOpaqueChunkButton),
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
                      style: const TextStyle(fontSize: 12, color: Colors.teal, fontWeight: FontWeight.w600),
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
                      style: const TextStyle(fontSize: 11, fontFamily: 'monospace', color: Colors.grey),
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
                        style: TextButton.styleFrom(minimumSize: const Size(80, 48)),
                        onPressed: _closeDialog,
                        child: Text(l10n.cancelButton),
                      ),
                    ),
                    Semantics(
                      button: true,
                      label: _isEntropyValid
                          ? l10n.commitUploadSemantic
                          : l10n.cannotUploadEntropyBelowThresholdSemantic,
                      child: ElevatedButton.icon(
                        key: const Key('btn_submit_upload'),
                        onPressed: (_isEntropyValid && !_isUploading) ? _submitUpload : null,
                        style: ElevatedButton.styleFrom(
                          minimumSize: const Size(160, 48),
                          backgroundColor: Colors.blueAccent,
                          foregroundColor: Colors.white,
                        ),
                        icon: const Icon(Icons.cloud_upload),
                        label: Text(l10n.commitUploadButton),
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
