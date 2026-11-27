import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../utils/accessibility.dart';
import '../../utils/s3nomi_error_formatter.dart';
import 'payload_studio_controller.dart';
import 'payload_studio_sections.dart';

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
  late final PayloadStudioController _studio;
  late final TextEditingController _keyCtrl;
  late final TextEditingController _contentCtrl;
  final _keyFocusNode = FocusNode();
  final _browseButtonFocusNode = FocusNode();
  FocusNode? _previousFocusNode;
  final _localFileCtrl = TextEditingController();
  bool _didInitStudio = false;
  String? _seededSamplePlaintext;

  @override
  void initState() {
    super.initState();
    _previousFocusNode =
        widget.returnFocusNode ?? FocusManager.instance.primaryFocus;
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final sampleText = context.l10n.payloadStudioSamplePlaintext;
    if (!_didInitStudio) {
      _didInitStudio = true;
      _seededSamplePlaintext = sampleText;
      _contentCtrl = TextEditingController(text: sampleText);
      _studio = PayloadStudioController(
        session: widget.session,
        bucket: widget.bucket,
        prefix: widget.prefix,
        initialPlaintext: sampleText,
      );
      _keyCtrl = TextEditingController(text: _studio.defaultObjectKey());
      return;
    }
    if (_seededSamplePlaintext != null &&
        sampleText != _seededSamplePlaintext &&
        !_studio.isBusy &&
        !_studio.isExternalPayloadLoaded &&
        !_studio.isEncrypted &&
        _contentCtrl.text == _seededSamplePlaintext) {
      _seededSamplePlaintext = sampleText;
      _contentCtrl.text = sampleText;
      _studio.recomputeFromText(sampleText);
    }
  }

  @override
  void didUpdateWidget(UploadDialog oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!_didInitStudio) return;
    if (!identical(widget.session, oldWidget.session) ||
        widget.bucket != oldWidget.bucket ||
        widget.prefix != oldWidget.prefix) {
      final prevDefaultKey = _studio.defaultObjectKey();
      final clearedExternal = _studio.syncTarget(
        session: widget.session,
        bucket: widget.bucket,
        prefix: widget.prefix,
        fallbackPlaintext: _contentCtrl.text,
      );
      if (clearedExternal) {
        _seededSamplePlaintext = null;
        _contentCtrl.clear();
      }
      if (widget.prefix != oldWidget.prefix &&
          _keyCtrl.text == prevDefaultKey) {
        _keyCtrl.text = _studio.defaultObjectKey();
      }
    }
  }

  void _closeDialog() {
    if (_didInitStudio) {
      _studio.cancelActiveUploadIfRunning();
    }
    Navigator.of(context).pop();
    AppAccessibility.restoreFocus(widget.returnFocusNode, _previousFocusNode);
  }

  @override
  void dispose() {
    final returnNode = widget.returnFocusNode;
    final prevNode = _previousFocusNode;
    if (_didInitStudio) {
      _studio.dispose();
      _keyCtrl.dispose();
      _contentCtrl.dispose();
    }
    _keyFocusNode.dispose();
    _browseButtonFocusNode.dispose();
    _localFileCtrl.dispose();
    super.dispose();
    AppAccessibility.restoreFocus(returnNode, prevNode);
  }

  void _showErrorSnackBar({
    Key? snackBarKey,
    required String message,
    bool hideCurrent = true,
  }) {
    if (!mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    if (hideCurrent) {
      messenger.hideCurrentSnackBar();
    }
    messenger.showSnackBar(
      SnackBar(
        key: snackBarKey,
        content: Text(message),
        backgroundColor: Colors.red,
      ),
    );
  }

  void _presentTooLargeError(PayloadStudioTooLarge tooLarge) {
    if (!mounted) return;
    final msg = context.l10n.payloadStudioFileTooLargeError(
      tooLarge.fileName,
      tooLarge.effectiveMb,
      tooLarge.maxMb,
    );
    AppAccessibility.announce(context, msg);
    _showErrorSnackBar(
      snackBarKey: AppKeys.snackbarLocalFileError,
      message: msg,
    );
  }

  void _presentLoadResult(PayloadStudioLoadResult result) {
    if (!mounted) return;
    final l10n = context.l10n;
    switch (result) {
      case PayloadStudioLoadCancelled():
        return;
      case PayloadStudioTooLarge():
        _presentTooLargeError(result);
      case PayloadStudioFileNotFound(:final filePath):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarLocalFileError,
          message: l10n.fileNotFoundError(filePath),
        );
      case PayloadStudioLoadFailed(:final error):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarLocalFileError,
          message: l10n.errorReadingFile(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
      case PayloadStudioFileLoaded(
        :final fileName,
        :final displayPathOrName,
        :final objectKey,
        :final byteLength,
        :final blake3Hash,
      ):
        _seededSamplePlaintext = null;
        _localFileCtrl.text = displayPathOrName;
        _keyCtrl.text = objectKey;
        _contentCtrl.text = l10n.zeroCopyFileLoadedPlaceholder(
          byteLength,
          fileName,
        );
        AppAccessibility.announce(
          context,
          l10n.loadedFileAnnouncement(
            fileName,
            byteLength,
            blake3Hash.length > 12 ? blake3Hash.substring(0, 12) : blake3Hash,
          ),
        );
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              key: AppKeys.snackbarLocalFileLoaded,
              content: Text(l10n.loadedFileSnackbar(fileName, byteLength)),
              backgroundColor: Colors.teal,
            ),
          );
    }
  }

  void _handleTextChanged(String text) {
    _seededSamplePlaintext = null;
    final tooLarge = _studio.recomputeFromText(text);
    if (tooLarge != null) {
      _presentTooLargeError(tooLarge);
    }
  }

  void _handleClearExternalPayload() {
    if (_studio.isBusy) return;
    _seededSamplePlaintext = null;
    _contentCtrl.clear();
    _studio.clearExternalPayload();
  }

  Future<void> _handleBrowseLocalFile() async {
    if (_studio.isBusy) return;
    final result = await _studio.browseLocalFile(
      dialogTitle: context.l10n.browseLocalFileDialogTitle,
    );
    if (!mounted) return;
    _presentLoadResult(result);
    AppAccessibility.restoreFocus(_browseButtonFocusNode, null);
  }

  void _handleLoadLocalFile() {
    if (_studio.isBusy) return;
    final result = _studio.loadLocalFileFromPath(_localFileCtrl.text);
    _presentLoadResult(result);
  }

  Future<void> _handleEncryptInPlace() async {
    if (_studio.isBusy) return;
    final result = await _studio.encryptInPlace();
    if (!mounted) return;
    final l10n = context.l10n;
    switch (result) {
      case PayloadStudioEncrypted(:final entropy):
        _seededSamplePlaintext = null;
        AppAccessibility.announce(
          context,
          l10n.payloadEncryptedAnnouncement(entropy.toStringAsFixed(4)),
        );
      case PayloadStudioCryptoFailed(:final error):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarEncryptionError,
          message: l10n.encryptionErrorSnackbar(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
      case PayloadStudioCryptoAborted():
      case PayloadStudioAlreadyEncrypted():
        break;
    }
  }

  Future<void> _handleGenerateRandomPayload() async {
    if (_studio.isBusy) return;
    final result = await _studio.generateRandomPayload();
    if (!mounted) return;
    final l10n = context.l10n;
    switch (result) {
      case PayloadStudioEncrypted(:final entropy):
        _seededSamplePlaintext = null;
        _contentCtrl.text = l10n.randomPayloadPlaceholder;
        AppAccessibility.announce(
          context,
          l10n.generatedRandomPayloadAnnouncement(entropy.toStringAsFixed(4)),
        );
      case PayloadStudioCryptoFailed(:final error):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarEncryptionError,
          message: l10n.failedGenerateRandomBytesError(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
      case PayloadStudioCryptoAborted():
      case PayloadStudioAlreadyEncrypted():
        break;
    }
  }

  void _handleSliceChunk() {
    if (_studio.isBusy) return;
    final l10n = context.l10n;
    final result = _studio.slicePreviewChunk(
      formatSliceInfo: l10n.createdOpaqueChunkInfo,
    );
    if (!mounted) return;
    switch (result) {
      case PayloadStudioSliced(:final infoText):
        AppAccessibility.announce(context, infoText);
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(infoText)));
      case PayloadStudioSliceFailed(:final error):
        _showErrorSnackBar(
          hideCurrent: false,
          message: l10n.chunkSlicingError(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
      case PayloadStudioSliceAborted():
        break;
    }
  }

  Future<void> _handleSubmitUpload() async {
    if (_studio.isBusy) return;
    final result = await _studio.submitUpload(
      _keyCtrl.text,
      onAutoEncrypted: (entropy) {
        if (mounted) {
          AppAccessibility.announce(
            context,
            context.l10n.payloadEncryptedAnnouncement(
              entropy.toStringAsFixed(4),
            ),
          );
        }
      },
    );
    if (!mounted) return;
    final l10n = context.l10n;
    switch (result) {
      case PayloadStudioSubmitAborted():
        return;
      case PayloadStudioSubmitLowEntropy():
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarEntropyWarning,
          message: l10n.cannotUploadLowEntropySnackbar,
        );
      case PayloadStudioSubmitInvalidKey(:final error):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarInvalidObjectKey,
          message: l10n.invalidObjectKeySnackbar(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
        _keyFocusNode.requestFocus();
      case PayloadStudioSubmitMissingVaultKey():
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarEncryptionError,
          message: l10n.encryptionErrorSnackbar(l10n.missingPassphraseError),
        );
      case PayloadStudioSubmitEncryptFailed(:final error):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarEncryptionError,
          message: l10n.encryptionErrorSnackbar(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
      case PayloadStudioSubmitUploadFailed(:final error):
        _showErrorSnackBar(
          snackBarKey: AppKeys.snackbarUploadError,
          hideCurrent: false,
          message: l10n.uploadPreparationFailedSnackbar(
            S3nomiErrorFormatter.format(error, l10n),
          ),
        );
      case PayloadStudioSubmitUploaded(:final item):
        widget.onUploaded(item);
        if (mounted) {
          _closeDialog();
        }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    return PopScope(
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) {
          _studio.cancelActiveUploadIfRunning();
        }
      },
      child: ListenableBuilder(
        listenable: _studio,
        builder: (context, _) {
          final isBusy = _studio.isBusy;
          return Dialog(
            key: AppKeys.dialogUpload,
            backgroundColor: Colors.transparent,
            insetPadding: const EdgeInsets.symmetric(
              horizontal: 16,
              vertical: 24,
            ),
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
                              attributedLabel: AppAccessibility.attributed(
                                context,
                                l10n.closeUploadDialogSemantic,
                              ),
                              child: IconButton(
                                key: AppKeys.btnCloseUploadDialog,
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
                          attributedLabel: AppAccessibility.attributed(
                            context,
                            l10n.objectKeyNameSemantic,
                          ),
                          textField: true,
                          child: TextField(
                            key: AppKeys.inputObjectName,
                            controller: _keyCtrl,
                            focusNode: _keyFocusNode,
                            enabled: !isBusy,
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
                          attributedLabel: AppAccessibility.attributed(
                            context,
                            l10n.payloadDataSemantic,
                          ),
                          textField: true,
                          child: TextField(
                            key: AppKeys.inputPayloadContent,
                            controller: _contentCtrl,
                            enabled: !isBusy,
                            readOnly: _studio.isExternalPayloadLoaded,
                            maxLines: 3,
                            textInputAction: TextInputAction.done,
                            onChanged: _handleTextChanged,
                            decoration: InputDecoration(
                              labelText: l10n.payloadDataLabel,
                              border: const OutlineInputBorder(),
                              suffixIcon: _studio.isExternalPayloadLoaded
                                  ? Semantics(
                                      button: true,
                                      attributedLabel:
                                          AppAccessibility.attributed(
                                            context,
                                            l10n.clearExternalPayloadTooltip,
                                          ),
                                      child: IconButton(
                                        key: AppKeys.btnClearExternalPayload,
                                        tooltip:
                                            l10n.clearExternalPayloadTooltip,
                                        constraints: const BoxConstraints(
                                          minWidth: 48,
                                          minHeight: 48,
                                        ),
                                        icon: const Icon(Icons.clear),
                                        onPressed: isBusy
                                            ? null
                                            : _handleClearExternalPayload,
                                      ),
                                    )
                                  : null,
                            ),
                          ),
                        ),
                        const SizedBox(height: 16),
                        PayloadLocalFileLoaderSection(
                          localFileController: _localFileCtrl,
                          browseButtonFocusNode: _browseButtonFocusNode,
                          isBusy: isBusy,
                          onBrowseFile: _handleBrowseLocalFile,
                          onLoadFile: _handleLoadLocalFile,
                        ),
                        const SizedBox(height: 16),
                        PayloadEntropyGaugeCard(
                          entropy: _studio.entropy,
                          isEntropyValid: _studio.isEntropyValid,
                        ),
                        const SizedBox(height: 16),
                        PayloadCryptoControlsSection(
                          isBusy: isBusy,
                          sliceInfo: _studio.sliceInfo,
                          blake3Hash: _studio.blake3Hash,
                          onEncryptInPlace: _handleEncryptInPlace,
                          onGenerateRandom: _handleGenerateRandomPayload,
                          onSliceChunk: _handleSliceChunk,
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
                              attributedLabel: AppAccessibility.attributed(
                                context,
                                l10n.cancelUploadSemantic,
                              ),
                              child: TextButton(
                                key: AppKeys.btnCancelUpload,
                                style: TextButton.styleFrom(
                                  minimumSize: const Size(80, 48),
                                ),
                                onPressed: _closeDialog,
                                child: Text(l10n.cancelButton),
                              ),
                            ),
                            Semantics(
                              button: true,
                              attributedLabel: AppAccessibility.attributed(
                                context,
                                _studio.isEntropyValid
                                    ? l10n.commitUploadSemantic
                                    : l10n.cannotUploadEntropyBelowThresholdSemantic,
                              ),
                              child: ElevatedButton(
                                key: AppKeys.btnSubmitUpload,
                                onPressed: (_studio.isEntropyValid && !isBusy)
                                    ? _handleSubmitUpload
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
                                    Flexible(
                                      child: Text(l10n.commitUploadButton),
                                    ),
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
        },
      ),
    );
  }
}
