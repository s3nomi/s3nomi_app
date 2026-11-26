import 'dart:async';
import 'dart:ui' as ui;

import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:flutter/gestures.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../l10n/l10n.dart';
import '../rust/api/client.dart';
import '../rust/api/drm.dart';
import '../rust/api/payload.dart';
import '../utils/accessibility.dart';
import '../utils/s3nomi_error_formatter.dart';
import '../utils/theme_colors.dart';
import '../constants/widget_keys.dart';
import '../widgets/adaptive/adaptive_context.dart';

class SecureCodeView extends StatefulWidget {
  final S3NomiSession session;
  final String? initialFilePath;
  final String? customTitle;
  final String? initialBucket;
  final VoidCallback? onBack;

  const SecureCodeView({
    super.key,
    required this.session,
    this.initialFilePath,
    this.customTitle,
    this.initialBucket,
    this.onBack,
  });

  @override
  State<SecureCodeView> createState() => _SecureCodeViewState();
}

class _DrmSessionViewState {
  String? rememberedFilePath;
  final Map<String, int> rememberedScrollOffsets = {};
  double rememberedFontSize = 14.0;
  List<String> rememberedExtraPanePaths = [];
  List<double> rememberedPaneWeights = [1.0];
}

class _SplitPaneState {
  String filePath;
  int lineOffset;
  DrmViewportFrame? currentFrame;
  ui.Image? decodedImage;
  int renderSeq = 0;
  bool isRenderingFrame = false;
  bool hasPendingRender = false;
  int? pendingOffset;
  Size? pendingSize;
  AppColorPreset? pendingPreset;
  bool? pendingIsDark;
  Size? lastSize;
  double scrollPixelCarry = 0.0;
  bool isLoading = true;
  String? errorMessage;

  _SplitPaneState({required this.filePath, this.lineOffset = 0});

  void resetQueue() {
    renderSeq++;
    isRenderingFrame = false;
    hasPendingRender = false;
    pendingOffset = null;
    pendingSize = null;
    pendingPreset = null;
    pendingIsDark = null;
    scrollPixelCarry = 0.0;
  }

  void dispose() {
    resetQueue();
    decodedImage?.dispose();
    decodedImage = null;
  }
}

class _SecureCodeViewState extends State<SecureCodeView> {
  static const double _defaultFontSize = 14.0;
  static const double _minFontSize = 7.0;
  static const double _maxFontSize = 28.0;
  static const double _zoomStep = 1.4; // 10% of 14.0px default
  static const int _maxSplitPanes = 4;

  static final Expando<_DrmSessionViewState> _sessionViewState =
      Expando<_DrmSessionViewState>();

  _DrmSessionViewState get _sessionState =>
      _sessionViewState[widget.session] ??= _DrmSessionViewState();

  List<VaultFileInfo> _vaultFiles = [];
  String _selectedFilePath = 'src/gateway.rs';
  bool _isS3ObjectPreview = false;
  String _s3PreviewBucket = '';
  S3NomiPayload? _cachedS3Payload;
  String? _cachedS3PayloadKey;
  String? _cachedS3PayloadBucket;
  S3NomiSession? _cachedS3PayloadSession;
  int _lineOffset = 0;
  DrmViewportFrame? _currentFrame;
  ui.Image? _decodedImage;
  int _renderSeq = 0;
  bool _isRenderingFrame = false;
  bool _hasPendingRender = false;
  int? _pendingOffset;
  Size? _pendingSize;
  AppColorPreset? _pendingPreset;
  bool? _pendingIsDark;
  double _scrollPixelCarry = 0.0;
  bool _isLoading = true;
  String? _errorMessage;
  Object? _vaultListLoadError;
  final FocusNode _focusNode = FocusNode();

  late String _tenantId;
  double _fontSize = _defaultFontSize;
  final List<_SplitPaneState> _extraPanes = [];
  List<double> _paneWeights = [1.0];
  int _activePaneIndex = 0;

  AppColorPreset? _lastPreset;
  bool? _lastIsDark;
  Size? _lastSize;
  FocusNode? _previousFocusNode;

  void _handleBack() {
    final target = AppAccessibility.consumeTriggerFocus() ?? _previousFocusNode;
    _previousFocusNode = null;
    widget.onBack?.call();
    AppAccessibility.restoreFocus(target);
  }

  @override
  void initState() {
    super.initState();
    if (widget.initialFilePath != null || widget.customTitle != null) {
      _previousFocusNode =
          AppAccessibility.consumeTriggerFocus() ?? _previousFocusNode;
    }
    _tenantId = widget.session.getConfig().tenant.trim();
    if (_tenantId.isEmpty) {
      _tenantId = 's3nomi-licensed-tenant';
    }

    _initVaultListAndSelection();
  }

  String _resolveTargetBucket() {
    final explicit = widget.initialBucket?.trim();
    if (explicit != null && explicit.isNotEmpty) {
      return explicit;
    }
    try {
      return widget.session.currentBucket();
    } catch (_) {
      return '';
    }
  }

  String _s3ScrollOffsetKey(String bucket, String path) => 's3::$bucket::$path';

  void _disposeCachedS3Payload() {
    try {
      _cachedS3Payload?.dispose();
    } catch (_) {}
    _cachedS3Payload = null;
    _cachedS3PayloadKey = null;
    _cachedS3PayloadBucket = null;
    _cachedS3PayloadSession = null;
  }

  bool _matchesAnyVaultFile(String candidate, List<VaultFileInfo> files) {
    if (files.isEmpty) return false;
    final clean = candidate.trim().replaceAll(RegExp(r'^/+'), '');
    if (clean.isEmpty) return false;
    if (files.any((f) => f.path == clean)) {
      return true;
    }
    for (final f in files) {
      if (f.path.endsWith('/$clean') || clean.endsWith('/${f.path}')) {
        return true;
      }
    }
    final baseName = clean.split('/').last;
    if (baseName.isNotEmpty) {
      for (final f in files) {
        if (f.path == baseName || f.path.endsWith('/$baseName')) {
          return true;
        }
      }
    }
    return false;
  }

  bool _detectS3ObjectPreview(String? candidatePath, String targetBucket) {
    if (candidatePath == null || candidatePath.trim().isEmpty) {
      return false;
    }
    final clean = candidatePath.replaceAll(RegExp(r'^/+'), '');
    if (clean.trim().isEmpty) return false;
    if (widget.customTitle != null) {
      return true;
    }
    if (_matchesAnyVaultFile(clean, _vaultFiles)) {
      return false;
    }
    try {
      final objects = widget.session.listObjects(
        bucket: targetBucket.isNotEmpty ? targetBucket : null,
      );
      if (objects.any((o) => o.key == candidatePath || o.key == clean)) {
        return true;
      }
    } catch (_) {}
    return false;
  }

  String _resolveVaultFilePath(String candidate, List<VaultFileInfo> files) {
    if (files.isEmpty) return candidate;
    final clean = candidate.trim().replaceAll(RegExp(r'^/+'), '');
    if (files.any((f) => f.path == clean)) {
      return clean;
    }
    for (final f in files) {
      if (f.path.endsWith('/$clean') || clean.endsWith('/${f.path}')) {
        return f.path;
      }
    }
    final baseName = clean.split('/').last;
    if (baseName.isNotEmpty) {
      for (final f in files) {
        if (f.path == baseName || f.path.endsWith('/$baseName')) {
          return f.path;
        }
      }
    }
    return files.first.path;
  }

  @override
  void didUpdateWidget(SecureCodeView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final cfg = widget.session.getConfig();
    final newTenant = cfg.tenant.trim().isNotEmpty
        ? cfg.tenant.trim()
        : 's3nomi-licensed-tenant';
    final pathChanged = widget.initialFilePath != oldWidget.initialFilePath;
    final titleChanged = widget.customTitle != oldWidget.customTitle;
    final bucketChanged = widget.initialBucket != oldWidget.initialBucket;
    final sessionChanged = widget.session != oldWidget.session;
    final tenantChanged = newTenant != _tenantId;
    if (pathChanged ||
        titleChanged ||
        bucketChanged ||
        sessionChanged ||
        tenantChanged) {
      if ((pathChanged || titleChanged) &&
          (widget.initialFilePath != null || widget.customTitle != null)) {
        _previousFocusNode =
            AppAccessibility.consumeTriggerFocus() ?? _previousFocusNode;
      }
      _tenantId = newTenant;
      final wasS3Preview = _isS3ObjectPreview;
      final prevEffectivePanes = wasS3Preview ? 1 : (1 + _extraPanes.length);
      final oldBucket = _s3PreviewBucket;
      final oldSessionState = _sessionViewState[oldWidget.session] ??=
          _DrmSessionViewState();
      if (!wasS3Preview) {
        oldSessionState.rememberedScrollOffsets[_selectedFilePath] =
            _lineOffset;
        for (final pane in _extraPanes) {
          oldSessionState.rememberedScrollOffsets[pane.filePath] =
              pane.lineOffset;
        }
        oldSessionState.rememberedExtraPanePaths = _extraPanes
            .map((p) => p.filePath)
            .toList();
        oldSessionState.rememberedPaneWeights = List<double>.from(_paneWeights);
        oldSessionState.rememberedFontSize = _fontSize;
      } else {
        oldSessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
              oldBucket,
              _selectedFilePath,
            )] =
            _lineOffset;
      }
      if (sessionChanged) {
        _fontSize = _sessionState.rememberedFontSize.clamp(
          _minFontSize,
          _maxFontSize,
        );
        for (final pane in _extraPanes) {
          pane.dispose();
        }
        _extraPanes.clear();
        _paneWeights = [1.0];
        _activePaneIndex = 0;
      }
      final nextTargetBucket = _resolveTargetBucket();
      _isS3ObjectPreview = _detectS3ObjectPreview(
        widget.initialFilePath,
        nextTargetBucket,
      );
      if (_isS3ObjectPreview) {
        _activePaneIndex = 0;
        final nextPath = widget.initialFilePath!.replaceAll(RegExp(r'^/+'), '');
        if (nextPath != _selectedFilePath ||
            nextTargetBucket != _s3PreviewBucket ||
            sessionChanged) {
          _disposeCachedS3Payload();
        }
        _selectedFilePath = nextPath;
        _s3PreviewBucket = nextTargetBucket;
        _lineOffset =
            _sessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
              _s3PreviewBucket,
              _selectedFilePath,
            )] ??
            0;
      } else {
        _disposeCachedS3Payload();
        _s3PreviewBucket = '';
        if (widget.initialFilePath != null) {
          _selectedFilePath = _resolveVaultFilePath(
            widget.initialFilePath!,
            _vaultFiles,
          );
          _sessionState.rememberedFilePath = _selectedFilePath;
          _lineOffset =
              _sessionState.rememberedScrollOffsets[_selectedFilePath] ?? 0;
        } else if (_vaultFiles.isNotEmpty) {
          final fallback = (wasS3Preview || sessionChanged)
              ? (_sessionState.rememberedFilePath ?? 'src/gateway.rs')
              : _selectedFilePath;
          _selectedFilePath = _resolveVaultFilePath(fallback, _vaultFiles);
          _sessionState.rememberedFilePath = _selectedFilePath;
          _lineOffset =
              _sessionState.rememberedScrollOffsets[_selectedFilePath] ?? 0;
        }
        if (sessionChanged &&
            widget.initialFilePath == null &&
            _sessionState.rememberedExtraPanePaths.isNotEmpty &&
            _vaultFiles.isNotEmpty) {
          for (final extraPath in _sessionState.rememberedExtraPanePaths) {
            final resolved = _resolveVaultFilePath(extraPath, _vaultFiles);
            _extraPanes.add(
              _SplitPaneState(
                filePath: resolved,
                lineOffset:
                    _sessionState.rememberedScrollOffsets[resolved] ?? 0,
              ),
            );
          }
          if (_sessionState.rememberedPaneWeights.length ==
              1 + _extraPanes.length) {
            _paneWeights = List<double>.from(
              _sessionState.rememberedPaneWeights,
            );
          } else {
            _paneWeights = List<double>.filled(
              1 + _extraPanes.length,
              1.0,
              growable: true,
            );
          }
        }
      }
      final nextEffectivePanes = _isS3ObjectPreview
          ? 1
          : (1 + _extraPanes.length);
      if (nextEffectivePanes != prevEffectivePanes || sessionChanged) {
        _lastSize = null;
        for (final pane in _extraPanes) {
          pane.lastSize = null;
        }
      }
      _isLoading = true;
      _errorMessage = null;
      _resetRenderQueue();
      for (final pane in _extraPanes) {
        pane.resetQueue();
      }
      unawaited(
        _renderCurrentViewport(newOffset: _lineOffset, size: _lastSize),
      );
      if (!_isS3ObjectPreview) {
        for (var i = 0; i < _extraPanes.length; i++) {
          unawaited(_renderExtraPane(i));
        }
      }
    }
  }

  void _resetRenderQueue() {
    _renderSeq++;
    _isRenderingFrame = false;
    _hasPendingRender = false;
    _pendingOffset = null;
    _pendingSize = null;
    _pendingPreset = null;
    _pendingIsDark = null;
    _scrollPixelCarry = 0.0;
  }

  void _syncSplitStateToSession() {
    if (_isS3ObjectPreview) return;
    _sessionState.rememberedExtraPanePaths = _extraPanes
        .map((p) => p.filePath)
        .toList();
    _sessionState.rememberedPaneWeights = List<double>.from(_paneWeights);
  }

  int get _zoomPercent => ((_fontSize / _defaultFontSize) * 100).round();

  void _adjustZoom(int steps) {
    final nextFont = (_fontSize + (steps * _zoomStep)).clamp(
      _minFontSize,
      _maxFontSize,
    );
    if ((nextFont - _fontSize).abs() < 0.05) return;
    setState(() {
      _fontSize = double.parse(nextFont.toStringAsFixed(1));
      _sessionState.rememberedFontSize = _fontSize;
    });
    _renderAllPanes();
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmZoomChangedAnnouncement(_zoomPercent),
      );
    }
  }

  void _resetZoom() {
    if ((_fontSize - _defaultFontSize).abs() < 0.05) return;
    setState(() {
      _fontSize = _defaultFontSize;
      _sessionState.rememberedFontSize = _fontSize;
    });
    _renderAllPanes();
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmZoomChangedAnnouncement(_zoomPercent),
      );
    }
  }

  void _renderAllPanes() {
    unawaited(_renderCurrentViewport(newOffset: _lineOffset, size: _lastSize));
    if (!_isS3ObjectPreview) {
      for (var i = 0; i < _extraPanes.length; i++) {
        unawaited(_renderExtraPane(i, size: _extraPanes[i].lastSize));
      }
    }
  }

  void _addSplitPane() {
    if (_isS3ObjectPreview ||
        _vaultFiles.isEmpty ||
        (1 + _extraPanes.length) >= _maxSplitPanes) {
      return;
    }
    final openPaths = <String>{
      _selectedFilePath,
      ..._extraPanes.map((p) => p.filePath),
    };
    String nextPath = _vaultFiles.first.path;
    for (final f in _vaultFiles) {
      if (!openPaths.contains(f.path)) {
        nextPath = f.path;
        break;
      }
    }
    if (openPaths.contains(nextPath) && _vaultFiles.length > 1) {
      nextPath =
          _vaultFiles[(1 + _extraPanes.length) % _vaultFiles.length].path;
    }
    final restoredOffset = _sessionState.rememberedScrollOffsets[nextPath] ?? 0;
    final newPane = _SplitPaneState(
      filePath: nextPath,
      lineOffset: restoredOffset,
    );
    final totalCount = 2 + _extraPanes.length;
    setState(() {
      _extraPanes.add(newPane);
      _paneWeights = List<double>.filled(totalCount, 1.0, growable: true);
      _activePaneIndex = _extraPanes.length;
      _syncSplitStateToSession();
    });
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmSplitPaneOpenedAnnouncement(totalCount, nextPath),
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        _renderAllPanes();
      }
    });
  }

  void _removeSplitPaneAt(int extraIndex) {
    if (extraIndex < 0 || extraIndex >= _extraPanes.length) return;
    final removed = _extraPanes[extraIndex];
    _sessionState.rememberedScrollOffsets[removed.filePath] =
        removed.lineOffset;
    removed.dispose();
    final remainingCount = _extraPanes.length;
    setState(() {
      _extraPanes.removeAt(extraIndex);
      if (_paneWeights.length > extraIndex + 1) {
        _paneWeights = List<double>.from(_paneWeights)
          ..removeAt(extraIndex + 1);
      } else {
        _paneWeights = List<double>.filled(
          1 + _extraPanes.length,
          1.0,
          growable: true,
        );
      }
      if (_activePaneIndex > _extraPanes.length) {
        _activePaneIndex = _extraPanes.length;
      }
      _syncSplitStateToSession();
    });
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmSplitPaneClosedAnnouncement(remainingCount),
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        _renderAllPanes();
      }
    });
  }

  void _onResizeSplitDivider(
    int dividerIndex,
    double deltaDx,
    double totalWidth,
  ) {
    if (totalWidth <= 0 ||
        dividerIndex < 0 ||
        dividerIndex + 1 >= _paneWeights.length) {
      return;
    }
    final sumWeights = _paneWeights.fold<double>(0.0, (a, b) => a + b);
    if (sumWeights <= 0) return;
    final weightDelta = (deltaDx / totalWidth) * sumWeights;
    final minWeight = sumWeights * 0.15;
    final leftOld = _paneWeights[dividerIndex];
    final rightOld = _paneWeights[dividerIndex + 1];
    final combined = leftOld + rightOld;
    final newLeft = (leftOld + weightDelta).clamp(
      minWeight,
      combined - minWeight,
    );
    final newRight = combined - newLeft;
    if ((newLeft - leftOld).abs() < 0.001) return;
    setState(() {
      _paneWeights[dividerIndex] = newLeft;
      _paneWeights[dividerIndex + 1] = newRight;
      _syncSplitStateToSession();
    });
  }

  void _equalizeSplitWidths() {
    setState(() {
      _paneWeights = List<double>.filled(
        1 + _extraPanes.length,
        1.0,
        growable: true,
      );
      _syncSplitStateToSession();
    });
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmSplitWidthsEqualizedAnnouncement,
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        _renderAllPanes();
      }
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_vaultListLoadError != null) {
      _errorMessage = context.l10n.failedToLoadVaultFilesError(
        S3nomiErrorFormatter.format(_vaultListLoadError, context.l10n),
      );
    }
    final isDark = context.adaptiveStyleFor(session: widget.session).isDark;
    final preset = widget.session.getColorPreset();
    final isFirstInit = _lastIsDark == null;
    final changed =
        (!isFirstInit && _lastIsDark != isDark) ||
        (_lastPreset != null && _lastPreset != preset);
    _lastIsDark = isDark;
    _lastPreset = preset;
    if (isFirstInit) {
      if (_errorMessage == null) {
        unawaited(_renderCurrentViewport(newOffset: _lineOffset));
        for (var i = 0; i < _extraPanes.length; i++) {
          unawaited(_renderExtraPane(i));
        }
      }
    } else if (changed) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _renderAllPanes();
        }
      });
    }
  }

  @override
  void dispose() {
    _disposeCachedS3Payload();
    _focusNode.dispose();
    _decodedImage?.dispose();
    for (final pane in _extraPanes) {
      pane.dispose();
    }
    super.dispose();
  }

  void _initVaultListAndSelection() {
    try {
      final files = listVaultFiles();
      _vaultFiles = files;
      _fontSize = _sessionState.rememberedFontSize.clamp(
        _minFontSize,
        _maxFontSize,
      );
      final targetBucket = _resolveTargetBucket();
      _isS3ObjectPreview = _detectS3ObjectPreview(
        widget.initialFilePath,
        targetBucket,
      );
      if (_isS3ObjectPreview) {
        _selectedFilePath = widget.initialFilePath!.replaceAll(
          RegExp(r'^/+'),
          '',
        );
        _s3PreviewBucket = targetBucket;
        _lineOffset =
            _sessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
              _s3PreviewBucket,
              _selectedFilePath,
            )] ??
            0;
      } else {
        if (widget.initialFilePath != null) {
          _selectedFilePath = widget.initialFilePath!;
        } else if (_sessionState.rememberedFilePath != null) {
          _selectedFilePath = _sessionState.rememberedFilePath!;
        }
        if (files.isNotEmpty) {
          _selectedFilePath = _resolveVaultFilePath(_selectedFilePath, files);
        }
        _sessionState.rememberedFilePath = _selectedFilePath;
        _lineOffset =
            _sessionState.rememberedScrollOffsets[_selectedFilePath] ?? 0;

        if (widget.initialFilePath == null &&
            _sessionState.rememberedExtraPanePaths.isNotEmpty &&
            files.isNotEmpty) {
          for (final extraPath in _sessionState.rememberedExtraPanePaths) {
            final resolved = _resolveVaultFilePath(extraPath, files);
            _extraPanes.add(
              _SplitPaneState(
                filePath: resolved,
                lineOffset:
                    _sessionState.rememberedScrollOffsets[resolved] ?? 0,
              ),
            );
          }
          if (_sessionState.rememberedPaneWeights.length ==
              1 + _extraPanes.length) {
            _paneWeights = List<double>.from(
              _sessionState.rememberedPaneWeights,
            );
          } else {
            _paneWeights = List<double>.filled(
              1 + _extraPanes.length,
              1.0,
              growable: true,
            );
          }
        }
      }
    } catch (e) {
      _isLoading = false;
      _vaultListLoadError = e;
      _errorMessage = S3nomiErrorFormatter.cleanMessage(e);
    }
  }

  Future<void> _renderCurrentViewport({
    int? newOffset,
    Size? size,
    AppColorPreset? preset,
    bool? isDark,
  }) async {
    if (size != null) _lastSize = size;

    if (_isRenderingFrame) {
      _hasPendingRender = true;
      _pendingOffset = newOffset ?? _pendingOffset ?? _lineOffset;
      if (size != null) _pendingSize = size;
      if (preset != null) _pendingPreset = preset;
      if (isDark != null) _pendingIsDark = isDark;
      return;
    }

    _isRenderingFrame = true;
    final requestId = ++_renderSeq;
    var nextOffset = newOffset;
    var nextSize = size;
    var nextPreset = preset;
    var nextIsDark = isDark;

    try {
      while (true) {
        if (nextSize == null && _lastSize == null) {
          await Future<void>.value();
          if (!mounted || requestId != _renderSeq) {
            return;
          }
        }
        final currentOffset = nextOffset ?? _lineOffset;
        if (nextSize != null) _lastSize = nextSize;
        final width = (nextSize?.width ?? _lastSize?.width ?? 960)
            .toInt()
            .clamp(160, 3840);
        final height = (nextSize?.height ?? _lastSize?.height ?? 700)
            .toInt()
            .clamp(160, 2160);
        _lastSize ??= Size(width.toDouble(), height.toDouble());

        final activePreset =
            nextPreset ?? _lastPreset ?? widget.session.getColorPreset();
        final activeIsDark = nextIsDark ?? _lastIsDark ?? true;

        DrmViewportFrame frame;
        if (_isS3ObjectPreview) {
          final targetBucket = _s3PreviewBucket.isNotEmpty
              ? _s3PreviewBucket
              : _resolveTargetBucket();
          var payload = _cachedS3Payload;
          if (payload == null ||
              payload.isDisposed ||
              _cachedS3PayloadKey != _selectedFilePath ||
              _cachedS3PayloadBucket != targetBucket ||
              !identical(_cachedS3PayloadSession, widget.session)) {
            _disposeCachedS3Payload();
            final downloaded = await widget.session.downloadObjectToPayload(
              key: _selectedFilePath,
              bucket: targetBucket.isNotEmpty ? targetBucket : null,
            );
            if (!mounted || requestId != _renderSeq) {
              downloaded.dispose();
              return;
            }
            _cachedS3Payload = downloaded;
            _cachedS3PayloadKey = _selectedFilePath;
            _cachedS3PayloadBucket = targetBucket;
            _cachedS3PayloadSession = widget.session;
            payload = downloaded;
          }
          frame = await renderDrmViewportFromPayload(
            payload: payload,
            tenantId: _tenantId,
            lineOffset: BigInt.from(currentOffset),
            viewportWidth: width,
            viewportHeight: height,
            fontSize: _fontSize,
            preset: activePreset,
            isDark: activeIsDark,
          );
        } else {
          frame = await renderDrmViewportFromVault(
            filePath: _selectedFilePath,
            tenantId: _tenantId,
            lineOffset: BigInt.from(currentOffset),
            viewportWidth: width,
            viewportHeight: height,
            fontSize: _fontSize,
            preset: activePreset,
            isDark: activeIsDark,
          );
        }

        final completer = Completer<ui.Image>();
        ui.decodeImageFromPixels(
          frame.pixels,
          frame.width,
          frame.height,
          ui.PixelFormat.rgba8888,
          (image) {
            completer.complete(image);
          },
        );

        final image = await completer.future;

        if (!mounted || requestId != _renderSeq) {
          image.dispose();
          return;
        }

        final oldImage = _decodedImage;
        final clampedOffset = frame.lineOffset.toInt();
        final effectiveOffset = _hasPendingRender
            ? (_pendingOffset ?? clampedOffset)
            : clampedOffset;
        if (_isS3ObjectPreview) {
          _sessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
                _s3PreviewBucket,
                _selectedFilePath,
              )] =
              effectiveOffset;
        } else {
          _sessionState.rememberedScrollOffsets[_selectedFilePath] =
              effectiveOffset;
        }
        setState(() {
          _currentFrame = frame;
          _decodedImage = image;
          _lineOffset = effectiveOffset;
          _isLoading = false;
          _errorMessage = null;
        });
        oldImage?.dispose();

        if (_hasPendingRender && mounted && requestId == _renderSeq) {
          _hasPendingRender = false;
          nextOffset = _pendingOffset;
          nextSize = _pendingSize;
          nextPreset = _pendingPreset;
          nextIsDark = _pendingIsDark;
          _pendingOffset = null;
          _pendingSize = null;
          _pendingPreset = null;
          _pendingIsDark = null;
          continue;
        }
        break;
      }
    } catch (e) {
      if (mounted && requestId == _renderSeq) {
        setState(() {
          _isLoading = false;
          _errorMessage = context.l10n.drmRenderingError(
            S3nomiErrorFormatter.format(e, context.l10n),
          );
        });
      }
    } finally {
      if (requestId == _renderSeq) {
        _isRenderingFrame = false;
      }
    }
  }

  Future<void> _renderExtraPane(
    int extraIndex, {
    int? newOffset,
    Size? size,
    AppColorPreset? preset,
    bool? isDark,
  }) async {
    if (_isS3ObjectPreview ||
        extraIndex < 0 ||
        extraIndex >= _extraPanes.length) {
      return;
    }
    final pane = _extraPanes[extraIndex];
    if (size != null) pane.lastSize = size;

    if (pane.isRenderingFrame) {
      pane.hasPendingRender = true;
      pane.pendingOffset = newOffset ?? pane.pendingOffset ?? pane.lineOffset;
      if (size != null) pane.pendingSize = size;
      if (preset != null) pane.pendingPreset = preset;
      if (isDark != null) pane.pendingIsDark = isDark;
      return;
    }

    pane.isRenderingFrame = true;
    final requestId = ++pane.renderSeq;
    var nextOffset = newOffset;
    var nextSize = size;
    var nextPreset = preset;
    var nextIsDark = isDark;

    try {
      while (true) {
        if (!mounted ||
            extraIndex >= _extraPanes.length ||
            !identical(_extraPanes[extraIndex], pane)) {
          return;
        }
        if (nextSize == null && pane.lastSize == null) {
          await Future<void>.value();
          if (!mounted ||
              requestId != pane.renderSeq ||
              extraIndex >= _extraPanes.length ||
              !identical(_extraPanes[extraIndex], pane)) {
            return;
          }
        }
        final currentOffset = nextOffset ?? pane.lineOffset;
        if (nextSize != null) pane.lastSize = nextSize;
        final width = (nextSize?.width ?? pane.lastSize?.width ?? 480)
            .toInt()
            .clamp(160, 3840);
        final height = (nextSize?.height ?? pane.lastSize?.height ?? 700)
            .toInt()
            .clamp(160, 2160);
        pane.lastSize ??= Size(width.toDouble(), height.toDouble());

        final activePreset =
            nextPreset ?? _lastPreset ?? widget.session.getColorPreset();
        final activeIsDark = nextIsDark ?? _lastIsDark ?? true;

        final frame = await renderDrmViewportFromVault(
          filePath: pane.filePath,
          tenantId: _tenantId,
          lineOffset: BigInt.from(currentOffset),
          viewportWidth: width,
          viewportHeight: height,
          fontSize: _fontSize,
          preset: activePreset,
          isDark: activeIsDark,
        );

        final completer = Completer<ui.Image>();
        ui.decodeImageFromPixels(
          frame.pixels,
          frame.width,
          frame.height,
          ui.PixelFormat.rgba8888,
          (image) {
            completer.complete(image);
          },
        );

        final image = await completer.future;

        if (!mounted ||
            requestId != pane.renderSeq ||
            extraIndex >= _extraPanes.length ||
            !identical(_extraPanes[extraIndex], pane)) {
          image.dispose();
          return;
        }

        final oldImage = pane.decodedImage;
        final clampedOffset = frame.lineOffset.toInt();
        final effectiveOffset = pane.hasPendingRender
            ? (pane.pendingOffset ?? clampedOffset)
            : clampedOffset;
        _sessionState.rememberedScrollOffsets[pane.filePath] = effectiveOffset;
        setState(() {
          pane.currentFrame = frame;
          pane.decodedImage = image;
          pane.lineOffset = effectiveOffset;
          pane.isLoading = false;
          pane.errorMessage = null;
        });
        oldImage?.dispose();

        if (pane.hasPendingRender && mounted && requestId == pane.renderSeq) {
          pane.hasPendingRender = false;
          nextOffset = pane.pendingOffset;
          nextSize = pane.pendingSize;
          nextPreset = pane.pendingPreset;
          nextIsDark = pane.pendingIsDark;
          pane.pendingOffset = null;
          pane.pendingSize = null;
          pane.pendingPreset = null;
          pane.pendingIsDark = null;
          continue;
        }
        break;
      }
    } catch (e) {
      if (mounted &&
          requestId == pane.renderSeq &&
          extraIndex < _extraPanes.length &&
          identical(_extraPanes[extraIndex], pane)) {
        setState(() {
          pane.isLoading = false;
          pane.errorMessage = context.l10n.drmRenderingError(
            S3nomiErrorFormatter.format(e, context.l10n),
          );
        });
      }
    } finally {
      if (requestId == pane.renderSeq) {
        pane.isRenderingFrame = false;
      }
    }
  }

  void _onScrollDelta(double delta, Size size) {
    if (_currentFrame == null) return;
    final totalLines = _currentFrame!.totalLines.toInt();
    final visibleLines = _currentFrame!.visibleLines.toInt();
    final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);
    final stepPx = (_currentFrame!.lineHeight > 0
        ? _currentFrame!.lineHeight.toDouble()
        : 22.0);

    _scrollPixelCarry += delta;
    final lineDelta = (_scrollPixelCarry / stepPx).truncate();
    if (lineDelta == 0) return;
    _scrollPixelCarry -= lineDelta * stepPx;

    final targetOffset = (_lineOffset + lineDelta).clamp(0, maxOffset);
    if (targetOffset == _lineOffset) {
      _scrollPixelCarry = 0.0;
      return;
    }

    _lineOffset = targetOffset;
    if (_isS3ObjectPreview) {
      _sessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
            _s3PreviewBucket,
            _selectedFilePath,
          )] =
          targetOffset;
    } else {
      _sessionState.rememberedScrollOffsets[_selectedFilePath] = targetOffset;
    }
    unawaited(_renderCurrentViewport(newOffset: targetOffset, size: size));
  }

  void _onExtraPaneScrollDelta(int extraIndex, double delta, Size size) {
    if (extraIndex < 0 || extraIndex >= _extraPanes.length) return;
    final pane = _extraPanes[extraIndex];
    final frame = pane.currentFrame;
    if (frame == null) return;
    final totalLines = frame.totalLines.toInt();
    final visibleLines = frame.visibleLines.toInt();
    final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);
    final stepPx = (frame.lineHeight > 0 ? frame.lineHeight.toDouble() : 22.0);

    pane.scrollPixelCarry += delta;
    final lineDelta = (pane.scrollPixelCarry / stepPx).truncate();
    if (lineDelta == 0) return;
    pane.scrollPixelCarry -= lineDelta * stepPx;

    final targetOffset = (pane.lineOffset + lineDelta).clamp(0, maxOffset);
    if (targetOffset == pane.lineOffset) {
      pane.scrollPixelCarry = 0.0;
      return;
    }

    pane.lineOffset = targetOffset;
    _sessionState.rememberedScrollOffsets[pane.filePath] = targetOffset;
    unawaited(
      _renderExtraPane(extraIndex, newOffset: targetOffset, size: size),
    );
  }

  void _onSelectFile(String path) {
    final wasS3Preview = _isS3ObjectPreview;
    if (wasS3Preview) {
      _sessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
            _s3PreviewBucket,
            _selectedFilePath,
          )] =
          _lineOffset;
    } else {
      _sessionState.rememberedScrollOffsets[_selectedFilePath] = _lineOffset;
    }
    _disposeCachedS3Payload();
    _sessionState.rememberedFilePath = path;
    final restoredOffset = _sessionState.rememberedScrollOffsets[path] ?? 0;
    if (wasS3Preview && _extraPanes.isNotEmpty) {
      _lastSize = null;
      for (final pane in _extraPanes) {
        pane.lastSize = null;
        pane.resetQueue();
      }
    }
    _resetRenderQueue();
    setState(() {
      _selectedFilePath = path;
      _isS3ObjectPreview = false;
      _s3PreviewBucket = '';
      _lineOffset = restoredOffset;
      _isLoading = true;
      _activePaneIndex = 0;
    });
    unawaited(_renderCurrentViewport(newOffset: restoredOffset));
    if (wasS3Preview && _extraPanes.isNotEmpty) {
      for (var i = 0; i < _extraPanes.length; i++) {
        unawaited(_renderExtraPane(i));
      }
    }
    AppAccessibility.announce(
      context,
      context.l10n.switchedToVaultedFileAnnouncement(path),
    );
  }

  void _onSelectExtraPaneFile(int extraIndex, String path) {
    if (extraIndex < 0 || extraIndex >= _extraPanes.length) return;
    final pane = _extraPanes[extraIndex];
    _sessionState.rememberedScrollOffsets[pane.filePath] = pane.lineOffset;
    final restoredOffset = _sessionState.rememberedScrollOffsets[path] ?? 0;
    pane.resetQueue();
    setState(() {
      pane.filePath = path;
      pane.lineOffset = restoredOffset;
      pane.isLoading = true;
      pane.errorMessage = null;
      _activePaneIndex = extraIndex + 1;
      _syncSplitStateToSession();
    });
    unawaited(
      _renderExtraPane(
        extraIndex,
        newOffset: restoredOffset,
        size: pane.lastSize,
      ),
    );
    AppAccessibility.announce(
      context,
      context.l10n.switchedToVaultedFileAnnouncement(path),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l10n = context.l10n;
    final theme = Theme.of(context);
    final style = context.adaptiveStyleFor(session: widget.session);
    final isDark = style.isDark;
    final preset = widget.session.getColorPreset();
    final paletteInfo = getDrmPaletteInfo(preset: preset, isDark: isDark);

    final scaffoldBg = ThemeColors.parseHex(paletteInfo.gutterBgHex);
    final barBg = ThemeColors.parseHex(paletteInfo.bgHex);
    final borderColor = ThemeColors.parseHex(paletteInfo.gutterBorderHex);
    final textColor = isDark ? Colors.white : const Color(0xFF0F172A);
    final subtextColor = isDark ? Colors.white60 : const Color(0xFF475569);
    final secondaryTextColor = isDark
        ? Colors.white54
        : const Color(0xFF64748B);

    final isCupertino = style.isCupertino;
    final isFluent = style.isFluent;

    if (isCupertino) {
      return Scaffold(
        backgroundColor: scaffoldBg,
        body: SafeArea(
          child: Column(
            children: [
              _buildCupertinoHeader(
                barBg: barBg,
                borderColor: borderColor,
                textColor: textColor,
                theme: theme,
              ),
              Expanded(
                child: _buildBody(
                  theme: theme,
                  scaffoldBg: scaffoldBg,
                  barBg: barBg,
                  borderColor: borderColor,
                  textColor: textColor,
                  subtextColor: subtextColor,
                  secondaryTextColor: secondaryTextColor,
                  isCupertino: true,
                  isFluent: false,
                  isDark: isDark,
                ),
              ),
            ],
          ),
        ),
      );
    }

    if (isFluent) {
      return Scaffold(
        backgroundColor: scaffoldBg,
        body: SafeArea(
          child: Column(
            children: [
              _buildFluentHeader(
                barBg: barBg,
                borderColor: borderColor,
                textColor: textColor,
                theme: theme,
              ),
              Expanded(
                child: _buildBody(
                  theme: theme,
                  scaffoldBg: scaffoldBg,
                  barBg: barBg,
                  borderColor: borderColor,
                  textColor: textColor,
                  subtextColor: subtextColor,
                  secondaryTextColor: secondaryTextColor,
                  isCupertino: false,
                  isFluent: true,
                  isDark: isDark,
                ),
              ),
            ],
          ),
        ),
      );
    }

    return Scaffold(
      backgroundColor: scaffoldBg,
      appBar: AppBar(
        backgroundColor: barBg,
        elevation: isDark ? 2 : 1,
        iconTheme: IconThemeData(color: textColor),
        leading: widget.onBack != null
            ? IconButton(
                key: AppKeys.btnDrmBack,
                icon: Icon(Icons.arrow_back, color: textColor),
                tooltip: l10n.backButton,
                constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
                onPressed: _handleBack,
              )
            : Icon(Icons.shield_outlined, color: theme.colorScheme.primary),
        title: Semantics(
          header: true,
          label: widget.customTitle ?? 's3nomi',
          excludeSemantics: true,
          child: Text(
            widget.customTitle ?? 's3nomi',
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.bold,
              color: textColor,
            ),
          ),
        ),
      ),
      body: _buildBody(
        theme: theme,
        scaffoldBg: scaffoldBg,
        barBg: barBg,
        borderColor: borderColor,
        textColor: textColor,
        subtextColor: subtextColor,
        secondaryTextColor: secondaryTextColor,
        isCupertino: false,
        isFluent: false,
        isDark: isDark,
      ),
    );
  }

  Widget _buildCupertinoHeader({
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required ThemeData theme,
  }) {
    final l10n = context.l10n;
    return Container(
      constraints: const BoxConstraints(minHeight: 48),
      padding: const EdgeInsets.symmetric(horizontal: 8),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(
          bottom: BorderSide(color: borderColor.withAlpha(128), width: 0.5),
        ),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: [
          if (widget.onBack != null)
            Align(
              alignment: Alignment.centerLeft,
              child: Semantics(
                button: true,
                label: l10n.backButton,
                child: cupertino.CupertinoButton(
                  key: AppKeys.btnDrmBack,
                  minimumSize: const Size(48, 48),
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  onPressed: _handleBack,
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(
                        cupertino.CupertinoIcons.chevron_left,
                        size: 20,
                        color: textColor,
                      ),
                      const SizedBox(width: 4),
                      Flexible(
                        child: Text(
                          l10n.backButton,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: textColor,
                            fontSize: 15,
                            fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            )
          else
            Align(
              alignment: Alignment.centerLeft,
              child: Padding(
                padding: const EdgeInsets.only(left: 8.0),
                child: Icon(
                  cupertino.CupertinoIcons.shield_fill,
                  size: 20,
                  color: theme.colorScheme.primary,
                ),
              ),
            ),
          Center(
            child: Semantics(
              header: true,
              label: widget.customTitle ?? 's3nomi',
              excludeSemantics: true,
              child: Text(
                widget.customTitle ?? 's3nomi',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                  fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                  color: textColor,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildFluentHeader({
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required ThemeData theme,
  }) {
    final l10n = context.l10n;
    return Container(
      constraints: const BoxConstraints(minHeight: 48),
      padding: const EdgeInsets.symmetric(horizontal: 12),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(
          bottom: BorderSide(color: borderColor.withAlpha(180), width: 1.0),
        ),
      ),
      child: Row(
        children: [
          if (widget.onBack != null)
            Semantics(
              button: true,
              label: l10n.backButton,
              child: Tooltip(
                message: l10n.backButton,
                child: ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.IconButton(
                    key: AppKeys.btnDrmBack,
                    icon: Icon(
                      fluent.FluentIcons.back,
                      size: 14,
                      color: textColor,
                    ),
                    onPressed: _handleBack,
                  ),
                ),
              ),
            )
          else
            Icon(
              fluent.FluentIcons.security_group,
              size: 16,
              color: theme.colorScheme.primary,
            ),
          const SizedBox(width: 10),
          Flexible(
            child: Semantics(
              header: true,
              label: widget.customTitle ?? 's3nomi',
              excludeSemantics: true,
              child: Text(
                widget.customTitle ?? 's3nomi',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontSize: 15,
                  fontWeight: FontWeight.w600,
                  fontFamily: AdaptiveShellStyle.fluentFontFamily,
                  color: textColor,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildBody({
    required ThemeData theme,
    required Color scaffoldBg,
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color secondaryTextColor,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    return Column(
      children: [
        // Vault file selector strip
        if (!_isS3ObjectPreview)
          _buildVaultFileBar(
            barBg: barBg,
            borderColor: borderColor,
            textColor: textColor,
            subtextColor: subtextColor,
            primaryColor: theme.colorScheme.primary,
            isCupertino: isCupertino,
            isFluent: isFluent,
            isDark: isDark,
          ),

        // Main Viewport Area
        Expanded(
          child: LayoutBuilder(
            builder: (context, constraints) {
              final viewportSize = Size(
                constraints.maxWidth,
                constraints.maxHeight,
              );
              final isSplitMode = !_isS3ObjectPreview && _extraPanes.isNotEmpty;

              if (!isSplitMode) {
                final sizeChanged =
                    _lastSize != null &&
                    ((viewportSize.width - _lastSize!.width).abs() >= 4 ||
                        (viewportSize.height - _lastSize!.height).abs() >= 4);
                _lastSize ??= viewportSize;

                // Auto-trigger initial or resized render if size changed significantly
                if (((_currentFrame == null && !_isLoading) || sizeChanged) &&
                    _errorMessage == null) {
                  _lastSize = viewportSize;
                  WidgetsBinding.instance.addPostFrameCallback((_) {
                    if (mounted) {
                      unawaited(_renderCurrentViewport(size: viewportSize));
                    }
                  });
                }
              }

              final activeExtraPane =
                  (!isSplitMode ||
                      _activePaneIndex <= 0 ||
                      _activePaneIndex > _extraPanes.length)
                  ? null
                  : _extraPanes[_activePaneIndex - 1];
              final activeFileForSemantics =
                  activeExtraPane?.filePath ?? _selectedFilePath;
              final activeFrameForSemantics =
                  activeExtraPane?.currentFrame ?? _currentFrame;
              final activeOffsetForSemantics =
                  activeExtraPane?.lineOffset ?? _lineOffset;
              final semanticLine =
                  (activeFrameForSemantics != null &&
                      activeFrameForSemantics.totalLines > BigInt.zero)
                  ? activeOffsetForSemantics + 1
                  : 0;
              final semanticTotalLines =
                  '${activeFrameForSemantics?.totalLines ?? 0}';

              return Semantics(
                key: AppKeys.drmViewportSemantics,
                container: true,
                label: context.l10n.drmViewportSemanticSummary(
                  activeFileForSemantics,
                  semanticLine,
                  semanticTotalLines,
                ),
                child: Focus(
                  focusNode: _focusNode,
                  autofocus: true,
                  onKeyEvent: (node, event) =>
                      _handleKeyEvent(event, viewportSize),
                  child: isSplitMode
                      ? _buildSplitViewportRow(
                          totalViewportSize: viewportSize,
                          barBg: barBg,
                          borderColor: borderColor,
                          textColor: textColor,
                          subtextColor: subtextColor,
                          secondaryTextColor: secondaryTextColor,
                          primaryColor: theme.colorScheme.primary,
                          isCupertino: isCupertino,
                          isFluent: isFluent,
                          isDark: isDark,
                        )
                      : _buildPrimaryPaneViewport(
                          paneSize: viewportSize,
                          isCupertino: isCupertino,
                          isFluent: isFluent,
                          isDark: isDark,
                        ),
                ),
              );
            },
          ),
        ),

        // Bottom DRM Security Bar
        _buildDrmSecurityBar(
          barBg: barBg,
          borderColor: borderColor,
          textColor: textColor,
          subtextColor: subtextColor,
          secondaryTextColor: secondaryTextColor,
          isCupertino: isCupertino,
          isFluent: isFluent,
          isDark: isDark,
        ),
      ],
    );
  }

  void _jumpActivePaneToLine({
    required bool toEnd,
    required Size fallbackSize,
  }) {
    if (!_isS3ObjectPreview &&
        _activePaneIndex > 0 &&
        _activePaneIndex <= _extraPanes.length) {
      final extraIdx = _activePaneIndex - 1;
      final pane = _extraPanes[extraIdx];
      final frame = pane.currentFrame;
      if (frame == null) return;
      final totalLines = frame.totalLines.toInt();
      final visibleLines = frame.visibleLines.toInt();
      final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);
      final targetOffset = toEnd ? maxOffset : 0;
      if (targetOffset == pane.lineOffset) return;
      pane.lineOffset = targetOffset;
      pane.scrollPixelCarry = 0.0;
      _sessionState.rememberedScrollOffsets[pane.filePath] = targetOffset;
      if (mounted) {
        AppAccessibility.announce(
          context,
          context.l10n.drmJumpedToLineAnnouncement(
            totalLines > 0 ? targetOffset + 1 : 0,
            '$totalLines',
          ),
        );
      }
      unawaited(
        _renderExtraPane(
          extraIdx,
          newOffset: targetOffset,
          size: pane.lastSize ?? fallbackSize,
        ),
      );
    } else {
      if (_currentFrame == null) return;
      final totalLines = _currentFrame!.totalLines.toInt();
      final visibleLines = _currentFrame!.visibleLines.toInt();
      final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);
      final targetOffset = toEnd ? maxOffset : 0;
      if (targetOffset == _lineOffset) return;
      _lineOffset = targetOffset;
      _scrollPixelCarry = 0.0;
      if (_isS3ObjectPreview) {
        _sessionState.rememberedScrollOffsets[_s3ScrollOffsetKey(
              _s3PreviewBucket,
              _selectedFilePath,
            )] =
            targetOffset;
      } else {
        _sessionState.rememberedScrollOffsets[_selectedFilePath] = targetOffset;
      }
      if (mounted) {
        AppAccessibility.announce(
          context,
          context.l10n.drmJumpedToLineAnnouncement(
            totalLines > 0 ? targetOffset + 1 : 0,
            '$totalLines',
          ),
        );
      }
      unawaited(
        _renderCurrentViewport(
          newOffset: targetOffset,
          size: _lastSize ?? fallbackSize,
        ),
      );
    }
  }

  void _switchActivePaneWithAnnouncement(int nextPaneIndex) {
    if (_activePaneIndex == nextPaneIndex) return;
    setState(() {
      _activePaneIndex = nextPaneIndex;
    });
    if (!mounted) return;
    final paneFile = (nextPaneIndex > 0 && nextPaneIndex <= _extraPanes.length)
        ? _extraPanes[nextPaneIndex - 1].filePath
        : _selectedFilePath;
    AppAccessibility.announce(
      context,
      context.l10n.drmActivePaneSwitchedAnnouncement(
        nextPaneIndex + 1,
        paneFile,
      ),
    );
  }

  KeyEventResult _handleKeyEvent(KeyEvent event, Size fallbackSize) {
    if (event is! KeyDownEvent && event is! KeyRepeatEvent) {
      return KeyEventResult.ignored;
    }
    final isCtrlOrMeta =
        HardwareKeyboard.instance.isControlPressed ||
        HardwareKeyboard.instance.isMetaPressed;

    if (event.logicalKey == LogicalKeyboardKey.minus ||
        event.logicalKey == LogicalKeyboardKey.numpadSubtract) {
      _adjustZoom(-1);
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.equal ||
        event.logicalKey == LogicalKeyboardKey.add ||
        event.logicalKey == LogicalKeyboardKey.numpadAdd) {
      _adjustZoom(1);
      return KeyEventResult.handled;
    }
    if (isCtrlOrMeta &&
        (event.logicalKey == LogicalKeyboardKey.digit0 ||
            event.logicalKey == LogicalKeyboardKey.numpad0)) {
      _resetZoom();
      return KeyEventResult.handled;
    }

    if (event.logicalKey == LogicalKeyboardKey.home) {
      _jumpActivePaneToLine(toEnd: false, fallbackSize: fallbackSize);
      return KeyEventResult.handled;
    }
    if (event.logicalKey == LogicalKeyboardKey.end) {
      _jumpActivePaneToLine(toEnd: true, fallbackSize: fallbackSize);
      return KeyEventResult.handled;
    }

    if (!_isS3ObjectPreview && _extraPanes.isNotEmpty) {
      final totalPanes = 1 + _extraPanes.length;
      if (event.logicalKey == LogicalKeyboardKey.arrowLeft ||
          event.logicalKey == LogicalKeyboardKey.bracketLeft) {
        _switchActivePaneWithAnnouncement(
          (_activePaneIndex - 1 + totalPanes) % totalPanes,
        );
        return KeyEventResult.handled;
      }
      if (event.logicalKey == LogicalKeyboardKey.arrowRight ||
          event.logicalKey == LogicalKeyboardKey.bracketRight) {
        _switchActivePaneWithAnnouncement((_activePaneIndex + 1) % totalPanes);
        return KeyEventResult.handled;
      }
      if (isCtrlOrMeta &&
          (event.logicalKey == LogicalKeyboardKey.digit1 ||
              event.logicalKey == LogicalKeyboardKey.numpad1)) {
        _switchActivePaneWithAnnouncement(0);
        return KeyEventResult.handled;
      }
      if (isCtrlOrMeta &&
          (event.logicalKey == LogicalKeyboardKey.digit2 ||
              event.logicalKey == LogicalKeyboardKey.numpad2)) {
        if (totalPanes >= 2) {
          _switchActivePaneWithAnnouncement(1);
        }
        return KeyEventResult.handled;
      }
      if (isCtrlOrMeta &&
          (event.logicalKey == LogicalKeyboardKey.digit3 ||
              event.logicalKey == LogicalKeyboardKey.numpad3)) {
        if (totalPanes >= 3) {
          _switchActivePaneWithAnnouncement(2);
        }
        return KeyEventResult.handled;
      }
      if (isCtrlOrMeta &&
          (event.logicalKey == LogicalKeyboardKey.digit4 ||
              event.logicalKey == LogicalKeyboardKey.numpad4)) {
        if (totalPanes >= 4) {
          _switchActivePaneWithAnnouncement(3);
        }
        return KeyEventResult.handled;
      }
    }

    double? scrollDelta;
    if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
      scrollDelta = 48;
    } else if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
      scrollDelta = -48;
    } else if (event.logicalKey == LogicalKeyboardKey.pageDown) {
      scrollDelta = 300;
    } else if (event.logicalKey == LogicalKeyboardKey.pageUp) {
      scrollDelta = -300;
    }

    if (scrollDelta != null) {
      if (!_isS3ObjectPreview &&
          _activePaneIndex > 0 &&
          _activePaneIndex <= _extraPanes.length) {
        final extraIdx = _activePaneIndex - 1;
        final paneSize = _extraPanes[extraIdx].lastSize ?? fallbackSize;
        _onExtraPaneScrollDelta(extraIdx, scrollDelta, paneSize);
      } else {
        _onScrollDelta(scrollDelta, _lastSize ?? fallbackSize);
      }
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  Widget _buildPrimaryPaneViewport({
    required Size paneSize,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    if (_isLoading && _decodedImage == null) {
      return Center(
        child: isCupertino
            ? const cupertino.CupertinoActivityIndicator(
                key: AppKeys.drmLoader,
                radius: 14,
              )
            : (isFluent
                  ? const fluent.ProgressRing(key: AppKeys.drmLoader)
                  : const CircularProgressIndicator(key: AppKeys.drmLoader)),
      );
    }

    if (_errorMessage != null) {
      return Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24.0),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                isCupertino
                    ? cupertino.CupertinoIcons.exclamationmark_triangle
                    : (isFluent
                          ? fluent.FluentIcons.error_badge
                          : Icons.error_outline),
                color: Colors.redAccent,
                size: 44,
              ),
              const SizedBox(height: 12),
              Text(
                _vaultListLoadError != null
                    ? context.l10n.failedToLoadVaultFilesError(
                        S3nomiErrorFormatter.format(
                          _vaultListLoadError,
                          context.l10n,
                        ),
                      )
                    : _errorMessage!,
                textAlign: TextAlign.center,
                maxLines: 8,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: isDark ? Colors.white70 : Colors.black87,
                  fontFamily: AdaptiveShellStyle.fontFamilyFor(
                    isCupertino: isCupertino,
                    isFluent: isFluent,
                  ),
                ),
              ),
              const SizedBox(height: 16),
              if (isCupertino)
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: cupertino.CupertinoButton.filled(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 20,
                      vertical: 10,
                    ),
                    onPressed: () => _renderCurrentViewport(size: paneSize),
                    child: Text(
                      context.l10n.retryRenderButton,
                      style: const TextStyle(
                        fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                      ),
                    ),
                  ),
                )
              else if (isFluent)
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: fluent.FilledButton(
                    onPressed: () => _renderCurrentViewport(size: paneSize),
                    child: Text(
                      context.l10n.retryRenderButton,
                      style: const TextStyle(
                        fontFamily: AdaptiveShellStyle.fluentFontFamily,
                      ),
                    ),
                  ),
                )
              else
                ConstrainedBox(
                  constraints: const BoxConstraints(
                    minWidth: 48,
                    minHeight: 48,
                  ),
                  child: ElevatedButton(
                    onPressed: () => _renderCurrentViewport(size: paneSize),
                    child: Text(context.l10n.retryRenderButton),
                  ),
                ),
            ],
          ),
        ),
      );
    }

    return Listener(
      onPointerDown: (_) {
        if (_activePaneIndex != 0) {
          setState(() => _activePaneIndex = 0);
        }
      },
      onPointerSignal: (pointerSignal) {
        if (pointerSignal is PointerScrollEvent) {
          final isCtrlOrMeta =
              HardwareKeyboard.instance.isControlPressed ||
              HardwareKeyboard.instance.isMetaPressed;
          if (isCtrlOrMeta) {
            if (pointerSignal.scrollDelta.dy > 0) {
              _adjustZoom(-1);
            } else if (pointerSignal.scrollDelta.dy < 0) {
              _adjustZoom(1);
            }
          } else {
            _activePaneIndex = 0;
            _onScrollDelta(pointerSignal.scrollDelta.dy, paneSize);
          }
        }
      },
      child: GestureDetector(
        onVerticalDragUpdate: (details) {
          final delta = details.primaryDelta;
          if (delta != null && delta != 0) {
            _activePaneIndex = 0;
            _onScrollDelta(-delta, paneSize);
          }
        },
        child: Stack(
          children: [
            // THE DUMB CANVAS: Zero Text widgets, zero string memory, ExcludeSemantics
            Positioned.fill(
              child: ExcludeSemantics(
                excluding: true,
                child: _decodedImage != null
                    ? RawImage(
                        key: AppKeys.drmDumbCanvas,
                        image: _decodedImage,
                        fit: BoxFit.none,
                        alignment: Alignment.topLeft,
                      )
                    : const SizedBox.shrink(),
              ),
            ),

            // Native Platform Scrollbar track
            if (_currentFrame != null && _currentFrame!.totalLines.toInt() > 0)
              _buildScrollbarOverlay(
                frame: _currentFrame!,
                lineOffset: _lineOffset,
                isCupertino: isCupertino,
                isFluent: isFluent,
                isDark: isDark,
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildSplitViewportRow({
    required Size totalViewportSize,
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color secondaryTextColor,
    required Color primaryColor,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    final totalPanes = 1 + _extraPanes.length;
    while (_paneWeights.length < totalPanes) {
      _paneWeights.add(1.0);
    }

    final children = <Widget>[];
    for (var paneIdx = 0; paneIdx < totalPanes; paneIdx++) {
      if (paneIdx > 0) {
        final dividerIdx = paneIdx - 1;
        final dividerLabel = context.l10n.drmSplitDividerSemantic(
          dividerIdx + 1,
          dividerIdx + 2,
        );
        children.add(
          Semantics(
            button: true,
            label: dividerLabel,
            child: Tooltip(
              message: dividerLabel,
              child: MouseRegion(
                cursor: SystemMouseCursors.resizeColumn,
                child: GestureDetector(
                  key: AppKeys.drmSplitDivider(dividerIdx),
                  behavior: HitTestBehavior.opaque,
                  onHorizontalDragUpdate: (details) {
                    _onResizeSplitDivider(
                      dividerIdx,
                      details.delta.dx,
                      totalViewportSize.width,
                    );
                  },
                  onDoubleTap: _equalizeSplitWidths,
                  child: Container(
                    width: 6,
                    color: barBg,
                    child: Center(
                      child: Container(width: 1.5, color: borderColor),
                    ),
                  ),
                ),
              ),
            ),
          ),
        );
      }

      final flexWeight = (_paneWeights[paneIdx] * 1000).round().clamp(
        150,
        10000,
      );
      children.add(
        Expanded(
          flex: flexWeight,
          child: paneIdx == 0
              ? LayoutBuilder(
                  builder: (ctx, paneConstraints) {
                    final paneSize = Size(
                      paneConstraints.maxWidth,
                      paneConstraints.maxHeight,
                    );
                    final sizeChanged =
                        _lastSize != null &&
                        ((paneSize.width - _lastSize!.width).abs() >= 4 ||
                            (paneSize.height - _lastSize!.height).abs() >= 4);
                    _lastSize ??= paneSize;
                    if (((_currentFrame == null && !_isLoading) ||
                            sizeChanged) &&
                        _errorMessage == null) {
                      _lastSize = paneSize;
                      WidgetsBinding.instance.addPostFrameCallback((_) {
                        if (mounted) {
                          unawaited(_renderCurrentViewport(size: paneSize));
                        }
                      });
                    }
                    return _buildPrimaryPaneViewport(
                      paneSize: paneSize,
                      isCupertino: isCupertino,
                      isFluent: isFluent,
                      isDark: isDark,
                    );
                  },
                )
              : _buildSecondarySplitPaneColumn(
                  extraIndex: paneIdx - 1,
                  barBg: barBg,
                  borderColor: borderColor,
                  textColor: textColor,
                  subtextColor: subtextColor,
                  secondaryTextColor: secondaryTextColor,
                  primaryColor: primaryColor,
                  isCupertino: isCupertino,
                  isFluent: isFluent,
                  isDark: isDark,
                ),
        ),
      );
    }

    return Row(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: children,
    );
  }

  Widget _buildSecondarySplitPaneColumn({
    required int extraIndex,
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color secondaryTextColor,
    required Color primaryColor,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    final pane = _extraPanes[extraIndex];
    final paneNumber = extraIndex + 1;
    final fontName = AdaptiveShellStyle.fontFamilyFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final monoFont = AdaptiveShellStyle.monoFontFamilyFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final isActive = _activePaneIndex == paneNumber;
    final displayLine =
        (pane.currentFrame != null &&
            pane.currentFrame!.totalLines > BigInt.zero)
        ? pane.lineOffset + 1
        : 0;
    final totalLinesStr = '${pane.currentFrame?.totalLines ?? 0}';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // Per-pane compact file selector bar (reflows cleanly on narrow / 2.0x text-scaled split panes)
        LayoutBuilder(
          builder: (hdrCtx, hdrConstraints) {
            final availWidth = hdrConstraints.maxWidth.isFinite
                ? hdrConstraints.maxWidth
                : 240.0;
            final compactHeader = availWidth < 180.0;
            final horizPad = compactHeader ? 4.0 : 8.0;
            final innerWidth = (availWidth - (horizPad * 2)).clamp(0.0, 4096.0);
            final minInteractiveWidth = innerWidth < 48.0 ? innerWidth : 48.0;

            Widget buildDropdown({double? maxWidth}) {
              return Semantics(
                button: true,
                label: context.l10n.vaultFileSelectorSemantic(pane.filePath),
                child: ConstrainedBox(
                  constraints: BoxConstraints(
                    minWidth: minInteractiveWidth,
                    maxWidth: maxWidth ?? double.infinity,
                    minHeight: 48,
                  ),
                  child: DropdownButtonHideUnderline(
                    child: DropdownButton<String>(
                      key: AppKeys.drmPaneVaultFileDropdown(paneNumber),
                      value: _vaultFiles.any((f) => f.path == pane.filePath)
                          ? pane.filePath
                          : (_vaultFiles.isNotEmpty
                                ? _vaultFiles.first.path
                                : null),
                      isExpanded: true,
                      dropdownColor: barBg,
                      style: TextStyle(
                        color: textColor,
                        fontSize: 12,
                        fontFamily: fontName,
                      ),
                      icon: Icon(
                        isCupertino
                            ? cupertino.CupertinoIcons.chevron_down
                            : (isFluent
                                  ? fluent.FluentIcons.chevron_down
                                  : Icons.arrow_drop_down),
                        size: isCupertino || isFluent ? 11 : 18,
                        color: subtextColor,
                      ),
                      onChanged: (val) {
                        if (val != null) {
                          _onSelectExtraPaneFile(extraIndex, val);
                        }
                      },
                      items: _vaultFiles.map((f) {
                        return DropdownMenuItem<String>(
                          value: f.path,
                          child: Text(
                            f.path,
                            overflow: TextOverflow.ellipsis,
                            maxLines: 1,
                            style: TextStyle(
                              color: textColor,
                              fontSize: 12,
                              fontFamily: fontName,
                            ),
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                ),
              );
            }

            final lineLabelWidget = Text(
              context.l10n.drmCompactLinePosition(displayLine, totalLinesStr),
              key: AppKeys.drmPaneLineLabel(paneNumber),
              overflow: TextOverflow.ellipsis,
              maxLines: 1,
              style: TextStyle(
                color: secondaryTextColor,
                fontSize: 11,
                fontFamily: monoFont,
              ),
            );

            final closeButtonWidget = Semantics(
              button: true,
              label: context.l10n.drmClosePaneTooltip,
              child: Tooltip(
                message: context.l10n.drmClosePaneTooltip,
                child: InkWell(
                  key: AppKeys.drmClosePane(paneNumber),
                  borderRadius: BorderRadius.circular(4),
                  onTap: () => _removeSplitPaneAt(extraIndex),
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      minWidth: minInteractiveWidth,
                      minHeight: 48,
                    ),
                    child: Center(
                      widthFactor: 1.0,
                      child: Icon(
                        isCupertino
                            ? cupertino.CupertinoIcons.xmark
                            : (isFluent
                                  ? fluent.FluentIcons.chrome_close
                                  : Icons.close),
                        size: 13,
                        color: subtextColor,
                      ),
                    ),
                  ),
                ),
              ),
            );

            return Container(
              padding: EdgeInsets.symmetric(horizontal: horizPad, vertical: 4),
              decoration: BoxDecoration(
                color: barBg,
                border: Border(
                  bottom: BorderSide(
                    color: isActive ? primaryColor.withAlpha(180) : borderColor,
                    width: isActive ? 1.5 : 1.0,
                  ),
                ),
              ),
              child: compactHeader
                  ? Wrap(
                      spacing: 4,
                      runSpacing: 2,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        buildDropdown(maxWidth: innerWidth),
                        ConstrainedBox(
                          constraints: BoxConstraints(maxWidth: innerWidth),
                          child: lineLabelWidget,
                        ),
                        closeButtonWidget,
                      ],
                    )
                  : Row(
                      children: [
                        if (availWidth >= 220) ...[
                          Icon(
                            isCupertino
                                ? cupertino.CupertinoIcons.doc_text
                                : (isFluent
                                      ? fluent.FluentIcons.code
                                      : Icons.description_outlined),
                            size: 14,
                            color: isActive ? primaryColor : subtextColor,
                          ),
                          const SizedBox(width: 6),
                        ],
                        Expanded(flex: 3, child: buildDropdown()),
                        const SizedBox(width: 6),
                        Flexible(flex: 1, child: lineLabelWidget),
                        const SizedBox(width: 4),
                        closeButtonWidget,
                      ],
                    ),
            );
          },
        ),

        // Split pane DRM canvas area
        Expanded(
          child: LayoutBuilder(
            builder: (ctx, paneConstraints) {
              final paneSize = Size(
                paneConstraints.maxWidth,
                paneConstraints.maxHeight,
              );
              final sizeChanged =
                  pane.lastSize != null &&
                  ((paneSize.width - pane.lastSize!.width).abs() >= 4 ||
                      (paneSize.height - pane.lastSize!.height).abs() >= 4);
              pane.lastSize ??= paneSize;

              if (((pane.currentFrame == null && !pane.isLoading) ||
                      sizeChanged) &&
                  pane.errorMessage == null) {
                pane.lastSize = paneSize;
                WidgetsBinding.instance.addPostFrameCallback((_) {
                  if (mounted && extraIndex < _extraPanes.length) {
                    unawaited(_renderExtraPane(extraIndex, size: paneSize));
                  }
                });
              }

              if (pane.isLoading && pane.decodedImage == null) {
                return Center(
                  child: isCupertino
                      ? const cupertino.CupertinoActivityIndicator(radius: 12)
                      : (isFluent
                            ? const fluent.ProgressRing()
                            : const CircularProgressIndicator()),
                );
              }

              if (pane.errorMessage != null) {
                return Center(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(12.0),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          pane.errorMessage!,
                          textAlign: TextAlign.center,
                          style: TextStyle(
                            color: isDark ? Colors.white70 : Colors.black87,
                            fontSize: 12,
                          ),
                        ),
                        const SizedBox(height: 12),
                        if (isCupertino)
                          ConstrainedBox(
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            child: cupertino.CupertinoButton.filled(
                              key: AppKeys.drmRetryPane(paneNumber),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 16,
                                vertical: 8,
                              ),
                              onPressed: () {
                                setState(() {
                                  pane.isLoading = true;
                                  pane.errorMessage = null;
                                });
                                unawaited(
                                  _renderExtraPane(extraIndex, size: paneSize),
                                );
                              },
                              child: Text(
                                context.l10n.retryRenderButton,
                                style: const TextStyle(
                                  fontFamily:
                                      AdaptiveShellStyle.cupertinoFontFamily,
                                ),
                              ),
                            ),
                          )
                        else if (isFluent)
                          ConstrainedBox(
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            child: fluent.FilledButton(
                              key: AppKeys.drmRetryPane(paneNumber),
                              onPressed: () {
                                setState(() {
                                  pane.isLoading = true;
                                  pane.errorMessage = null;
                                });
                                unawaited(
                                  _renderExtraPane(extraIndex, size: paneSize),
                                );
                              },
                              child: Text(
                                context.l10n.retryRenderButton,
                                style: const TextStyle(
                                  fontFamily:
                                      AdaptiveShellStyle.fluentFontFamily,
                                ),
                              ),
                            ),
                          )
                        else
                          ConstrainedBox(
                            constraints: const BoxConstraints(
                              minWidth: 48,
                              minHeight: 48,
                            ),
                            child: ElevatedButton(
                              key: AppKeys.drmRetryPane(paneNumber),
                              onPressed: () {
                                setState(() {
                                  pane.isLoading = true;
                                  pane.errorMessage = null;
                                });
                                unawaited(
                                  _renderExtraPane(extraIndex, size: paneSize),
                                );
                              },
                              child: Text(context.l10n.retryRenderButton),
                            ),
                          ),
                      ],
                    ),
                  ),
                );
              }

              return Listener(
                onPointerDown: (_) {
                  if (_activePaneIndex != paneNumber) {
                    setState(() => _activePaneIndex = paneNumber);
                  }
                },
                onPointerSignal: (pointerSignal) {
                  if (pointerSignal is PointerScrollEvent) {
                    final isCtrlOrMeta =
                        HardwareKeyboard.instance.isControlPressed ||
                        HardwareKeyboard.instance.isMetaPressed;
                    if (isCtrlOrMeta) {
                      if (pointerSignal.scrollDelta.dy > 0) {
                        _adjustZoom(-1);
                      } else if (pointerSignal.scrollDelta.dy < 0) {
                        _adjustZoom(1);
                      }
                    } else {
                      _activePaneIndex = paneNumber;
                      _onExtraPaneScrollDelta(
                        extraIndex,
                        pointerSignal.scrollDelta.dy,
                        paneSize,
                      );
                    }
                  }
                },
                child: GestureDetector(
                  onVerticalDragUpdate: (details) {
                    final delta = details.primaryDelta;
                    if (delta != null && delta != 0) {
                      _activePaneIndex = paneNumber;
                      _onExtraPaneScrollDelta(extraIndex, -delta, paneSize);
                    }
                  },
                  child: Stack(
                    children: [
                      Positioned.fill(
                        child: ExcludeSemantics(
                          excluding: true,
                          child: pane.decodedImage != null
                              ? RawImage(
                                  key: AppKeys.drmPaneDumbCanvas(paneNumber),
                                  image: pane.decodedImage,
                                  fit: BoxFit.none,
                                  alignment: Alignment.topLeft,
                                )
                              : const SizedBox.shrink(),
                        ),
                      ),
                      if (pane.currentFrame != null &&
                          pane.currentFrame!.totalLines.toInt() > 0)
                        _buildScrollbarOverlay(
                          frame: pane.currentFrame!,
                          lineOffset: pane.lineOffset,
                          isCupertino: isCupertino,
                          isFluent: isFluent,
                          isDark: isDark,
                        ),
                    ],
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }

  Widget _buildScrollbarOverlay({
    required DrmViewportFrame frame,
    required int lineOffset,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    return Positioned(
      top: 0,
      right: 0,
      bottom: 0,
      width: isCupertino ? 7 : (isFluent ? 8 : 12),
      child: Container(
        color: isCupertino
            ? Colors.transparent
            : (isFluent
                  ? (isDark ? const Color(0x15FFFFFF) : const Color(0x0A000000))
                  : (isDark ? Colors.black26 : Colors.black12)),
        child: LayoutBuilder(
          builder: (ctx, scrollConstraints) {
            final total = frame.totalLines.toDouble();
            final visible = frame.visibleLines.toDouble();
            final thumbFraction = (visible / total).clamp(0.05, 1.0);
            final thumbHeight = scrollConstraints.maxHeight * thumbFraction;
            final trackFree = scrollConstraints.maxHeight - thumbHeight;
            final offsetFraction = total > visible
                ? (lineOffset / (total - visible)).clamp(0.0, 1.0)
                : 0.0;
            final thumbTop = trackFree * offsetFraction;

            final thumbRadius = isCupertino
                ? BorderRadius.circular(3.5)
                : (isFluent
                      ? BorderRadius.circular(2)
                      : BorderRadius.circular(4));
            final thumbColor = isCupertino
                ? (isDark ? Colors.white30 : Colors.black26)
                : (isFluent
                      ? (isDark ? Colors.white38 : Colors.black38)
                      : (isDark ? Colors.white24 : Colors.black26));

            return Stack(
              children: [
                Positioned(
                  top: thumbTop,
                  left: isCupertino ? 1 : 2,
                  right: isCupertino ? 1 : 2,
                  height: thumbHeight,
                  child: Container(
                    decoration: BoxDecoration(
                      color: thumbColor,
                      borderRadius: thumbRadius,
                    ),
                  ),
                ),
              ],
            );
          },
        ),
      ),
    );
  }

  Widget _buildVaultFileBar({
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color primaryColor,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    final barStyle = AdaptiveShellStyle(
      designSystem: isCupertino
          ? AppDesignSystem.cupertino
          : (isFluent ? AppDesignSystem.fluent : AppDesignSystem.material),
      isDark: isDark,
    );
    final borderRadius = barStyle.pillBorderRadius;
    final pillBg = barStyle.subtlePillBackground;
    final fontName = barStyle.fontFamily;
    final selectedValue = _vaultFiles.any((f) => f.path == _selectedFilePath)
        ? _selectedFilePath
        : (_vaultFiles.isNotEmpty ? _vaultFiles.first.path : null);

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(
          bottom: BorderSide(
            color: isCupertino ? borderColor.withAlpha(128) : borderColor,
          ),
        ),
      ),
      child: LayoutBuilder(
        builder: (barCtx, barConstraints) {
          final maxBarWidth = barConstraints.maxWidth.isFinite
              ? barConstraints.maxWidth
              : MediaQuery.sizeOf(barCtx).width;
          final maxFileLabelWidth = (maxBarWidth - 52.0).clamp(
            24.0,
            (maxBarWidth * 0.45).clamp(72.0, 260.0),
          );
          return Wrap(
            alignment: WrapAlignment.spaceBetween,
            crossAxisAlignment: WrapCrossAlignment.center,
            spacing: 12,
            runSpacing: 6,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  ConstrainedBox(
                    constraints: BoxConstraints(maxWidth: maxBarWidth),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(
                          isCupertino
                              ? cupertino.CupertinoIcons.doc_text
                              : (isFluent
                                    ? fluent.FluentIcons.code
                                    : Icons.source),
                          size: isFluent ? 16 : 18,
                          color: primaryColor,
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            context.l10n.sourceVaultLabel,
                            overflow: TextOverflow.ellipsis,
                            maxLines: 1,
                            style: TextStyle(
                              color: textColor,
                              fontSize: 13,
                              fontWeight: FontWeight.bold,
                              fontFamily: fontName,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  Semantics(
                    button: true,
                    label: context.l10n.vaultFileSelectorSemantic(
                      selectedValue ?? _selectedFilePath,
                    ),
                    child: Container(
                      constraints: BoxConstraints(
                        minWidth: maxBarWidth < 48 ? maxBarWidth : 48,
                        maxWidth: maxBarWidth,
                        minHeight: 48,
                      ),
                      padding: const EdgeInsets.symmetric(
                        horizontal: 10,
                        vertical: 2,
                      ),
                      decoration: BoxDecoration(
                        color: pillBg,
                        borderRadius: borderRadius,
                        border: Border.all(
                          color: isCupertino
                              ? borderColor.withAlpha(150)
                              : borderColor,
                        ),
                      ),
                      child: DropdownButtonHideUnderline(
                        child: DropdownButton<String>(
                          key: AppKeys.vaultFileDropdown,
                          value: selectedValue,
                          dropdownColor: barBg,
                          style: TextStyle(
                            color: textColor,
                            fontSize: 13,
                            fontFamily: fontName,
                          ),
                          icon: Icon(
                            isCupertino
                                ? cupertino.CupertinoIcons.chevron_down
                                : (isFluent
                                      ? fluent.FluentIcons.chevron_down
                                      : Icons.arrow_drop_down),
                            size: isCupertino ? 12 : (isFluent ? 12 : 24),
                            color: subtextColor,
                          ),
                          onChanged: (val) {
                            if (val != null) _onSelectFile(val);
                          },
                          items: _vaultFiles.map((f) {
                            return DropdownMenuItem<String>(
                              value: f.path,
                              child: ConstrainedBox(
                                constraints: BoxConstraints(
                                  maxWidth: maxFileLabelWidth,
                                ),
                                child: Text(
                                  f.path,
                                  overflow: TextOverflow.ellipsis,
                                  maxLines: 1,
                                  style: TextStyle(
                                    color: textColor,
                                    fontSize: 13,
                                    fontFamily: fontName,
                                  ),
                                ),
                              ),
                            );
                          }).toList(),
                        ),
                      ),
                    ),
                  ),
                ],
              ),
              _buildZoomAndSplitControls(
                pillBg: pillBg,
                borderRadius: borderRadius,
                borderColor: borderColor,
                textColor: textColor,
                subtextColor: subtextColor,
                primaryColor: primaryColor,
                isCupertino: isCupertino,
                isFluent: isFluent,
                showSplitControls: true,
              ),
            ],
          );
        },
      ),
    );
  }

  Widget _buildZoomAndSplitControls({
    required Color pillBg,
    required BorderRadius borderRadius,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color primaryColor,
    required bool isCupertino,
    required bool isFluent,
    required bool showSplitControls,
  }) {
    final l10n = context.l10n;
    final monoFont = AdaptiveShellStyle.monoFontFamilyFor(
      isCupertino: isCupertino,
      isFluent: isFluent,
    );
    final canZoomOut = _fontSize > _minFontSize + 0.05;
    final canZoomIn = _fontSize < _maxFontSize - 0.05;
    final totalPanes = 1 + _extraPanes.length;
    final canSplitMore = totalPanes < _maxSplitPanes && _vaultFiles.isNotEmpty;
    final canUnsplit = _extraPanes.isNotEmpty;

    return Wrap(
      spacing: 8,
      runSpacing: 4,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        // Zoom controls pill
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 2),
          decoration: BoxDecoration(
            color: pillBg,
            borderRadius: borderRadius,
            border: Border.all(
              color: isCupertino ? borderColor.withAlpha(150) : borderColor,
            ),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Semantics(
                button: true,
                enabled: canZoomOut,
                label: l10n.drmZoomOutTooltip,
                child: Tooltip(
                  message: l10n.drmZoomOutTooltip,
                  child: InkWell(
                    key: AppKeys.btnDrmZoomOut,
                    borderRadius: BorderRadius.circular(4),
                    onTap: canZoomOut ? () => _adjustZoom(-1) : null,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: Center(
                        widthFactor: 1.0,
                        child: Icon(
                          isCupertino
                              ? cupertino.CupertinoIcons.zoom_out
                              : (isFluent
                                    ? fluent.FluentIcons.remove
                                    : Icons.zoom_out),
                          size: 15,
                          color: canZoomOut
                              ? textColor
                              : subtextColor.withAlpha(100),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              Semantics(
                button: true,
                label: l10n.drmZoomResetTooltip,
                child: Tooltip(
                  message: l10n.drmZoomResetTooltip,
                  child: InkWell(
                    key: AppKeys.btnDrmZoomReset,
                    borderRadius: BorderRadius.circular(4),
                    onTap: _resetZoom,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: Center(
                        widthFactor: 1.0,
                        child: Padding(
                          padding: const EdgeInsets.symmetric(horizontal: 4),
                          child: Text(
                            '$_zoomPercent%',
                            key: AppKeys.drmZoomPercentageLabel,
                            style: TextStyle(
                              color: textColor,
                              fontSize: 11,
                              fontWeight: FontWeight.w600,
                              fontFamily: monoFont,
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              Semantics(
                button: true,
                enabled: canZoomIn,
                label: l10n.drmZoomInTooltip,
                child: Tooltip(
                  message: l10n.drmZoomInTooltip,
                  child: InkWell(
                    key: AppKeys.btnDrmZoomIn,
                    borderRadius: BorderRadius.circular(4),
                    onTap: canZoomIn ? () => _adjustZoom(1) : null,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(
                        minWidth: 48,
                        minHeight: 48,
                      ),
                      child: Center(
                        widthFactor: 1.0,
                        child: Icon(
                          isCupertino
                              ? cupertino.CupertinoIcons.zoom_in
                              : (isFluent
                                    ? fluent.FluentIcons.add
                                    : Icons.zoom_in),
                          size: 15,
                          color: canZoomIn
                              ? textColor
                              : subtextColor.withAlpha(100),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        if (showSplitControls)
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 2),
            decoration: BoxDecoration(
              color: pillBg,
              borderRadius: borderRadius,
              border: Border.all(
                color: isCupertino ? borderColor.withAlpha(150) : borderColor,
              ),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Semantics(
                  button: true,
                  enabled: canSplitMore,
                  label: l10n.drmOpenSplitPaneTooltip,
                  child: Tooltip(
                    message: l10n.drmOpenSplitPaneTooltip,
                    child: InkWell(
                      key: AppKeys.btnDrmSplitAdd,
                      borderRadius: BorderRadius.circular(4),
                      onTap: canSplitMore ? _addSplitPane : null,
                      child: ConstrainedBox(
                        constraints: const BoxConstraints(
                          minWidth: 48,
                          minHeight: 48,
                        ),
                        child: Center(
                          widthFactor: 1.0,
                          child: Icon(
                            isCupertino
                                ? cupertino.CupertinoIcons.rectangle_split_3x1
                                : Icons.vertical_split,
                            size: 15,
                            color: canSplitMore
                                ? primaryColor
                                : subtextColor.withAlpha(100),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 4),
                  child: Text(
                    '${totalPanes}x',
                    key: AppKeys.drmSplitCountLabel,
                    style: TextStyle(
                      color: textColor,
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                      fontFamily: monoFont,
                    ),
                  ),
                ),
                if (canUnsplit)
                  Semantics(
                    button: true,
                    label: l10n.drmCloseSplitPaneTooltip,
                    child: Tooltip(
                      message: l10n.drmCloseSplitPaneTooltip,
                      child: InkWell(
                        key: AppKeys.btnDrmSplitRemove,
                        borderRadius: BorderRadius.circular(4),
                        onTap: () => _removeSplitPaneAt(_extraPanes.length - 1),
                        child: ConstrainedBox(
                          constraints: const BoxConstraints(
                            minWidth: 48,
                            minHeight: 48,
                          ),
                          child: Center(
                            widthFactor: 1.0,
                            child: Icon(
                              isCupertino
                                  ? cupertino.CupertinoIcons.xmark_rectangle
                                  : (isFluent
                                        ? fluent.FluentIcons.chrome_close
                                        : Icons.close_fullscreen),
                              size: 14,
                              color: textColor,
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
      ],
    );
  }

  Widget _buildDrmSecurityBar({
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color secondaryTextColor,
    required bool isCupertino,
    required bool isFluent,
    required bool isDark,
  }) {
    if (_currentFrame == null) return const SizedBox.shrink();
    final activeExtraPane =
        (!_isS3ObjectPreview &&
            _activePaneIndex > 0 &&
            _activePaneIndex - 1 < _extraPanes.length)
        ? _extraPanes[_activePaneIndex - 1]
        : null;
    final activeExtraFrame = activeExtraPane?.currentFrame;
    final extraDisplayLine =
        (activeExtraPane != null &&
            activeExtraFrame != null &&
            activeExtraFrame.totalLines > BigInt.zero)
        ? activeExtraPane.lineOffset + 1
        : 0;
    final secStyle = AdaptiveShellStyle(
      designSystem: isCupertino
          ? AppDesignSystem.cupertino
          : (isFluent ? AppDesignSystem.fluent : AppDesignSystem.material),
      isDark: isDark,
    );
    final monoFont = secStyle.monoFontFamily;
    final displayLine = _currentFrame!.totalLines > BigInt.zero
        ? _lineOffset + 1
        : 0;
    final borderRadius = secStyle.pillBorderRadius;
    final pillBg = secStyle.subtlePillBackground;

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(
          top: BorderSide(
            color: isCupertino ? borderColor.withAlpha(150) : borderColor,
            width: isCupertino ? 0.5 : 1.0,
          ),
        ),
      ),
      child: Wrap(
        alignment: _isS3ObjectPreview
            ? WrapAlignment.spaceBetween
            : WrapAlignment.end,
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 12,
        runSpacing: 4,
        children: [
          if (_isS3ObjectPreview)
            _buildZoomAndSplitControls(
              pillBg: pillBg,
              borderRadius: borderRadius,
              borderColor: borderColor,
              textColor: textColor,
              subtextColor: subtextColor,
              primaryColor: textColor,
              isCupertino: isCupertino,
              isFluent: isFluent,
              showSplitControls: false,
            ),
          Wrap(
            spacing: 12,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              if (activeExtraPane != null && activeExtraFrame != null)
                Text(
                  context.l10n.drmSplitPaneLineTelemetry(
                    context.l10n.drmSplitPaneLabel(_activePaneIndex + 1),
                    extraDisplayLine,
                    '${activeExtraFrame.totalLines}',
                  ),
                  key: AppKeys.drmSecurityBarActivePaneLine,
                  style: TextStyle(
                    color: secondaryTextColor,
                    fontSize: isCupertino || isFluent ? 11 : 12,
                    fontFamily: monoFont,
                  ),
                ),
              Text(
                context.l10n.drmLinePosition(
                  displayLine,
                  '${_currentFrame!.totalLines}',
                ),
                style: TextStyle(
                  color: secondaryTextColor,
                  fontSize: isCupertino || isFluent ? 11 : 12,
                  fontFamily: monoFont,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
