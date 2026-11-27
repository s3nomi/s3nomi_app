import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/client.dart';
import '../../rust/api/drm.dart';
import '../../utils/accessibility.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'drm_pane_controller.dart';
import 'drm_pane_viewport.dart';
import 'drm_shell_toolbar.dart';

/// Pixel-streaming DRM code & S3 object viewer backed by a uniform
/// `List<DrmPaneController>` rendering engine (`1 <= panes <= 4`).
class SecureCodeView extends StatefulWidget {
  final S3NomiSession session;
  final SecureCodeTarget? target;
  final String? initialFilePath;
  final String? customTitle;
  final String? initialBucket;
  final VoidCallback? onBack;

  const SecureCodeView({
    super.key,
    required this.session,
    this.target,
    this.initialFilePath,
    this.customTitle,
    this.initialBucket,
    this.onBack,
  });

  @override
  State<SecureCodeView> createState() => _SecureCodeViewState();
}

class _SecureCodeViewState extends State<SecureCodeView> {
  static const double _defaultFontSize = 14.0;
  static const double _minFontSize = 7.0;
  static const double _maxFontSize = 28.0;
  static const double _zoomStep = 1.4;
  static const int _maxSplitPanes = 4;
  static const String _defaultVaultFile = 'src/gateway.rs';
  static const String _defaultTenantId = 's3nomi-licensed-tenant';

  static final Expando<DrmSessionViewState> _sessionViewState =
      Expando<DrmSessionViewState>();

  DrmSessionViewState get _sessionState =>
      _sessionViewState[widget.session] ??= DrmSessionViewState();

  List<VaultFileInfo> _vaultFiles = [];
  Object? _vaultListLoadError;

  final List<DrmPaneController> _panes = [];
  List<double> _paneWeights = [1.0];
  int _activePaneIndex = 0;

  final FocusNode _focusNode = FocusNode();
  FocusNode? _previousFocusNode;

  late String _tenantId;
  double _fontSize = _defaultFontSize;
  AppColorPreset? _lastPreset;
  bool? _lastIsDark;

  DrmPaneController get _primaryPane => _panes.first;
  bool get _isS3ObjectPreview => _primaryPane.target.isS3Object;
  int get _effectivePaneCount => _isS3ObjectPreview ? 1 : _panes.length;
  int get _effectiveActivePaneIndex =>
      _activePaneIndex.clamp(0, _effectivePaneCount - 1);
  int get _zoomPercent => ((_fontSize / _defaultFontSize) * 100).round();

  bool get _hasExplicitEntryIntent =>
      widget.target != null ||
      widget.initialFilePath != null ||
      widget.customTitle != null;

  String _resolveTenantId() {
    if (widget.session.isDisposed) return _defaultTenantId;
    final raw = widget.session.getConfig().tenant.trim();
    return raw.isEmpty ? _defaultTenantId : raw;
  }

  AppColorPreset _resolveColorPreset() => widget.session.isDisposed
      ? (_lastPreset ?? AppColorPreset.oceanBlue)
      : widget.session.getColorPreset();

  String _resolveTargetBucket() {
    final explicit = widget.initialBucket?.trim();
    if (explicit != null && explicit.isNotEmpty) return explicit;
    if (widget.session.isDisposed) return '';
    try {
      return widget.session.currentBucket();
    } catch (_) {
      return '';
    }
  }

  SecureCodeTarget _resolvePrimaryTarget({required String defaultVaultPath}) =>
      resolveSecureCodeTarget(
        explicitTarget: widget.target,
        initialFilePath: widget.initialFilePath,
        customTitle: widget.customTitle,
        fallbackBucket: _resolveTargetBucket(),
        defaultVaultPath: defaultVaultPath,
        vaultFiles: _vaultFiles,
        listSessionObjects: (bucket) => widget.session.isDisposed
            ? const <ObjectMetadata>[]
            : widget.session.listObjects(bucket: bucket),
      );

  DrmRenderEnvironment _readRenderEnvironment() => (
    session: widget.session,
    tenantId: _tenantId,
    fontSize: _fontSize,
    preset: _lastPreset ?? _resolveColorPreset(),
    isDark: _lastIsDark ?? true,
  );

  void _handleBack() {
    final target = AppAccessibility.consumeTriggerFocus() ?? _previousFocusNode;
    _previousFocusNode = null;
    widget.onBack?.call();
    AppAccessibility.restoreFocus(target);
  }

  @override
  void initState() {
    super.initState();
    if (_hasExplicitEntryIntent) {
      _previousFocusNode =
          AppAccessibility.consumeTriggerFocus() ?? _previousFocusNode;
    }
    _tenantId = _resolveTenantId();
    try {
      _vaultFiles = listVaultFiles();
      _vaultListLoadError = null;
    } catch (e) {
      _vaultListLoadError = e;
    }
    _resetPanesForActiveSession();
  }

  void _resetPanesForActiveSession() {
    _fontSize = _sessionState.rememberedFontSize.clamp(
      _minFontSize,
      _maxFontSize,
    );
    for (final pane in _panes) {
      pane.dispose();
    }
    _panes.clear();
    _activePaneIndex = 0;

    final primaryTarget = _resolvePrimaryTarget(
      defaultVaultPath: _sessionState.rememberedFilePath ?? _defaultVaultFile,
    );
    if (primaryTarget is VaultFileTarget) {
      _sessionState.rememberedFilePath = primaryTarget.path;
    }
    final primaryPane = DrmPaneController(
      target: primaryTarget,
      lineOffset:
          _sessionState.rememberedScrollOffsets[primaryTarget
              .scrollOffsetKey] ??
          0,
      isPrimary: true,
    );
    if (_vaultListLoadError != null) {
      primaryPane.isLoading = false;
      primaryPane.errorMessage = S3nomiErrorFormatter.cleanMessage(
        _vaultListLoadError!,
      );
    }
    _panes.add(primaryPane);

    if (primaryTarget is! VaultFileTarget ||
        widget.target != null ||
        widget.initialFilePath != null ||
        _sessionState.rememberedExtraPanePaths.isEmpty ||
        _vaultFiles.isEmpty) {
      _paneWeights = [1.0];
      return;
    }

    for (final extraPath in _sessionState.rememberedExtraPanePaths.take(
      _maxSplitPanes - 1,
    )) {
      final resolved = resolveVaultFilePath(extraPath, _vaultFiles);
      _panes.add(
        DrmPaneController(
          target: VaultFileTarget(resolved),
          lineOffset: _sessionState.rememberedScrollOffsets[resolved] ?? 0,
        ),
      );
    }
    _paneWeights = _sessionState.rememberedPaneWeights.length == _panes.length
        ? List<double>.from(_sessionState.rememberedPaneWeights)
        : List<double>.filled(_panes.length, 1.0, growable: true);
  }

  void _saveCurrentPanesToSessionState(DrmSessionViewState state) {
    final primary = _primaryPane;
    state.rememberedScrollOffsets[primary.target.scrollOffsetKey] =
        primary.lineOffset;
    if (!primary.target.isS3Object) {
      for (var i = 1; i < _panes.length; i++) {
        final pane = _panes[i];
        state.rememberedScrollOffsets[pane.target.scrollOffsetKey] =
            pane.lineOffset;
      }
      state.rememberedExtraPanePaths = _panes
          .skip(1)
          .map((p) => p.filePath)
          .toList();
      state.rememberedPaneWeights = List<double>.from(_paneWeights);
      state.rememberedFontSize = _fontSize;
    }
  }

  void _syncSplitStateToSession() {
    if (_isS3ObjectPreview) return;
    _sessionState.rememberedExtraPanePaths = _panes
        .skip(1)
        .map((p) => p.filePath)
        .toList();
    _sessionState.rememberedPaneWeights = List<double>.from(_paneWeights);
  }

  @override
  void didUpdateWidget(SecureCodeView oldWidget) {
    super.didUpdateWidget(oldWidget);
    final newTenant = _resolveTenantId();
    final targetChanged = widget.target != oldWidget.target;
    final pathChanged = widget.initialFilePath != oldWidget.initialFilePath;
    final titleChanged = widget.customTitle != oldWidget.customTitle;
    final bucketChanged = widget.initialBucket != oldWidget.initialBucket;
    final sessionChanged = widget.session != oldWidget.session;
    final tenantChanged = newTenant != _tenantId;
    final hasExplicitBucket = switch (widget.target) {
      S3ObjectTarget(:final bucket) => bucket.trim().isNotEmpty,
      VaultFileTarget() => true,
      null => widget.initialBucket?.trim().isNotEmpty ?? false,
    };
    final implicitBucketChanged =
        !hasExplicitBucket &&
        _primaryPane.target is S3ObjectTarget &&
        _resolveTargetBucket() !=
            (_primaryPane.target as S3ObjectTarget).bucket;

    if (!targetChanged &&
        !pathChanged &&
        !titleChanged &&
        !bucketChanged &&
        !sessionChanged &&
        !tenantChanged &&
        !implicitBucketChanged) {
      return;
    }

    if ((targetChanged || pathChanged || titleChanged) &&
        _hasExplicitEntryIntent) {
      _previousFocusNode =
          AppAccessibility.consumeTriggerFocus() ?? _previousFocusNode;
    }

    _tenantId = newTenant;
    final wasS3Preview = _isS3ObjectPreview;
    final prevEffectivePanes = _effectivePaneCount;

    _saveCurrentPanesToSessionState(
      _sessionViewState[oldWidget.session] ??= DrmSessionViewState(),
    );

    if (sessionChanged) {
      _resetPanesForActiveSession();
    } else {
      final fallbackVault = wasS3Preview
          ? (_sessionState.rememberedFilePath ?? _defaultVaultFile)
          : _primaryPane.filePath;
      final nextTarget = _resolvePrimaryTarget(defaultVaultPath: fallbackVault);
      if (nextTarget is VaultFileTarget) {
        _sessionState.rememberedFilePath = nextTarget.path;
      }
      final nextOffset =
          _sessionState.rememberedScrollOffsets[nextTarget.scrollOffsetKey] ??
          0;
      _primaryPane.setTarget(
        nextTarget,
        nextLineOffset: nextOffset,
        invalidatePayloadCache: tenantChanged,
      );
      if (nextTarget.isS3Object) {
        _activePaneIndex = 0;
      }
      for (var i = 1; i < _panes.length; i++) {
        _panes[i].resetQueue();
      }
    }

    if (_effectivePaneCount != prevEffectivePanes || sessionChanged) {
      for (final pane in _panes) {
        pane.lastSize = null;
      }
    }
    _renderAllVisiblePanes();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_vaultListLoadError != null) {
      _primaryPane.errorMessage = context.l10n.failedToLoadVaultFilesError(
        S3nomiErrorFormatter.format(_vaultListLoadError, context.l10n),
      );
    }
    final isDark = context.adaptiveStyleFor(session: widget.session).isDark;
    final preset = _resolveColorPreset();
    final isFirstInit = _lastIsDark == null;
    final changed =
        (!isFirstInit && _lastIsDark != isDark) ||
        (_lastPreset != null && _lastPreset != preset);
    _lastIsDark = isDark;
    _lastPreset = preset;

    if (isFirstInit) {
      if (_vaultListLoadError == null) _renderAllVisiblePanes();
    } else if (changed) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _renderAllVisiblePanes();
      });
    }
  }

  @override
  void dispose() {
    for (final pane in _panes) {
      pane.dispose();
    }
    _panes.clear();
    _focusNode.dispose();
    super.dispose();
  }

  bool _isPaneVisible(DrmPaneController pane) {
    if (!mounted || pane.isDisposed || _panes.isEmpty) return false;
    if (identical(_primaryPane, pane)) return true;
    return !_isS3ObjectPreview && _panes.any((p) => identical(p, pane));
  }

  Future<void> _renderPane(
    DrmPaneController pane, {
    int? newOffset,
    Size? size,
    double? fontSize,
    AppColorPreset? preset,
    bool? isDark,
  }) {
    if (!_isPaneVisible(pane)) return Future<void>.value();
    return pane.renderViewport(
      readEnvironment: _readRenderEnvironment,
      isPaneActive: () => _isPaneVisible(pane),
      formatRenderError: (error) => context.l10n.drmRenderingError(
        S3nomiErrorFormatter.format(error, context.l10n),
      ),
      onRememberScrollOffset: (scrollKey, effectiveOffset) {
        _sessionState.rememberedScrollOffsets[scrollKey] = effectiveOffset;
      },
      onStateChanged: () {
        if (mounted) setState(() {});
      },
      newOffset: newOffset,
      size: size,
      fontSize: fontSize,
      preset: preset,
      isDark: isDark,
    );
  }

  void _renderAllVisiblePanes() {
    for (var i = 0; i < _effectivePaneCount; i++) {
      final pane = _panes[i];
      unawaited(
        _renderPane(
          pane,
          newOffset: i == 0 ? pane.lineOffset : null,
          size: pane.lastSize,
        ),
      );
    }
  }

  void _retryPaneRender(DrmPaneController pane, Size paneSize) {
    if (!_isPaneVisible(pane)) return;
    setState(() {
      if (identical(pane, _primaryPane) && _vaultListLoadError != null) {
        try {
          _vaultFiles = listVaultFiles();
          _vaultListLoadError = null;
          pane.prepareRetry();
        } catch (e) {
          _vaultListLoadError = e;
          pane.isLoading = false;
          pane.errorMessage = context.l10n.failedToLoadVaultFilesError(
            S3nomiErrorFormatter.format(e, context.l10n),
          );
          return;
        }
      } else {
        pane.prepareRetry();
      }
    });
    if (_vaultListLoadError == null) {
      unawaited(_renderPane(pane, size: paneSize));
    }
  }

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
    _renderAllVisiblePanes();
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
    _renderAllVisiblePanes();
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmZoomChangedAnnouncement(_zoomPercent),
      );
    }
  }

  void _addSplitPane() {
    if (_isS3ObjectPreview ||
        _vaultFiles.isEmpty ||
        _panes.length >= _maxSplitPanes) {
      return;
    }
    final openPaths = _panes.map((p) => p.filePath).toSet();
    final nextPath = _vaultFiles
        .firstWhere(
          (f) => !openPaths.contains(f.path),
          orElse: () => _vaultFiles[_panes.length % _vaultFiles.length],
        )
        .path;
    final newPane = DrmPaneController(
      target: VaultFileTarget(nextPath),
      lineOffset: _sessionState.rememberedScrollOffsets[nextPath] ?? 0,
    );
    final totalCount = _panes.length + 1;
    setState(() {
      _panes.add(newPane);
      _paneWeights = List<double>.filled(totalCount, 1.0, growable: true);
      _activePaneIndex = _panes.length - 1;
      _syncSplitStateToSession();
    });
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmSplitPaneOpenedAnnouncement(totalCount, nextPath),
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _renderAllVisiblePanes();
    });
  }

  void _removeSplitPaneAt(int paneIndex) {
    if (paneIndex <= 0 || paneIndex >= _panes.length) return;
    final removed = _panes[paneIndex];
    _sessionState.rememberedScrollOffsets[removed.target.scrollOffsetKey] =
        removed.lineOffset;
    removed.dispose();
    final remainingCount = _panes.length - 1;
    setState(() {
      _panes.removeAt(paneIndex);
      _paneWeights = _paneWeights.length > paneIndex
          ? (List<double>.from(_paneWeights)..removeAt(paneIndex))
          : List<double>.filled(_panes.length, 1.0, growable: true);
      if (paneIndex < _activePaneIndex) {
        _activePaneIndex--;
      } else if (_activePaneIndex >= _panes.length) {
        _activePaneIndex = _panes.length - 1;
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
      if (mounted) _renderAllVisiblePanes();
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
    final combined = leftOld + _paneWeights[dividerIndex + 1];
    final newLeft = (leftOld + weightDelta).clamp(
      minWeight,
      combined - minWeight,
    );
    if ((newLeft - leftOld).abs() < 0.001) return;
    setState(() {
      _paneWeights[dividerIndex] = newLeft;
      _paneWeights[dividerIndex + 1] = combined - newLeft;
      _syncSplitStateToSession();
    });
  }

  void _equalizeSplitWidths() {
    setState(() {
      _paneWeights = List<double>.filled(_panes.length, 1.0, growable: true);
      _syncSplitStateToSession();
    });
    if (mounted) {
      AppAccessibility.announce(
        context,
        context.l10n.drmSplitWidthsEqualizedAnnouncement,
      );
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _renderAllVisiblePanes();
    });
  }

  void _onSelectVaultFileForPane(int paneIndex, String path) {
    if (paneIndex < 0 || paneIndex >= _panes.length) return;
    final pane = _panes[paneIndex];
    final wasS3Preview = paneIndex == 0 && _isS3ObjectPreview;
    _sessionState.rememberedScrollOffsets[pane.target.scrollOffsetKey] =
        pane.lineOffset;
    if (paneIndex == 0) _sessionState.rememberedFilePath = path;
    final restoredOffset = _sessionState.rememberedScrollOffsets[path] ?? 0;

    if (wasS3Preview && _panes.length > 1) {
      for (final p in _panes) {
        p.lastSize = null;
        p.resetQueue();
      }
    }

    setState(() {
      pane.setTarget(VaultFileTarget(path), nextLineOffset: restoredOffset);
      _activePaneIndex = paneIndex;
      _syncSplitStateToSession();
    });

    unawaited(
      _renderPane(pane, newOffset: restoredOffset, size: pane.lastSize),
    );
    if (wasS3Preview && _panes.length > 1) {
      for (var i = 1; i < _panes.length; i++) {
        unawaited(_renderPane(_panes[i]));
      }
    }
    AppAccessibility.announce(
      context,
      context.l10n.switchedToVaultedFileAnnouncement(path),
    );
  }

  void _activatePaneSilently(DrmPaneController pane) {
    final idx = _panes.indexOf(pane);
    if (idx < 0 || idx >= _effectivePaneCount) return;
    if (_activePaneIndex != idx) setState(() => _activePaneIndex = idx);
  }

  void _switchActivePaneWithAnnouncement(int nextPaneIndex) {
    if (nextPaneIndex < 0 ||
        nextPaneIndex >= _effectivePaneCount ||
        _activePaneIndex == nextPaneIndex) {
      return;
    }
    setState(() => _activePaneIndex = nextPaneIndex);
    if (!mounted) return;
    AppAccessibility.announce(
      context,
      context.l10n.drmActivePaneSwitchedAnnouncement(
        nextPaneIndex + 1,
        _panes[nextPaneIndex].filePath,
      ),
    );
  }

  void _onPaneScrollDelta(DrmPaneController pane, double delta, Size size) {
    if (!_isPaneVisible(pane)) return;
    final targetOffset = pane.consumeScrollDelta(delta);
    if (targetOffset == null) return;
    _sessionState.rememberedScrollOffsets[pane.target.scrollOffsetKey] =
        targetOffset;
    unawaited(_renderPane(pane, newOffset: targetOffset, size: size));
  }

  void _jumpActivePaneToLine({
    required bool toEnd,
    required Size fallbackSize,
  }) {
    final pane = _panes[_effectiveActivePaneIndex];
    final targetOffset = pane.computeJumpTargetOffset(toEnd: toEnd);
    if (targetOffset == null) return;
    _sessionState.rememberedScrollOffsets[pane.target.scrollOffsetKey] =
        targetOffset;
    final totalLines = pane.currentFrame!.totalLines.toInt();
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
      _renderPane(
        pane,
        newOffset: targetOffset,
        size: pane.lastSize ?? fallbackSize,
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
    final key = event.logicalKey;

    if (key == LogicalKeyboardKey.minus ||
        key == LogicalKeyboardKey.numpadSubtract) {
      _adjustZoom(-1);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.equal ||
        key == LogicalKeyboardKey.add ||
        key == LogicalKeyboardKey.numpadAdd) {
      _adjustZoom(1);
      return KeyEventResult.handled;
    }
    if (isCtrlOrMeta &&
        (key == LogicalKeyboardKey.digit0 ||
            key == LogicalKeyboardKey.numpad0)) {
      _resetZoom();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.home) {
      _jumpActivePaneToLine(toEnd: false, fallbackSize: fallbackSize);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.end) {
      _jumpActivePaneToLine(toEnd: true, fallbackSize: fallbackSize);
      return KeyEventResult.handled;
    }

    final totalPanes = _effectivePaneCount;
    if (totalPanes > 1) {
      if (key == LogicalKeyboardKey.arrowLeft ||
          key == LogicalKeyboardKey.bracketLeft) {
        _switchActivePaneWithAnnouncement(
          (_effectiveActivePaneIndex - 1 + totalPanes) % totalPanes,
        );
        return KeyEventResult.handled;
      }
      if (key == LogicalKeyboardKey.arrowRight ||
          key == LogicalKeyboardKey.bracketRight) {
        _switchActivePaneWithAnnouncement(
          (_effectiveActivePaneIndex + 1) % totalPanes,
        );
        return KeyEventResult.handled;
      }
      final digitTarget = switch (key) {
        LogicalKeyboardKey.digit1 || LogicalKeyboardKey.numpad1 => 0,
        LogicalKeyboardKey.digit2 || LogicalKeyboardKey.numpad2 => 1,
        LogicalKeyboardKey.digit3 || LogicalKeyboardKey.numpad3 => 2,
        LogicalKeyboardKey.digit4 || LogicalKeyboardKey.numpad4 => 3,
        _ => null,
      };
      if (isCtrlOrMeta && digitTarget != null) {
        if (digitTarget < totalPanes) {
          _switchActivePaneWithAnnouncement(digitTarget);
        }
        return KeyEventResult.handled;
      }
    }

    final scrollDelta = switch (key) {
      LogicalKeyboardKey.arrowDown => 48.0,
      LogicalKeyboardKey.arrowUp => -48.0,
      LogicalKeyboardKey.pageDown => 300.0,
      LogicalKeyboardKey.pageUp => -300.0,
      _ => null,
    };
    if (scrollDelta != null) {
      final activePane = _panes[_effectiveActivePaneIndex];
      _onPaneScrollDelta(
        activePane,
        scrollDelta,
        activePane.lastSize ?? fallbackSize,
      );
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final style = context.adaptiveStyleFor(session: widget.session);
    final paletteInfo = getDrmPaletteInfo(
      preset: _resolveColorPreset(),
      isDark: style.isDark,
    );
    final colors = DrmPaletteColors.fromPalette(
      paletteInfo,
      style: style,
      primaryColor: Theme.of(context).colorScheme.primary,
    );

    final totalPanes = _effectivePaneCount;
    final activeIdx = _effectiveActivePaneIndex;
    final activePane = _panes[activeIdx];
    final zoomSplit = (
      zoomPercent: _zoomPercent,
      canZoomOut: _fontSize > _minFontSize + 0.05,
      canZoomIn: _fontSize < _maxFontSize - 0.05,
      totalPanes: totalPanes,
      canSplitMore: totalPanes < _maxSplitPanes && _vaultFiles.isNotEmpty,
      canUnsplit: totalPanes > 1,
      onAdjustZoom: _adjustZoom,
      onResetZoom: _resetZoom,
      onAddSplitPane: _addSplitPane,
      onRemoveLastSplitPane: () => _removeSplitPaneAt(_panes.length - 1),
    );

    return buildDrmShellScaffold(
      context: context,
      colors: colors,
      customTitle: widget.customTitle,
      onBack: widget.onBack != null ? _handleBack : null,
      body: Column(
        children: [
          if (!_isS3ObjectPreview)
            buildDrmVaultFileToolbar(
              context: context,
              vaultFiles: _vaultFiles,
              selectedFilePath: _primaryPane.filePath,
              colors: colors,
              zoomSplit: zoomSplit,
              onSelectFile: (path) => _onSelectVaultFileForPane(0, path),
            ),
          Expanded(
            child: LayoutBuilder(
              builder: (context, constraints) {
                final viewportSize = Size(
                  constraints.maxWidth,
                  constraints.maxHeight,
                );
                return Semantics(
                  key: AppKeys.drmViewportSemantics,
                  container: true,
                  label: context.l10n.drmViewportSemanticSummary(
                    activePane.filePath,
                    activePane.displayLine,
                    activePane.totalLinesLabel,
                  ),
                  child: Focus(
                    focusNode: _focusNode,
                    autofocus: true,
                    onKeyEvent: (node, event) =>
                        _handleKeyEvent(event, viewportSize),
                    child: totalPanes > 1
                        ? _buildSplitViewportRow(
                            context: context,
                            totalViewportSize: viewportSize,
                            totalPanes: totalPanes,
                            activeIdx: activeIdx,
                            colors: colors,
                          )
                        : _buildPaneViewport(paneIndex: 0, style: style),
                  ),
                );
              },
            ),
          ),
          buildDrmSecurityStatusBar(
            context: context,
            primaryPane: _primaryPane,
            activeSecondaryPane: (totalPanes > 1 && activeIdx > 0)
                ? activePane
                : null,
            activePaneIndex: activeIdx,
            isS3ObjectPreview: _isS3ObjectPreview,
            colors: colors,
            zoomSplit: zoomSplit,
          ),
        ],
      ),
    );
  }

  Widget _buildPaneViewport({
    required int paneIndex,
    required AdaptiveShellStyle style,
  }) {
    final pane = _panes[paneIndex];
    return DrmPaneViewport(
      paneIndex: paneIndex,
      pane: pane,
      style: style,
      vaultListLoadError: paneIndex == 0 ? _vaultListLoadError : null,
      onActivatePane: () => _activatePaneSilently(pane),
      onAdjustZoom: _adjustZoom,
      onScrollDelta: (delta, paneSize) =>
          _onPaneScrollDelta(pane, delta, paneSize),
      onAutoRenderSize: (paneSize) {
        if (_isPaneVisible(pane)) unawaited(_renderPane(pane, size: paneSize));
      },
      onRetryRender: (paneSize) => _retryPaneRender(pane, paneSize),
    );
  }

  Widget _buildSplitViewportRow({
    required BuildContext context,
    required Size totalViewportSize,
    required int totalPanes,
    required int activeIdx,
    required DrmPaletteColors colors,
  }) {
    while (_paneWeights.length < totalPanes) {
      _paneWeights.add(1.0);
    }
    return Row(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (var paneIdx = 0; paneIdx < totalPanes; paneIdx++) ...[
          if (paneIdx > 0)
            buildDrmSplitResizeDivider(
              context: context,
              dividerIndex: paneIdx - 1,
              colors: colors,
              onDragDeltaDx: (dx) => _onResizeSplitDivider(
                paneIdx - 1,
                dx,
                totalViewportSize.width,
              ),
              onEqualizeWidths: _equalizeSplitWidths,
            ),
          Expanded(
            flex: (_paneWeights[paneIdx] * 1000).round().clamp(150, 10000),
            child: paneIdx == 0
                ? _buildPaneViewport(paneIndex: 0, style: colors.style)
                : Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      DrmSplitPaneHeader(
                        paneIndex: paneIdx,
                        pane: _panes[paneIdx],
                        isActive: activeIdx == paneIdx,
                        vaultFiles: _vaultFiles,
                        colors: colors,
                        onSelectFile: (path) =>
                            _onSelectVaultFileForPane(paneIdx, path),
                        onClosePane: () => _removeSplitPaneAt(paneIdx),
                      ),
                      Expanded(
                        child: _buildPaneViewport(
                          paneIndex: paneIdx,
                          style: colors.style,
                        ),
                      ),
                    ],
                  ),
          ),
        ],
      ],
    );
  }
}
