import 'dart:async';
import 'dart:convert' show utf8;
import 'dart:ui' as ui;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/cupertino.dart' as cupertino;
import 'package:flutter/foundation.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../rust/api/client.dart';
import '../rust/api/drm.dart';
import '../utils/accessibility.dart';
import '../utils/theme_colors.dart';

class SecureCodeView extends StatefulWidget {
  final S3NomiSession session;
  final String? initialFilePath;
  final String? initialCode;
  final String? customTitle;
  final VoidCallback? onBack;

  const SecureCodeView({
    super.key,
    required this.session,
    this.initialFilePath,
    this.initialCode,
    this.customTitle,
    this.onBack,
  });

  @override
  State<SecureCodeView> createState() => _SecureCodeViewState();
}

class _DrmSessionViewState {
  String? rememberedFilePath;
  final Map<String, int> rememberedScrollOffsets = {};
}

class _SecureCodeViewState extends State<SecureCodeView> {
  static final Expando<_DrmSessionViewState> _sessionViewState =
      Expando<_DrmSessionViewState>();

  _DrmSessionViewState get _sessionState =>
      _sessionViewState[widget.session] ??= _DrmSessionViewState();

  List<VaultFileInfo> _vaultFiles = [];
  String _selectedFilePath = 'src/gateway.rs';
  String? _directCode;
  bool _isS3ObjectPreview = false;
  final Map<String, String> _s3ObjectCodeCache = {};
  int _lineOffset = 0;
  DrmViewportFrame? _currentFrame;
  ui.Image? _decodedImage;
  int _renderSeq = 0;
  bool _isLoading = true;
  String? _errorMessage;
  final FocusNode _focusNode = FocusNode();

  late String _tenantId;
  final double _fontSize = 14.0;

  AppColorPreset? _lastPreset;
  bool? _lastIsDark;
  Size? _lastSize;

  @override
  void initState() {
    super.initState();
    _tenantId = widget.session.getConfig().tenant.trim();
    if (_tenantId.isEmpty) {
      _tenantId = 's3nomi-licensed-tenant';
    }

    _directCode = widget.initialCode;
    _initVaultListAndSelection();
  }

  bool _detectS3ObjectPreview(String? candidatePath) {
    if (_directCode != null || candidatePath == null || candidatePath.trim().isEmpty) {
      return false;
    }
    final clean = candidatePath.trim().replaceAll(RegExp(r'^/+'), '');
    if (clean.isEmpty) return false;
    if (widget.customTitle != null) {
      return true;
    }
    try {
      final objects = widget.session.listObjects();
      if (objects.any((o) => o.key == candidatePath || o.key == clean)) {
        return true;
      }
    } catch (_) {}
    return false;
  }

  String _decodePayloadBytes(Uint8List bytes) {
    try {
      if (bytes.isEmpty) return '';
      try {
        final decoded = utf8.decode(bytes);
        final hasBinaryControl = decoded.codeUnits.any(
          (c) => c < 0x20 && c != 0x09 && c != 0x0A && c != 0x0D,
        );
        if (!hasBinaryControl) {
          return decoded;
        }
      } on FormatException {
        // Fall through to hex/ASCII inspection dump for binary payloads
      }
      final sb = StringBuffer();
      sb.writeln('// Binary S3 Object Payload (${bytes.length} bytes)');
      final previewLen = bytes.length > 4096 ? 4096 : bytes.length;
      for (var offset = 0; offset < previewLen; offset += 16) {
        final end = (offset + 16 < previewLen) ? offset + 16 : previewLen;
        final chunk = bytes.sublist(offset, end);
        final hexPart =
            chunk.map((b) => b.toRadixString(16).padLeft(2, '0')).join(' ').padRight(47);
        final asciiPart =
            chunk.map((b) => (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.').join();
        sb.writeln('${offset.toRadixString(16).padLeft(8, '0')}  $hexPart  |$asciiPart|');
      }
      if (bytes.length > previewLen) {
        sb.writeln('// ... (${bytes.length - previewLen} more bytes truncated)');
      }
      return sb.toString();
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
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
    final newTenant = cfg.tenant.trim().isNotEmpty ? cfg.tenant.trim() : 's3nomi-licensed-tenant';
    final pathChanged = widget.initialFilePath != oldWidget.initialFilePath;
    final codeChanged = widget.initialCode != oldWidget.initialCode;
    final titleChanged = widget.customTitle != oldWidget.customTitle;
    final sessionChanged = widget.session != oldWidget.session;
    final tenantChanged = newTenant != _tenantId;
    if (pathChanged || codeChanged || titleChanged || sessionChanged || tenantChanged) {
      _tenantId = newTenant;
      if (codeChanged) {
        _directCode = widget.initialCode;
      }
      final wasS3Preview = _isS3ObjectPreview;
      final oldSessionState =
          _sessionViewState[oldWidget.session] ??= _DrmSessionViewState();
      if (!wasS3Preview) {
        oldSessionState.rememberedScrollOffsets[_selectedFilePath] = _lineOffset;
      } else {
        oldSessionState.rememberedScrollOffsets['s3::$_selectedFilePath'] = _lineOffset;
      }
      _isS3ObjectPreview = _detectS3ObjectPreview(widget.initialFilePath);
      if (_isS3ObjectPreview) {
        _selectedFilePath = widget.initialFilePath!.trim().replaceAll(RegExp(r'^/+'), '');
        _lineOffset = _sessionState.rememberedScrollOffsets['s3::$_selectedFilePath'] ?? 0;
      } else if (widget.initialFilePath != null) {
        _selectedFilePath = _directCode == null
            ? _resolveVaultFilePath(widget.initialFilePath!, _vaultFiles)
            : widget.initialFilePath!;
        _sessionState.rememberedFilePath = _selectedFilePath;
        _lineOffset = _sessionState.rememberedScrollOffsets[_selectedFilePath] ?? 0;
      } else if (_directCode == null && _vaultFiles.isNotEmpty) {
        final fallback = (wasS3Preview || sessionChanged)
            ? (_sessionState.rememberedFilePath ?? 'src/gateway.rs')
            : _selectedFilePath;
        _selectedFilePath = _resolveVaultFilePath(fallback, _vaultFiles);
        _sessionState.rememberedFilePath = _selectedFilePath;
        _lineOffset = _sessionState.rememberedScrollOffsets[_selectedFilePath] ?? 0;
      }
      _isLoading = true;
      _errorMessage = null;
      _renderCurrentViewport(newOffset: _lineOffset, size: _lastSize);
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final preset = widget.session.getColorPreset();
    final isFirstInit = _lastIsDark == null;
    final changed = (!isFirstInit && _lastIsDark != isDark) ||
                    (_lastPreset != null && _lastPreset != preset);
    _lastIsDark = isDark;
    _lastPreset = preset;
    if (isFirstInit) {
      if (_errorMessage == null) {
        _renderCurrentViewport(newOffset: _lineOffset);
      }
    } else if (changed) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _renderCurrentViewport(size: _lastSize);
        }
      });
    }
  }

  @override
  void dispose() {
    _s3ObjectCodeCache.clear();
    _focusNode.dispose();
    _decodedImage?.dispose();
    super.dispose();
  }

  void _initVaultListAndSelection() {
    try {
      final files = listVaultFiles();
      _vaultFiles = files;
      _isS3ObjectPreview = _detectS3ObjectPreview(widget.initialFilePath);
      if (_isS3ObjectPreview) {
        _selectedFilePath = widget.initialFilePath!.trim().replaceAll(RegExp(r'^/+'), '');
        _lineOffset = _sessionState.rememberedScrollOffsets['s3::$_selectedFilePath'] ?? 0;
      } else {
        if (widget.initialFilePath != null) {
          _selectedFilePath = widget.initialFilePath!;
        } else if (_sessionState.rememberedFilePath != null) {
          _selectedFilePath = _sessionState.rememberedFilePath!;
        }
        if (_directCode == null && files.isNotEmpty) {
          _selectedFilePath = _resolveVaultFilePath(_selectedFilePath, files);
        }
        _sessionState.rememberedFilePath = _selectedFilePath;
        _lineOffset = _sessionState.rememberedScrollOffsets[_selectedFilePath] ?? 0;
      }
    } catch (e) {
      _isLoading = false;
      _errorMessage = 'Failed to load vault files: $e';
    }
  }

  Future<void> _renderCurrentViewport({
    int? newOffset,
    Size? size,
    AppColorPreset? preset,
    bool? isDark,
  }) async {
    final requestId = ++_renderSeq;
    final currentOffset = newOffset ?? _lineOffset;
    if (size != null) _lastSize = size;
    final width = (size?.width ?? _lastSize?.width ?? 960).toInt().clamp(400, 3840);
    final height = (size?.height ?? _lastSize?.height ?? 700).toInt().clamp(300, 2160);

    final activePreset = preset ?? _lastPreset ?? widget.session.getColorPreset();
    final activeIsDark = isDark ?? _lastIsDark ?? true;

    try {
      DrmViewportFrame frame;
      if (_directCode != null) {
        frame = await renderDrmViewportFromCode(
          code: _directCode!,
          tenantId: _tenantId,
          lineOffset: BigInt.from(currentOffset),
          viewportWidth: width,
          viewportHeight: height,
          fontSize: _fontSize,
          preset: activePreset,
          isDark: activeIsDark,
        );
      } else if (_isS3ObjectPreview) {
        final cacheKey = '${widget.session.currentBucket()}::$_selectedFilePath';
        String? s3Code = _s3ObjectCodeCache[cacheKey];
        if (s3Code == null) {
          final payload = await widget.session.downloadObjectToPayload(
            key: _selectedFilePath,
          );
          s3Code = _decodePayloadBytes(payload.intoBytes());
          _s3ObjectCodeCache[cacheKey] = s3Code;
        }
        frame = await renderDrmViewportFromCode(
          code: s3Code,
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
      if (_isS3ObjectPreview) {
        _sessionState.rememberedScrollOffsets['s3::$_selectedFilePath'] = clampedOffset;
      } else {
        _sessionState.rememberedScrollOffsets[_selectedFilePath] = clampedOffset;
      }
      setState(() {
        _currentFrame = frame;
        _decodedImage = image;
        _lineOffset = clampedOffset;
        _isLoading = false;
        _errorMessage = null;
      });
      oldImage?.dispose();
    } catch (e) {
      if (mounted) {
        setState(() {
          _isLoading = false;
          _errorMessage = 'DRM Rendering Error: $e';
        });
      }
    }
  }

  void _onScrollDelta(double delta, Size size) {
    if (_currentFrame == null) return;
    final totalLines = _currentFrame!.totalLines.toInt();
    final visibleLines = _currentFrame!.visibleLines.toInt();
    final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);

    final lineDelta = (delta / 24).round();
    if (lineDelta == 0) return;

    final targetOffset = (_lineOffset + lineDelta).clamp(0, maxOffset);
    if (targetOffset != _lineOffset) {
      if (_isS3ObjectPreview) {
        _sessionState.rememberedScrollOffsets['s3::$_selectedFilePath'] = targetOffset;
      } else {
        _sessionState.rememberedScrollOffsets[_selectedFilePath] = targetOffset;
      }
      _renderCurrentViewport(newOffset: targetOffset, size: size);
    }
  }

  void _onSelectFile(String path) {
    _sessionState.rememberedScrollOffsets[_selectedFilePath] = _lineOffset;
    _sessionState.rememberedFilePath = path;
    final restoredOffset = _sessionState.rememberedScrollOffsets[path] ?? 0;
    setState(() {
      _selectedFilePath = path;
      _directCode = null;
      _isS3ObjectPreview = false;
      _lineOffset = restoredOffset;
      _isLoading = true;
    });
    _renderCurrentViewport(newOffset: restoredOffset);
    AppAccessibility.announce(context, 'Switched to vaulted file $path');
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isDark = theme.brightness == Brightness.dark;
    final preset = widget.session.getColorPreset();
    final paletteInfo = getDrmPaletteInfo(preset: preset, isDark: isDark);

    final scaffoldBg = ThemeColors.parseHex(paletteInfo.gutterBgHex);
    final barBg = ThemeColors.parseHex(paletteInfo.bgHex);
    final borderColor = ThemeColors.parseHex(paletteInfo.gutterBorderHex);
    final textColor = isDark ? Colors.white : const Color(0xFF0F172A);
    final subtextColor = isDark ? Colors.white60 : const Color(0xFF475569);
    final secondaryTextColor = isDark ? Colors.white54 : const Color(0xFF64748B);

    final activeSystem = widget.session.activeDesignSystem(osName: defaultTargetPlatform.name);
    final isCupertino = activeSystem == AppDesignSystem.cupertino;
    final isFluent = activeSystem == AppDesignSystem.fluent;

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
                key: const Key('btn_drm_back'),
                icon: Icon(Icons.arrow_back, color: textColor),
                tooltip: 'Back',
                onPressed: widget.onBack,
              )
            : Icon(Icons.shield_outlined, color: theme.colorScheme.primary),
        title: Semantics(
          header: true,
          label: 's3nomi',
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
    return Container(
      height: 48,
      padding: const EdgeInsets.symmetric(horizontal: 8),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(bottom: BorderSide(color: borderColor.withAlpha(128), width: 0.5)),
      ),
      child: Stack(
        alignment: Alignment.center,
        children: [
          if (widget.onBack != null)
            Align(
              alignment: Alignment.centerLeft,
              child: cupertino.CupertinoButton(
                key: const Key('btn_drm_back'),
                padding: const EdgeInsets.symmetric(horizontal: 8),
                onPressed: widget.onBack,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(cupertino.CupertinoIcons.chevron_left, size: 20, color: textColor),
                    const SizedBox(width: 4),
                    Text(
                      'Back',
                      style: TextStyle(
                        color: textColor,
                        fontSize: 15,
                        fontFamily: '.SF Pro Text',
                      ),
                    ),
                  ],
                ),
              ),
            )
          else
            Align(
              alignment: Alignment.centerLeft,
              child: Padding(
                padding: const EdgeInsets.only(left: 8.0),
                child: Icon(cupertino.CupertinoIcons.shield_fill, size: 20, color: theme.colorScheme.primary),
              ),
            ),
          Center(
            child: Semantics(
              header: true,
              label: 's3nomi',
              child: Text(
                widget.customTitle ?? 's3nomi',
                style: TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                  fontFamily: '.SF Pro Text',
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
    return Container(
      height: 44,
      padding: const EdgeInsets.symmetric(horizontal: 12),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(bottom: BorderSide(color: borderColor.withAlpha(180), width: 1.0)),
      ),
      child: Row(
        children: [
          if (widget.onBack != null)
            fluent.IconButton(
              key: const Key('btn_drm_back'),
              icon: Icon(fluent.FluentIcons.back, size: 14, color: textColor),
              onPressed: widget.onBack,
            )
          else
            Icon(fluent.FluentIcons.security_group, size: 16, color: theme.colorScheme.primary),
          const SizedBox(width: 10),
          Semantics(
            header: true,
            label: 's3nomi',
            child: Text(
              widget.customTitle ?? 's3nomi',
              style: TextStyle(
                fontSize: 15,
                fontWeight: FontWeight.w600,
                fontFamily: 'Segoe UI',
                color: textColor,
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
        if (_directCode == null && !_isS3ObjectPreview)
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
              final viewportSize = Size(constraints.maxWidth, constraints.maxHeight);
              final sizeChanged = _lastSize != null &&
                  ((viewportSize.width - _lastSize!.width).abs() >= 4 ||
                      (viewportSize.height - _lastSize!.height).abs() >= 4);
              _lastSize = viewportSize;

              // Auto-trigger initial or resized render if size changed significantly
              if ((_currentFrame == null || sizeChanged) && !_isLoading && _errorMessage == null) {
                WidgetsBinding.instance.addPostFrameCallback((_) {
                  if (mounted) {
                    _renderCurrentViewport(size: viewportSize);
                  }
                });
              }

              if (_isLoading && _decodedImage == null) {
                return Center(
                  child: isCupertino
                      ? const cupertino.CupertinoActivityIndicator(key: Key('drm_loader'), radius: 14)
                      : (isFluent
                          ? const fluent.ProgressRing(key: Key('drm_loader'))
                          : const CircularProgressIndicator(key: Key('drm_loader'))),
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
                              : (isFluent ? fluent.FluentIcons.error_badge : Icons.error_outline),
                          color: Colors.redAccent,
                          size: 44,
                        ),
                        const SizedBox(height: 12),
                        Text(
                          _errorMessage!,
                          textAlign: TextAlign.center,
                          maxLines: 8,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            color: isDark ? Colors.white70 : Colors.black87,
                            fontFamily: isCupertino ? '.SF Pro Text' : (isFluent ? 'Segoe UI' : null),
                          ),
                        ),
                        const SizedBox(height: 16),
                        if (isCupertino)
                          cupertino.CupertinoButton.filled(
                            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
                            onPressed: () => _renderCurrentViewport(size: viewportSize),
                            child: const Text('Retry Render', style: TextStyle(fontFamily: '.SF Pro Text')),
                          )
                        else if (isFluent)
                          fluent.FilledButton(
                            onPressed: () => _renderCurrentViewport(size: viewportSize),
                            child: const Text('Retry Render', style: TextStyle(fontFamily: 'Segoe UI')),
                          )
                        else
                          ElevatedButton(
                            onPressed: () => _renderCurrentViewport(size: viewportSize),
                            child: const Text('Retry Render'),
                          ),
                      ],
                    ),
                  ),
                );
              }

              return Focus(
                focusNode: _focusNode,
                autofocus: true,
                onKeyEvent: (node, event) {
                  if (event is KeyDownEvent) {
                    if (event.logicalKey == LogicalKeyboardKey.arrowDown) {
                      _onScrollDelta(48, viewportSize);
                      return KeyEventResult.handled;
                    } else if (event.logicalKey == LogicalKeyboardKey.arrowUp) {
                      _onScrollDelta(-48, viewportSize);
                      return KeyEventResult.handled;
                    } else if (event.logicalKey == LogicalKeyboardKey.pageDown) {
                      _onScrollDelta(300, viewportSize);
                      return KeyEventResult.handled;
                    } else if (event.logicalKey == LogicalKeyboardKey.pageUp) {
                      _onScrollDelta(-300, viewportSize);
                      return KeyEventResult.handled;
                    }
                  }
                  return KeyEventResult.ignored;
                },
                child: Listener(
                  onPointerSignal: (pointerSignal) {
                    if (pointerSignal is PointerScrollEvent) {
                      _onScrollDelta(pointerSignal.scrollDelta.dy, viewportSize);
                    }
                  },
                  child: GestureDetector(
                    onVerticalDragUpdate: (details) {
                      final delta = details.primaryDelta;
                      if (delta != null && delta != 0) {
                        _onScrollDelta(-delta, viewportSize);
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
                                    key: const Key('drm_dumb_canvas'),
                                    image: _decodedImage,
                                    fit: BoxFit.none,
                                    alignment: Alignment.topLeft,
                                  )
                                : const SizedBox.shrink(),
                          ),
                        ),

                        // Native Platform Scrollbar track
                        if (_currentFrame != null && _currentFrame!.totalLines.toInt() > 0)
                          Positioned(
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
                                  final total = _currentFrame!.totalLines.toDouble();
                                  final visible = _currentFrame!.visibleLines.toDouble();
                                  final thumbFraction = (visible / total).clamp(0.05, 1.0);
                                  final thumbHeight = scrollConstraints.maxHeight * thumbFraction;
                                  final trackFree = scrollConstraints.maxHeight - thumbHeight;
                                  final offsetFraction = total > visible
                                      ? (_lineOffset / (total - visible)).clamp(0.0, 1.0)
                                      : 0.0;
                                  final thumbTop = trackFree * offsetFraction;

                                  final thumbRadius = isCupertino
                                      ? BorderRadius.circular(3.5)
                                      : (isFluent ? BorderRadius.circular(2) : BorderRadius.circular(4));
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
                          ),
                      ],
                    ),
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
        ),
      ],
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
    final borderRadius = isCupertino
        ? BorderRadius.circular(8)
        : (isFluent ? BorderRadius.circular(4) : BorderRadius.circular(6));
    final pillBg = isCupertino
        ? (isDark ? const Color(0x1F2C2C2E) : const Color(0x0F000000))
        : (isFluent
            ? (isDark ? const Color(0x1F2B2B2B) : const Color(0x0A000000))
            : Colors.transparent);
    final fontName = isCupertino ? '.SF Pro Text' : (isFluent ? 'Segoe UI' : null);

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(bottom: BorderSide(color: isCupertino ? borderColor.withAlpha(128) : borderColor)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            isCupertino
                ? cupertino.CupertinoIcons.doc_text
                : (isFluent ? fluent.FluentIcons.code : Icons.source),
            size: isFluent ? 16 : 18,
            color: primaryColor,
          ),
          const SizedBox(width: 8),
          Text(
            'Source Vault:',
            style: TextStyle(
              color: textColor,
              fontSize: 13,
              fontWeight: FontWeight.bold,
              fontFamily: fontName,
            ),
          ),
          const SizedBox(width: 12),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 2),
            decoration: BoxDecoration(
              color: pillBg,
              borderRadius: borderRadius,
              border: Border.all(color: isCupertino ? borderColor.withAlpha(150) : borderColor),
            ),
            child: DropdownButtonHideUnderline(
              child: DropdownButton<String>(
                key: const Key('vault_file_dropdown'),
                value: _vaultFiles.any((f) => f.path == _selectedFilePath)
                    ? _selectedFilePath
                    : (_vaultFiles.isNotEmpty ? _vaultFiles.first.path : null),
                isDense: true,
                dropdownColor: barBg,
                style: TextStyle(color: textColor, fontSize: 13, fontFamily: fontName),
                icon: Icon(
                  isCupertino
                      ? cupertino.CupertinoIcons.chevron_down
                      : (isFluent ? fluent.FluentIcons.chevron_down : Icons.arrow_drop_down),
                  size: isCupertino ? 12 : (isFluent ? 12 : 24),
                  color: subtextColor,
                ),
                onChanged: (val) {
                  if (val != null) _onSelectFile(val);
                },
                items: _vaultFiles.map((f) {
                  return DropdownMenuItem<String>(
                    value: f.path,
                    child: Text(
                      f.path,
                      style: TextStyle(color: textColor, fontSize: 13, fontFamily: fontName),
                    ),
                  );
                }).toList(),
              ),
            ),
          ),
        ],
      ),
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
  }) {
    if (_currentFrame == null) return const SizedBox.shrink();
    final monoFont = isCupertino ? 'Menlo' : (isFluent ? 'Cascadia Code' : 'monospace');
    final displayLine = _currentFrame!.totalLines > BigInt.zero ? _lineOffset + 1 : 0;

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(top: BorderSide(color: isCupertino ? borderColor.withAlpha(150) : borderColor, width: isCupertino ? 0.5 : 1.0)),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.end,
        children: [
          Text(
            'Line $displayLine of ${_currentFrame!.totalLines}',
            style: TextStyle(
              color: secondaryTextColor,
              fontSize: isCupertino || isFluent ? 11 : 12,
              fontFamily: monoFont,
            ),
          ),
        ],
      ),
    );
  }
}
