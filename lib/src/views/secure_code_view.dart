import 'dart:async';
import 'dart:ui' as ui;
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

class _SecureCodeViewState extends State<SecureCodeView> {
  List<VaultFileInfo> _vaultFiles = [];
  String _selectedFilePath = 'src/gateway.rs';
  String? _directCode;
  int _lineOffset = 0;
  DrmViewportFrame? _currentFrame;
  ui.Image? _decodedImage;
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
    _tenantId = widget.session.getConfig().tenant;
    if (_tenantId.isEmpty) {
      _tenantId = 's3nomi-licensed-tenant';
    }

    _directCode = widget.initialCode;
    if (widget.initialFilePath != null) {
      _selectedFilePath = widget.initialFilePath!;
    }

    _loadVaultListAndRender();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final preset = widget.session.getColorPreset();
    final changed = (_lastIsDark != null && _lastIsDark != isDark) ||
                    (_lastPreset != null && _lastPreset != preset);
    _lastIsDark = isDark;
    _lastPreset = preset;
    if (changed) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _renderCurrentViewport(size: _lastSize);
        }
      });
    }
  }

  @override
  void dispose() {
    _focusNode.dispose();
    _decodedImage?.dispose();
    super.dispose();
  }

  void _loadVaultListAndRender() {
    try {
      final files = listVaultFiles();
      setState(() {
        _vaultFiles = files;
        if (_directCode == null && files.isNotEmpty) {
          if (!files.any((f) => f.path == _selectedFilePath)) {
            _selectedFilePath = files.first.path;
          }
        }
      });
      _renderCurrentViewport();
    } catch (e) {
      setState(() {
        _isLoading = false;
        _errorMessage = 'Failed to load vault files: $e';
      });
    }
  }

  Future<void> _renderCurrentViewport({
    int? newOffset,
    Size? size,
    AppColorPreset? preset,
    bool? isDark,
  }) async {
    final currentOffset = newOffset ?? _lineOffset;
    if (size != null) _lastSize = size;
    final width = (size?.width ?? _lastSize?.width ?? 960).toInt().clamp(400, 3840);
    final height = (size?.height ?? _lastSize?.height ?? 700).toInt().clamp(300, 2160);

    final activePreset = preset ?? _lastPreset ?? widget.session.getColorPreset();
    final activeIsDark = isDark ?? _lastIsDark ?? true;

    try {
      DrmViewportFrame frame;
      if (_directCode != null) {
        frame = renderDrmViewportFromCode(
          code: _directCode!,
          tenantId: _tenantId,
          lineOffset: BigInt.from(currentOffset),
          viewportWidth: width,
          viewportHeight: height,
          fontSize: _fontSize,
          preset: activePreset,
          isDark: activeIsDark,
        );
      } else {
        frame = renderDrmViewportFromVault(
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

      if (!mounted) {
        image.dispose();
        return;
      }

      final oldImage = _decodedImage;
      setState(() {
        _currentFrame = frame;
        _decodedImage = image;
        _lineOffset = currentOffset;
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
      _renderCurrentViewport(newOffset: targetOffset, size: size);
    }
  }

  void _onSelectFile(String path) {
    setState(() {
      _selectedFilePath = path;
      _directCode = null;
      _lineOffset = 0;
      _isLoading = true;
    });
    _renderCurrentViewport(newOffset: 0);
    AppAccessibility.announce(context, 'Switched to vaulted file $path');
  }

  Future<void> _verifyWatermark() async {
    if (_currentFrame == null) return;
    try {
      final res = verifyForensicWatermark(
        frame: _currentFrame!,
        expectedTenantId: _tenantId,
      );

      if (!mounted) return;
      showDialog(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: const Color(0xFF1E1E2E),
          title: Row(
            children: [
              Icon(
                res.verified ? Icons.verified_user : Icons.warning,
                color: res.verified ? Colors.greenAccent : Colors.amberAccent,
              ),
              const SizedBox(width: 8),
              const Text(
                'Forensic Watermark Verified',
                style: TextStyle(color: Colors.white, fontSize: 18),
              ),
            ],
          ),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                res.message,
                style: const TextStyle(color: Colors.white70, fontSize: 14),
              ),
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: Colors.black38,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: Colors.white12),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Tenant Identity: ${res.tenantId}',
                      style: const TextStyle(
                        color: Colors.cyanAccent,
                        fontFamily: 'monospace',
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Authenticated Epoch: ${res.timestamp}',
                      style: const TextStyle(
                        color: Colors.white60,
                        fontFamily: 'monospace',
                        fontSize: 12,
                      ),
                    ),
                    const SizedBox(height: 4),
                    const Text(
                      'Steganographic Method: BLAKE3 Keyed LSB Micro-Modulation',
                      style: TextStyle(
                        color: Colors.white60,
                        fontFamily: 'monospace',
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Close'),
            ),
          ],
        ),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Forensic verification failed: $e'),
          backgroundColor: Colors.redAccent,
        ),
      );
    }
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
          label: 'S3nomi Secure Code Vault. Anti-exfiltration pixel streaming active.',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                widget.customTitle ?? 'S3nomi Code Vault (DRM Pixel Stream)',
                style: TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.bold,
                  color: textColor,
                ),
              ),
              Text(
                _directCode != null
                    ? 'S3 Object Payload Preview'
                    : 'Vault File: $_selectedFilePath',
                style: TextStyle(fontSize: 12, color: subtextColor),
              ),
            ],
          ),
        ),
        actions: [
          // Security badges
          Center(
            child: Container(
              margin: const EdgeInsets.only(right: 8),
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
              decoration: BoxDecoration(
                color: Colors.green.withAlpha(40),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: Colors.greenAccent),
              ),
              child: const Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(Icons.lock, size: 14, color: Colors.greenAccent),
                  SizedBox(width: 4),
                  Text(
                    'ZERO TEXT NODES',
                    style: TextStyle(
                      color: Colors.greenAccent,
                      fontSize: 11,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
              ),
            ),
          ),
          IconButton(
            key: const Key('btn_verify_watermark'),
            icon: const Icon(Icons.fingerprint, color: Colors.tealAccent),
            tooltip: 'Verify Forensic Watermark',
            onPressed: _verifyWatermark,
          ),
          const SizedBox(width: 8),
        ],
      ),
      body: Column(
        children: [
          // Vault file selector strip
          if (_directCode == null)
            _buildVaultFileBar(
              barBg: barBg,
              borderColor: borderColor,
              textColor: textColor,
              subtextColor: subtextColor,
              primaryColor: theme.colorScheme.primary,
            ),

          // Main Viewport Area
          Expanded(
            child: LayoutBuilder(
              builder: (context, constraints) {
                final viewportSize = Size(constraints.maxWidth, constraints.maxHeight);

                // Auto-trigger initial or resized render if size changed significantly
                if (_currentFrame == null && !_isLoading && _errorMessage == null) {
                  WidgetsBinding.instance.addPostFrameCallback((_) {
                    _renderCurrentViewport(size: viewportSize);
                  });
                }

                if (_isLoading && _decodedImage == null) {
                  return const Center(
                    child: CircularProgressIndicator(key: Key('drm_loader')),
                  );
                }

                if (_errorMessage != null) {
                  return Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24.0),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.error_outline, color: Colors.redAccent, size: 48),
                          const SizedBox(height: 12),
                          Text(
                            _errorMessage!,
                            textAlign: TextAlign.center,
                            style: const TextStyle(color: Colors.white70),
                          ),
                          const SizedBox(height: 16),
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
                        _onScrollDelta(-details.primaryDelta!, viewportSize);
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

                          // Custom Scrollbar track
                          if (_currentFrame != null && _currentFrame!.totalLines.toInt() > 0)
                            Positioned(
                              top: 0,
                              right: 0,
                              bottom: 0,
                              width: 12,
                              child: Container(
                                color: isDark ? Colors.black26 : Colors.black12,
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

                                    return Stack(
                                      children: [
                                        Positioned(
                                          top: thumbTop,
                                          left: 2,
                                          right: 2,
                                          height: thumbHeight,
                                          child: Container(
                                            decoration: BoxDecoration(
                                              color: isDark ? Colors.white24 : Colors.black26,
                                              borderRadius: BorderRadius.circular(4),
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
          ),
        ],
      ),
    );
  }

  Widget _buildVaultFileBar({
    required Color barBg,
    required Color borderColor,
    required Color textColor,
    required Color subtextColor,
    required Color primaryColor,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(bottom: BorderSide(color: borderColor)),
      ),
      child: Row(
        children: [
          Icon(Icons.source, size: 18, color: primaryColor),
          const SizedBox(width: 8),
          Text(
            'Source Vault:',
            style: TextStyle(
              color: textColor,
              fontSize: 13,
              fontWeight: FontWeight.bold,
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: DropdownButtonHideUnderline(
              child: DropdownButton<String>(
                key: const Key('vault_file_dropdown'),
                value: _selectedFilePath,
                isDense: true,
                isExpanded: true,
                dropdownColor: barBg,
                style: TextStyle(color: textColor, fontSize: 13),
                icon: Icon(Icons.arrow_drop_down, color: subtextColor),
                onChanged: (val) {
                  if (val != null) _onSelectFile(val);
                },
                items: _vaultFiles.map((f) {
                  return DropdownMenuItem<String>(
                    value: f.path,
                    child: Text(
                      '${f.path} (${f.category} • ${f.lineCount} lines)',
                      overflow: TextOverflow.ellipsis,
                      maxLines: 1,
                      style: TextStyle(color: textColor),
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
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      decoration: BoxDecoration(
        color: barBg,
        border: Border(top: BorderSide(color: borderColor)),
      ),
      child: Row(
        children: [
          const Icon(Icons.security, size: 16, color: Colors.greenAccent),
          const SizedBox(width: 6),
          const Text(
            'Pixel-Streaming DRM Active',
            style: TextStyle(
              color: Colors.greenAccent,
              fontSize: 12,
              fontWeight: FontWeight.bold,
            ),
          ),
          const SizedBox(width: 16),
          const Icon(Icons.photo_camera_outlined, size: 16, color: Colors.tealAccent),
          const SizedBox(width: 6),
          Expanded(
            child: Text(
              'Forensic Watermark: $_tenantId (BLAKE3-LSB Protected)',
              style: TextStyle(color: subtextColor, fontSize: 12),
              overflow: TextOverflow.ellipsis,
            ),
          ),
          if (_currentFrame != null)
            Text(
              'Line ${_lineOffset + 1} of ${_currentFrame!.totalLines}',
              style: TextStyle(
                color: secondaryTextColor,
                fontSize: 12,
                fontFamily: 'monospace',
              ),
            ),
        ],
      ),
    );
  }
}
