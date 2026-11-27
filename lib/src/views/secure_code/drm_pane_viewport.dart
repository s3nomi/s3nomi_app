import 'package:cupertino_ui/cupertino_ui.dart' as cupertino;
import 'package:fluent_ui/fluent_ui.dart' as fluent;
import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../../constants/widget_keys.dart';
import '../../l10n/l10n.dart';
import '../../rust/api/drm.dart';
import '../../utils/s3nomi_error_formatter.dart';
import '../../utils/theme_colors.dart';
import '../../widgets/adaptive/adaptive_context.dart';
import 'drm_pane_controller.dart';

/// Resolved shell design-system style and DRM palette colors.
@immutable
class DrmPaletteColors {
  final AdaptiveShellStyle style;
  final Color scaffoldBg;
  final Color barBg;
  final Color borderColor;
  final Color textColor;
  final Color subtextColor;
  final Color secondaryTextColor;
  final Color primaryColor;

  const DrmPaletteColors({
    required this.style,
    required this.scaffoldBg,
    required this.barBg,
    required this.borderColor,
    required this.textColor,
    required this.subtextColor,
    required this.secondaryTextColor,
    required this.primaryColor,
  });

  factory DrmPaletteColors.fromPalette(
    DrmPaletteInfo paletteInfo, {
    required AdaptiveShellStyle style,
    required Color primaryColor,
  }) {
    final isDark = style.isDark;
    return DrmPaletteColors(
      style: style,
      scaffoldBg: ThemeColors.parseHex(paletteInfo.gutterBgHex),
      barBg: ThemeColors.parseHex(paletteInfo.bgHex),
      borderColor: ThemeColors.parseHex(paletteInfo.gutterBorderHex),
      textColor: isDark ? Colors.white : const Color(0xFF0F172A),
      subtextColor: isDark ? Colors.white60 : const Color(0xFF475569),
      secondaryTextColor: isDark ? Colors.white54 : const Color(0xFF64748B),
      primaryColor: primaryColor,
    );
  }
}

/// Shared pixel-streaming DRM viewport for both primary (`paneIndex == 0`) and
/// secondary split panes (`paneIndex` `1..3`), preserving the single
/// `ExcludeSemantics(excluding: true)` wrapper around `RawImage` (`INV-16`).
class DrmPaneViewport extends StatelessWidget {
  final int paneIndex;
  final DrmPaneController pane;
  final AdaptiveShellStyle style;
  final Object? vaultListLoadError;
  final VoidCallback onActivatePane;
  final ValueChanged<int> onAdjustZoom;
  final void Function(double delta, Size paneSize) onScrollDelta;
  final ValueChanged<Size> onAutoRenderSize;
  final ValueChanged<Size> onRetryRender;

  const DrmPaneViewport({
    super.key,
    required this.paneIndex,
    required this.pane,
    required this.style,
    required this.onActivatePane,
    required this.onAdjustZoom,
    required this.onScrollDelta,
    required this.onAutoRenderSize,
    required this.onRetryRender,
    this.vaultListLoadError,
  });

  bool get _isPrimary => paneIndex == 0;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, paneConstraints) {
        final paneSize = Size(
          paneConstraints.maxWidth,
          paneConstraints.maxHeight,
        );
        if (pane.shouldTriggerLayoutRender(
          paneSize,
          hasGlobalError: _isPrimary && vaultListLoadError != null,
        )) {
          WidgetsBinding.instance.addPostFrameCallback(
            (_) => onAutoRenderSize(paneSize),
          );
        }

        if (pane.isLoading && pane.decodedImage == null) {
          final loaderKey = _isPrimary ? AppKeys.drmLoader : null;
          return Center(
            child: style.isCupertino
                ? cupertino.CupertinoActivityIndicator(
                    key: loaderKey,
                    radius: _isPrimary ? 14 : 12,
                  )
                : (style.isFluent
                      ? fluent.ProgressRing(key: loaderKey)
                      : CircularProgressIndicator(key: loaderKey)),
          );
        }

        if (pane.errorMessage != null ||
            (_isPrimary && vaultListLoadError != null)) {
          return _buildErrorState(context, paneSize);
        }

        return Listener(
          onPointerDown: (_) => onActivatePane(),
          onPointerSignal: (pointerSignal) {
            if (pointerSignal is PointerScrollEvent) {
              final isCtrlOrMeta =
                  HardwareKeyboard.instance.isControlPressed ||
                  HardwareKeyboard.instance.isMetaPressed;
              if (isCtrlOrMeta) {
                if (pointerSignal.scrollDelta.dy != 0) {
                  onAdjustZoom(pointerSignal.scrollDelta.dy > 0 ? -1 : 1);
                }
              } else {
                onActivatePane();
                onScrollDelta(pointerSignal.scrollDelta.dy, paneSize);
              }
            }
          },
          child: GestureDetector(
            onVerticalDragUpdate: (details) {
              final delta = details.primaryDelta;
              if (delta != null && delta != 0) {
                onActivatePane();
                onScrollDelta(-delta, paneSize);
              }
            },
            child: Stack(
              children: [
                Positioned.fill(
                  child: ExcludeSemantics(
                    excluding: true,
                    child: pane.decodedImage != null
                        ? RawImage(
                            key: _isPrimary
                                ? AppKeys.drmDumbCanvas
                                : AppKeys.drmPaneDumbCanvas(paneIndex),
                            image: pane.decodedImage,
                            fit: BoxFit.none,
                            alignment: Alignment.topLeft,
                          )
                        : const SizedBox.shrink(),
                  ),
                ),
                if (pane.currentFrame != null &&
                    pane.currentFrame!.totalLines > BigInt.zero)
                  DrmScrollbarOverlay(
                    frame: pane.currentFrame!,
                    lineOffset: pane.lineOffset,
                    style: style,
                  ),
              ],
            ),
          ),
        );
      },
    );
  }

  Widget _buildErrorState(BuildContext context, Size paneSize) {
    final l10n = context.l10n;
    final retryKey = _isPrimary ? null : AppKeys.drmRetryPane(paneIndex);
    final displayError = (_isPrimary && vaultListLoadError != null)
        ? l10n.failedToLoadVaultFilesError(
            S3nomiErrorFormatter.format(vaultListLoadError, l10n),
          )
        : (pane.errorMessage ?? '');

    final retryButton = ConstrainedBox(
      constraints: const BoxConstraints(minWidth: 48, minHeight: 48),
      child: style.isCupertino
          ? cupertino.CupertinoButton.filled(
              key: retryKey,
              padding: EdgeInsets.symmetric(
                horizontal: _isPrimary ? 20 : 16,
                vertical: _isPrimary ? 10 : 8,
              ),
              onPressed: () => onRetryRender(paneSize),
              child: Text(
                l10n.retryRenderButton,
                style: const TextStyle(
                  fontFamily: AdaptiveShellStyle.cupertinoFontFamily,
                ),
              ),
            )
          : (style.isFluent
                ? fluent.FilledButton(
                    key: retryKey,
                    onPressed: () => onRetryRender(paneSize),
                    child: Text(
                      l10n.retryRenderButton,
                      style: const TextStyle(
                        fontFamily: AdaptiveShellStyle.fluentFontFamily,
                      ),
                    ),
                  )
                : ElevatedButton(
                    key: retryKey,
                    onPressed: () => onRetryRender(paneSize),
                    child: Text(l10n.retryRenderButton),
                  )),
    );

    return Center(
      child: SingleChildScrollView(
        padding: EdgeInsets.all(_isPrimary ? 24.0 : 12.0),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (_isPrimary) ...[
              Icon(
                style.isCupertino
                    ? cupertino.CupertinoIcons.exclamationmark_triangle
                    : (style.isFluent
                          ? fluent.FluentIcons.error_badge
                          : Icons.error_outline),
                color: Colors.redAccent,
                size: 44,
              ),
              const SizedBox(height: 12),
            ],
            Text(
              displayError,
              textAlign: TextAlign.center,
              maxLines: 8,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                color: style.isDark ? Colors.white70 : Colors.black87,
                fontSize: _isPrimary ? null : 12,
                fontFamily: style.fontFamily,
              ),
            ),
            SizedBox(height: _isPrimary ? 16 : 12),
            retryButton,
          ],
        ),
      ),
    );
  }
}

/// Shell-adaptive vertical scrollbar track and proportional thumb overlay.
class DrmScrollbarOverlay extends StatelessWidget {
  final DrmViewportFrame frame;
  final int lineOffset;
  final AdaptiveShellStyle style;

  const DrmScrollbarOverlay({
    super.key,
    required this.frame,
    required this.lineOffset,
    required this.style,
  });

  @override
  Widget build(BuildContext context) {
    final isCupertino = style.isCupertino;
    final isFluent = style.isFluent;
    final isDark = style.isDark;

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
            final thumbHeight =
                scrollConstraints.maxHeight *
                (visible / total).clamp(0.05, 1.0);
            final offsetFraction = total > visible
                ? (lineOffset / (total - visible)).clamp(0.0, 1.0)
                : 0.0;
            final thumbRadius = BorderRadius.circular(
              isCupertino ? 3.5 : (isFluent ? 2.0 : 4.0),
            );
            final thumbColor = isCupertino
                ? (isDark ? Colors.white30 : Colors.black26)
                : (isFluent
                      ? (isDark ? Colors.white38 : Colors.black38)
                      : (isDark ? Colors.white24 : Colors.black26));
            final sideInset = isCupertino ? 1.0 : 2.0;

            return Stack(
              children: [
                Positioned(
                  top:
                      (scrollConstraints.maxHeight - thumbHeight) *
                      offsetFraction,
                  left: sideInset,
                  right: sideInset,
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
}
