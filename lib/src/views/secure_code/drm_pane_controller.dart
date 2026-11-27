import 'dart:async';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/painting.dart' show Size;

import '../../rust/api/client.dart';
import '../../rust/api/drm.dart';
import '../../rust/api/payload.dart';

/// Explicit content target for [SecureCodeView], avoiding UI-thread
/// `session.listObjects` scans when callers specify vault vs S3 object intent.
@immutable
sealed class SecureCodeTarget {
  const SecureCodeTarget();

  String get displayPath => switch (this) {
    VaultFileTarget(:final path) => path,
    S3ObjectTarget(:final key) => key,
  };

  String get scrollOffsetKey => switch (this) {
    VaultFileTarget(:final path) => path,
    S3ObjectTarget(:final bucket, :final key) => 's3::$bucket::$key',
  };

  bool get isS3Object => this is S3ObjectTarget;
}

@immutable
final class VaultFileTarget extends SecureCodeTarget {
  final String path;
  const VaultFileTarget(this.path);

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is VaultFileTarget && other.path == path);

  @override
  int get hashCode => Object.hash(VaultFileTarget, path);

  @override
  String toString() => 'VaultFileTarget($path)';
}

@immutable
final class S3ObjectTarget extends SecureCodeTarget {
  final String bucket;
  final String key;
  const S3ObjectTarget({required this.bucket, required this.key});

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      (other is S3ObjectTarget && other.bucket == bucket && other.key == key);

  @override
  int get hashCode => Object.hash(S3ObjectTarget, bucket, key);

  @override
  String toString() => 'S3ObjectTarget(bucket: $bucket, key: $key)';
}

bool matchesAnyVaultFile(String candidate, List<VaultFileInfo> files) {
  if (files.isEmpty) return false;
  final clean = candidate.trim().replaceAll(RegExp(r'^/+'), '');
  if (clean.isEmpty) return false;
  if (files.any((f) => f.path == clean)) return true;
  for (final f in files) {
    if (f.path.endsWith('/$clean') || clean.endsWith('/${f.path}')) return true;
  }
  final baseName = clean.split('/').last;
  if (baseName.isNotEmpty) {
    for (final f in files) {
      if (f.path == baseName || f.path.endsWith('/$baseName')) return true;
    }
  }
  return false;
}

String resolveVaultFilePath(String candidate, List<VaultFileInfo> files) {
  if (files.isEmpty) return candidate;
  final clean = candidate.trim().replaceAll(RegExp(r'^/+'), '');
  if (files.any((f) => f.path == clean)) return clean;
  for (final f in files) {
    if (f.path.endsWith('/$clean') || clean.endsWith('/${f.path}')) {
      return f.path;
    }
  }
  final baseName = clean.split('/').last;
  if (baseName.isNotEmpty) {
    for (final f in files) {
      if (f.path == baseName || f.path.endsWith('/$baseName')) return f.path;
    }
  }
  return files.first.path;
}

SecureCodeTarget resolveSecureCodeTarget({
  SecureCodeTarget? explicitTarget,
  String? initialFilePath,
  String? customTitle,
  required String fallbackBucket,
  required String defaultVaultPath,
  required List<VaultFileInfo> vaultFiles,
  required List<ObjectMetadata> Function(String? bucket) listSessionObjects,
}) {
  if (explicitTarget != null) {
    return switch (explicitTarget) {
      S3ObjectTarget(:final bucket, :final key) => S3ObjectTarget(
        bucket: bucket.trim().isNotEmpty ? bucket.trim() : fallbackBucket,
        key: key.replaceAll(RegExp(r'^/+'), ''),
      ),
      VaultFileTarget(:final path) => VaultFileTarget(
        resolveVaultFilePath(
          path.trim().isEmpty ? defaultVaultPath : path,
          vaultFiles,
        ),
      ),
    };
  }

  if (initialFilePath == null || initialFilePath.trim().isEmpty) {
    return VaultFileTarget(resolveVaultFilePath(defaultVaultPath, vaultFiles));
  }
  final clean = initialFilePath.replaceAll(RegExp(r'^/+'), '');
  if (clean.trim().isEmpty) {
    return VaultFileTarget(resolveVaultFilePath(defaultVaultPath, vaultFiles));
  }
  if (customTitle != null) {
    return S3ObjectTarget(bucket: fallbackBucket, key: clean);
  }
  if (matchesAnyVaultFile(clean, vaultFiles)) {
    return VaultFileTarget(resolveVaultFilePath(clean, vaultFiles));
  }
  try {
    final objects = listSessionObjects(
      fallbackBucket.isNotEmpty ? fallbackBucket : null,
    );
    if (objects.any((o) => o.key == initialFilePath || o.key == clean)) {
      return S3ObjectTarget(bucket: fallbackBucket, key: clean);
    }
  } catch (_) {}
  return VaultFileTarget(resolveVaultFilePath(initialFilePath, vaultFiles));
}

/// Per-session DRM viewer UI preferences and scroll-position memory.
class DrmSessionViewState {
  String? rememberedFilePath;
  final Map<String, int> rememberedScrollOffsets = {};
  double rememberedFontSize = 14.0;
  List<String> rememberedExtraPanePaths = [];
  List<double> rememberedPaneWeights = [1.0];
}

/// Live viewer environment sampled on every coalesced render iteration.
typedef DrmRenderEnvironment = ({
  S3NomiSession session,
  String tenantId,
  double fontSize,
  AppColorPreset preset,
  bool isDark,
});

class _CachedPayloadLease {
  final S3NomiPayload payload;
  final S3NomiSession session;
  final String bucket;
  final String key;
  int _refCount = 1;
  bool _disposed = false;

  _CachedPayloadLease({
    required this.payload,
    required this.session,
    required this.bucket,
    required this.key,
  });

  bool matches({
    required S3NomiSession targetSession,
    required String targetBucket,
    required String targetKey,
  }) =>
      !_disposed &&
      !payload.isDisposed &&
      identical(session, targetSession) &&
      bucket == targetBucket &&
      key == targetKey;

  void retain() {
    assert(!_disposed && _refCount > 0);
    _refCount++;
  }

  void release() {
    if (_disposed) return;
    if (--_refCount <= 0) {
      _disposed = true;
      try {
        if (!payload.isDisposed) payload.dispose();
      } catch (_) {}
    }
  }
}

typedef DrmFrameImageDecoder = Future<ui.Image> Function(
  DrmViewportFrame frame,
);

typedef DrmVaultViewportRenderer = Future<DrmViewportFrame> Function({
  required String filePath,
  required String tenantId,
  required BigInt lineOffset,
  required int viewportWidth,
  required int viewportHeight,
  required double fontSize,
  AppColorPreset? preset,
  bool? isDark,
});

typedef DrmPayloadViewportRenderer = Future<DrmViewportFrame> Function({
  required S3NomiPayload payload,
  required String tenantId,
  required BigInt lineOffset,
  required int viewportWidth,
  required int viewportHeight,
  required double fontSize,
  AppColorPreset? preset,
  bool? isDark,
});

Future<ui.Image> defaultDecodeDrmFrameImage(DrmViewportFrame frame) {
  final completer = Completer<ui.Image>();
  ui.decodeImageFromPixels(
    frame.pixels,
    frame.width,
    frame.height,
    ui.PixelFormat.rgba8888,
    completer.complete,
  );
  return completer.future;
}

/// Unified state, render-coalescing queue, `ui.Image` texture lifecycle, S3
/// opaque payload lease cache, and scroll math for primary and split DRM panes.
class DrmPaneController {
  final bool isPrimary;
  final DrmFrameImageDecoder decodeImage;
  final DrmVaultViewportRenderer renderVaultFrame;
  final DrmPayloadViewportRenderer renderPayloadFrame;

  SecureCodeTarget target;
  int lineOffset;
  DrmViewportFrame? currentFrame;
  ui.Image? decodedImage;
  int renderSeq = 0;
  bool isRenderingFrame = false;
  bool hasPendingRender = false;
  int? pendingOffset;
  Size? pendingSize;
  double? pendingFontSize;
  AppColorPreset? pendingPreset;
  bool? pendingIsDark;
  Size? lastSize;
  double scrollPixelCarry = 0.0;
  bool isLoading = true;
  String? errorMessage;

  _CachedPayloadLease? _cachedS3Lease;
  bool _isDisposed = false;

  DrmPaneController({
    required this.target,
    this.lineOffset = 0,
    this.isPrimary = false,
    this.decodeImage = defaultDecodeDrmFrameImage,
    this.renderVaultFrame = renderDrmViewportFromVault,
    this.renderPayloadFrame = renderDrmViewportFromPayload,
  });

  bool get isDisposed => _isDisposed;
  String get filePath => target.displayPath;
  int get displayLine =>
      (currentFrame != null && currentFrame!.totalLines > BigInt.zero)
      ? lineOffset + 1
      : 0;
  String get totalLinesLabel => '${currentFrame?.totalLines ?? 0}';

  bool shouldTriggerLayoutRender(Size paneSize, {bool hasGlobalError = false}) {
    final sizeChanged =
        lastSize != null &&
        ((paneSize.width - lastSize!.width).abs() >= 4 ||
            (paneSize.height - lastSize!.height).abs() >= 4);
    lastSize ??= paneSize;
    if (((currentFrame == null && !isLoading) || sizeChanged) &&
        errorMessage == null &&
        !hasGlobalError) {
      lastSize = paneSize;
      return true;
    }
    return false;
  }

  int? consumeScrollDelta(double delta) {
    final frame = currentFrame;
    if (frame == null) return null;
    final totalLines = frame.totalLines.toInt();
    final visibleLines = frame.visibleLines.toInt();
    final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);
    final stepPx = frame.lineHeight > 0 ? frame.lineHeight.toDouble() : 22.0;

    scrollPixelCarry += delta;
    final lineDelta = (scrollPixelCarry / stepPx).truncate();
    if (lineDelta == 0) return null;
    scrollPixelCarry -= lineDelta * stepPx;

    final targetOffset = (lineOffset + lineDelta).clamp(0, maxOffset);
    if (targetOffset == lineOffset) {
      scrollPixelCarry = 0.0;
      return null;
    }
    lineOffset = targetOffset;
    return targetOffset;
  }

  int? computeJumpTargetOffset({required bool toEnd}) {
    final frame = currentFrame;
    if (frame == null) return null;
    final totalLines = frame.totalLines.toInt();
    final visibleLines = frame.visibleLines.toInt();
    final maxOffset = (totalLines - visibleLines + 1).clamp(0, totalLines);
    final targetOffset = toEnd ? maxOffset : 0;
    if (targetOffset == lineOffset) return null;
    lineOffset = targetOffset;
    scrollPixelCarry = 0.0;
    return targetOffset;
  }

  void _clearPendingRender() {
    hasPendingRender = false;
    pendingOffset = null;
    pendingSize = null;
    pendingFontSize = null;
    pendingPreset = null;
    pendingIsDark = null;
  }

  void resetQueue() {
    renderSeq++;
    isRenderingFrame = false;
    _clearPendingRender();
    scrollPixelCarry = 0.0;
  }

  void invalidateCachedPayload() {
    final lease = _cachedS3Lease;
    _cachedS3Lease = null;
    lease?.release();
  }

  void setTarget(
    SecureCodeTarget nextTarget, {
    required int nextLineOffset,
    bool invalidatePayloadCache = false,
  }) {
    final targetChanged = nextTarget != target;
    if (targetChanged ||
        invalidatePayloadCache ||
        nextTarget is! S3ObjectTarget) {
      invalidateCachedPayload();
    }
    if (targetChanged && (target.isS3Object || nextTarget.isS3Object)) {
      decodedImage?.dispose();
      decodedImage = null;
      currentFrame = null;
    }
    resetQueue();
    target = nextTarget;
    lineOffset = nextLineOffset;
    isLoading = true;
    errorMessage = null;
  }

  void prepareRetry() {
    _clearPendingRender();
    isLoading = true;
    errorMessage = null;
  }

  Future<void> renderViewport({
    required DrmRenderEnvironment Function() readEnvironment,
    required bool Function() isPaneActive,
    required String Function(Object error) formatRenderError,
    required void Function(String scrollKey, int effectiveOffset)
    onRememberScrollOffset,
    required VoidCallback onStateChanged,
    int? newOffset,
    Size? size,
    double? fontSize,
    AppColorPreset? preset,
    bool? isDark,
  }) async {
    if (_isDisposed) return;
    if (size != null) lastSize = size;

    if (isRenderingFrame) {
      hasPendingRender = true;
      pendingOffset = newOffset ?? pendingOffset ?? lineOffset;
      if (size != null) pendingSize = size;
      if (fontSize != null) pendingFontSize = fontSize;
      if (preset != null) pendingPreset = preset;
      if (isDark != null) pendingIsDark = isDark;
      return;
    }

    isRenderingFrame = true;
    final requestId = ++renderSeq;
    var nextOffset = newOffset;
    var nextSize = size;
    var nextFontSize = fontSize;
    var nextPreset = preset;
    var nextIsDark = isDark;

    try {
      while (true) {
        if (_isDisposed || !isPaneActive() || requestId != renderSeq) return;
        if (nextSize == null && lastSize == null) {
          await Future<void>.value();
          if (_isDisposed || !isPaneActive() || requestId != renderSeq) return;
        }

        final env = readEnvironment();
        final currentOffset = nextOffset ?? lineOffset;
        if (nextSize != null) lastSize = nextSize;
        final defaultWidth = isPrimary ? 960.0 : 480.0;
        final width = (nextSize?.width ?? lastSize?.width ?? defaultWidth)
            .toInt()
            .clamp(160, 3840);
        final height = (nextSize?.height ?? lastSize?.height ?? 700.0)
            .toInt()
            .clamp(160, 2160);
        lastSize ??= Size(width.toDouble(), height.toDouble());

        final activeFontSize = nextFontSize ?? env.fontSize;
        final activePreset = nextPreset ?? env.preset;
        final activeIsDark = nextIsDark ?? env.isDark;
        final activeTarget = target;

        final DrmViewportFrame frame;
        switch (activeTarget) {
          case S3ObjectTarget(:final bucket, :final key):
            var lease = _cachedS3Lease;
            if (lease == null ||
                !lease.matches(
                  targetSession: env.session,
                  targetBucket: bucket,
                  targetKey: key,
                )) {
              invalidateCachedPayload();
              final downloaded = await env.session.downloadObjectToPayload(
                key: key,
                bucket: bucket.isNotEmpty ? bucket : null,
              );
              if (_isDisposed ||
                  !isPaneActive() ||
                  requestId != renderSeq ||
                  target != activeTarget) {
                downloaded.dispose();
                return;
              }
              lease = _CachedPayloadLease(
                payload: downloaded,
                session: env.session,
                bucket: bucket,
                key: key,
              );
              _cachedS3Lease = lease;
            }
            lease.retain();
            try {
              frame = await renderPayloadFrame(
                payload: lease.payload,
                tenantId: env.tenantId,
                lineOffset: BigInt.from(currentOffset),
                viewportWidth: width,
                viewportHeight: height,
                fontSize: activeFontSize,
                preset: activePreset,
                isDark: activeIsDark,
              );
            } finally {
              lease.release();
            }
          case VaultFileTarget(:final path):
            frame = await renderVaultFrame(
              filePath: path,
              tenantId: env.tenantId,
              lineOffset: BigInt.from(currentOffset),
              viewportWidth: width,
              viewportHeight: height,
              fontSize: activeFontSize,
              preset: activePreset,
              isDark: activeIsDark,
            );
        }

        if (_isDisposed || !isPaneActive() || requestId != renderSeq) return;
        final image = await decodeImage(frame);
        if (_isDisposed || !isPaneActive() || requestId != renderSeq) {
          image.dispose();
          return;
        }

        final oldImage = decodedImage;
        final clampedOffset = frame.lineOffset.toInt();
        final effectiveOffset = hasPendingRender
            ? (pendingOffset ?? clampedOffset)
            : clampedOffset;
        onRememberScrollOffset(activeTarget.scrollOffsetKey, effectiveOffset);
        currentFrame = frame;
        decodedImage = image;
        lineOffset = effectiveOffset;
        isLoading = false;
        errorMessage = null;
        onStateChanged();
        if (!identical(oldImage, image)) {
          oldImage?.dispose();
        }

        if (hasPendingRender &&
            !_isDisposed &&
            isPaneActive() &&
            requestId == renderSeq) {
          nextOffset = pendingOffset;
          nextSize = pendingSize;
          nextFontSize = pendingFontSize;
          nextPreset = pendingPreset;
          nextIsDark = pendingIsDark;
          _clearPendingRender();
          continue;
        }
        break;
      }
    } catch (e) {
      if (!_isDisposed && isPaneActive() && requestId == renderSeq) {
        isLoading = false;
        errorMessage = formatRenderError(e);
        onStateChanged();
      }
    } finally {
      if (requestId == renderSeq) {
        isRenderingFrame = false;
        _clearPendingRender();
      }
    }
  }

  void dispose() {
    if (_isDisposed) return;
    _isDisposed = true;
    resetQueue();
    invalidateCachedPayload();
    decodedImage?.dispose();
    decodedImage = null;
    currentFrame = null;
  }
}
