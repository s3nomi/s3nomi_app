import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;

import '../../models/web_transfer_models.dart';
import '../../rust/api/client.dart';
import '../../rust/transfer_engine/oob_router.dart';
import '../oob_wasm_error_parser.dart';
import '../s3nomi_error_formatter.dart';
import '../s3nomi_ffi_validators.dart';
import '../web_runtime_config.dart';
import 'web_oob_webrtc_client.dart';

/// Groups [WebFolderFileEntry] items sharing the same committed `autonomi://` container URI and
/// sorts co-batched files ascending by `batchOffset` so a single worker streams adjacent slices
/// sequentially while retaining the `4`-chunk (`<= 16 MiB`) WebRTC container cache (`34.4`).
final class WebOobFolderFileGroup {
  final String? committedDatamapUri;
  final List<WebFolderFileEntry> entries;

  const WebOobFolderFileGroup({
    required this.committedDatamapUri,
    required this.entries,
  });
}

List<WebOobFolderFileGroup> groupWebFolderFilesByAutonomiContainer({
  required S3NomiSession session,
  required List<WebFolderFileEntry> files,
  String? bucket,
}) {
  if (files.length <= 1) {
    return <WebOobFolderFileGroup>[
      if (files.isNotEmpty)
        WebOobFolderFileGroup(committedDatamapUri: null, entries: files),
    ];
  }

  final byDatamap =
      <String, List<({WebFolderFileEntry entry, BigInt offset})>>{};
  final orderedGroups = <WebOobFolderFileGroup>[];
  final seenGroupOrder = <String>[];
  final standalone = <WebFolderFileEntry>[];

  for (final f in files) {
    final meta = session.getObjectMetadata(key: f.key, bucket: bucket);
    final dm = meta?.dataMap.trim() ?? '';
    if (s3IsCommittedDatamap(dm)) {
      final list = byDatamap[dm];
      if (list == null) {
        seenGroupOrder.add(dm);
        byDatamap[dm] = <({WebFolderFileEntry entry, BigInt offset})>[
          (entry: f, offset: meta!.batchOffset),
        ];
      } else {
        list.add((entry: f, offset: meta!.batchOffset));
      }
    } else {
      standalone.add(f);
    }
  }

  for (final dm in seenGroupOrder) {
    final items = byDatamap[dm]!;
    if (items.length > 1) {
      items.sort((a, b) => a.offset.compareTo(b.offset));
      orderedGroups.add(
        WebOobFolderFileGroup(
          committedDatamapUri: dm,
          entries: items.map((e) => e.entry).toList(growable: false),
        ),
      );
    } else {
      orderedGroups.add(
        WebOobFolderFileGroup(
          committedDatamapUri: null,
          entries: <WebFolderFileEntry>[items.single.entry],
        ),
      );
    }
  }
  for (final single in standalone) {
    orderedGroups.add(
      WebOobFolderFileGroup(
        committedDatamapUri: null,
        entries: <WebFolderFileEntry>[single],
      ),
    );
  }
  return orderedGroups;
}

/// Holds a lightweight `0`-byte anchor reader open across a multi-file `__batch__` Autonomi
/// container group on Web so `web/pkg-oob/` retains its `4`-chunk (`<= 16 MiB`) container cache
/// across co-batched files (`refcount >= 1`) and deterministically zeroizes it on [close] (`34.4`).
final class WebOobBatchContainerLease {
  final WebOobRangeReader? _anchor;

  const WebOobBatchContainerLease._(this._anchor);

  static Future<WebOobBatchContainerLease> acquireIfCoBatched({
    required S3NomiSession session,
    required WebOobFolderFileGroup group,
  }) async {
    final dm = group.committedDatamapUri;
    if (dm == null ||
        group.entries.length <= 1 ||
        session.isDisposed ||
        session.privacyProxyRead()) {
      return const WebOobBatchContainerLease._(null);
    }
    final customSeeds = session.getCustomOobBootstrapSeeds();
    bool isDevnetGateway = false;
    if (!session.isDisposed) {
      try {
        isDevnetGateway = session.isDevnetGateway();
      } on NoSuchMethodError {
        isDevnetGateway = false;
      }
    }
    if (shouldSkipWebOobForLoopback(
      endpoint: session.getConfig().endpoint,
      customWebrtcSeeds: customSeeds,
      isDevnetGateway: isDevnetGateway,
    )) {
      return const WebOobBatchContainerLease._(null);
    }
    try {
      final anchor = await WebOobWebrtcClient.openRangeReader(
        datamapUri: dm,
        batchOffset: 0,
        fileLength: 0,
        customWebrtcSeeds: customSeeds,
        privacyProxyActive: session.privacyProxyRead(),
      );
      return WebOobBatchContainerLease._(anchor);
    } catch (_) {
      return const WebOobBatchContainerLease._(null);
    }
  }

  void close() {
    _anchor?.close();
  }
}

/// Parses ONLY the trusted structured HTTP status prefix before the first `": "`
/// (after stripping any leading `[s3nomi:<code>]` wire tags), mirroring Rust's
/// `parse_structured_http_error_prefix`. Untrusted server text after `": "` is
/// never inspected.
@visibleForTesting
({int status, String? code})? parseStructuredBlindChunkHttpErrorPrefix(
  String message,
) => OobWasmInteropCodec.parseStructuredBlindChunkHttpErrorPrefix(message);

/// Active Web Vault Out-of-Band WebRTC Direct streaming download handle (`34.4`).
///
/// Pre-fetches and authenticates Chunk 0 in [tryOpen] so:
/// - `OutOfBandUdpBlocked` falls back cleanly to HTTP `Range` before any `FileSystemWritableFileStream`
///   or `Blob` bytes are written; and
/// - `NonV3BespokeCiphertext` / wrong-passphrase errors fail before creating or truncating files.
final class WebOobPreparedDownload {
  final WebOobRangeReader _reader;
  final WebOobStreamProcessor _processor;
  final JsOobAbortController _abortController;
  Uint8List? _bufferedFirstChunk;
  bool _finished = false;
  bool _disposed = false;

  WebOobPreparedDownload._(
    this._reader,
    this._processor,
    this._abortController,
    this._bufferedFirstChunk, {
    required bool alreadyFinished,
  }) : _finished = alreadyFinished;

  int get totalOutputBytes => _processor.totalOutputBytes().toInt();

  String blake3Hex() => _processor.blake3Hex();

  static bool _isGatewayFallbackEligibleOobError(Object error) {
    final code = error is S3nomiError
        ? error.code
        : S3nomiErrorFormatter.codeOf(error);
    return code == S3nomiErrorCode.outOfBandUdpBlocked ||
        code == S3nomiErrorCode.outOfBandP2PFailed;
  }

  static bool _isBlindChunksEndpointUnsupported(Object error) {
    final msg = error is S3nomiError ? error.message : error.toString();
    final parsed = parseStructuredBlindChunkHttpErrorPrefix(msg);
    if (parsed == null) return false;
    if (parsed.status == 501 || parsed.status == 405) {
      return true;
    }
    return parsed.status == 404 &&
        error is S3nomiError &&
        error.code == S3nomiErrorCode.notFound &&
        (parsed.code == null || parsed.code == 'NotFound');
  }

  static Future<Uint8List?> _fetchBlindChunkForSession(
    S3NomiSession session,
    String xornameHex,
  ) async {
    try {
      return await session.fetchEncryptedAutonomiChunk(xornameHex: xornameHex);
    } catch (e) {
      if (e is S3nomiError && e.code == S3nomiErrorCode.notFound) {
        final parsed = parseStructuredBlindChunkHttpErrorPrefix(e.message);
        if (parsed != null &&
            parsed.status == 404 &&
            parsed.code == 'ChunkNotFound') {
          return null;
        }
      }
      rethrow;
    }
  }

  static Future<WebOobPreparedDownload?> _openAndPrimeReader({
    required S3NomiSession session,
    required WebObjectReadPlan plan,
    required WebOobRangeReader reader,
    required JsOobAbortController abortCtrl,
    String? bucket,
    required bool rawCiphertext,
    bool Function()? shouldAbort,
  }) async {
    WebOobStreamProcessor? processor;
    Uint8List? firstOutputChunk;
    try {
      processor = await session.beginWebOobStreamProcessor(
        key: plan.cleanKey,
        bucket: bucket,
        totalWireBytes: plan.fileLength,
        rawCiphertext: rawCiphertext,
        expectedEtag: plan.etag,
      );

      bool finished = false;
      while (firstOutputChunk == null) {
        if (shouldAbort != null && shouldAbort()) {
          throw const TransferCancelledException();
        }
        final nextRange = processor.nextWireReadRange();
        if (nextRange == null) {
          await processor.finish();
          finished = true;
          break;
        }
        final wireSlice = await reader.readWireRange(
          relOffset: nextRange.relOffset.toInt(),
          length: nextRange.length.toInt(),
          abortSignal: abortCtrl.signal,
        );
        try {
          final produced = await processor.pushWireChunk(wireChunk: wireSlice);
          if (produced != null) {
            firstOutputChunk = Uint8List.fromList(produced);
            produced.fillRange(0, produced.length, 0);
          }
        } finally {
          wireSlice.fillRange(0, wireSlice.length, 0);
        }
      }

      if (firstOutputChunk != null && processor.nextWireReadRange() == null) {
        await processor.finish();
        finished = true;
      }

      final prepared = WebOobPreparedDownload._(
        reader,
        processor,
        abortCtrl,
        firstOutputChunk,
        alreadyFinished: finished,
      );
      firstOutputChunk = null;
      processor = null;
      return prepared;
    } catch (_) {
      if (firstOutputChunk != null) {
        firstOutputChunk.fillRange(0, firstOutputChunk.length, 0);
      }
      processor?.dispose();
      rethrow;
    }
  }

  static Future<WebOobPreparedDownload?> _tryOpenBlindChunks({
    required S3NomiSession session,
    required WebObjectReadPlan plan,
    String? bucket,
    required bool rawCiphertext,
    bool Function()? shouldAbort,
  }) async {
    final abortCtrl = JsOobAbortController();
    WebOobRangeReader? reader;
    try {
      reader = await WebOobWebrtcClient.openBlindChunkRangeReader(
        datamapUri: plan.datamap,
        batchOffset: plan.batchOffset.toInt(),
        fileLength: plan.fileLength.toInt(),
        fetchChunk: (hex) async {
          if (shouldAbort != null && shouldAbort()) {
            throw const TransferCancelledException();
          }
          return _fetchBlindChunkForSession(session, hex);
        },
        abortSignal: abortCtrl.signal,
      );
      final prepared = await _openAndPrimeReader(
        session: session,
        plan: plan,
        reader: reader,
        abortCtrl: abortCtrl,
        bucket: bucket,
        rawCiphertext: rawCiphertext,
        shouldAbort: shouldAbort,
      );
      reader = null;
      return prepared;
    } catch (e) {
      try {
        abortCtrl.abort();
      } catch (_) {}
      reader?.close();
      // Unsealed `autonomi://` coordinates may fall back to legacy `GetObject` when the
      // gateway does not implement `/_s3nomi/chunks/`; `s3dm1:` tenant-sealed objects NEVER
      // issue `GetObject` because the server rejects it with 403 TenantSealedDataMap.
      if (!plan.datamapSealed &&
          !session.isOobRecoveryOnly() &&
          _isBlindChunksEndpointUnsupported(e)) {
        return null;
      }
      rethrow;
    }
  }

  /// Resolves the Out-of-Band read plan for `(bucket, key)`. Returns:
  /// - A ready-to-pump [WebOobPreparedDownload] when committed WebRTC Direct or object-blind
  ///   `GET /_s3nomi/chunks/{xorname}` succeeds;
  /// - `null` when `"spooled"`, or when an unsealed object triggers an authorized HTTP `Range`
  ///   gateway fallback (`gateway_spooled_fallbacks` / `gateway_udp_blocked_fallbacks` recorded).
  static Future<WebOobPreparedDownload?> tryOpen({
    required S3NomiSession session,
    required String key,
    String? bucket,
    required bool rawCiphertext,
    bool Function()? shouldAbort,
  }) async {
    if (shouldAbort != null && shouldAbort()) {
      throw const TransferCancelledException();
    }
    final plan = await session.resolveWebObjectReadPlan(
      key: key,
      bucket: bucket,
      rawCiphertext: rawCiphertext,
    );
    if (plan.route == WebObjectReadRouteKind.blindGatewayChunks) {
      if (session.isOobRecoveryOnly()) {
        throw OobWasmInteropCodec.privacyProxyWebrtcGuardError(
          privacyProxyActive: true,
        )!;
      }
      return _tryOpenBlindChunks(
        session: session,
        plan: plan,
        bucket: bucket,
        rawCiphertext: rawCiphertext,
        shouldAbort: shouldAbort,
      );
    }
    if (session.privacyProxyRead()) {
      if (session.isOobRecoveryOnly()) {
        throw OobWasmInteropCodec.privacyProxyWebrtcGuardError(
          privacyProxyActive: true,
        )!;
      }
      return null;
    }
    if (plan.route != WebObjectReadRouteKind.committedOob) {
      return null;
    }

    final abortCtrl = JsOobAbortController();
    WebOobRangeReader? reader;
    try {
      reader = await WebOobWebrtcClient.openRangeReader(
        datamapUri: plan.datamap,
        batchOffset: plan.batchOffset.toInt(),
        fileLength: plan.fileLength.toInt(),
        customWebrtcSeeds: plan.customWebrtcSeeds,
        abortSignal: abortCtrl.signal,
        privacyProxyActive: session.privacyProxyRead(),
      );
      final prepared = await _openAndPrimeReader(
        session: session,
        plan: plan,
        reader: reader,
        abortCtrl: abortCtrl,
        bucket: bucket,
        rawCiphertext: rawCiphertext,
        shouldAbort: shouldAbort,
      );
      reader = null;
      return prepared;
    } catch (e) {
      try {
        abortCtrl.abort();
      } catch (_) {}
      reader?.close();

      if (_isGatewayFallbackEligibleOobError(e) &&
          !session.isOobRecoveryOnly()) {
        if (shouldAbort != null && shouldAbort()) {
          throw const TransferCancelledException();
        }
        session.recordWebUdpBlockedFallback();
        return _tryOpenBlindChunks(
          session: session,
          plan: plan,
          bucket: bucket,
          rawCiphertext: rawCiphertext,
          shouldAbort: shouldAbort,
        );
      }
      rethrow;
    }
  }

  /// Reads and authenticates the next output chunk (`<= 8 MiB`), returning `null` after EOF.
  Future<Uint8List?> readNextChunk({bool Function()? shouldAbort}) async {
    if (_disposed) {
      throw StateError('WebOobPreparedDownload used after dispose()');
    }
    if (shouldAbort != null && shouldAbort()) {
      throw const TransferCancelledException();
    }

    final first = _bufferedFirstChunk;
    if (first != null) {
      _bufferedFirstChunk = null;
      return first;
    }
    if (_finished) {
      return null;
    }

    while (true) {
      if (shouldAbort != null && shouldAbort()) {
        throw const TransferCancelledException();
      }
      final nextRange = _processor.nextWireReadRange();
      if (nextRange == null) {
        await _processor.finish();
        _finished = true;
        return null;
      }
      final wireSlice = await _reader.readWireRange(
        relOffset: nextRange.relOffset.toInt(),
        length: nextRange.length.toInt(),
        abortSignal: _abortController.signal,
      );
      try {
        final produced = await _processor.pushWireChunk(wireChunk: wireSlice);
        if (produced != null) {
          final copy = Uint8List.fromList(produced);
          produced.fillRange(0, produced.length, 0);
          try {
            if (_processor.nextWireReadRange() == null) {
              await _processor.finish();
              _finished = true;
            }
            return copy;
          } catch (_) {
            copy.fillRange(0, copy.length, 0);
            rethrow;
          }
        }
      } finally {
        wireSlice.fillRange(0, wireSlice.length, 0);
      }
    }
  }

  /// Pumps all output chunks into [onChunk] while zero-fill scrubbing every intermediate buffer.
  Future<int> pumpToSink({
    required FutureOr<void> Function(int chunkIndex, Uint8List chunkBytes)
    onChunk,
    bool Function()? shouldAbort,
  }) async {
    var totalWritten = 0;
    var chunkIndex = 0;
    while (true) {
      final chunk = await readNextChunk(shouldAbort: shouldAbort);
      if (chunk == null) {
        break;
      }
      try {
        if (shouldAbort != null && shouldAbort()) {
          throw const TransferCancelledException();
        }
        await onChunk(chunkIndex, chunk);
        totalWritten += chunk.length;
        chunkIndex++;
      } finally {
        chunk.fillRange(0, chunk.length, 0);
      }
    }
    return totalWritten;
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    final buffered = _bufferedFirstChunk;
    _bufferedFirstChunk = null;
    if (buffered != null) {
      buffered.fillRange(0, buffered.length, 0);
    }
    try {
      _abortController.abort();
    } catch (_) {}
    _reader.close();
    _processor.dispose();
  }
}
