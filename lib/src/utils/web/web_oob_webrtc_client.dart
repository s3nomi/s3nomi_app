import 'dart:js_interop';
import 'dart:typed_data';

import '../../rust/api/client.dart';
import '../oob_wasm_error_parser.dart';
import '../s3nomi_error_formatter.dart';
import '../s3nomi_ffi_validators.dart';
import '../web_runtime_config.dart';
import 'fsa_dom_types.dart';

@JS('AbortSignal')
extension type JsOobAbortSignal._(JSObject _) implements JSObject {
  external bool get aborted;
}

@JS('AbortController')
extension type JsOobAbortController._(JSObject _) implements JSObject {
  external factory JsOobAbortController();
  external JsOobAbortSignal get signal;
  external void abort([JSAny? reason]);
}

@JS()
extension type DomDocumentWithBaseUri._(JSObject _) implements JSObject {
  external JSString? get baseURI;
}

@JS()
extension type _JsScrubbableUint8Array._(JSObject _) implements JSObject {
  external void fill(int value);
}

extension type S3nomiOobWasmInitOptions._(JSObject _) implements JSObject {
  // ignore: non_constant_identifier_names
  external factory S3nomiOobWasmInitOptions({JSAny? module_or_path});
}

@JS()
extension type S3nomiOobWasmModule._(JSObject _) implements JSObject {
  @JS('default')
  external JSPromise<JSAny?> initWasm([S3nomiOobWasmInitOptions? options]);

  external JSPromise<JSNumber> openOobRangeReader(
    JSString datamapJson,
    JSNumber batchOffset,
    JSNumber fileLength, [
    JSAny? customWebrtcSeeds,
    JsOobAbortSignal? abortSignal,
  ]);

  external JSPromise<JSNumber> openBlindChunkRangeReader(
    JSString datamapJson,
    JSNumber batchOffset,
    JSNumber fileLength,
    JSFunction fetchChunkFn, [
    JsOobAbortSignal? abortSignal,
  ]);

  external JSPromise<JSUint8Array> readOobWireRange(
    JSNumber handle,
    JSNumber relOffset,
    JSNumber length, [
    JsOobAbortSignal? abortSignal,
  ]);

  external JSNumber oobReaderFileLength(JSNumber handle);

  external JSBoolean closeOobRangeReader(JSNumber handle);

  external JSPromise<JSString> verifyCommittedDatamapSpotCheck(
    JSString datamapJson,
    JSNumber batchOffset,
    JSNumber fileLength,
    JSBoolean privacyProxyActive, [
    JSAny? customWebrtcSeeds,
    JsOobAbortSignal? abortSignal,
  ]);

  external void scrubOobWebrtcCaches();
}

/// Chunk-selective Out-of-Band Autonomi WebRTC Direct range reader handle backed by the standalone
/// single-threaded `web/pkg-oob/s3nomi_oob_wasm` sidecar on the `Window` JS event loop (`34.3`).
final class WebOobRangeReader {
  final S3nomiOobWasmModule _module;
  final int _handle;
  final int fileLength;
  bool _closed = false;

  WebOobRangeReader._(this._module, this._handle, {required this.fileLength});

  bool get isClosed => _closed;

  int get handle => _handle;

  /// Fetches `[relOffset .. relOffset + length)` of the object wire slice, retrieving **only**
  /// `DataMapIndex::chunks_overlapping` over certificate-pinned WebRTC Direct, copying into an
  /// owned [Uint8List], and scrubbing the intermediate JS `Uint8Array` buffer (`34.3`).
  Future<Uint8List> readWireRange({
    required int relOffset,
    required int length,
    JsOobAbortSignal? abortSignal,
  }) async {
    if (_closed) {
      throw OobWasmInteropCodec.decodeOobWasmException(
        rawMessage:
            '[s3nomi:outOfBandCoordinateInvalid] Out-of-band range reader handle $_handle is already closed',
      );
    }
    try {
      final jsChunk = await _module
          .readOobWireRange(
            _handle.toJS,
            relOffset.toDouble().toJS,
            length.toDouble().toJS,
            abortSignal,
          )
          .toDart;
      final dartView = jsChunk.toDart;
      try {
        return Uint8List.fromList(dartView);
      } finally {
        try {
          dartView.fillRange(0, dartView.length, 0);
        } catch (_) {}
        try {
          _JsScrubbableUint8Array._(jsChunk as JSObject).fill(0);
        } catch (_) {}
      }
    } catch (e) {
      throw WebOobWebrtcClient._mapJsError(e);
    }
  }

  /// Idempotently closes the reader handle and zeroizes & releases its cached container chunks when
  /// no sibling co-batched reader remains open on that container (`34.3`).
  void close() {
    if (_closed) return;
    _closed = true;
    try {
      _module.closeOobRangeReader(_handle.toJS);
    } catch (_) {}
  }
}

/// Lazy loader and lifecycle coordinator for the standalone single-threaded
/// `web/pkg-oob/s3nomi_oob_wasm.{js,_bg.wasm}` WebRTC Direct sidecar (`34.3`).
///
/// Runs on the browser's unblocked `Window` event loop so `RTCPeerConnection` + `RTCDataChannel`
/// work uniformly across Chromium, Safari/WebKit, and Firefox while honoring `ant-core`'s
/// page-global 1-at-a-time `ICE_GATHERING_TURN` semaphore.
abstract final class WebOobWebrtcClient {
  static Future<S3nomiOobWasmModule>? _moduleFuture;
  static S3nomiOobWasmModule? _loadedModule;

  static bool get isLoaded => _loadedModule != null;

  static Future<S3nomiOobWasmModule> _ensureLoaded() {
    final existing = _moduleFuture;
    if (existing != null) return existing;
    final future = _loadModuleInternal();
    _moduleFuture = future;
    return future;
  }

  static Future<S3nomiOobWasmModule> _loadModuleInternal() async {
    try {
      String? baseUri;
      final doc = jsDocument;
      if (doc != null) {
        baseUri = DomDocumentWithBaseUri._(doc as JSObject).baseURI?.toDart;
      }
      final urls = OobWasmInteropCodec.resolvePkgOobAssetUrls(
        documentBaseUri: baseUri,
      );
      final importedObj = await importModule(urls.jsModuleUrl.toJS).toDart;
      final mod = S3nomiOobWasmModule._(importedObj);
      await mod
          .initWasm(
            S3nomiOobWasmInitOptions(module_or_path: urls.wasmBinaryUrl.toJS),
          )
          .toDart;
      _loadedModule = mod;
      return mod;
    } catch (e) {
      _moduleFuture = null;
      _loadedModule = null;
      throw _mapJsError(e);
    }
  }

  /// Opens a chunk-selective Out-of-Band range reader for `[batchOffset .. batchOffset + fileLength)`
  /// inside `datamapUri` (`34.3`).
  static Future<WebOobRangeReader> openRangeReader({
    required String datamapUri,
    required int batchOffset,
    required int fileLength,
    Iterable<String>? customWebrtcSeeds,
    JsOobAbortSignal? abortSignal,
    required bool privacyProxyActive,
  }) async {
    if (privacyProxyActive) {
      throw OobWasmInteropCodec.privacyProxyWebrtcGuardError(
        privacyProxyActive: true,
      )!;
    }
    final mod = await _ensureLoaded();
    final normalizedSeeds = OobWasmInteropCodec.normalizeCustomWebrtcSeeds(
      customWebrtcSeeds,
    );
    final JSAny? seedsArg = normalizedSeeds.isEmpty
        ? null
        : normalizedSeeds.map((s) => s.toJS).toList().toJS;
    try {
      final jsHandle = await mod
          .openOobRangeReader(
            datamapUri.toJS,
            batchOffset.toDouble().toJS,
            fileLength.toDouble().toJS,
            seedsArg,
            abortSignal,
          )
          .toDart;
      return WebOobRangeReader._(
        mod,
        jsHandle.toDartInt,
        fileLength: fileLength,
      );
    } catch (e) {
      throw _mapJsError(e);
    }
  }

  /// Opens a chunk-selective range reader backed by SigV4-authenticated
  /// `GET /_s3nomi/chunks/{xorname_hex}` without initiating any WebRTC UDP probes.
  ///
  /// Copies every returned chunk into a JS `Uint8Array` and zero-fill scrubs the Dart
  /// source buffer immediately in `finally`.
  static Future<WebOobRangeReader> openBlindChunkRangeReader({
    required String datamapUri,
    required int batchOffset,
    required int fileLength,
    required Future<Uint8List?> Function(String xornameHex) fetchChunk,
    JsOobAbortSignal? abortSignal,
  }) async {
    final mod = await _ensureLoaded();
    final jsFetchFn = ((JSString xornameHexJs) {
      return (() async {
        try {
          final chunk = await fetchChunk(xornameHexJs.toDart);
          if (chunk == null) {
            return null;
          }
          try {
            return Uint8List.fromList(chunk).toJS;
          } finally {
            chunk.fillRange(0, chunk.length, 0);
          }
        } on TransferCancelledException {
          Error.throwWithStackTrace(
            '[s3nomi:cancelled] Transfer cancelled'.toJS,
            StackTrace.current,
          );
        } on S3nomiError catch (e) {
          Error.throwWithStackTrace(
            '[s3nomi:${e.code.name}] ${e.message}'.toJS,
            StackTrace.current,
          );
        }
      })().toJS;
    }).toJS;
    try {
      final jsHandle = await mod
          .openBlindChunkRangeReader(
            datamapUri.toJS,
            batchOffset.toDouble().toJS,
            fileLength.toDouble().toJS,
            jsFetchFn,
            abortSignal,
          )
          .toDart;
      return WebOobRangeReader._(
        mod,
        jsHandle.toDartInt,
        fileLength: fileLength,
      );
    } catch (e) {
      throw _mapJsError(e);
    }
  }

  /// Performs an Out-of-Band 1-chunk Autonomi `Verify-on-Commit` spot-check via
  /// `web/pkg-oob/s3nomi_oob_wasm` (`38.1`).
  static Future<CommitVerificationDisposition> verifyCommittedDatamapSpotCheck({
    required String datamapUri,
    required int batchOffset,
    required int fileLength,
    required bool privacyProxyActive,
    Iterable<String>? customWebrtcSeeds,
    JsOobAbortSignal? abortSignal,
  }) async {
    if (privacyProxyActive) {
      return CommitVerificationDisposition.committedSkippedPrivacyProxy;
    }
    final mod = await _ensureLoaded();
    final normalizedSeeds = OobWasmInteropCodec.normalizeCustomWebrtcSeeds(
      customWebrtcSeeds,
    );
    final JSAny? seedsArg = normalizedSeeds.isEmpty
        ? null
        : normalizedSeeds.map((s) => s.toJS).toList().toJS;
    try {
      final jsResult = await mod
          .verifyCommittedDatamapSpotCheck(
            datamapUri.toJS,
            batchOffset.toDouble().toJS,
            fileLength.toDouble().toJS,
            privacyProxyActive.toJS,
            seedsArg,
            abortSignal,
          )
          .toDart;
      return OobWasmInteropCodec.parseCommitVerificationDisposition(
        jsResult.toDart,
      );
    } catch (e) {
      throw _mapJsError(e);
    }
  }

  /// Synchronously zeroizes all cached container chunks and closes all pooled WebRTC Direct
  /// `RTCPeerConnection` associations if the sidecar has been loaded in this page session (`34.3`).
  static void scrubCachesIfLoaded() {
    final loaded = _loadedModule;
    if (loaded == null) return;
    try {
      loaded.scrubOobWebrtcCaches();
    } catch (_) {}
  }

  static Object _mapJsError(Object error) {
    String? name;
    String msg = error.toString();
    try {
      JSObject? errJsObj;
      if (error.isA<JSObject>()) {
        errJsObj = error as JSObject;
      } else {
        final jsVal = error.jsify();
        if (jsVal != null && jsVal.isA<JSObject>()) {
          errJsObj = jsVal as JSObject;
        }
      }
      if (errJsObj != null) {
        final errObj = errJsObj as DomErrorLike;
        name = errObj.name?.toDart;
        final jsMsg = errObj.message?.toDart;
        if (jsMsg != null && jsMsg.isNotEmpty) {
          msg = jsMsg;
        }
      }
    } catch (_) {}
    return OobWasmInteropCodec.decodeOobWasmException(
      errorName: name,
      rawMessage: msg,
    );
  }
}

bool _safeIsDevnetGateway(S3NomiSession session) {
  if (session.isDisposed) return false;
  try {
    return session.isDevnetGateway();
  } on NoSuchMethodError {
    return false;
  }
}

/// Invokes the Web OOB WASM sidecar to verify a committed `autonomi://` datamap
/// on upload commit or `pollDatamapsFromGateway`, records the resulting
/// [CommitVerificationDisposition] on [session], and rethrows decoded
/// `[s3nomi:serverFakeCommitDetected]` errors on tamper (`38.1`).
Future<CommitVerificationDisposition> verifyCommittedDatamapSpotCheckOnWeb({
  required S3NomiSession session,
  required String datamapJson,
  required int batchOffset,
  required int fileLength,
}) async {
  if (session.isDisposed) {
    return CommitVerificationDisposition.spooledPendingCommit;
  }
  if (!s3IsCommittedDatamap(datamapJson)) {
    session.recordWebCommitVerificationDisposition(
      disposition: CommitVerificationDisposition.spooledPendingCommit,
    );
    return CommitVerificationDisposition.spooledPendingCommit;
  }
  if (session.privacyProxyRead()) {
    session.recordWebCommitVerificationDisposition(
      disposition: CommitVerificationDisposition.committedSkippedPrivacyProxy,
    );
    return CommitVerificationDisposition.committedSkippedPrivacyProxy;
  }
  final customSeeds = session.getCustomOobBootstrapSeeds();
  if (shouldSkipWebOobForLoopback(
    endpoint: session.getConfig().endpoint,
    customWebrtcSeeds: customSeeds,
    isDevnetGateway: _safeIsDevnetGateway(session),
  )) {
    if (!session.isDisposed) {
      session.recordWebCommitVerificationDisposition(
        disposition: CommitVerificationDisposition.committedUnverifiedNoUdp,
      );
    }
    return CommitVerificationDisposition.committedUnverifiedNoUdp;
  }
  try {
    final disposition =
        await WebOobWebrtcClient.verifyCommittedDatamapSpotCheck(
          datamapUri: datamapJson,
          batchOffset: batchOffset,
          fileLength: fileLength,
          privacyProxyActive: false,
          customWebrtcSeeds: customSeeds,
        );
    if (!session.isDisposed) {
      session.recordWebCommitVerificationDisposition(disposition: disposition);
    }
    return disposition;
  } on S3nomiError catch (e) {
    if (e.code == S3nomiErrorCode.outOfBandUdpBlocked) {
      if (!session.isDisposed) {
        session.recordWebCommitVerificationDisposition(
          disposition: CommitVerificationDisposition.committedUnverifiedNoUdp,
        );
      }
      return CommitVerificationDisposition.committedUnverifiedNoUdp;
    }
    rethrow;
  }
}
