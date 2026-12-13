import 'dart:async';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated_web.dart';

import 'web/fsa_dom_types.dart';

@JS()
extension type _DomHeadDocument._(JSObject _) implements JSObject {
  external DomHtmlElement? get head;
  external DomHtmlElement? get documentElement;
  external JSObject createElement(String tagName);
}

@JS()
extension type _DomScriptElement._(JSObject _) implements DomHtmlElement {
  external set src(String value);
  external void addEventListener(String type, JSFunction listener);
  external void removeEventListener(String type, JSFunction listener);
  external void remove();
}

@JS('document')
external _DomHeadDocument? get _cspDocument;

@JS('wasm_bindgen')
external JSAny? get _globalWasmBindgenProp;

@JS('wasm_bindgen')
external JSPromise<JSAny?> _invokeWasmBindgen(JSString wasmPath);

final Map<String, Future<ExternalLibrary?>> _inFlightOrLoadedWebRustLibs =
    <String, Future<ExternalLibrary?>>{};

/// Loads `pkg/rust_lib_s3nomi_app.{js,_bg.wasm}` on Web without `eval()` or
/// `new Function()` so strict hash-free `script-src 'self' 'wasm-unsafe-eval'`
/// CSP never rejects `RustLib.init(...)` (`36.1`).
///
/// Deduplicates concurrent or repeated invocations per [moduleRoot] and evicts
/// failed futures so transient network errors can be retried cleanly.
Future<ExternalLibrary?> loadCspSafeWebRustLib({
  String moduleRoot = 'pkg/rust_lib_s3nomi_app',
}) {
  final normalizedRoot = moduleRoot.trim();
  final existing = _inFlightOrLoadedWebRustLibs[normalizedRoot];
  if (existing != null) {
    return existing;
  }

  late final Future<ExternalLibrary?> pending;
  pending = () async {
    try {
      return await _loadCspSafeWebRustLibOnce(normalizedRoot);
    } catch (_) {
      if (identical(_inFlightOrLoadedWebRustLibs[normalizedRoot], pending)) {
        unawaited(_inFlightOrLoadedWebRustLibs.remove(normalizedRoot));
      }
      rethrow;
    }
  }();
  _inFlightOrLoadedWebRustLibs[normalizedRoot] = pending;
  return pending;
}

Future<ExternalLibrary?> _loadCspSafeWebRustLibOnce(String moduleRoot) async {
  final existing = _globalWasmBindgenProp;
  if (existing == null || !existing.isA<JSFunction>()) {
    final doc = _cspDocument;
    final parent = doc?.head ?? doc?.documentElement;
    if (doc == null || parent == null) {
      throw StateError(
        'Document root unavailable while loading $moduleRoot.js',
      );
    }
    final script = _DomScriptElement._(doc.createElement('script'));
    final completer = Completer<void>();
    late final JSFunction onLoad;
    late final JSFunction onError;
    onLoad = ((JSAny? _) {
      if (!completer.isCompleted) completer.complete();
    }).toJS;
    onError = ((JSAny? _) {
      try {
        script.remove();
      } catch (_) {}
      if (!completer.isCompleted) {
        completer.completeError(
          StateError('Failed to load WebAssembly glue script: $moduleRoot.js'),
        );
      }
    }).toJS;
    script.addEventListener('load', onLoad);
    script.addEventListener('error', onError);
    try {
      script.src = '$moduleRoot.js';
      parent.appendChild(script);
      await completer.future;
    } finally {
      script.removeEventListener('load', onLoad);
      script.removeEventListener('error', onError);
    }
  }

  final loadedFn = _globalWasmBindgenProp;
  if (loadedFn == null || !loadedFn.isA<JSFunction>()) {
    throw StateError(
      'globalThis.wasm_bindgen is unavailable after loading $moduleRoot.js',
    );
  }

  await _invokeWasmBindgen('${moduleRoot}_bg.wasm'.toJS).toDart;
  return ExternalLibrary(
    debugInfo: 'moduleRoot=$moduleRoot',
    wasmBindgenName: 'wasm_bindgen',
  );
}
