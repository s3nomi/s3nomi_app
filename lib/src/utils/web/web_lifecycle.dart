import 'dart:async';
import 'dart:js_interop';

import 'package:flutter/foundation.dart';

import '../../rust/api/client.dart';
import 'fsa_dom_types.dart';
import 'web_oob_webrtc_client.dart';

/// Synchronously scrubs any cached Out-of-Band WebRTC Direct container chunks and closes pooled
/// `RTCPeerConnection` handles in `web/pkg-oob/` (`34.3`, `34.4`).
void scrubPlatformOobWebCaches() {
  WebOobWebrtcClient.scrubCachesIfLoaded();
}

/// Registers best-effort `pagehide` and `beforeunload` listeners that cancel
/// in-flight transfers and dispatch `keepalive: true` CORS `DELETE` requests
/// for any active multipart uploads on `session`'s endpoint (`31.5`).
VoidCallback registerWebUnloadCancelHook(S3NomiSession session) {
  final dispatchedUrls = <String>{};
  bool disposed = false;

  void handleUnload(bool isPageHide) {
    if (isPageHide) {
      WebOobWebrtcClient.scrubCachesIfLoaded();
    }
    if (disposed || session.isDisposed) return;
    try {
      final aborts = session.prepareActiveMultipartAbortRequests();
      if (isPageHide || aborts.isNotEmpty) {
        session.cancelActiveTransfers();
      }
      for (final req in aborts) {
        if (!dispatchedUrls.add(req.url)) continue;
        final headers = FetchHeaders();
        for (final (name, value) in req.headers) {
          headers.append(name, value);
        }
        final init = FetchRequestInit(
          method: 'DELETE',
          headers: headers,
          keepalive: true,
          mode: 'cors',
        );
        unawaited(
          jsFetch(req.url, init).toDart.then<void>((_) {}, onError: (_) {}),
        );
      }
    } catch (_) {}
  }

  final pageHideListener = ((JSAny? _) => handleUnload(true)).toJS;
  final beforeUnloadListener = ((JSAny? _) => handleUnload(false)).toJS;

  jsWindowAddEventListener('pagehide', pageHideListener);
  jsWindowAddEventListener('beforeunload', beforeUnloadListener);

  return () {
    if (disposed) return;
    disposed = true;
    try {
      jsWindowRemoveEventListener('pagehide', pageHideListener);
    } catch (_) {}
    try {
      jsWindowRemoveEventListener('beforeunload', beforeUnloadListener);
    } catch (_) {}
  };
}
