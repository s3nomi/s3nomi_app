/*!
 * Unified S3nomi Cross-Origin Isolation & Legacy Flutter Service Worker Cleanup
 * Derived from mini-coi (MIT, Andrea Giammarchi) & coi-serviceworker (MIT, Guido Zuidhof).
 *
 * Served as both `mini-coi.js` and `flutter_service_worker.js` so Flutter Web bootstrap
 * never replaces cross-origin isolation with a non-isolating or self-unregistering worker.
 * Production deployments SHOULD still configure native HTTP response headers:
 *   Cross-Origin-Opener-Policy: same-origin
 *   Cross-Origin-Embedder-Policy: require-corp
 */
((globalScope) => {
  const LEGACY_FLUTTER_CACHES = [
    'flutter-app-manifest',
    'flutter-temp-cache',
    'flutter-app-cache',
  ];
  const RELOAD_SESSION_KEY = '__s3nomi_coi_reloaded';

  if (typeof globalScope.document !== 'undefined') {
    const d = globalScope.document;
    const s = globalScope.navigator && globalScope.navigator.serviceWorker;
    if (globalScope.crossOriginIsolated) {
      try {
        globalScope.sessionStorage.removeItem(RELOAD_SESSION_KEY);
      } catch (_) {}
      if (s && typeof s.getRegistration === 'function') {
        s.getRegistration()
          .then((reg) => {
            const activeUrl = (reg && reg.active && reg.active.scriptURL) || '';
            if (activeUrl.includes('flutter_service_worker.js')) {
              const c = d.currentScript;
              if (c && c.src) {
                s.register(c.src, { scope: c.getAttribute('scope') || '.' }).catch(() => {});
              }
            }
          })
          .catch(() => {});
      }
      return;
    }

    if (!s) return;

    const reloadOnce = () => {
      try {
        if (globalScope.sessionStorage.getItem(RELOAD_SESSION_KEY) === '1') {
          return;
        }
        globalScope.sessionStorage.setItem(RELOAD_SESSION_KEY, '1');
      } catch (_) {}
      globalScope.location.reload();
    };

    s.addEventListener('controllerchange', reloadOnce);
    const c = d.currentScript;
    if (c && c.src) {
      s.register(c.src, { scope: c.getAttribute('scope') || '.' })
        .then((reg) => {
          if (reg.active && !s.controller) {
            reloadOnce();
          }
        })
        .catch(() => {});
    }
  } else {
    globalScope.addEventListener('install', () => {
      globalScope.skipWaiting();
    });

    globalScope.addEventListener('activate', (event) => {
      event.waitUntil(
        (async () => {
          if (typeof caches !== 'undefined') {
            try {
              await Promise.all(
                LEGACY_FLUTTER_CACHES.map((name) => caches.delete(name)),
              );
            } catch (_) {}
          }
          await globalScope.clients.claim();
        })(),
      );
    });

    globalScope.addEventListener('fetch', (event) => {
      const r = event.request;
      if (r.cache === 'only-if-cached' && r.mode !== 'same-origin') {
        return;
      }
      let reqUrl;
      try {
        reqUrl = new URL(r.url);
      } catch (_) {
        return;
      }
      if (reqUrl.origin !== globalScope.location.origin) {
        return;
      }
      event.respondWith(
        fetch(r)
          .then((resp) => {
            const status = resp.status;
            if (!status || status < 200 || status > 599) {
              return resp;
            }
            const headers = new Headers(resp.headers);
            headers.set('Cross-Origin-Opener-Policy', 'same-origin');
            headers.set('Cross-Origin-Embedder-Policy', 'require-corp');
            if (!headers.has('Cross-Origin-Resource-Policy')) {
              headers.set('Cross-Origin-Resource-Policy', 'same-origin');
            }
            const nullBody =
              status === 101 || status === 204 || status === 205 || status === 304;
            return new Response(nullBody ? null : resp.body, {
              status,
              statusText: resp.statusText,
              headers,
            });
          })
          .catch(() => Response.error()),
      );
    });
  }
})(self);
