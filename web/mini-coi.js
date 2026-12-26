/*!
 * Unified s3nomi Cross-Origin Isolation Service Worker
 * Derived from mini-coi (MIT, Andrea Giammarchi) & coi-serviceworker (MIT, Guido Zuidhof).
 *
 * Served as both `mini-coi.js` and `flutter_service_worker.js` so Flutter Web bootstrap
 * never replaces cross-origin isolation with a non-isolating or self-unregistering worker.
 * Production deployments SHOULD still configure native HTTP response headers:
 *   Cross-Origin-Opener-Policy: same-origin
 *   Cross-Origin-Embedder-Policy: require-corp
 */
((globalScope) => {
  const RELOAD_SESSION_KEY = '__s3nomi_coi_reloaded';

  if (typeof globalScope.document !== 'undefined') {
    const d = globalScope.document;
    const currentScript = d.currentScript;
    const scriptSrc = (currentScript && currentScript.src) || '';
    const scriptScope =
      (currentScript &&
        typeof currentScript.getAttribute === 'function' &&
        currentScript.getAttribute('scope')) ||
      '.';
    const s = globalScope.navigator && globalScope.navigator.serviceWorker;
    if (globalScope.crossOriginIsolated) {
      try {
        globalScope.sessionStorage.removeItem(RELOAD_SESSION_KEY);
      } catch (_) {}
      return;
    }

    if (!s) return;

    let alreadyReloaded = false;
    try {
      alreadyReloaded =
        globalScope.sessionStorage.getItem(RELOAD_SESSION_KEY) === '1';
    } catch (_) {}

    const reloadOnce = () => {
      if (alreadyReloaded) {
        return;
      }
      alreadyReloaded = true;
      try {
        if (globalScope.sessionStorage.getItem(RELOAD_SESSION_KEY) === '1') {
          return;
        }
        globalScope.sessionStorage.setItem(RELOAD_SESSION_KEY, '1');
      } catch (_) {}
      globalScope.location.reload();
    };

    if (typeof s.addEventListener === 'function') {
      s.addEventListener('controllerchange', reloadOnce);
    }
    if (scriptSrc) {
      const registrationPromise = s.register(scriptSrc, {
        scope: scriptScope,
        updateViaCache: 'none',
      });
      globalScope.__s3nomiCoiRegistration = registrationPromise;
      registrationPromise
        .then((reg) => {
          if (reg && reg.active && !s.controller) {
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
      event.waitUntil(globalScope.clients.claim());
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
      if (
        reqUrl.pathname === '/share.html' ||
        reqUrl.pathname === '/share.js' ||
        reqUrl.pathname.startsWith('/s/') ||
        reqUrl.pathname.startsWith('/_s3nomi/shares/')
      ) {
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
            if (
              !headers.has('Cache-Control') &&
              /\/(pkg\/rust_lib_s3nomi_app|pkg-oob\/s3nomi_oob_wasm)(\.js|_bg\.wasm)$/.test(
                reqUrl.pathname,
              )
            ) {
              headers.set('Cache-Control', 'no-cache, must-revalidate');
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
