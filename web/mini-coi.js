/*! mini-coi - Andrea Giammarchi and contributors, licensed under MIT */
/*! coi-serviceworker v0.1.7 - Guido Zuidhof and contributors, licensed under MIT */
(({ document: d, navigator: { serviceWorker: s } }) => {
  if (d) {
    const key = '__s3nomi_coi_reloaded';
    if (window.crossOriginIsolated) {
      try { sessionStorage.removeItem(key); } catch (_) {}
      return;
    }
    if (s) {
      const reloadOnce = () => {
        try {
          if (sessionStorage.getItem(key) === '1') return;
          sessionStorage.setItem(key, '1');
        } catch (_) {}
        location.reload();
      };
      s.addEventListener('controllerchange', reloadOnce);
      const { currentScript: c } = d;
      if (c && c.src) {
        s.register(c.src, { scope: c.getAttribute('scope') || '.' }).then(r => {
          if (r.active && !s.controller) reloadOnce();
        }).catch(() => {});
      }
    }
  }
  else {
    addEventListener('install', () => skipWaiting());
    addEventListener('activate', e => e.waitUntil(clients.claim()));
    addEventListener('fetch', e => {
      const { request: r } = e;
      if (r.cache === 'only-if-cached' && r.mode !== 'same-origin') return;
      try {
        if (new URL(r.url).origin !== self.location.origin) return;
      } catch (_) {
        return;
      }
      e.respondWith(fetch(r).then(r => {
        const { body, status, statusText } = r;
        if (!status || status < 200 || status > 599) return r;
        const h = new Headers(r.headers);
        h.set('Cross-Origin-Opener-Policy', 'same-origin');
        h.set('Cross-Origin-Embedder-Policy', 'require-corp');
        h.set('Cross-Origin-Resource-Policy', 'cross-origin');
        const nullBody = status === 204 || status === 205 || status === 304;
        return new Response(nullBody ? null : body, { status, statusText, headers: h });
      }).catch(() => Response.error()));
    });
  }
})(self);
