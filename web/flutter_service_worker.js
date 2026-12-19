'use strict';
/*!
 * Custom S3nomi Service Worker overriding Flutter's generated `flutter_service_worker.js`.
 *
 * Preserves Cross-Origin Isolation (`Cross-Origin-Opener-Policy: same-origin` and
 * `Cross-Origin-Embedder-Policy: require-corp`) across upgrades and subsequent navigations
 * when `flutter_bootstrap.js` loads `flutter_service_worker.js`.
 */
// Never hijack the Flutter-free standalone `/s/*` drop-page, its assets, or public capsule
// metadata fetches into `index.html` or COI-wrapped cache state (`35.2`).
self.addEventListener('fetch', (event) => {
  try {
    const reqUrl = new URL(event.request.url);
    if (
      reqUrl.origin === self.location.origin &&
      (reqUrl.pathname === '/share.html' ||
        reqUrl.pathname === '/share.js' ||
        reqUrl.pathname.startsWith('/s/') ||
        reqUrl.pathname.startsWith('/_s3nomi/shares/'))
    ) {
      event.stopImmediatePropagation();
      event.respondWith(fetch(event.request));
    }
  } catch (_) {}
});
importScripts('mini-coi.js');
