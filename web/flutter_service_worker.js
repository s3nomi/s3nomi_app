'use strict';
/*!
 * Custom S3nomi Service Worker overriding Flutter's generated `flutter_service_worker.js`.
 *
 * Purges legacy Flutter <= 3.38 offline caches WITHOUT unregistering the Service Worker
 * and preserves Cross-Origin Isolation (`Cross-Origin-Opener-Policy: same-origin` and
 * `Cross-Origin-Embedder-Policy: require-corp`) across upgrades and subsequent navigations
 * when `flutter_bootstrap.js` refreshes an existing `flutter_service_worker.js` registration.
 */
importScripts('mini-coi.js');
