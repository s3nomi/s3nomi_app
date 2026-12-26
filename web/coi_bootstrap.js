'use strict';

(function () {
  const COI_SW_FALLBACK_TIMEOUT_MS = 8000;
  let booted = false;

  function loadFlutterBootstrap() {
    if (booted) return;
    booted = true;
    const s = document.createElement('script');
    s.src = 'flutter_bootstrap.js';
    s.async = true;
    (document.body || document.documentElement).appendChild(s);
  }

  function showCoiDiagnostic(detailText) {
    if (window.crossOriginIsolated) return;
    if (document.getElementById('s3nomi-coi-diagnostic')) return;
    const host = document.body || document.documentElement;
    if (!host) return;

    const banner = document.createElement('div');
    banner.id = 's3nomi-coi-diagnostic';
    banner.setAttribute('role', 'alert');
    banner.setAttribute('aria-live', 'assertive');
    banner.style.position = 'fixed';
    banner.style.left = '16px';
    banner.style.right = '16px';
    banner.style.bottom = '16px';
    banner.style.maxWidth = '680px';
    banner.style.margin = '0 auto';
    banner.style.padding = '14px 16px';
    banner.style.borderRadius = '8px';
    banner.style.border = '1px solid #ffb74d';
    banner.style.backgroundColor = '#1b1f24';
    banner.style.color = '#ffffff';
    banner.style.fontFamily = 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
    banner.style.fontSize = '14px';
    banner.style.lineHeight = '1.45';
    banner.style.boxShadow = '0 8px 24px rgba(0, 0, 0, 0.35)';
    banner.style.zIndex = '2147483647';

    const header = document.createElement('div');
    header.style.display = 'flex';
    header.style.alignItems = 'center';
    header.style.justifyContent = 'space-between';
    header.style.gap = '12px';
    header.style.marginBottom = '6px';

    const title = document.createElement('strong');
    title.textContent = 'Cross-Origin Isolation Unavailable (SharedArrayBuffer Disabled)';
    title.style.color = '#ffd54f';

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.textContent = 'Dismiss';
    dismissBtn.setAttribute('aria-label', 'Dismiss cross-origin isolation diagnostic');
    dismissBtn.style.background = 'transparent';
    dismissBtn.style.color = '#ffffff';
    dismissBtn.style.border = '1px solid rgba(255, 255, 255, 0.45)';
    dismissBtn.style.borderRadius = '4px';
    dismissBtn.style.padding = '4px 10px';
    dismissBtn.style.minWidth = '48px';
    dismissBtn.style.minHeight = '48px';
    dismissBtn.style.cursor = 'pointer';
    dismissBtn.style.fontSize = '12px';
    dismissBtn.addEventListener('click', function () {
      if (banner.parentNode) {
        banner.parentNode.removeChild(banner);
      }
    });

    header.appendChild(title);
    header.appendChild(dismissBtn);

    const body = document.createElement('div');
    body.textContent =
      'Threaded WebAssembly cannot initialize without Cross-Origin Isolation ' +
      '(Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Embedder-Policy: require-corp). ' +
      (detailText || '');

    banner.appendChild(header);
    banner.appendChild(body);
    host.appendChild(banner);
  }

  let coiReloadAttempted = false;
  try {
    coiReloadAttempted = sessionStorage.getItem('__s3nomi_coi_reloaded') === '1';
  } catch (_) {}

  // Boot immediately when Cross-Origin Isolation (`SharedArrayBuffer`) is active,
  // when Service Workers are unavailable, or if a one-shot COI reload already ran.
  // Do NOT boot prematurely merely because an older non-isolating Service Worker
  // controller is still attached while `mini-coi.js` is activating and reloading.
  if (window.crossOriginIsolated || !navigator.serviceWorker || coiReloadAttempted) {
    if (!window.crossOriginIsolated) {
      if (coiReloadAttempted) {
        try {
          sessionStorage.removeItem('__s3nomi_coi_reloaded');
        } catch (_) {}
      }
      showCoiDiagnostic(
        !navigator.serviceWorker
          ? 'Service Workers are unavailable in this context (HTTPS or server COOP/COEP headers are required).'
          : 'Cross-Origin Isolation did not activate after Service Worker reload. Configure COOP/COEP headers on your web server.',
      );
    }
    loadFlutterBootstrap();
  } else {
    let settled = false;
    let fallbackTimer = null;
    let postReadyTimer = null;

    function finishWithFallback(reason) {
      if (settled) return;
      settled = true;
      if (fallbackTimer !== null) {
        clearTimeout(fallbackTimer);
        fallbackTimer = null;
      }
      if (postReadyTimer !== null) {
        clearTimeout(postReadyTimer);
        postReadyTimer = null;
      }
      if (!window.crossOriginIsolated) {
        showCoiDiagnostic(reason);
      }
      loadFlutterBootstrap();
    }

    function waitForWorkerSettled(worker) {
      if (
        !worker ||
        worker.state === 'activated' ||
        worker.state === 'redundant' ||
        typeof worker.addEventListener !== 'function'
      ) {
        return Promise.resolve();
      }
      return new Promise(function (resolve) {
        function onStateChange() {
          if (worker.state === 'activated' || worker.state === 'redundant') {
            if (typeof worker.removeEventListener === 'function') {
              worker.removeEventListener('statechange', onStateChange);
            }
            resolve();
          }
        }
        worker.addEventListener('statechange', onStateChange);
      });
    }

    fallbackTimer = setTimeout(function () {
      finishWithFallback(
        'Timed out waiting for the Cross-Origin Isolation Service Worker to activate. Reload the page or configure COOP/COEP HTTP headers.',
      );
    }, COI_SW_FALLBACK_TIMEOUT_MS);

    const swRegistrationPromise = window.__s3nomiCoiRegistration
      ? Promise.resolve(window.__s3nomiCoiRegistration)
      : (typeof navigator.serviceWorker.getRegistration === 'function'
          ? navigator.serviceWorker.getRegistration()
          : Promise.resolve(null));

    Promise.resolve(swRegistrationPromise)
      .then(function (reg) {
        const readyPromise = navigator.serviceWorker.ready;
        if (!reg) {
          return readyPromise;
        }
        const pendingWorker = reg.installing || reg.waiting;
        if (pendingWorker) {
          return waitForWorkerSettled(pendingWorker).then(function () {
            return readyPromise;
          });
        }
        return readyPromise;
      })
      .then(function () {
        if (settled) return;
        // Allow an imminent `controllerchange` / `location.reload()` navigation
        // triggered by `mini-coi.js` to proceed before falling back.
        postReadyTimer = setTimeout(function () {
          finishWithFallback(
            'Cross-Origin Isolation Service Worker activated, but crossOriginIsolated remains false. Reload the page or configure COOP/COEP HTTP headers.',
          );
        }, 150);
      })
      .catch(function () {
        finishWithFallback(
          'Cross-Origin Isolation Service Worker registration failed. Verify HTTPS or configure COOP/COEP HTTP headers.',
        );
      });
  }
})();
