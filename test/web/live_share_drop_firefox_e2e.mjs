#!/usr/bin/env node
/**
 * Zero-dependency headless Firefox Marionette TCP driver for verifying live
 * `s3nomi` share drop pages (`web/share.html`, `web/share.js`, `web/pkg-oob/*`)
 * over loopback `127.0.0.1`.
 *
 * Usage:
 *   node test/web/live_share_drop_firefox_e2e.mjs \
 *     --s3nomi-url=http://127.0.0.1:PORT \
 *     --share-id=sh_... \
 *     --fragment=<43-char-base64url> \
 *     [--expect-state=ready|legal-takedown|expired-or-revoked] \
 *     [--expect-remaining-opens=1] \
 *     [--mode=head-only] \
 *     [--web-dir=web] \
 *     [--firefox=/usr/bin/firefox] \
 *     [--timeout-ms=30000] \
 *     [--verbose]
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const DEFAULT_WEB_DIR = path.join(REPO_ROOT, 'web');

const SHARE_CSP =
  "default-src 'self'; " +
  "script-src 'self' 'wasm-unsafe-eval'; " +
  "style-src 'self' 'unsafe-inline'; " +
  "img-src 'self' data: blob:; " +
  "font-src 'self' data:; " +
  "connect-src 'self' http://127.0.0.1:* https: wss:; " +
  "worker-src 'self' blob:; " +
  "object-src 'none'; " +
  "base-uri 'self'; " +
  "form-action 'none'; " +
  "frame-ancestors 'none'";

const ACTIVE_RESOURCES = new Set();

function killProcessGroup(proc, signal) {
  if (!proc || proc.exitCode !== null) return;
  if (process.platform !== 'win32' && proc.pid) {
    try {
      process.kill(-proc.pid, signal);
      return;
    } catch (_) {}
  }
  try {
    proc.kill(signal);
  } catch (_) {}
}

function cleanupAllResources() {
  for (const entry of ACTIVE_RESOURCES) {
    killProcessGroup(entry.proc, 'SIGKILL');
    if (entry.profileDir) {
      try {
        fs.rmSync(entry.profileDir, { recursive: true, force: true });
      } catch (_) {}
    }
  }
  ACTIVE_RESOURCES.clear();
}

process.on('exit', cleanupAllResources);
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    cleanupAllResources();
    process.exit(128 + (sig === 'SIGINT' ? 2 : 15));
  });
}

function parseArgs(argv) {
  const opts = {
    s3nomiUrl: '',
    shareId: '',
    fragment: '',
    expectState: 'ready',
    expectRemainingOpens: null,
    mode: 'head-only',
    webDir: DEFAULT_WEB_DIR,
    firefox: '/usr/bin/firefox',
    timeoutMs: 30000,
    verbose: false,
  };
  for (const arg of argv) {
    if (arg.startsWith('--s3nomi-url=')) {
      opts.s3nomiUrl = arg.slice('--s3nomi-url='.length).trim();
    } else if (arg.startsWith('--share-id=')) {
      opts.shareId = arg.slice('--share-id='.length).trim();
    } else if (arg.startsWith('--fragment=')) {
      opts.fragment = arg.slice('--fragment='.length).trim().replace(/^#/, '');
    } else if (arg.startsWith('--expect-state=')) {
      opts.expectState = arg.slice('--expect-state='.length).trim();
    } else if (arg.startsWith('--expect-remaining-opens=')) {
      opts.expectRemainingOpens = arg.slice('--expect-remaining-opens='.length).trim();
    } else if (arg.startsWith('--mode=')) {
      opts.mode = arg.slice('--mode='.length).trim();
    } else if (arg.startsWith('--web-dir=')) {
      opts.webDir = path.resolve(REPO_ROOT, arg.slice('--web-dir='.length).trim());
    } else if (arg.startsWith('--firefox=')) {
      opts.firefox = arg.slice('--firefox='.length).trim();
    } else if (arg.startsWith('--timeout-ms=')) {
      opts.timeoutMs = Number.parseInt(arg.slice('--timeout-ms='.length).trim(), 10);
    } else if (arg === '--verbose' || arg === '-v') {
      opts.verbose = true;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  assert.ok(opts.s3nomiUrl, '--s3nomi-url is required');
  assert.match(opts.shareId, /^sh_[A-Za-z0-9_-]{1,125}$/, 'Invalid --share-id');
  assert.match(opts.fragment, /^[A-Za-z0-9_-]{43}$/, 'Invalid --fragment');
  assert.ok(
    ['ready', 'legal-takedown', 'expired-or-revoked'].includes(opts.expectState),
    `Unsupported --expect-state=${opts.expectState}`,
  );
  assert.equal(
    opts.mode,
    'head-only',
    `Unsupported --mode=${opts.mode}`,
  );
  assert.ok(Number.isFinite(opts.timeoutMs) && opts.timeoutMs >= 1000, 'Invalid --timeout-ms');
  const parsedOrigin = new URL(opts.s3nomiUrl);
  assert.equal(parsedOrigin.protocol, 'http:', 'Only loopback HTTP s3nomi-url is allowed');
  assert.equal(parsedOrigin.hostname, '127.0.0.1', 'Only 127.0.0.1 loopback s3nomi-url is allowed');
  opts.s3nomiOrigin = parsedOrigin;
  return opts;
}

function allocateFreeLoopbackPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function contentTypeFor(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.html') return 'text/html; charset=utf-8';
  if (ext === '.js' || ext === '.mjs') return 'application/javascript; charset=utf-8';
  if (ext === '.wasm') return 'application/wasm';
  if (ext === '.json') return 'application/json; charset=utf-8';
  if (ext === '.css') return 'text/css; charset=utf-8';
  return 'application/octet-stream';
}

function setIsolationHeaders(res) {
  res.setHeader('Content-Security-Policy', SHARE_CSP);
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

function proxyShareRequest(req, res, reqUrl, targetOrigin, recorded) {
  const method = (req.method || 'GET').toUpperCase();
  if (!['HEAD', 'GET', 'OPTIONS'].includes(method)) {
    res.writeHead(405);
    res.end();
    return;
  }
  const proxyReq = http.request(
    {
      protocol: targetOrigin.protocol,
      hostname: targetOrigin.hostname,
      port: targetOrigin.port,
      path: `${reqUrl.pathname}${reqUrl.search}`,
      method,
      headers: {
        host: targetOrigin.host,
        accept: req.headers.accept || '*/*',
      },
    },
    (upstreamRes) => {
      const status = upstreamRes.statusCode || 502;
      const remainingOpens = upstreamRes.headers['x-s3nomi-share-remaining-opens'] ?? null;
      const expiresAtMs = upstreamRes.headers['x-s3nomi-share-expires-at-ms'] ?? null;
      recorded.push({
        method,
        pathname: reqUrl.pathname,
        status,
        remainingOpens: remainingOpens === null ? null : String(remainingOpens),
        expiresAtMs: expiresAtMs === null ? null : String(expiresAtMs),
      });
      const outHeaders = {};
      for (const [k, v] of Object.entries(upstreamRes.headers)) {
        if (v === undefined) continue;
        const lk = k.toLowerCase();
        if (lk === 'transfer-encoding' || lk === 'connection') continue;
        outHeaders[k] = v;
      }
      outHeaders['cache-control'] = 'no-store';
      outHeaders['cross-origin-resource-policy'] = 'same-origin';
      upstreamRes.on('error', () => {
        if (!res.writableEnded) res.destroy();
      });
      res.writeHead(status, outHeaders);
      if (method === 'HEAD') {
        upstreamRes.resume();
        res.end();
      } else {
        upstreamRes.pipe(res);
      }
    },
  );
  proxyReq.setTimeout(15000, () => {
    proxyReq.destroy(new Error('upstream share proxy timeout'));
  });
  req.on('close', () => {
    if (!res.writableEnded) proxyReq.destroy();
  });
  proxyReq.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    }
    if (!res.writableEnded) {
      res.end(`proxy error: ${err.message}`);
    }
  });
  proxyReq.end();
}

async function startShareProxy(opts) {
  const recorded = [];
  const webRootAbs = fs.realpathSync(path.resolve(opts.webDir));
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = reqUrl.pathname;

    if (pathname.startsWith('/_s3nomi/shares/')) {
      proxyShareRequest(req, res, reqUrl, opts.s3nomiOrigin, recorded);
      return;
    }

    let candidatePath = null;
    if (/^\/s\/sh_[A-Za-z0-9_-]+\/?$/.test(pathname) || pathname === '/share.html') {
      candidatePath = path.join(webRootAbs, 'share.html');
    } else if (pathname === '/share.js') {
      candidatePath = path.join(webRootAbs, 'share.js');
    } else if (pathname.startsWith('/pkg-oob/')) {
      const rel = pathname.slice(1);
      candidatePath = path.resolve(webRootAbs, rel);
    } else if (pathname === '/favicon.ico') {
      res.writeHead(204);
      res.end();
      return;
    }

    let filePath = null;
    if (
      candidatePath &&
      candidatePath.startsWith(webRootAbs + path.sep) &&
      fs.existsSync(candidatePath)
    ) {
      const realCandidate = fs.realpathSync(candidatePath);
      if (realCandidate.startsWith(webRootAbs + path.sep)) {
        filePath = realCandidate;
      }
    }

    if (!filePath || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
    setIsolationHeaders(res);
    res.setHeader('Content-Type', contentTypeFor(filePath));
    res.writeHead(200);
    if ((req.method || 'GET').toUpperCase() === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  return {
    origin: `http://127.0.0.1:${port}`,
    recorded,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

class FirefoxMarionetteClient {
  constructor(executable, { verbose = false } = {}) {
    this.executable = executable;
    this.verbose = verbose;
    this.profileDir = null;
    this.proc = null;
    this.sock = null;
    this.msgId = 0;
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this._entry = null;
  }

  async start() {
    assert.ok(fs.existsSync(this.executable), `Firefox binary not found: ${this.executable}`);
    this.profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 's3nomi_ff_share_'));
    const port = await allocateFreeLoopbackPort();
    fs.writeFileSync(
      path.join(this.profileDir, 'user.js'),
      [
        `user_pref("marionette.port", ${port});`,
        'user_pref("dom.serviceWorkers.enabled", true);',
        'user_pref("javascript.options.wasm_shared_memory", true);',
        'user_pref("browser.shell.checkDefaultBrowser", false);',
        'user_pref("toolkit.telemetry.enabled", false);',
        'user_pref("datareporting.healthreport.uploadEnabled", false);',
      ].join('\n') + '\n',
    );

    const stderrLogs = [];
    this.proc = spawn(
      this.executable,
      ['--headless', '--marionette', '--no-remote', '-profile', this.profileDir],
      {
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
      },
    );
    this._entry = { proc: this.proc, profileDir: this.profileDir };
    ACTIVE_RESOURCES.add(this._entry);

    this.proc.stderr.on('data', (d) => {
      stderrLogs.push(d.toString());
      if (this.verbose) process.stderr.write(d);
    });
    this.proc.stdout.on('data', (d) => {
      if (this.verbose) process.stdout.write(d);
    });

    this.sock = await new Promise((resolve, reject) => {
      const deadline = Date.now() + 15000;
      const attempt = () => {
        if (this.proc.exitCode !== null) {
          return reject(
            new Error(
              `Firefox exited prematurely (${this.proc.exitCode}): ${stderrLogs.join('')}`,
            ),
          );
        }
        const s = net.connect(port, '127.0.0.1');
        s.once('connect', () => resolve(s));
        s.once('error', (err) => {
          s.destroy();
          if (Date.now() > deadline) {
            return reject(
              new Error(`Timed out connecting to Firefox Marionette (${port}): ${err.message}`),
            );
          }
          setTimeout(attempt, 100);
        });
      };
      attempt();
    });

    this.sock.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this._drain();
    });
    const failAll = (reason) => {
      while (this.waiters.length > 0) {
        this.waiters.shift().reject(reason);
      }
    };
    this.sock.once('error', (err) => failAll(new Error(`Marionette socket error: ${err.message}`)));
    this.sock.once('close', () => failAll(new Error('Marionette socket closed unexpectedly')));

    const hello = await this._next();
    assert.equal(hello?.applicationType, 'gecko', `Unexpected Marionette greeting: ${JSON.stringify(hello)}`);
    await this.cmd('WebDriver:NewSession', { capabilities: {} });
  }

  _drain() {
    const maxFrameBytes = 16 * 1024 * 1024;
    while (this.waiters.length > 0) {
      const colonIdx = this.buf.indexOf(':');
      if (colonIdx < 0) break;
      const lenStr = this.buf.subarray(0, colonIdx).toString('utf8');
      if (!/^\d+$/.test(lenStr)) {
        const err = new Error(`Marionette invalid frame length: ${JSON.stringify(lenStr)}`);
        while (this.waiters.length > 0) {
          this.waiters.shift().reject(err);
        }
        this.sock?.destroy();
        return;
      }
      const len = Number(lenStr);
      if (!Number.isSafeInteger(len) || len > maxFrameBytes) {
        const err = new Error(`Marionette oversized frame length: ${lenStr}`);
        while (this.waiters.length > 0) {
          this.waiters.shift().reject(err);
        }
        this.sock?.destroy();
        return;
      }
      if (this.buf.length < colonIdx + 1 + len) break;
      const payload = this.buf.subarray(colonIdx + 1, colonIdx + 1 + len).toString('utf8');
      this.buf = this.buf.subarray(colonIdx + 1 + len);
      const waiter = this.waiters.shift();
      try {
        waiter.resolve(JSON.parse(payload));
      } catch (err) {
        waiter.reject(new Error(`Marionette invalid JSON frame: ${err.message}`));
      }
    }
  }

  _next() {
    return new Promise((resolve, reject) => {
      if (!this.sock || this.sock.destroyed) {
        return reject(new Error('Marionette socket closed'));
      }
      this.waiters.push({ resolve, reject });
      this._drain();
    });
  }

  async cmd(command, params = {}, timeoutMs = 30000) {
    const id = ++this.msgId;
    const frame = JSON.stringify([0, id, command, params]);
    const packet = `${Buffer.byteLength(frame, 'utf8')}:${frame}`;
    let timer;
    const pending = this._next();
    this.sock.write(packet);
    const resp = await Promise.race([
      pending,
      new Promise((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`Marionette ${command} timed out after ${timeoutMs}ms`)),
          timeoutMs,
        );
      }),
    ]).finally(() => clearTimeout(timer));
    if (!Array.isArray(resp) || resp[1] !== id) {
      throw new Error(`Unexpected Marionette response for ${command}: ${JSON.stringify(resp)}`);
    }
    if (resp[2]) {
      const err = resp[2];
      throw new Error(`${err.error || 'MarionetteError'}: ${err.message || JSON.stringify(err)}`);
    }
    return resp[3];
  }

  async navigate(url) {
    await this.cmd('WebDriver:Navigate', { url });
  }

  async eval(script, args = []) {
    const res = await this.cmd('WebDriver:ExecuteScript', {
      script,
      args,
    });
    return res?.value;
  }

  async close() {
    try {
      if (this.sock && !this.sock.destroyed) {
        try {
          await this.cmd('WebDriver:DeleteSession', {}, 3000);
        } catch (_) {}
        this.sock.destroy();
      }
    } finally {
      if (this.proc) {
        killProcessGroup(this.proc, 'SIGTERM');
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            killProcessGroup(this.proc, 'SIGKILL');
            resolve();
          }, 3000);
          this.proc.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      if (this.profileDir) {
        try {
          fs.rmSync(this.profileDir, { recursive: true, force: true });
        } catch (_) {}
      }
      if (this._entry) {
        ACTIVE_RESOURCES.delete(this._entry);
        this._entry = null;
      }
    }
  }
}

async function waitForShareState(driver, expectedState, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastSnapshot = null;
  while (Date.now() < deadline) {
    lastSnapshot = await driver.eval(`
      const main = document.getElementById('share-main');
      const statusTitle = document.getElementById('status-title')?.textContent || '';
      const statusBody = document.getElementById('status-body')?.textContent || '';
      const errorTitle = document.getElementById('error-title')?.textContent || '';
      const errorBody = document.getElementById('error-body')?.textContent || '';
      const metaSize = document.getElementById('msz')?.textContent || '';
      const metaMode = document.getElementById('meta-mode-val')?.textContent || '';
      const deepLinkHref = document.getElementById('deep-link-btn')?.getAttribute('href') || '';
      return {
        state: main?.dataset?.shareState || '',
        statusTitle,
        statusBody,
        errorTitle,
        errorBody,
        metaSize,
        metaMode,
        deepLinkHref,
      };
    `);
    if (lastSnapshot?.state === expectedState) {
      return lastSnapshot;
    }
    if (
      lastSnapshot?.state &&
      lastSnapshot.state !== 'loading' &&
      lastSnapshot.state !== 'downloading'
    ) {
      break;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(
    `Timed out waiting for shareState="${expectedState}". Last snapshot: ${JSON.stringify(lastSnapshot)}`,
  );
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const proxy = await startShareProxy(opts);
  const driver = new FirefoxMarionetteClient(opts.firefox, { verbose: opts.verbose });
  try {
    await driver.start();
    const shareUrl = `${proxy.origin}/s/${opts.shareId}#${opts.fragment}`;
    await driver.navigate(shareUrl);
    const snapshot = await waitForShareState(driver, opts.expectState, opts.timeoutMs);

    const shareRequests = proxy.recorded.filter(
      (r) => r.pathname === `/_s3nomi/shares/${opts.shareId}`,
    );
    const headRequests = shareRequests.filter((r) => r.method === 'HEAD');
    const getRequests = shareRequests.filter((r) => r.method === 'GET');

    if (opts.mode === 'head-only') {
      assert.ok(headRequests.length >= 1, `Expected at least 1 HEAD request, got ${JSON.stringify(shareRequests)}`);
      assert.equal(getRequests.length, 0, `Page load must not issue GET (got ${JSON.stringify(shareRequests)})`);
    }

    if (opts.expectRemainingOpens !== null) {
      const matched = headRequests.find(
        (r) => r.remainingOpens === opts.expectRemainingOpens,
      );
      assert.ok(
        matched,
        `Expected HEAD x-s3nomi-share-remaining-opens="${opts.expectRemainingOpens}", got ${JSON.stringify(headRequests)}`,
      );
    }

    if (opts.expectState === 'legal-takedown') {
      assert.ok(
        headRequests.some((r) => r.status === 451),
        `Expected HEAD HTTP 451 status, got ${JSON.stringify(headRequests)}`,
      );
      assert.match(snapshot.errorTitle, /451/, `Expected HTTP 451 error title, got "${snapshot.errorTitle}"`);
      assert.match(
        snapshot.errorBody,
        /ShareLinkDisabledLegal/,
        `Expected ShareLinkDisabledLegal error body, got "${snapshot.errorBody}"`,
      );
    }

    process.stdout.write(
      JSON.stringify({
        ok: true,
        state: snapshot.state,
        headCount: headRequests.length,
        getCount: getRequests.length,
        headStatuses: headRequests.map((r) => r.status),
        remainingOpens: headRequests.map((r) => r.remainingOpens),
        errorTitle: snapshot.errorTitle,
        errorBody: snapshot.errorBody,
        metaSize: snapshot.metaSize,
      }) + '\n',
    );
  } finally {
    await driver.close();
    await proxy.close();
  }
}

main().catch((err) => {
  process.stderr.write(`${err?.stack || err}\n`);
  process.exit(1);
});
