// Real Go listener behind local HTTPS. Only provider and CPA services are
// simulated in the end-to-end suite. No credentials or network access needed.

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { text as readText } from 'node:stream/consumers';
import { after, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const { chromium } = await import(
  process.env.PLAYWRIGHT_MODULE ? pathToFileURL(process.env.PLAYWRIGHT_MODULE).href : 'playwright'
);
let browser, server, base, root, origin, proxy, cpa;
const artifacts = process.env.ENROLL_BROWSER_ARTIFACTS;
const waiting = { status: 'waiting', csrf: 'one', user_code: 'TEST-CODE' };
const operator = `<img src=x onerror="alert(1)"> & Example Operator ${'W'.repeat(150)}`;
const uploads = [];
const hosted = new Map();
const holds = new Map();
const blockedPolls = [];
const pollSlotsFull = Promise.withResolvers();

async function launch() {
  const executablePath = process.env.CHROMIUM_EXECUTABLE_PATH;
  if (executablePath) return chromium.launch({ executablePath });
  try {
    return await chromium.launch();
  } catch (err) {
    const path = ['/usr/bin/chromium', '/home/t3/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome'].find((p) =>
      existsSync(p),
    );
    if (!path) throw err;
    return chromium.launch({ executablePath: path });
  }
}
function listen(listener) {
  return new Promise((resolve, reject) =>
    listener.once('error', reject).listen(0, '127.0.0.1', () => resolve(listener.address().port)),
  );
}
function json(res, body) {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}
function jwt(body) {
  return `test.${Buffer.from(JSON.stringify(body)).toString('base64url')}.test`;
}
// The child trusts this test certificate only in its own process. CONNECT
// terminates locally, never forwarding an exchange to the public Internet.
async function provider(req, res) {
  const body = await readText(req);
  const form = new URLSearchParams(body);
  const token = { access_token: 'test-access', refresh_token: 'test-refresh', expires_in: 3600 };
  const endpoint = req.headers.host + req.url;
  switch (endpoint) {
    case 'auth.openai.com/oauth/token':
      assert.equal(form.get('code'), 'approved');
      assert.equal(form.get('code_verifier'), 'test-verifier');
      return json(res, {
        ...token,
        id_token: jwt({ email: 'codex@example.test', 'https://api.openai.com/auth': { chatgpt_account_id: 'member' } }),
      });
    case 'auth.kimi.com/api/oauth/token':
      assert.match(req.headers['x-msh-device-id'], /^[a-f0-9]{32}$/);
      if (form.get('device_code') === 'kimi-busy') {
        blockedPolls.push(res);
        if (blockedPolls.length === 4) pollSlotsFull.resolve();
        return;
      }
      if (form.get('device_code') === 'kimi-pending') return json(res, { error: 'authorization_pending' });
      assert.match(form.get('device_code'), /^kimi-(manual|prefilled)$/);
      return json(res, { ...token, access_token: jwt({ sub: form.get('device_code') }) });
    case 'platform.claude.com/v1/oauth/token':
    case 'api.devin.ai/auth/cli/token': {
      const { code, code_verifier, state } = JSON.parse(body);
      const params = hosted.get(code);
      assert.ok(params);
      assert.equal(createHash('sha256').update(code_verifier).digest('base64url'), params.get('code_challenge'));
      if (req.headers.host === 'api.devin.ai') return json(res, { token: 'devin-session-token$test' });
      assert.equal(state, params.get('state'));
      return json(res, { ...token, account: { uuid: 'claude-id', email_address: 'claude@example.test' } });
    }
    case 'api.devin.ai/v3/self':
      assert.equal(req.headers.authorization, 'Bearer devin-session-token$test');
      return json(res, { user_name: 'example', user_id: 'devin-id' });
    default:
      assert.fail(`Unexpected provider request ${endpoint}`);
  }
}
const pendingFiles = () => readdirSync(join(root, 'state')).filter((name) => name.endsWith('.pending'));
async function management(req, res) {
  const url = new URL(req.url, 'http://localhost');
  assert.equal(req.headers.authorization, 'Bearer mock-management-key');
  assert.equal(url.pathname, '/v8/management/credentials');
  if (req.method === 'GET') return json(res, { files: uploads });
  assert.equal(req.method, 'POST');
  const payload = JSON.parse(await readText(req));
  const { type, note, email, account_id } = payload;
  const name = url.searchParams.get('name');
  assert.ok(name.startsWith(`${type}-cpa-`));
  const pending = pendingFiles().find((file) => file.startsWith(`${type}-`));
  assert.ok(pending);
  assert.deepEqual(JSON.parse(readFileSync(join(root, 'state', pending), 'utf8')), payload);
  // CPA omits provider-specific identifiers for Kimi. Matching a subsequent
  // enrollment must use the actual note from the uploaded credential.
  const identity = type === 'codex' ? { email, account_id } : { note };
  uploads.push({ name, type, source: 'file', adopted: type !== 'claude', ...identity });
  json(res, {});
}
function reverseProxy(req, res) {
  const outgoing = request(base, { path: req.url, method: req.method, headers: req.headers }, async (upstream) => {
    const hold = holds.get(req.url);
    if (hold) {
      holds.delete(req.url);
      hold.received.resolve();
      await hold.release.promise;
    }
    res.writeHead(upstream.statusCode, upstream.headers);
    upstream.pipe(res);
  });
  outgoing.on('error', () => res.destroy());
  req.pipe(outgoing);
}
before(async () => {
  root = mkdtempSync(join(tmpdir(), 'cpa-focused-browser-'));
  const binary = join(root, 'enrollment');
  execFileSync('go', ['build', '-o', binary, '.']);
  const key = join(root, 'tls.key'),
    cert = join(root, 'tls.crt');
  const names = ['auth.openai.com', 'auth.kimi.com', 'platform.claude.com', 'api.devin.ai'];
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-addext',
      `subjectAltName=IP:127.0.0.1,${names.map((n) => `DNS:${n}`).join(',')}`,
      '-keyout',
      key,
      '-out',
      cert,
    ],
    { stdio: 'ignore' },
  );
  const tls = { key: readFileSync(key), cert: readFileSync(cert) };
  const upstream = httpsServer(tls, provider);
  cpa = createServer(management);
  cpa.on('connect', (req, socket) => {
    if (!names.includes(req.url.split(':')[0])) return socket.destroy();
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    upstream.emit('connection', socket);
  });
  const cpaURL = `http://127.0.0.1:${await listen(cpa)}`;
  proxy = httpsServer(tls, reverseProxy);
  origin = `https://127.0.0.1:${await listen(proxy)}`;
  const temp = createServer();
  const addr = `127.0.0.1:${await listen(temp)}`;
  await new Promise((r) => temp.close(r));
  base = `http://${addr}`;
  writeFileSync(join(root, 'key'), 'mock-management-key', { mode: 0o600 });
  server = spawn(binary, [], {
    env: {
      ENROLL_LISTEN: addr,
      ENROLL_PUBLIC_ORIGIN: origin,
      ENROLL_CPA_URL: cpaURL,
      ENROLL_WEBHOOK_URL: '',
      ENROLL_CPA_KEY_FILE: join(root, 'key'),
      ENROLL_STATE_DIR: join(root, 'state'),
      ENROLL_OPERATOR_NAME: operator,
      HTTPS_PROXY: cpaURL,
      SSL_CERT_FILE: cert,
    },
    stdio: 'inherit',
  });
  for (let n = 0; ; n++) {
    try {
      const r = await fetch(base);
      if (r.ok) break;
    } catch {}
    if (n === 50 || server.exitCode !== null) throw Error('Local enrollment listener did not start');
    await delay(100);
  }
  browser = await launch();
  if (artifacts) mkdirSync(artifacts, { recursive: true });
});
after(async () => {
  await browser?.close();
  if (server && server.exitCode === null) {
    server.kill('SIGTERM');
    await new Promise((r) => server.once('exit', r));
  }
  proxy?.close();
  cpa?.close();
  if (root) rmSync(root, { recursive: true, force: true });
});
// Deterministic rendering and keyboard cases share the HTTPS server. Stop
// automatic timers so synthetic snapshots aren't replaced by real status.
async function pageFor(t, initial, { clipboard = 'success', id = 'codex', ...options } = {}) {
  const fixture = await session(t, options);
  const { page } = fixture;
  await page.clock.install();
  await page.addInitScript(() => {
    window.setInterval = () => 0;
  });
  // Test both actual browser clipboard and deterministic rejection/late completion.
  if (clipboard !== 'native')
    await page.addInitScript((mode) => {
      window.copied = [];
      Object.defineProperty(navigator, 'clipboard', {
        value: {
          writeText: async (code) => {
            window.copied.push(code);
            if (mode === 'failure') throw Error('Permission denied');
            if (mode === 'pending') await new Promise((resolve) => (window.resolveCopy = resolve));
          },
        },
      });
    }, clipboard);
  await visit(page, id);
  await page.evaluate(async (initial) => {
    window.app = await import('/app.js');
    if (initial) window.app.show(initial);
  }, initial);
  return fixture;
}
async function locked(page, expected = true) {
  const link = page.locator('#open-signin');
  assert.equal(await link.getAttribute('aria-disabled'), String(expected));
  assert.equal(await link.getAttribute('href'), expected ? null : 'https://auth.openai.com/codex/device');
  assert.equal(await link.evaluate((el) => el.tabIndex), expected ? -1 : 0);
}
test('waiting badge shows server timing, a draining ring, and a non-live request label', async (t) => {
  const b = await pageFor(t, { ...waiting, interval: 5, until: new Date(Date.now() + 5000).toISOString() });
  const { page } = b;
  assert.equal(await page.locator('#poll-countdown').isVisible(), true);
  assert.equal(await page.locator('#poll-label').textContent(), 'Next sign-in check');
  assert.equal(await page.locator('#poll-countdown').getAttribute('aria-live'), null);
  const first = await page.locator('#poll-ring').evaluate((el) => Number(el.style.strokeDashoffset));
  await page.clock.fastForward(150);
  await page.evaluate(() => window.app.countdown());
  const second = await page.locator('#poll-ring').evaluate((el) => Number(el.style.strokeDashoffset));
  assert.ok(second > first && second < 100);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  assert.equal(await page.locator('#poll-ring').evaluate((el) => getComputedStyle(el).transitionDuration), '0s');
  await page.evaluate((s) => window.app.show(s), {
    ...waiting,
    interval: 5,
    until: new Date(Date.now() + 5000).toISOString(),
    poll_until: new Date(Date.now() + 20000).toISOString(),
  });
  assert.equal(await page.locator('#poll-label').textContent(), 'Checking your sign-in');
  assert.equal(await page.locator('#poll-seconds').textContent(), '…');
  await page.evaluate(() => window.app.show({ status: 'saving' }));
  assert.equal(await page.locator('#poll-countdown').isVisible(), false);
});
test('real DOM: copy gate, failed clipboard, current code/session, focus and stable disclosures', async (t) => {
  const b = await pageFor(t, waiting, { clipboard: 'failure' }),
    { page, context } = b;
  await locked(page);
  await page.locator('#open-signin').evaluate((el) => el.click());
  assert.equal(context.pages().length, 1);
  await page.getByRole('button', { name: 'Copy code', exact: true }).click();
  await page.getByText(/Could not copy the code/).waitFor();
  await locked(page);
  await page.locator('#manual-copy').click();
  await locked(page, false);
  await page.evaluate(() => (navigator.clipboard.writeText = async (code) => window.copied.push(code)));
  await page.locator('#copy').click();
  await page.getByText(/Code copied/).waitFor();
  await locked(page, false);
  assert.deepEqual(await page.evaluate(() => window.copied), ['TEST-CODE', 'TEST-CODE']);
  // No DOM mutation at all in the status live region on an identical polling update.
  await page.locator('summary').first().click();
  await page.evaluate(() => {
    window.statusMutations = 0;
    new MutationObserver((records) => (window.statusMutations += records.length)).observe(
      document.getElementById('status'),
      { subtree: true, childList: true, characterData: true },
    );
  });
  await page.locator('summary').first().focus();
  await page.evaluate((s) => window.app.show(s), waiting);
  assert.equal(await page.locator('details').first().getAttribute('open'), '');
  assert.equal(await page.evaluate(() => document.activeElement.tagName), 'SUMMARY');
  assert.equal(await page.evaluate(() => window.statusMutations), 0);
  await page.evaluate(() => {
    navigator.clipboard.writeText = undefined;
  });
  await page.locator('#copy').click();
  await page.getByText(/Could not copy the code/).waitFor();
  await locked(page);
  await page.evaluate(() => {
    navigator.clipboard.writeText = async (code) => window.copied.push(code);
  });
  await page.locator('#copy').click();
  await locked(page, false);
  await page.locator('#open-signin').focus();
  await page.evaluate((s) => window.app.show(s), { ...waiting, user_code: 'NEW-CODE' });
  await locked(page);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'copy');
  await page.locator('#copy').click();
  await locked(page, false);
  await page.evaluate((s) => window.app.show(s), { ...waiting, csrf: 'two', user_code: 'NEW-CODE' });
  await locked(page);
  await page.locator('#copy').focus();
  await page.keyboard.press('Tab');
  assert.notEqual(await page.evaluate(() => document.activeElement.id), 'open-signin');
  await page.locator('#copy').click();
  await locked(page, false);
  await page.locator('#open-signin').focus();
  await page.evaluate(() => window.app.show({ status: 'saving', csrf: 'two' }));
  assert.equal(await page.evaluate(() => document.activeElement.id), 'state-title');
});
test('real DOM: late clipboard completion stays locked after a session change', async (t) => {
  const { page } = await pageFor(t, waiting, { clipboard: 'pending' });
  await page.locator('#copy').click();
  await page.waitForFunction(() => typeof window.resolveCopy === 'function');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'copy');
  await page.keyboard.press('Enter');
  assert.equal(await page.evaluate(() => window.copied.length), 1, 'Pending copy must not run twice');
  await page.evaluate((s) => window.app.show(s), { ...waiting, csrf: 'two' });
  await page.evaluate(() => window.resolveCopy());
  await locked(page);
  await page.locator('#copy').click();
  await page.evaluate(
    (s) => {
      window.app.show({ status: 'expired' });
      window.app.show(s);
      window.resolveCopy();
    },
    { ...waiting, csrf: 'two' },
  );
  await locked(page);
  assert.equal(await page.locator('#copy').getAttribute('aria-disabled'), 'false');
});
test('real Chromium clipboard write unlocks sign-in without navigation or approval', async (t) => {
  const { page, context, calls } = await pageFor(t, waiting, { clipboard: 'native' });
  await page.locator('#copy').click();
  await page.getByText(/Code copied/).waitFor();
  await locked(page, false);
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'TEST-CODE');
  assert.equal(context.pages().length, 1);
  const popupReady = context.waitForEvent('page');
  await page.locator('#open-signin').click();
  const popup = await popupReady;
  await popup.getByRole('heading', { name: 'Provider consent' }).waitFor();
  assert.equal(popup.url(), 'https://auth.openai.com/codex/device');
  assert.equal(await page.locator('#task').getAttribute('data-state'), 'waiting');
  assert.equal(
    calls.some((c) => ['/codex/start', '/codex/approved'].includes(c.path)),
    false,
  );
});
test('flow states, responsive light/dark, plain-text operator and closure actions', async (t) => {
  const states = [
    'idle',
    'creating',
    'waiting',
    'saving',
    'verifying',
    'complete',
    'duplicate',
    'operator-review',
    'error',
    'expired',
  ];
  for (const colorScheme of ['light', 'dark'])
    for (const width of [320, 768, 1280]) {
      const { page, context, errors } = await pageFor(
        t,
        { status: 'idle', csrf: 'one' },
        { viewport: { width, height: 1050 }, colorScheme },
      );
      try {
        assert.equal(await page.locator('#operator-name').textContent(), operator);
        assert.equal(await page.locator('#operator-name img').count(), 0);
        assert.equal(await page.locator('input[type=checkbox], details[open]').count(), 0);
        assert.equal(await page.locator('#title').textContent(), 'Connect Codex');
        assert.equal(await page.locator('#status').getAttribute('aria-live'), 'polite');
        assert.match(await page.locator('#disclosure').textContent(), /By selecting Start, you allow this operator/);
        const details = await page.locator('details').first().textContent();
        assert.match(details, /operator controls how your Codex access/);
        assert.match(details, /How to stop access.*Manage connected access/s);
        for (const status of states) {
          const message = '<img src=x> Inventory unavailable';
          await page.evaluate((s) => window.app.show(s), { ...waiting, status, message });
          if (['error', 'operator-review'].includes(status)) {
            assert.match(await page.locator('#status').textContent(), /<img src=x> Inventory unavailable/);
            assert.equal(await page.locator('#status img').count(), 0);
          }
          assert.equal(await page.locator('.success-check').isVisible(), status === 'complete');
          assert.equal(await page.locator('.success-check').getAttribute('aria-hidden'), 'true');
          assert.equal(
            await page.locator('#start').isVisible(),
            ['idle', 'expired', 'error', 'operator-review', 'duplicate'].includes(status),
          );
          assert.equal(await page.locator('#instructions').isVisible(), status === 'waiting');
          if (status === 'waiting') {
            const copy = await page.locator('#copy').boundingBox();
            const badge = await page.locator('#poll-countdown').boundingBox();
            assert.ok(badge.x >= copy.x + copy.width, 'countdown sits beside Copy code');
            assert.ok(
              Math.abs(badge.y + badge.height / 2 - (copy.y + copy.height / 2)) < 2,
              'countdown is vertically aligned',
            );
          }
          assert.equal(await page.locator('#resume').isVisible(), false);
          assert.equal(await page.locator('#disclosure').isVisible(), status === 'idle');
          const stage = ['idle', 'creating', 'expired'].includes(status)
            ? 'review'
            : status === 'waiting'
              ? 'approve'
              : 'confirm';
          assert.equal(await page.locator('[aria-current="step"]').getAttribute('id'), `stage-${stage}`);
          assert.equal(
            await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
            false,
            `${status} overflows ${width}`,
          );
          if (artifacts && ['idle', 'waiting', 'complete', 'operator-review', 'expired'].includes(status))
            await page.screenshot({ path: join(artifacts, `${colorScheme}-${width}-${status}.png`), fullPage: true });
        }
        assert.deepEqual(errors, []);
      } finally {
        await context.close();
      }
    }
});
test('a lost session requires reset and fresh consent before starting', async (t) => {
  const { context, page, calls } = await session(t);
  await visit(page, 'codex');
  const [cookie] = await context.cookies();
  await context.addCookies([{ ...cookie, value: 'missing' }]);
  await page.reload();
  await state(page, 'session_lost');
  await page.getByText(/Reset does not create a code/).waitFor();
  await page.getByRole('button', { name: 'Reset session to review access' }).click();
  await state(page, 'idle');
  assert.equal(calls.filter((c) => c.path === '/codex/restart').length, 1);
  assert.equal(
    calls.some((c) => c.path === '/codex/start'),
    false,
  );
  assert.notEqual((await context.cookies())[0].value, cookie.value);
  await start(page);
  assert.equal(calls.find((c) => c.path === '/codex/start').data.Consent, true);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'state-title');
});
test('unsupported browsers and JavaScript disabled cannot start sign-in', async () => {
  const unsupported = await browser.newContext({ ignoreHTTPSErrors: true });
  const up = await unsupported.newPage();
  await up.addInitScript(() => Object.defineProperty(navigator, 'locks', { value: undefined }));
  await up.goto(`${origin}/codex/`);
  await up.getByText('Use a supported browser').waitFor();
  assert.equal(await up.locator('#start').isVisible(), false);
  await unsupported.close();
  const noScript = await browser.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: false }),
    np = await noScript.newPage();
  await np.goto(`${origin}/codex/`);
  assert.equal(await np.locator('noscript').isVisible(), true);
  assert.equal(await np.locator('#start').isVisible(), false);
  await noScript.close();
});

// End-to-end tests never intercept an enrollment request. A held response
// comes from Go unchanged and is released after a newer user action.
function holdResponse(t, id, action = 'status') {
  const path = `/${id}/${action}`;
  const hold = { received: Promise.withResolvers(), release: Promise.withResolvers() };
  holds.set(path, hold);
  t.after(() => {
    holds.delete(path);
    hold.release.resolve();
  });
  return hold;
}
async function state(page, status, timeout = 12000) {
  await page.locator(`#task[data-state="${status}"]`).waitFor({ timeout });
}
const manualURI = 'https://auth.kimi.com/activate';
const completeURI = `${manualURI}?code=KIMI-99`;
async function session(t, { kimi = 'prefilled', pending = false, viewport, colorScheme } = {}) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport, colorScheme });
  context.setDefaultTimeout(8000);
  const calls = [],
    errors = [];
  context.on('weberror', (e) => errors.push(e.error()));
  context.on('request', (req) => {
    const url = new URL(req.url());
    if (url.origin === origin && req.method() === 'POST') calls.push({ path: url.pathname, data: req.postDataJSON() });
  });
  t.after(async () => {
    await context.close();
    assert.deepEqual(errors, []);
  });
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin });
  await context.route(
    (url) => url.origin !== origin,
    async (route) => {
      const req = route.request(),
        url = new URL(req.url());
      const headers = {
        'Access-Control-Allow-Origin': origin,
        'Access-Control-Allow-Methods': 'POST',
        'Access-Control-Allow-Headers': 'content-type,x-msh-platform,x-msh-device-id',
      };
      if (req.method() === 'OPTIONS') return route.fulfill({ headers, status: 204 });
      assert.equal(await req.headerValue('cookie'), null);
      assert.equal(await req.headerValue('referer'), null);
      if (
        req.method() === 'GET' &&
        [
          'https://claude.ai/oauth/authorize',
          'https://app.devin.ai/auth/cli/continue',
          'https://auth.openai.com/codex/device',
          manualURI,
        ].includes(url.origin + url.pathname)
      ) {
        return route.fulfill({ contentType: 'text/html', body: '<h1>Provider consent</h1>' });
      }
      assert.equal(req.method(), 'POST');
      switch (req.url()) {
        case 'https://auth.openai.com/api/accounts/deviceauth/usercode':
          assert.equal(req.postDataJSON().client_id, 'app_EMoamEEZ73f0CkXaXp7hrann');
          return route.fulfill({
            headers,
            json: { device_auth_id: 'openai-device', user_code: 'TEST-CODE', interval: 3 },
          });
        case 'https://auth.openai.com/api/accounts/deviceauth/token':
          assert.deepEqual(req.postDataJSON(), { device_auth_id: 'openai-device', user_code: 'TEST-CODE' });
          if (pending) {
            pending = false;
            return route.fulfill({ headers, status: 403, json: { error: 'authorization_pending' } });
          }
          return route.fulfill({ headers, json: { authorization_code: 'approved', code_verifier: 'test-verifier' } });
        case 'https://auth.kimi.com/api/oauth/device_authorization':
          assert.match(await req.headerValue('x-msh-device-id'), /^[a-f0-9]{32}$/);
          return route.fulfill({
            headers,
            json: {
              device_code: `kimi-${kimi}`,
              user_code: 'KIMI-99',
              verification_uri: manualURI,
              verification_uri_complete: kimi === 'prefilled' ? completeURI : undefined,
              interval: 5,
            },
          });
        default:
          errors.push(`Unexpected browser request ${url.origin}${url.pathname}`);
          return route.abort();
      }
    },
  );
  return { context, calls, errors, page: await context.newPage() };
}
async function visit(page, id) {
  const response = await page.goto(`${origin}/${id}`);
  assert.equal(page.url(), `${origin}/${id}/`);
  const redirect = response.request().redirectedFrom();
  assert.equal((await redirect.response()).status(), 302);
  await state(page, 'idle');
}
async function start(page) {
  await page.getByRole('button', { name: 'Start', exact: true }).click();
  await state(page, 'waiting', 4000);
}
async function openLink(page, selector) {
  const popupReady = page.waitForEvent('popup');
  await page.locator(selector).click();
  const popup = await popupReady;
  await popup.getByRole('heading', { name: 'Provider consent' }).waitFor();
  const url = new URL(popup.url());
  await popup.close();
  return url;
}
async function copy(page, code, destination) {
  const link = page.locator('#open-signin');
  assert.equal(await link.getAttribute('href'), null);
  assert.equal(await link.getAttribute('aria-disabled'), 'true');
  await page.locator('#copy').click();
  await page.getByText(/Code copied/).waitFor();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), code);
  assert.equal(await link.getAttribute('href'), destination);
}
async function finish(page, duplicate) {
  await state(page, duplicate ? 'duplicate' : 'complete');
  assert.equal(await page.locator('.success-check').isVisible(), !duplicate);
  if (duplicate) {
    assert.equal(pendingFiles().length, 1);
    await page.getByRole('button', { name: 'Reset session to review access' }).click();
    await state(page, 'idle');
  }
  assert.deepEqual(pendingFiles(), []);
}
test('HTTPS chooser, direct provider links, 320px operator text, secure isolated sessions and CSRF', async (t) => {
  const { page, context, calls } = await session(t, { viewport: { width: 320, height: 800 } });
  await page.goto(origin);
  await page.getByRole('heading', { name: 'Choose a provider' }).waitFor();
  const ids = ['codex', 'claude', 'kimi', 'devin'];
  assert.deepEqual(
    await page.locator('.provider-option').evaluateAll((links) => links.map((a) => a.getAttribute('href'))),
    ids.map((id) => `/${id}/`),
  );
  assert.equal(calls.length, 0);
  for (const id of ids) {
    await visit(page, id);
    await page.locator('summary').first().click();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320, id);
  }
  assert.ok(calls.every((c) => !c.path.endsWith('/start')));
  const cookies = await context.cookies();
  assert.deepEqual(cookies.map((c) => c.name).sort(), [
    '__Host-enroll',
    '__Host-enroll-claude',
    '__Host-enroll-devin',
    '__Host-enroll-kimi',
  ]);
  for (const c of cookies) assert.ok(c.secure && c.httpOnly && c.path === '/' && c.sameSite === 'Strict');
  const codex = await context.newPage();
  await visit(codex, 'codex');
  await visit(page, 'claude');
  await start(page);
  await codex.reload();
  await state(codex, 'idle');
  await page.reload();
  await state(page, 'waiting');
  const csrf = calls.find((c) => c.path === '/claude/start').data.CSRF;
  const invalid = await context.request.post(`${origin}/codex/status`, { headers: { origin }, data: { CSRF: csrf } });
  assert.equal(invalid.status(), 409);
  assert.equal((await invalid.json()).error.code, 'session_changed');
  const foreign = await context.request.post(`${origin}/claude/status`, {
    headers: { origin: 'https://foreign.example' },
    data: { CSRF: csrf },
  });
  assert.equal(foreign.status(), 403);
});
test('HTTPS Codex accepts Start during slow status, copies, polls pending, adopts once, detects a repeat', {
  timeout: 40000,
}, async (t) => {
  const before = uploads.length;
  for (const duplicate of [false, true]) {
    const { page, calls } = await session(t, { pending: !duplicate });
    const hold = holdResponse(t, 'codex');
    await visit(page, 'codex');
    await hold.received.promise;
    await start(page);
    const delivered = page.waitForResponse(`${origin}/codex/status`);
    hold.release.resolve();
    await (await delivered).finished();
    await copy(page, 'TEST-CODE', 'https://auth.openai.com/codex/device');
    await openLink(page, '#open-signin');
    if (duplicate) {
      // An already-issued proof must be delivered even if the tab is hidden.
      await page.route('https://auth.openai.com/api/accounts/deviceauth/token', async (route) => {
        if (route.request().method() === 'POST') await visibility(page, true);
        await route.fallback();
      });
      const accepted = await page.waitForResponse(`${origin}/codex/approved`);
      assert.ok(accepted.ok());
      await visibility(page, false);
    }
    await finish(page, duplicate);
    assert.equal(calls.filter((c) => c.path === '/codex/pending').length, duplicate ? 0 : 1);
    assert.equal(calls.filter((c) => c.path === '/codex/poll').length, duplicate ? 1 : 2);
    const approval = calls.find((c) => c.path === '/codex/approved').data;
    assert.deepEqual(Object.keys(approval).sort(), ['AuthorizationCode', 'CSRF', 'Lease', 'Verifier']);
    assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
    assert.equal(uploads.length, before + 1);
    assert.equal(uploads.at(-1).type, 'codex');
  }
});
for (const kimi of ['manual', 'prefilled'])
  test(`HTTPS Kimi ${kimi} link, Go poll, adoption and duplicate by note only`, async (t) => {
    const before = uploads.length;
    for (const duplicate of [false, true]) {
      const { page, calls } = await session(t, { kimi });
      await visit(page, 'kimi');
      await start(page);
      const created = calls.find((c) => c.path === '/kimi/created').data;
      assert.equal(created.VerificationURI, manualURI);
      assert.equal(created.VerificationURL, kimi === 'manual' ? '' : completeURI);
      if (kimi === 'manual') await copy(page, 'KIMI-99', manualURI);
      else assert.equal(await page.locator('#open-signin').getAttribute('aria-disabled'), 'false');
      assert.equal((await openLink(page, '#open-signin')).href, kimi === 'manual' ? manualURI : completeURI);
      await finish(page, duplicate);
      assert.equal(calls.filter((c) => c.path === '/kimi/poll').length, 1);
      assert.equal(uploads.length, before + 1);
      assert.equal(uploads.at(-1).type, 'kimi');
      assert.match(uploads.at(-1).note, /^cpa-enroll:v1:[0-9a-f]{32}$/);
    }
  });
for (const id of ['claude', 'devin'])
  test(`HTTPS ${id} hosted authorization, code submission, adoption and duplicate detection`, {
    timeout: 30000,
  }, async (t) => {
    const before = uploads.length;
    const claude = id === 'claude';
    for (const duplicate of [false, true]) {
      const { page, calls } = await session(t);
      const hold = duplicate ? null : holdResponse(t, id);
      await visit(page, id);
      await start(page);
      const url = await openLink(page, '#open-auth');
      assert.equal(
        url.origin + url.pathname,
        claude ? 'https://claude.ai/oauth/authorize' : 'https://app.devin.ai/auth/cli/continue',
      );
      assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
      const nonce = url.searchParams.get('state');
      assert.ok(nonce);
      const code = `${id}-approval-${duplicate ? 'dup' : 'first'}`;
      hosted.set(code, url.searchParams);
      const submit = async (value) => {
        await page.locator('#auth-code').fill(value);
        await page.locator('#submit-code').click();
      };
      if (claude && !duplicate) {
        t.after(() => {
          for (const file of uploads) if (file.type === 'claude') file.adopted = true;
        });
        await submit(url.href);
        await page
          .locator('#paste-feedback')
          .getByText(/not the webpage URL/)
          .waitFor();
        assert.equal(calls.filter((c) => c.path === '/claude/approved').length, 0);
        await submit(`${code}#wrong`);
        await page.getByText(/does not match this sign-in/).waitFor();
        assert.equal(await page.locator('#auth-code').getAttribute('aria-invalid'), 'true');
      }
      if (hold) {
        await hold.received.promise;
        await submit(claude ? `${code}#${nonce}` : code);
        await state(page, 'saving', 4000);
        const delivered = page.waitForResponse(`${origin}/${id}/status`);
        hold.release.resolve();
        await (await delivered).finished();
      } else {
        await submit(claude ? `${code}#${nonce}` : code);
      }
      if (claude && !duplicate) {
        await state(page, 'verifying');
        uploads.at(-1).adopted = true;
      }
      await finish(page, duplicate);
      assert.equal(await page.locator('#open-auth').getAttribute('href'), null);
      assert.equal(await page.locator('#auth-code').inputValue(), '');
      assert.equal(uploads.length, before + 1);
      assert.equal(uploads.at(-1).type, id);
      assert.equal(calls.filter((c) => c.path === `/${id}/approved`).length, claude && !duplicate ? 2 : 1);
    }
  });

test('HTTPS reload during creation waits for the 45s lease and requires another Start', {
  timeout: 65000,
}, async (t) => {
  const { page, calls } = await session(t);
  const hold = holdResponse(t, 'codex', 'start');
  await visit(page, 'codex');
  await page.locator('#start').click();
  await hold.received.promise;
  await page.reload();
  hold.release.resolve();
  await state(page, 'creating');
  assert.equal(await page.locator('#start').isVisible(), false);
  await page.getByRole('button', { name: 'Start', exact: true }).waitFor({ timeout: 52000 });
  assert.equal(await page.locator('#disclosure').isVisible(), true);
  assert.equal(calls.filter((c) => c.path === '/codex/start').length, 1);
  assert.equal(calls.filter((c) => c.path === '/codex/created').length, 0);
  await start(page);
  const starts = calls.filter((c) => c.path === '/codex/start');
  assert.equal(starts.length, 2);
  assert.equal(starts[1].data.Consent, true);
  assert.equal(await page.locator('#start').isVisible(), false);
});
test('bad device creation reports the exact reservation once, without forwarding provider diagnostics', async (t) => {
  for (const status of [200, 409]) {
    const { page, calls } = await pageFor(t, null);
    await page.route('https://auth.openai.com/api/accounts/deviceauth/usercode', (route) => {
      if (route.request().method() === 'OPTIONS') return route.fallback();
      return route.fulfill({
        headers: { 'Access-Control-Allow-Origin': origin },
        status,
        json: { device_auth_id: 'id', user_code: '   ', message: 'SECRET' },
      });
    });
    const reservation = page.waitForResponse(`${origin}/codex/start`);
    await page.locator('#start').click();
    await state(page, status === 200 ? 'provider_creation_unavailable' : 'openai_request_failed');
    assert.deepEqual(
      calls.map((c) => c.path),
      ['/codex/session', '/codex/start', '/codex/client-failure'],
    );
    const { csrf, lease } = await (await reservation).json();
    assert.deepEqual(calls.at(-1).data, { CSRF: csrf, Stage: 'creation', Lease: lease });
    const message = await page.locator('#status').textContent();
    assert.doesNotMatch(message, /SECRET/);
    if (status === 409) assert.match(message, /Creating OpenAI sign-in code failed: HTTP 409/);
    await page.locator('#resume').click();
    await state(page, 'error');
    assert.equal(await page.locator('#start').isVisible(), true);
  }
});
test('Kimi poll backpressure keeps the code and retries when Go has capacity', { timeout: 20000 }, async (t) => {
  const { page, calls } = await pageFor(t, null, { id: 'kimi', kimi: 'pending' });
  await start(page);
  const unblock = () => {
    for (const res of blockedPolls.splice(0)) json(res, { error: 'authorization_pending' });
  };
  t.after(unblock);
  // Fill all four server-side poll slots at the provider boundary.
  const requests = Array.from({ length: 4 }, async () => {
    const { page } = await session(t, { kimi: 'busy' });
    await visit(page, 'kimi');
    await start(page);
    return page.waitForResponse(`${origin}/kimi/poll`, { timeout: 12000 });
  });
  await pollSlotsFull.promise;
  const rejection = page.waitForResponse(`${origin}/kimi/poll`);
  await page.evaluate(() => window.app.tick());
  assert.equal((await rejection).status(), 503);
  assert.equal(await page.locator('#code').textContent(), 'KIMI-99');
  assert.equal(await page.locator('#open-signin').getAttribute('href'), null);
  assert.equal(await page.locator('#resume').isVisible(), false);
  unblock();
  await Promise.all(requests);
  await page.clock.fastForward(3100);
  const retry = page.waitForResponse(`${origin}/kimi/poll`);
  await page.evaluate(() => window.app.tick());
  assert.equal((await retry).status(), 200);
  assert.equal(calls.filter((c) => c.path === '/kimi/start').length, 1);
  assert.equal(calls.filter((c) => c.path === '/kimi/poll').length, 2);
});
test('server time aligns the ring and schedules a refresh at the actual deadline', async (t) => {
  const { page, calls } = await pageFor(t, null);
  await page.clock.fastForward(3600000);
  await start(page);
  await page.evaluate(() => window.app.tick());
  assert.equal(await page.locator('#poll-seconds').textContent(), '3');
  const now = '2025-01-01T00:00:00Z';
  await page.evaluate((s) => window.app.show(s), { ...waiting, now, until: '2025-01-01T00:00:01.500Z', interval: 3 });
  assert.equal(await page.locator('#poll-seconds').textContent(), '2');
  await page.clock.fastForward(1600);
  await page.evaluate(() => window.app.tick());
  assert.equal(calls.filter((c) => c.path === '/codex/status').length, 2);
});
test('delivery retries numeric DOM timeouts, then stops on an invalid code', async (t) => {
  const { page, calls } = await pageFor(t, null, { id: 'claude' });
  await start(page);
  await page.evaluate(() => {
    const send = window.fetch;
    window.fetch = () => {
      window.fetch = send;
      throw new DOMException('deadline', 'TimeoutError');
    };
  });
  await page.locator('#auth-code').fill('bad#wrong');
  await page.locator('#submit-code').click();
  await page.getByText(/does not match this sign-in/).waitFor();
  assert.equal(calls.filter((c) => c.path === '/claude/approved').length, 1);
});
test('transport interruption pauses writes, then explicit status recovery requires a fresh copy', async (t) => {
  const { page, context, calls } = await pageFor(t, null);
  await start(page);
  await page.locator('#copy').click();
  await locked(page, false);
  await context.setOffline(true);
  await page.evaluate(() => window.app.tick());
  await state(page, 'network');
  assert.equal(await page.locator('#state-title').textContent(), 'Connection interrupted');
  assert.equal(await page.locator('#start').isVisible(), false);
  await locked(page);
  const writes = await page.evaluate(() => {
    const observer = new MutationObserver(() => {});
    observer.observe(document.querySelector('#poll-countdown'), { attributes: true, childList: true, subtree: true });
    window.app.countdown();
    return observer.takeRecords().length;
  });
  assert.equal(writes, 0);
  await context.setOffline(false);
  await page.locator('#resume').click();
  await state(page, 'waiting');
  await locked(page);
  assert.equal(calls.filter((c) => c.path === '/codex/start').length, 1);
});
test('stale tab resynchronizes the replaced session and never replays a pasted approval', async (t) => {
  const { page, context, calls } = await pageFor(t, null, { id: 'claude' });
  await start(page);
  await context.clearCookies();
  const fresh = await context.newPage();
  await visit(fresh, 'claude');
  await start(fresh);
  const url = await fresh.locator('#open-auth').getAttribute('href');
  assert.notEqual(await page.locator('#open-auth').getAttribute('href'), url);
  await page.locator('#auth-code').fill('stale-approval');
  await page.locator('#auth-code').press('Enter');
  await page.waitForFunction((expected) => document.querySelector('#open-auth').href === expected, url);
  assert.equal(await page.locator('#auth-code').inputValue(), '');
  assert.equal(calls.filter((c) => c.path === '/claude/approved').length, 1);
});
async function visibility(page, hidden) {
  await page.evaluate((value) => {
    Object.defineProperty(document, 'hidden', { value, configurable: true });
    document.dispatchEvent(new Event('visibilitychange'));
  }, hidden);
}
test('hidden tab releases its exact poll claim, never contacting the provider', { timeout: 15000 }, async (t) => {
  const { page, calls } = await session(t);
  const hold = holdResponse(t, 'codex', 'poll');
  await visit(page, 'codex');
  await start(page);
  let upstream = 0;
  page.on('request', (req) => {
    if (req.url().endsWith('/deviceauth/token')) upstream++;
  });
  await hold.received.promise;
  await visibility(page, true);
  const claim = page.waitForResponse(`${origin}/codex/poll`);
  const release = page.waitForResponse(`${origin}/codex/pending`);
  hold.release.resolve();
  assert.ok((await release).ok());
  assert.equal(calls.at(-1).data.Lease, (await (await claim).json()).lease);
  assert.equal(upstream, 0);
  const count = calls.length;
  await page.evaluate(async () => {
    const app = await import('/app.js');
    await app.tick();
    await app.tick(true);
  });
  assert.equal(calls.length, count);
  const resumed = page.waitForResponse(`${origin}/codex/session`);
  await visibility(page, false);
  assert.ok((await resumed).ok());
});
test('a backward system-clock adjustment cannot suspend status refresh', async (t) => {
  const { page, calls } = await pageFor(t, null);
  await page.evaluate(() => window.app.tick());
  await page.clock.setSystemTime(new Date(Date.now() - 3600000));
  await page.clock.fastForward(3100);
  await page.evaluate(() => window.app.tick());
  assert.equal(calls.filter((c) => c.path === '/codex/status').length, 2);
});
test('a replacement hosted session discards a pasted code but ordinary refreshes preserve it', async (t) => {
  const { page, context, calls } = await pageFor(t, null, { id: 'devin' });
  await start(page);
  await page.locator('#auth-code').fill('old-code');
  await page.evaluate(() => window.app.tick(true));
  assert.equal(await page.locator('#auth-code').inputValue(), 'old-code');
  await context.clearCookies();
  const fresh = await context.newPage();
  await visit(fresh, 'devin');
  await start(fresh);
  await page.evaluate(() => window.app.tick(true));
  assert.equal(
    await page.locator('#open-auth').getAttribute('href'),
    await fresh.locator('#open-auth').getAttribute('href'),
  );
  assert.equal(await page.locator('#auth-code').inputValue(), '');
  assert.equal(calls.filter((c) => c.path === '/devin/approved').length, 0);
});
