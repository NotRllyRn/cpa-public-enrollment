const $ = (id) => globalThis.document?.getElementById(id);
const cardEl = $('card');
const cfg = {
  provider: cardEl?.dataset?.provider || 'codex',
  mode: cardEl?.dataset?.mode || 'device-browser',
  apiBase: cardEl?.dataset?.apiBase || '',
  name: cardEl?.dataset?.providerName || 'Codex',
  vendor: cardEl?.dataset?.vendor || 'OpenAI',
  destination: cardEl?.dataset?.destination || 'https://auth.openai.com/codex/device',
};
let csrf,
  busy = false,
  paused = false,
  recovery = false;
let current = null,
  nextStatus = 0;
let generation = 0,
  background = -1,
  clockOffset = 0;
const serverNow = () => Date.now() + clockOffset;
export function dueAt(s) {
  return Math.max(Date.parse(s.until) || 0, Date.parse(s.poll_until) || 0);
}
export function countdown() {
  if (paused || document.hidden || current?.status !== 'waiting' || cfg.mode === 'pkce-paste') return;
  const now = serverNow();
  const left = Math.max(0, Date.parse(current.until) - now) || 0;
  const active = Date.parse(current.poll_until) > now || left === 0;
  text('poll-seconds', active ? '…' : String(Math.ceil(left / 1000)));
  text('poll-label', active ? 'Checking your sign-in' : 'Next sign-in check');
  $('poll-badge').setAttribute(
    'aria-label',
    active ? 'Checking your sign-in' : `Next sign-in check in ${Math.ceil(left / 1000)} seconds`,
  );
  const ring = $('poll-ring');
  ring.style.strokeDashoffset = String(
    active ? 100 : 100 * (1 - Math.min(1, left / ((current?.interval || 3) * 1000))),
  );
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function deliver(path, data) {
  // Retry only transport/temporary delivery failures, never structured conflicts
  // or provider creation/exchange. A changed session must not receive old proof.
  for (let i = 0; i < 3; i++) {
    try {
      return await api(path, data);
    } catch (e) {
      if ((typeof e.code === 'string' && e.code !== 'save_busy') || i === 2) throw e;
      await sleep(1000);
    }
  }
}
export function parseSession(raw) {
  const body = JSON.parse(raw);
  if (typeof body?.status !== 'string' || !body.status) throw new Error('Invalid sign-in response');
  return body;
}
async function api(path, data = {}) {
  const r = await fetch(cfg.apiBase + path, {
    method: 'POST',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ CSRF: csrf, ...data }),
    signal: AbortSignal.timeout(20000),
  });
  if (r.ok) return parseSession(await r.text());
  const body = await r.json().catch(() => null);
  const e = new Error(
    body?.error?.message ||
      'Sign-in service unavailable. Check status shortly; do not start another sign-in while saving.',
  );
  e.code = body?.error?.code;
  throw e;
}
function randomHex(bytes = 16) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}
async function upstreamJSON(url, init, operation, code, vendorName, onPending) {
  if (document.hidden) throw new Error('Return to this tab to continue sign-in.');
  let r;
  try {
    r = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal: AbortSignal.timeout(15000),
      ...init,
    });
  } catch {
    const e = new Error(
      `${operation} failed: ${vendorName} could not be reached or the request timed out. Check sign-in status; do not start another sign-in.`,
    );
    e.code = code;
    throw e;
  }
  if (onPending) {
    const pending = await onPending(r);
    if (pending) return pending;
  }
  if (!r.ok) {
    const e = new Error(
      `${operation} failed: HTTP ${r.status}. Check sign-in status; code creation is not automatically retried.`,
    );
    e.code = code;
    throw e;
  }
  try {
    return await r.json();
  } catch {
    const e = new Error(
      `${operation} failed: ${vendorName} returned invalid JSON. Check sign-in status before trying again.`,
    );
    e.code = code;
    throw e;
  }
}
// Browser-direct transports for device-code providers. Never touch long-lived tokens in JS.
export function pendingApproval(status, body, retry, now) {
  const reason = body?.error?.code || body?.error || body?.code;
  if (![403, 404, 429].includes(status) && !['authorization_pending', 'slow_down'].includes(reason)) return null;
  const delay = retry ? (/^\d+(\.\d+)?$/.test(retry) ? Number(retry) : (Date.parse(retry) - now) / 1000) : 0;
  return {
    pending: true,
    interval: Math.max(0, Math.ceil(delay) || 0, Number(body?.interval) || 0),
    slow: status === 429 || reason === 'slow_down',
  };
}
const browserAuth = {
  post(path, data) {
    const isPoll = path.endsWith('/token');
    const operation = isPoll ? 'Checking OpenAI device approval' : 'Creating OpenAI sign-in code';
    return upstreamJSON(
      `https://auth.openai.com${path}`,
      { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) },
      operation,
      'openai_request_failed',
      'OpenAI',
      isPoll
        ? async (r) => {
            const body = await r
              .clone()
              .json()
              .catch(() => ({}));
            return pendingApproval(r.status, body, r.headers.get('Retry-After'), serverNow());
          }
        : null,
    );
  },
  create() {
    return this.post('/api/accounts/deviceauth/usercode', { client_id: 'app_EMoamEEZ73f0CkXaXp7hrann' });
  },
  poll(s) {
    return this.post('/api/accounts/deviceauth/token', { device_auth_id: s.device_auth_id, user_code: s.user_code });
  },
};
const kimiAuth = {
  async create() {
    const deviceId = randomHex(16);
    const body = new URLSearchParams({ client_id: '17e5f671-d194-4dfb-9706-5516cb48c098' }).toString();
    const parsed = await upstreamJSON(
      'https://auth.kimi.com/api/oauth/device_authorization',
      {
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'X-Msh-Platform': 'cpa-public-enrollment',
          'X-Msh-Device-Id': deviceId,
        },
        body,
      },
      'Creating Kimi sign-in code',
      'kimi_request_failed',
      'Kimi',
    );
    return {
      device_auth_id: parsed.device_code,
      user_code: parsed.user_code,
      verification_url: parsed.verification_uri_complete || '',
      verification_uri: parsed.verification_uri || '',
      interval: Number(parsed.interval) || 5,
      device_id: deviceId,
    };
  },
};
export function creationPayload(lease, device, hybrid) {
  const id = device?.device_auth_id,
    code = device?.user_code ?? device?.usercode;
  const valid = (value, limit) =>
    typeof value === 'string' && value.trim() && new TextEncoder().encode(value).length <= limit;
  if (!valid(id, 1024) || !valid(code, 128)) {
    const e = new Error(`${cfg.vendor} returned an invalid sign-in code. Check sign-in status before trying again.`);
    e.code = 'provider_creation_unavailable';
    throw e;
  }
  const interval = Number(device.interval);
  const payload = {
    Lease: lease,
    ID: id,
    Code: code,
    Interval: Number.isSafeInteger(interval) && interval > 0 ? interval : 3,
  };
  if (hybrid) {
    payload.VerificationURL = device.verification_url || '';
    payload.VerificationURI = device.verification_uri || '';
    payload.DeviceID = device.device_id || '';
  }
  return payload;
}
export function prefilled(s) {
  return Boolean(s.auth_url) && (s.prefilled === undefined || s.prefilled === true);
}
const messages = {
  idle: `You’ll approve access on ${cfg.vendor}’s website, then return here.`,
  creating: 'No approval has happened yet. Wait here; we will not automatically request another code.',
  waiting:
    cfg.mode === 'pkce-paste'
      ? `Approve access on ${cfg.vendor}’s website, then return here and paste the code below.`
      : `Waiting for your approval on ${cfg.vendor}’s website.`,
  expired:
    'The old code can no longer be used. Reset this session, then review access before starting again. Resetting does not create a code.',
  saving: 'Saving your account. Keep this tab open. Do not start another sign-in.',
  verifying: 'Checking that CPA adopted your account. Do not start another sign-in.',
  complete: 'Your credentials were accepted by CPA. You may close this tab.',
  duplicate:
    'This account is already connected. No new enrollment was added. If this is unexpected, contact the operator before trying again.',
  'operator-review':
    'The result is uncertain. You can reset local pending credentials and review access again. Reset does not revoke access or undo a CPA import.',
  error: 'Sign-in could not be saved. Reset to clear local pending credentials and review access again.',
};
const titles = {
  idle: 'Review ongoing access',
  creating: 'Creating your sign-in code',
  waiting: `Finish on ${cfg.vendor}`,
  saving: 'Saving your account',
  verifying: 'Confirming your connection',
  complete: `${cfg.name} connected`,
  duplicate: 'Account already connected',
  'operator-review': 'The operator needs to check this',
  error: 'Sign-in needs attention',
  expired: 'This sign-in expired',
};
// Keep the DOM (including open disclosures and keyboard focus) stable on polls.
// Updating live text only when it changes avoids repeating identical announcements.
function text(id, value) {
  const el = $(id);
  if (el && el.textContent !== value) el.textContent = value;
}
function restoreFocus(previous) {
  // Browsers may blur to <body> as soon as a focused control is hidden.
  if (previous?.closest('[hidden]')) $('state-title').focus();
}
function displayDestination(raw) {
  try {
    const u = new URL(raw);
    return u.origin + (u.pathname === '/' ? '' : u.pathname);
  } catch {
    return cfg.destination;
  }
}
let destination = cfg.destination;
let codeKey = '',
  copyGeneration = 0,
  copied = false,
  copyPending = false,
  prefilledLink = false;
function renderCopyGate() {
  const link = $('open-signin');
  const unlocked = copied || prefilledLink;
  link.setAttribute('aria-disabled', String(!unlocked));
  link.tabIndex = unlocked ? 0 : -1;
  if (unlocked) link.setAttribute('href', destination);
  else link.removeAttribute('href');
}
function resetCopy(key = '', prefilled = false) {
  if (key === codeKey && prefilled === prefilledLink) return;
  const linkFocused = document.activeElement === $('open-signin');
  codeKey = key;
  copyGeneration++;
  copied = false;
  copyPending = false;
  prefilledLink = prefilled;
  $('copy').setAttribute('aria-disabled', 'false');
  manualCopyBtn.hidden = true;
  if (!key) {
    text('copy-feedback', '');
  } else if (prefilled) {
    text('copy-feedback', 'The link prefills this code. Copy it only if prompted.');
  } else {
    text('copy-feedback', `Copy this code to unlock ${cfg.vendor} sign-in.`);
  }
  renderCopyGate();
  if (key && !prefilled && linkFocused) $('copy').focus();
}
function setPasteEmphasis(readyToSubmit) {
  openAuthLink.className = readyToSubmit ? 'secondary full-width' : 'primary';
  submitCodeBtn.className = readyToSubmit ? 'primary' : 'secondary full-width';
}
function setPasteError(msg, selectAll = false) {
  text('paste-feedback', msg);
  $('paste-feedback').className = msg ? 'small error' : 'small';
  if (!msg) return authCodeInput.removeAttribute('aria-invalid');
  authCodeInput.setAttribute('aria-invalid', 'true');
  authCodeInput.focus();
  if (selectAll) authCodeInput.select();
}
function hideCode() {
  openAuthLink.removeAttribute('href');
  $('poll-countdown').hidden = true;
  $('instructions').hidden = true;
  text('code', '');
  resetCopy();
  $('paste-instructions').hidden = true;
  authCodeInput.value = '';
  setPasteError('');
  setPasteEmphasis(false);
}
const manualCopyBtn = $('manual-copy');
const submitCodeBtn = $('submit-code');
const authCodeInput = $('auth-code');
const openAuthLink = $('open-auth');
function bindControls() {
  $('open-signin').onclick = (event) => {
    if ((!copied && !prefilledLink) || !codeKey) event.preventDefault();
    // Navigation never changes approval state or creates a new OAuth request.
  };
  manualCopyBtn.onclick = () => {
    if (!codeKey) return;
    copied = true;
    manualCopyBtn.hidden = true;
    renderCopyGate();
    text('copy-feedback', `Sign-in unlocked. Enter the code on ${cfg.vendor}’s page.`);
    $('open-signin').focus();
  };
  $('copy').onclick = async () => {
    if (!codeKey || copyPending) return;
    const key = codeKey,
      generation = ++copyGeneration,
      code = $('code').textContent;
    copied = false;
    copyPending = true;
    renderCopyGate();
    // aria-disabled prevents duplicate work without discarding keyboard focus.
    $('copy').setAttribute('aria-disabled', 'true');
    text('copy-feedback', 'Copying code…');
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(code);
      if (key !== codeKey || generation !== copyGeneration) return;
      copied = true;
      manualCopyBtn.hidden = true;
      renderCopyGate();
      text('copy-feedback', `Code copied. Open ${cfg.vendor} sign-in to enter it.`);
    } catch {
      if (key !== codeKey || generation !== copyGeneration) return;
      if (prefilledLink) {
        text(
          'copy-feedback',
          `Could not copy the code automatically. ${cfg.vendor} sign-in is already unlocked with the code prefilled, or you can copy it by hand.`,
        );
      } else {
        manualCopyBtn.hidden = false;
        text(
          'copy-feedback',
          `Could not copy the code. Allow clipboard access and select Copy code to retry, or copy it by hand and select I copied it manually—${cfg.vendor} sign-in stays locked until then.`,
        );
      }
    } finally {
      if (key === codeKey && generation === copyGeneration) {
        copyPending = false;
        $('copy').setAttribute('aria-disabled', 'false');
      }
    }
  };
  submitCodeBtn.onclick = () => action(submitPastedCode);
  authCodeInput.onkeydown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void action(submitPastedCode);
    }
  };
  authCodeInput.oninput = () => {
    setPasteError('');
    if (authCodeInput.value.trim()) setPasteEmphasis(true);
  };
  openAuthLink.onclick = () => setPasteEmphasis(true);
  $('resume').onclick = () => action(syncSession);
  $('start').onclick = () => action(start);
}

// Only explicit actions exclude each other. A slow background read must not
// swallow clicks or restore its old snapshot after an action finishes.
async function action(run) {
  if (busy) return;
  busy = true;
  generation++;
  nextStatus = 0;
  try {
    await run();
  } catch (e) {
    await failure(e);
  } finally {
    busy = false;
  }
}
async function submitPastedCode() {
  const pasted = authCodeInput.value.trim();
  if (!pasted) {
    setPasteError(`Paste the code from ${cfg.vendor} first.`);
    return;
  }
  if (/^https?:\/\//i.test(pasted)) {
    setPasteError('Paste the code itself, not the webpage URL.', true);
    return;
  }
  submitCodeBtn.setAttribute('aria-disabled', 'true');
  setPasteError('');
  text('paste-feedback', 'Submitting code…');
  try {
    const s = await deliver('/approved', { AuthorizationCode: pasted });
    authCodeInput.value = '';
    text('paste-feedback', '');
    show(s);
  } catch (e) {
    if (e.code === 'invalid_code') {
      setPasteError(
        `${e.message} Copy the newest code from the ${cfg.vendor} tab and try again, or re-open Step 1 to sign in again.`,
        true,
      );
    } else {
      throw e;
    }
  } finally {
    submitCodeBtn.setAttribute('aria-disabled', 'false');
  }
}
export function show(s) {
  current = s;
  const timestamp = Date.parse(s.now);
  if (Number.isFinite(timestamp)) clockOffset = timestamp - Date.now();
  const retry = s.status === 'creating' && Date.parse(s.until) <= serverNow();
  // Time between refreshes must survive adjustments to the device clock.
  const until = dueAt(s) - serverNow();
  if ((s.status === 'creating' || (s.status === 'waiting' && cfg.mode !== 'pkce-paste')) && until > 0) {
    nextStatus = Math.min(nextStatus, performance.now() + until);
  }
  const focused = document.activeElement;
  if (s.csrf) csrf = s.csrf;
  recovery = ['expired', 'error', 'operator-review', 'duplicate'].includes(s.status);
  paused = recovery || s.status === 'complete';
  text('state-title', retry ? 'Sign-in code creation timed out' : titles[s.status] || 'Sign-in status');
  const detail =
    ['error', 'operator-review'].includes(s.status) && typeof s.message === 'string' ? `${s.message} ` : '';
  text(
    'status',
    retry
      ? 'Select Start to request a new code.'
      : detail + (messages[s.status] || 'Check sign-in status before taking further action.'),
  );
  $('task').dataset.state = s.status;
  $('disclosure').hidden = s.status !== 'idle' && !retry;
  $('back-link').hidden = ['creating', 'saving', 'verifying'].includes(s.status);
  if (cfg.mode === 'pkce-paste') {
    if (s.status === 'waiting' && s.auth_url) {
      if (openAuthLink.getAttribute('href') !== s.auth_url) hideCode();
      $('paste-instructions').hidden = false;
      openAuthLink.setAttribute('href', s.auth_url);
      text('auth-destination', s.destination || cfg.destination);
    } else hideCode();
  } else if (s.status === 'waiting' && s.user_code) {
    const isPrefilled = cfg.mode === 'device-hybrid' && prefilled(s);
    destination = s.auth_url || s.destination || cfg.destination;
    text('destination', displayDestination(destination));
    $('poll-countdown').hidden = false;
    text(
      'device-lead',
      isPrefilled
        ? `Open ${cfg.vendor} to approve—the code is filled in for you. Check that it matches below, or copy it if prompted.`
        : `Copy your code, then enter it on the ${cfg.vendor} page.`,
    );
    $('instructions').hidden = false;
    text('code', s.user_code);
    resetCopy(JSON.stringify([csrf, s.user_code, destination]), isPrefilled);
  } else {
    hideCode();
  }
  text('start', recovery ? 'Reset session to review access' : 'Start');
  $('start').disabled = !(recovery || retry || s.status === 'idle');
  $('start').hidden = $('start').disabled;
  $('start').setAttribute('aria-disabled', String($('start').disabled));
  $('start').setAttribute('aria-describedby', recovery ? 'status' : 'disclosure');
  $('resume').hidden = true;
  const stage = ['idle', 'creating', 'expired'].includes(s.status)
    ? 'review'
    : s.status === 'waiting'
      ? 'approve'
      : 'confirm';
  for (const name of ['review', 'approve', 'confirm']) {
    if (name === stage) $(`stage-${name}`).setAttribute('aria-current', 'step');
    else $(`stage-${name}`).removeAttribute('aria-current');
  }
  countdown();
  restoreFocus(focused);
}
async function syncSession() {
  const at = generation;
  if (document.hidden) return;
  const s = await navigator.locks.request(`cpa-session-bootstrap-${cfg.provider}`, () =>
    document.hidden ? null : api('/session'),
  );
  if (s && generation === at) show(s);
}
async function failure(e) {
  const focused = document.activeElement;
  paused = true;
  recovery = false;
  hideCode();
  $('back-link').hidden = false;
  $('disclosure').hidden = true;
  $('start').disabled = true;
  $('start').hidden = true;
  $('resume').hidden = false;
  $('start').setAttribute('aria-disabled', 'true');
  if (
    !document.hidden &&
    ['session_changed', 'session_expired', 'session_active', 'stale_reservation', 'stale_approval'].includes(e.code)
  ) {
    try {
      await syncSession();
      restoreFocus(focused);
      return;
    } catch (next) {
      e = next;
    }
  }
  const structured = typeof e.code === 'string' && e.code !== '';
  $('task').dataset.state = structured ? e.code : 'network';
  text('state-title', structured ? 'Sign-in needs attention' : 'Connection interrupted');
  text(
    'status',
    structured
      ? e.message
      : `The sign-in service or ${cfg.vendor} could not be reached. The result is unknown; approval or saving may still be in progress. Check sign-in status. Do not start another sign-in.`,
  );
  if (e.code === 'session_lost') {
    csrf = undefined;
    recovery = true;
    text('state-title', 'Your session is unavailable');
    text('status', `${e.message} Reset does not create a code.`);
    text('start', 'Reset session to review access');
    $('start').setAttribute('aria-describedby', 'status');
    $('start').disabled = false;
    $('start').hidden = false;
    $('start').setAttribute('aria-disabled', 'false');
  }
  restoreFocus(focused);
}
async function poll() {
  if (cfg.mode === 'device-hybrid') {
    try {
      show(await api('/poll'));
    } catch (e) {
      if (e.code !== 'save_busy') throw e;
      nextStatus = performance.now() + 3000;
    }
    return;
  }
  const claim = await api('/poll');
  show(claim);
  if (!claim.lease) return;
  const Lease = claim.lease;
  if (document.hidden) {
    show(await api('/pending', { Lease }));
    return;
  }
  let approved;
  try {
    approved = await browserAuth.poll(claim);
  } catch (e) {
    await api('/client-failure', { Stage: 'poll', Lease }).catch(() => {});
    throw e;
  }
  if (!approved || approved.pending) {
    const base = claim.interval || 3;
    const Interval = Math.max(base + (approved?.slow ? 5 : 0), approved?.interval || 0);
    show(await deliver('/pending', { Lease, Interval }));
  } else {
    // Transient proof only: never localStorage, URLs or logs.
    show(
      await deliver('/approved', {
        Lease,
        AuthorizationCode: approved.authorization_code,
        Verifier: approved.code_verifier,
      }),
    );
  }
}
export async function tick(refresh = false) {
  if (busy || background === generation || document.hidden) return;
  if (!refresh && (paused || performance.now() < nextStatus)) return;
  const at = generation;
  background = at;
  try {
    if (refresh) {
      nextStatus = 0;
      await syncSession();
      return;
    }
    const s = await api('/status');
    if (at !== generation) return;
    nextStatus = performance.now() + 3000;
    show(s);
    if (cfg.mode !== 'pkce-paste' && s.status === 'waiting' && !document.hidden && serverNow() >= dueAt(s))
      await poll();
  } catch (e) {
    if (at === generation) await failure(e);
  } finally {
    if (at === generation) background = -1;
  }
}
async function start() {
  if ($('start').disabled) return;
  $('start').setAttribute('aria-disabled', 'true');
  if (recovery) {
    const s = await navigator.locks.request(`cpa-session-bootstrap-${cfg.provider}`, () => api('/restart'));
    show(s);
    return;
  }
  const s = await api('/start', { Consent: true });
  show(s);
  if (s.status === 'creating' && s.lease) {
    let payload;
    try {
      const hybrid = cfg.mode === 'device-hybrid';
      const device = hybrid ? await kimiAuth.create() : await browserAuth.create();
      payload = creationPayload(s.lease, device, hybrid);
    } catch (e) {
      await api('/client-failure', { Stage: 'creation', Lease: s.lease }).catch(() => {});
      throw e;
    }
    show(await deliver('/created', payload));
  }
}
async function init() {
  bindControls();
  if (!navigator.locks || typeof AbortSignal === 'undefined' || !AbortSignal.timeout) {
    $('start').disabled = true;
    $('start').hidden = true;
    text('state-title', 'Use a supported browser');
    text(
      'status',
      'A browser with Web Locks and request timeout support is required. Use a current browser. No sign-in has been started here.',
    );
    return;
  }
  document.addEventListener('visibilitychange', () => void tick(true));
  await tick(true);
  setInterval(tick, 250);
  setInterval(countdown, 50);
}
if (cardEl) void init();
