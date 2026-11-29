"use strict";
const $ = id => document.getElementById(id);
const cardEl = $('card');
const cfg = {
 provider: cardEl?.dataset?.provider || 'codex',
 mode: cardEl?.dataset?.mode || 'device-browser',
 apiBase: cardEl?.dataset?.apiBase || '',
 name: cardEl?.dataset?.providerName || 'Codex',
 vendor: cardEl?.dataset?.vendor || 'OpenAI',
 destination: cardEl?.dataset?.destination || 'https://auth.openai.com/codex/device'
};
let csrf, busy = false, paused = false, recovery = false;
let current = null, checking = false, nextStatus = 0;
function countdown() {
 const badge = $('poll-countdown');
 if (!badge) return;
 badge.hidden = cfg.mode === 'pkce-paste' || current?.status !== 'waiting' || paused;
 const active = checking || Date.parse(current?.poll_until) > Date.now();
 const left = Math.max(0, Date.parse(current?.until) - Date.now()) || 0;
 text('poll-seconds', active ? '…' : String(Math.ceil(left / 1000)));
 text('poll-label', active ? 'Checking your sign-in' : 'Next sign-in check');
 $('poll-badge').setAttribute('aria-label', active ? 'Checking your sign-in' : `Next sign-in check in ${Math.ceil(left / 1000)} seconds`);
 const ring = $('poll-ring');
 ring.style.strokeDashoffset = String(active ? 100 : 100 * (1 - Math.min(1, left / ((current?.interval || 3) * 1000))));
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function deliver(path, data) {
 // Retry only transport/temporary delivery failures, never structured conflicts
 // or provider creation/exchange. A changed session must not receive old proof.
 for (let i=0; i<3; i++) {try {return await api(path,data);} catch(e) {if((e.code && e.code !== 'save_busy') || i===2) throw e; await sleep(1000);}}
}
async function api(path, data = {}) {
 const r = await fetch(cfg.apiBase + path, {method:'POST', redirect:'error', headers:{'Content-Type':'application/json'}, body:JSON.stringify({CSRF:csrf, ...data}), signal:AbortSignal.timeout(20000)});
 const body = await r.json().catch(() => ({}));
 if (!r.ok) {
  const e = new Error(body.error?.message || 'Sign-in service unavailable. Check status shortly; do not start another sign-in while saving.');
  e.code = body.error?.code; throw e;
 }
 return body;
}
function randomHex(bytes = 16) {
 const buf = new Uint8Array(bytes);
 crypto.getRandomValues(buf);
 return Array.from(buf, b => b.toString(16).padStart(2, '0')).join('');
}
async function upstreamJSON(url, init, operation, code, vendorName, onPending) {
 if (document.hidden) throw new Error('Return to this tab to continue sign-in.');
 let r;
 try {
  r = await fetch(url, {method:'POST', redirect:'error', credentials:'omit', referrerPolicy:'no-referrer', signal:AbortSignal.timeout(15000), ...init});
 } catch {
  const e = new Error(`${operation} failed: ${vendorName} could not be reached or the request timed out. Check sign-in status; do not start another sign-in.`);
  e.code = code; throw e;
 }
 if (onPending) {
  const pending = await onPending(r);
  if (pending) return pending;
 }
 if (!r.ok) {
  const e = new Error(`${operation} failed: HTTP ${r.status}. Check sign-in status; code creation is not automatically retried.`);
  e.code = code; throw e;
 }
 try { return await r.json(); } catch {
  const e = new Error(`${operation} failed: ${vendorName} returned invalid JSON. Check sign-in status before trying again.`);
  e.code = code; throw e;
 }
}
// Browser-direct transports for device-code providers. Never touch long-lived tokens in JS.
const browserAuth = {
 post(path, data) {
  const isPoll = path.endsWith('/token');
  const operation = isPoll ? 'Checking OpenAI device approval' : 'Creating OpenAI sign-in code';
  return upstreamJSON('https://auth.openai.com'+path, {headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)}, operation, 'openai_request_failed', 'OpenAI', isPoll ? async r => {
   const body = await r.clone().json().catch(() => ({}));
   const reason = body.error?.code || body.error || body.code;
   const retry = r.headers.get('Retry-After');
   const delay = retry ? (/^\d+(\.\d+)?$/.test(retry) ? Number(retry) : (Date.parse(retry) - Date.now()) / 1000) : 0;
   if ([403,404,429].includes(r.status) || ['authorization_pending','slow_down'].includes(reason)) {
    return {pending:true, interval:Math.max(0, Math.ceil(delay) || 0, Number(body.interval) || 0), slow: r.status === 429 || reason === 'slow_down'};
   }
   return null;
  } : null);
 },
 create() {return this.post('/api/accounts/deviceauth/usercode', {client_id:'app_EMoamEEZ73f0CkXaXp7hrann'});},
 poll(s) {return this.post('/api/accounts/deviceauth/token', {device_auth_id:s.device_auth_id,user_code:s.user_code});}
};
const kimiAuth = {
 async create() {
  const deviceId = randomHex(16);
  const body = new URLSearchParams({client_id:'17e5f671-d194-4dfb-9706-5516cb48c098'}).toString();
  const parsed = await upstreamJSON('https://auth.kimi.com/api/oauth/device_authorization', {
   headers:{'Content-Type':'application/x-www-form-urlencoded','X-Msh-Platform':'cpa-public-enrollment','X-Msh-Device-Id':deviceId},
   body
  }, 'Creating Kimi sign-in code', 'kimi_request_failed', 'Kimi');
  return {
   device_auth_id: parsed.device_code,
   user_code: parsed.user_code,
   verification_url: parsed.verification_uri_complete || '',
   interval: Number(parsed.interval) || 5,
   device_id: deviceId
  };
 }
};
const messages = {
 idle:`You’ll approve access on ${cfg.vendor}’s website, then return here.`,
 creating:'No approval has happened yet. Wait here; we will not automatically request another code.',
 waiting: cfg.mode === 'pkce-paste'
  ? `Approve access on ${cfg.vendor}’s website, then return here and paste the code below.`
  : `Waiting for your approval on ${cfg.vendor}’s website.`,
 expired:'The old code can no longer be used. Reset this session, then review access before starting again. Resetting does not create a code.',
 saving:'Saving your account. Keep this tab open. Do not start another sign-in.',
 verifying:'Checking that CPA adopted your account. Do not start another sign-in.',
 complete:'Your credentials were accepted by CPA. You may close this tab.',
 duplicate:'This account is already connected. No new enrollment was added. If this is unexpected, contact the operator before trying again.',
 'operator-review':'The result is uncertain. You can reset local pending credentials and review access again. Reset does not revoke access or undo a CPA import.',
 error:'Sign-in could not be saved. Reset to clear local pending credentials and review access again.'
};
const titles = {
 idle:'Review ongoing access', creating:'Creating your sign-in code', waiting:`Finish on ${cfg.vendor}`,
 saving:'Saving your account', verifying:'Confirming your connection', complete:`${cfg.name} connected`,
 duplicate:'Account already connected', 'operator-review':'The operator needs to check this',
 error:'Sign-in needs attention', expired:'This sign-in expired'
};
// Keep the DOM (including open disclosures and keyboard focus) stable on polls.
// Updating live text only when it changes avoids repeating identical announcements.
function text(id, value) { const el = $(id); if (el && el.textContent !== value) el.textContent = value; }
function restoreFocus(previous) {
 // Browsers may blur to <body> as soon as a focused control is hidden.
 if (previous?.closest('[hidden]')) $('state-title').focus();
}
function displayDestination(raw) {
 try { const u = new URL(raw); return u.origin + (u.pathname === '/' ? '' : u.pathname); }
 catch { return cfg.destination; }
}
let destination = cfg.destination;
let codeKey = '', copyGeneration = 0, copied = false, copyPending = false, prefilledLink = false;
function renderCopyGate() {
 const link = $('open-signin');
 if (!link) return;
 const unlocked = copied || prefilledLink;
 link.setAttribute('aria-disabled', String(!unlocked));
 link.tabIndex = unlocked ? 0 : -1;
 if (unlocked) link.setAttribute('href', destination); else link.removeAttribute('href');
}
function resetCopy(key = '', prefilled = false) {
 if (key === codeKey && prefilled === prefilledLink) return;
 const linkFocused = document.activeElement === $('open-signin');
 codeKey = key; copyGeneration++; copied = false; copyPending = false; prefilledLink = prefilled;
 $('copy').setAttribute('aria-disabled', 'false');
 const manual = $('manual-copy');
 if (manual) manual.hidden = true;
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
 const openBtn = $('open-auth'), submitBtn = $('submit-code');
 if (!openBtn || !submitBtn) return;
 openBtn.className = readyToSubmit ? 'secondary full-width' : 'primary';
 submitBtn.className = readyToSubmit ? 'primary' : 'secondary full-width';
}
function setPasteError(msg, selectAll = false) {
 const input = $('auth-code'), fb = $('paste-feedback');
 text('paste-feedback', msg);
 if (fb) fb.className = msg ? 'small error' : 'small';
 if (input) {
  if (msg) {
   input.setAttribute('aria-invalid', 'true');
   input.focus();
   if (selectAll && typeof input.select === 'function') input.select();
  } else {
   input.removeAttribute('aria-invalid');
  }
 }
}
function hideCode() {
 $('instructions').hidden = true; text('code', ''); resetCopy();
 const paste = $('paste-instructions');
 if (paste) paste.hidden = true;
 const input = $('auth-code');
 if (input) input.value = '';
 setPasteError('');
 setPasteEmphasis(false);
}
$('open-signin').onclick = event => {
 if ((!copied && !prefilledLink) || !codeKey) event.preventDefault();
 // Navigation never changes approval state or creates a new OAuth request.
};
const manualCopyBtn = $('manual-copy');
if (manualCopyBtn) {
 manualCopyBtn.onclick = () => {
  if (!codeKey) return;
  copied = true; manualCopyBtn.hidden = true; renderCopyGate();
  text('copy-feedback', `Sign-in unlocked. Enter the code on ${cfg.vendor}’s page.`);
  $('open-signin').focus();
 };
}
$('copy').onclick = async () => {
 if (!codeKey || copyPending) return;
 const key = codeKey, generation = ++copyGeneration, code = $('code').textContent;
 copied = false; copyPending = true; renderCopyGate();
 // aria-disabled prevents duplicate work without discarding keyboard focus.
 $('copy').setAttribute('aria-disabled', 'true');
 text('copy-feedback', 'Copying code…');
 try {
  if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
  await navigator.clipboard.writeText(code);
  if (key !== codeKey || generation !== copyGeneration) return;
  copied = true;
  if (manualCopyBtn) manualCopyBtn.hidden = true;
  renderCopyGate();
  text('copy-feedback', `Code copied. Open ${cfg.vendor} sign-in to enter it.`);
 } catch {
  if (key !== codeKey || generation !== copyGeneration) return;
  if (prefilledLink) {
   text('copy-feedback', `Could not copy the code automatically. ${cfg.vendor} sign-in is already unlocked with the code prefilled, or you can copy it by hand.`);
  } else {
   if (manualCopyBtn) manualCopyBtn.hidden = false;
   text('copy-feedback', `Could not copy the code. Allow clipboard access and select Copy code to retry, or copy it by hand and select I copied it manually—${cfg.vendor} sign-in stays locked until then.`);
  }
 } finally {
  if (key === codeKey && generation === copyGeneration) {
   copyPending = false; $('copy').setAttribute('aria-disabled', 'false');
  }
 }
};
async function submitPastedCode() {
 if (busy) return;
 const input = $('auth-code'), btn = $('submit-code');
 const pasted = (input?.value || '').trim();
 if (!pasted) {
  setPasteError(`Paste the code from ${cfg.vendor} first.`);
  return;
 }
 if (/^https?:\/\//i.test(pasted)) {
  setPasteError('Paste the code itself, not the webpage URL.', true);
  return;
 }
 busy = true;
 if (btn) btn.setAttribute('aria-disabled', 'true');
 setPasteError('');
 text('paste-feedback', 'Submitting code…');
 try {
  const s = await deliver('/approved', {AuthorizationCode:pasted});
  if (input) input.value = '';
  text('paste-feedback', '');
  show(s);
 } catch(e) {
  if (e.code === 'invalid_code') {
   setPasteError(e.message + ` Copy the newest code from the ${cfg.vendor} tab and try again, or re-open Step 1 to sign in again.`, true);
  } else {
   await failure(e);
  }
 } finally {
  busy = false;
  if (btn) btn.setAttribute('aria-disabled', 'false');
 }
}
const submitCodeBtn = $('submit-code');
if (submitCodeBtn) submitCodeBtn.onclick = submitPastedCode;
const authCodeInput = $('auth-code');
if (authCodeInput) {
 authCodeInput.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); void submitPastedCode(); } };
 authCodeInput.oninput = () => {
  setPasteError('');
  if ((authCodeInput.value || '').trim()) setPasteEmphasis(true);
 };
}
const openAuthLink = $('open-auth');
if (openAuthLink) openAuthLink.onclick = () => { setPasteEmphasis(true); };
function show(s) {
 current = s;
 const focused = document.activeElement;
 if (s.csrf) csrf = s.csrf;
 recovery = ['expired','error','operator-review','duplicate'].includes(s.status);
 paused = recovery || ['complete','duplicate','operator-review','error'].includes(s.status);
 text('state-title', titles[s.status] || 'Sign-in status');
 const detail = ['error','operator-review'].includes(s.status) && typeof s.message === 'string' ? s.message + ' ' : '';
 text('status', detail + (messages[s.status] || 'Check sign-in status before taking further action.'));
 $('task').dataset.state = s.status;
 $('disclosure').hidden = s.status !== 'idle';
 const back = $('back-link');
 if (back) back.hidden = ['creating','saving','verifying'].includes(s.status);
 if (cfg.mode === 'pkce-paste') {
  $('instructions').hidden = true; text('code', ''); resetCopy();
  const paste = $('paste-instructions');
  if (paste) {
   if (s.status === 'waiting' && s.auth_url) {
    paste.hidden = false;
    $('open-auth').setAttribute('href', s.auth_url);
    text('auth-destination', s.destination || cfg.destination);
   } else {
    paste.hidden = true;
    if (authCodeInput) authCodeInput.value = '';
    setPasteError('');
    setPasteEmphasis(false);
   }
  }
 } else if (s.status === 'waiting' && s.user_code) {
  const paste = $('paste-instructions');
  if (paste) paste.hidden = true;
  const isPrefilled = cfg.mode === 'device-hybrid' && Boolean(s.auth_url);
  destination = s.auth_url || s.destination || cfg.destination;
  text('destination', isPrefilled ? displayDestination(destination) : destination);
  text('device-lead', isPrefilled
   ? `Open ${cfg.vendor} to approve—the code is filled in for you. Check that it matches below, or copy it if prompted.`
   : `Copy your code, then enter it on the ${cfg.vendor} page.`);
  $('instructions').hidden = false; text('code', s.user_code);
  resetCopy(JSON.stringify([csrf, s.user_code, destination]), isPrefilled);
 } else { hideCode(); }
 text('start', recovery ? 'Reset session to review access' : 'Start');
 $('start').disabled = !(recovery || s.status === 'idle');
 $('start').hidden = $('start').disabled;
 $('start').setAttribute('aria-disabled', String($('start').disabled));
 $('start').setAttribute('aria-describedby', recovery ? 'status' : 'disclosure');
 $('resume').hidden = true;
 const stage = ['idle','creating','expired'].includes(s.status) ? 'review' : s.status === 'waiting' ? 'approve' : 'confirm';
 for (const name of ['review','approve','confirm']) {
  if (name === stage) $('stage-'+name).setAttribute('aria-current', 'step');
  else $('stage-'+name).removeAttribute('aria-current');
 }
 countdown();
 restoreFocus(focused);
}
async function syncSession() {
 if (document.hidden) return;
 const s = await navigator.locks.request('cpa-session-bootstrap-' + cfg.provider, () => document.hidden ? null : api('/session'));
 if (s) show(s);
}
async function failure(e) {
 const focused = document.activeElement;
 paused = true; recovery = false; hideCode();
 const back = $('back-link');
 if (back) back.hidden = false;
 $('disclosure').hidden = true;
 $('start').disabled = true; $('start').hidden = true; $('resume').hidden = false;
 $('start').setAttribute('aria-disabled', 'true');
 if (!document.hidden && ['session_changed','session_expired','session_active','stale_reservation','stale_approval'].includes(e.code)) {
  try { await syncSession(); restoreFocus(focused); return; } catch(next) { e = next; }
 }
 const structured = typeof e.code === 'string' && e.code !== '';
 $('task').dataset.state = structured ? e.code : 'network';
 text('state-title', structured ? 'Sign-in needs attention' : 'Connection interrupted');
 text('status', structured ? e.message : `The sign-in service or ${cfg.vendor} could not be reached. The result is unknown; approval or saving may still be in progress. Check sign-in status. Do not start another sign-in.`);
 if (e.code === 'session_lost') {
  csrf = undefined; recovery = true;
  text('state-title', 'Your session is unavailable');
  text('status', e.message + ' Reset does not create a code.');
  text('start', 'Reset session to review access');
  $('start').setAttribute('aria-describedby', 'status');
  $('start').disabled = false; $('start').hidden = false;
  $('start').setAttribute('aria-disabled', 'false');
 }
 restoreFocus(focused);
}
async function tick() {
 if (busy || paused || document.hidden || Date.now() < nextStatus) return;
 // Other tabs may release a live check at any time. Refresh that state every
 // three seconds, without trying to claim its lease or showing its safety timer.
 busy = true;
 nextStatus = Date.now() + 3000;
 try {
  const s = await api('/status'); show(s);
  if (cfg.mode !== 'pkce-paste' && s.status === 'waiting' && !document.hidden && Date.now() >= (Date.parse(s.until) || 0) && !(Date.parse(s.poll_until) > Date.now())) {
   if (cfg.mode === 'device-hybrid') {
    checking = true; countdown();
    show(await api('/poll'));
   } else {
    const claim = await api('/poll'); show(claim);
    if (claim.lease) {
     if (document.hidden) { show(await api('/pending', {Lease:claim.lease})); return; }
     checking = true; countdown();
     let approved;
     try { approved = await browserAuth.poll(claim); }
     catch(e) { await api('/client-failure', {Stage:'poll',Lease:claim.lease}).catch(() => {}); throw e; }
     if (!approved || approved.pending) {
      show(await deliver('/pending', {Lease:claim.lease, Interval:Math.max(claim.interval || 3, approved?.interval || 0, approved?.slow ? (claim.interval || 3) + 5 : 0)}));
     } else {
      // Transient proof only: never localStorage, URLs or logs.
      show(await deliver('/approved', {Lease:claim.lease,AuthorizationCode:approved.authorization_code,Verifier:approved.code_verifier}));
     }
    } else if (claim.status !== 'waiting') { show(claim); }
   }
  }
 } catch(e) { await failure(e); }
 finally {busy = false; checking = false; countdown();}
}
$('resume').onclick = async () => {
 if (busy) return;
 busy = true;
 try { await syncSession(); } catch(e) { await failure(e); } finally { busy = false; }
};
$('start').onclick = async () => {
 if (busy || $('start').disabled) return;
 busy = true; $('start').setAttribute('aria-disabled', 'true');
 try {
  if (recovery) {
   const s = await navigator.locks.request('cpa-session-bootstrap-' + cfg.provider, () => api('/restart'));
   show(s); return;
  }
  const s = await api('/start', {Consent:true}); show(s);
  if (s.status === 'creating' && s.lease) {
   let c;
   try {
    c = cfg.mode === 'device-hybrid' ? await kimiAuth.create() : await browserAuth.create();
   } catch(e) { await api('/client-failure', {Stage:'creation',Lease:s.lease}).catch(() => {}); throw e; }
   if (!c) {
    await api('/client-failure', {Stage:'creation',Lease:s.lease}).catch(() => {});
    const e = new Error(`${cfg.vendor} creation unavailable. Check sign-in status; a new code will not be requested automatically.`);
    e.code = 'provider_creation_unavailable'; throw e;
   }
   const payload = {Lease:s.lease,ID:c.device_auth_id,Code:c.user_code || c.usercode,Interval:Number(c.interval)||3};
   if (cfg.mode === 'device-hybrid') {
    payload.VerificationURL = c.verification_url || '';
    payload.DeviceID = c.device_id || '';
   }
   show(await deliver('/created', payload));
  }
 } catch(e) { await failure(e); }
 finally {busy = false;}
};
(async () => {
 if (!navigator.locks || typeof AbortSignal === 'undefined' || !AbortSignal.timeout) {
  $('start').disabled = true; $('start').hidden = true;
  text('state-title', 'Use a supported browser');
  text('status', 'A browser with Web Locks and request timeout support is required. Use a current browser. No sign-in has been started here.'); return;
 }
 if (!document.hidden) { try { await syncSession(); } catch(e) { await failure(e); } }
 document.addEventListener('visibilitychange', async () => {
  if (document.hidden || busy) return;
  busy = true;
  try { await syncSession(); nextStatus = 0; } catch(e) { await failure(e); }
  finally { busy = false; }
  void tick();
 });
 setInterval(tick, 250);
 setInterval(countdown, 50);
})();
