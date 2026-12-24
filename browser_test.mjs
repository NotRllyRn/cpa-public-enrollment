// Pure browser rules run without a DOM. User flows and browser APIs are
// exercised in Chromium in browser_ui_test.mjs.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { creationPayload, dueAt, parseSession, pendingApproval, prefilled } from './web/app.js';

const device = { device_auth_id: 'device', user_code: 'ABCD', interval: '5' };
test('Codex delivers only the reserved device ID, user code and interval', () => {
  const payload = creationPayload(
    'lease',
    { ...device, access_token: 'never-forward', verification_url: 'https://example.org' },
    false,
  );
  assert.deepEqual(payload, { Lease: 'lease', ID: 'device', Code: 'ABCD', Interval: 5 });
});
test('legacy usercode field is accepted when user_code is missing', () => {
  assert.equal(creationPayload('lease', { device_auth_id: 'abc', usercode: 'manual' }, false).Code, 'manual');
});
for (const [field, limit] of [
  ['device_auth_id', 1024],
  ['user_code', 128],
]) {
  test(`device creation rejects missing, blank and non-string ${field}`, () => {
    for (const value of [undefined, null, '', ' \n ', 42, [], {}]) {
      assert.throws(() => creationPayload('lease', { ...device, [field]: value }, false), {
        code: 'provider_creation_unavailable',
      });
    }
  });
  test(`${field} respects the Go handler's byte limit`, () => {
    const valid = 'é'.repeat(limit / 2);
    assert.doesNotThrow(() => creationPayload('lease', { ...device, [field]: valid }, false));
    assert.throws(() => creationPayload('lease', { ...device, [field]: `${valid}!` }, false), {
      code: 'provider_creation_unavailable',
    });
  });
}
test('invalid creation intervals use the default', () => {
  for (const interval of [undefined, 0, -1, 'x', 1.25, Infinity]) {
    assert.equal(creationPayload('lease', { ...device, interval }, false).Interval, 3);
  }
});
test('Kimi sends both verification links with the device identifier', () => {
  const complete = 'https://auth.kimi.com/device?code=ABCD',
    manual = 'https://auth.kimi.com/device';
  const payload = creationPayload(
    'lease',
    { ...device, verification_url: complete, verification_uri: manual, device_id: 'install' },
    true,
  );
  assert.deepEqual(payload, {
    Lease: 'lease',
    ID: 'device',
    Code: 'ABCD',
    Interval: 5,
    VerificationURL: complete,
    VerificationURI: manual,
    DeviceID: 'install',
  });
});
test('Kimi manual destinations require a copy, even when the link is present', () => {
  const auth_url = 'https://auth.kimi.com/device';
  for (const flag of [false, null, 0, 'true']) assert.equal(prefilled({ auth_url, prefilled: flag }), false);
  assert.equal(prefilled({ prefilled: true }), false);
});
test('Kimi accepts prefilled and legacy complete links', () => {
  const auth_url = 'https://auth.kimi.com/device?code=ABCD';
  assert.equal(prefilled({ auth_url, prefilled: true }), true);
  assert.equal(prefilled({ auth_url }), true);
});
const now = Date.parse('2026-01-01T00:00:00Z');
const timestamp = (ms) => new Date(now + ms).toISOString();
test('poll deadline respects both cooldown and another tab’s outstanding claim', () => {
  assert.equal(dueAt({ until: timestamp(3000) }), now + 3000);
  assert.equal(dueAt({ until: timestamp(3000), poll_until: timestamp(20000) }), now + 20000);
  assert.equal(dueAt({ until: timestamp(3600000), poll_until: timestamp(20000) }), now + 3600000);
  assert.equal(dueAt({ until: timestamp(5000), poll_until: '0001-01-01T00:00:00Z' }), now + 5000);
});
test('recognized pending responses do not turn into failed sign-ins', () => {
  for (const status of [403, 404, 429]) {
    assert.deepEqual(pendingApproval(status, {}, null, now), { pending: true, slow: status === 429, interval: 0 });
  }
  for (const body of [
    { code: 'authorization_pending' },
    { error: 'authorization_pending' },
    { error: { code: 'authorization_pending' } },
  ]) {
    assert.equal(pendingApproval(400, body, null, now).pending, true);
  }
});
test('provider slow-down honors numeric or dated Retry-After and the longer interval', () => {
  for (const [retry, expected] of [
    ['17', 17],
    ['5.1', 6],
    [new Date(now + 30000).toUTCString(), 30],
    ['invalid', 5],
  ]) {
    assert.deepEqual(pendingApproval(400, { error: 'slow_down', interval: 5 }, retry, now), {
      pending: true,
      slow: true,
      interval: expected,
    });
  }
});
test('success and authorization failure are not treated as pending', () => {
  assert.equal(pendingApproval(200, { authorization_code: 'approved' }, null, now), null);
  assert.equal(pendingApproval(400, { error: 'denied' }, null, now), null);
});
test('session API rejects malformed and empty successes', () => {
  for (const raw of ['{', 'null', '{}', '[]', '{"status":42}', '{"status":""}']) assert.throws(() => parseSession(raw));
  assert.deepEqual(parseSession('{"status":"idle"}'), { status: 'idle' });
});
