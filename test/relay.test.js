'use strict';
// Pure functions only: nothing here writes a file, opens a socket or sends a request.
const test = require('node:test');
const assert = require('node:assert');
const { webcrypto } = require('node:crypto');
const give = require('../lib/give.js');
const hub = require('../server/hub.js');

const te = (s) => new TextEncoder().encode(s);

// The form's own steps, as its script does them, with WebCrypto.
async function browserKeys(secretHex, id) {
  const ikm = await webcrypto.subtle.importKey('raw', Buffer.from(secretHex, 'hex'), 'HKDF', false, ['deriveKey', 'deriveBits']);
  const enc = await webcrypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: te(id), info: te('keyhold/give/enc/v1') }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const auth = Buffer.from(await webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: te(id), info: te('keyhold/give/auth/v1') }, ikm, 256)).toString('hex');
  return { enc, auth };
}
async function browserOpen(k, id, what, sealed) {
  const raw = Buffer.from(sealed, 'base64');
  return Buffer.from(await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: te(what + ':' + id) }, k.enc, raw.subarray(12))).toString('utf8');
}
async function browserSeal(k, id, what, text) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = Buffer.from(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te(what + ':' + id) }, k.enc, te(text)));
  return Buffer.concat([Buffer.from(iv), ct]).toString('base64');
}

test('the vault and the browser derive the same key and ticket, and read each other', async () => {
  const id = 'a1b2c3d4'; const secret = give.newSecret();
  const v = give.derive(secret, id);
  const b = await browserKeys(secret.toString('hex'), id);
  assert.strictEqual(b.auth, v.auth);
  const meta = JSON.stringify({ name: 'CF_API_TOKEN', why: 'to deploy' });
  assert.strictEqual(await browserOpen(b, id, 'meta', give.seal(v.enc, id, 'meta', meta)), meta);
  const value = 'dummy-value-for-tests-0123456789';
  assert.strictEqual(give.open(v.enc, id, 'value', await browserSeal(b, id, 'value', value)), value);
  // a piece sealed as one thing, or for another request, does not open
  assert.throws(() => give.open(v.enc, id, 'meta', give.seal(v.enc, id, 'value', 'x')));
  assert.throws(() => give.open(v.enc, 'ffffffff', 'value', give.seal(v.enc, id, 'value', 'x')));
  assert.throws(() => give.open(give.derive(give.newSecret(), id).enc, id, 'value', give.seal(v.enc, id, 'value', 'x')));
});

test('the link keeps the secret after the #, where a browser does not send it', () => {
  const secret = give.newSecret();
  const url = new URL(give.link('https://keys.example.org/give/', 'a1b2c3d4', secret));
  assert.strictEqual(url.pathname, '/give/a1b2c3d4');
  assert.strictEqual(url.search, '');
  assert.strictEqual(url.hash, '#' + secret.toString('hex'));
});

test('the hub passes a request and its value along once, and can read neither', () => {
  hub.gives.clear();
  const V = 'f'.repeat(32); const id = 'a1b2c3d4'; const secret = give.newSecret();
  const k = give.derive(secret, id);
  const meta = give.seal(k.enc, id, 'meta', JSON.stringify({ name: 'CF_API_TOKEN' }));
  const t0 = 1000000;
  assert.strictEqual(hub.giveForDevice('POST', V, '', { id, ticket: give.ticketHash(k.auth), meta }, t0)[0], 201);
  assert.strictEqual(hub.giveForDevice('POST', V, '', { id, ticket: 'short', meta }, t0)[0], 400);

  // the form: no ticket, no reading; the right ticket reads what is asked
  assert.strictEqual(hub.giveForOperator('GET', id, true, {}, null, t0)[0], 404);
  const info = hub.giveForOperator('GET', id, true, { 'x-kh-give': k.auth }, null, t0);
  assert.strictEqual(info[0], 200);
  assert.strictEqual(JSON.parse(give.open(k.enc, id, 'meta', info[1].meta)).name, 'CF_API_TOKEN');

  // nothing given yet: the device finds nothing, and the request stays
  assert.deepStrictEqual(hub.giveForDevice('GET', V, id, null, t0), [200, { value: null }]);

  const sealed = give.seal(k.enc, id, 'value', 'dummy-value-for-tests-0123456789');
  assert.strictEqual(hub.giveForOperator('POST', id, false, {}, { ticket: 'wrong', value: sealed }, t0)[0], 404);
  assert.strictEqual(hub.giveForOperator('POST', id, false, {}, { ticket: k.auth, value: sealed }, t0)[0], 200);
  // one use: a second value is not taken, and the form says it was given
  assert.strictEqual(hub.giveForOperator('POST', id, false, {}, { ticket: k.auth, value: sealed }, t0)[0], 409);
  assert.strictEqual(hub.giveForOperator('GET', id, true, { 'x-kh-give': k.auth }, null, t0)[0], 409);

  // another vault cannot fetch it; the right one gets it once, then it is gone
  assert.strictEqual(hub.giveForDevice('GET', 'e'.repeat(32), id, null, t0)[0], 404);
  const got = hub.giveForDevice('GET', V, id, null, t0);
  assert.strictEqual(give.open(k.enc, id, 'value', got[1].value), 'dummy-value-for-tests-0123456789');
  assert.strictEqual(hub.giveForDevice('GET', V, id, null, t0)[0], 404);
  assert.strictEqual(hub.giveForOperator('GET', id, true, { 'x-kh-give': k.auth }, null, t0)[0], 404);
  // what the hub held never contained the name or the value in the clear
  assert.ok(!meta.includes('CF_API_TOKEN') && !sealed.includes('dummy'));
});

test('a request closes after fifteen minutes, or after five wrong tickets, whichever comes first', () => {
  hub.gives.clear();
  const V = 'f'.repeat(32); const secret = give.newSecret();
  const mk = (id, at) => { const k = give.derive(secret, id); hub.giveForDevice('POST', V, '', { id, ticket: give.ticketHash(k.auth), meta: give.seal(k.enc, id, 'meta', '{}') }, at); return k; };
  const t0 = 5000000;
  const a = mk('aaaaaaaa', t0);
  assert.strictEqual(hub.giveForOperator('GET', 'aaaaaaaa', true, { 'x-kh-give': a.auth }, null, t0 + 14 * 60 * 1000)[0], 200);
  assert.strictEqual(hub.giveForOperator('GET', 'aaaaaaaa', true, { 'x-kh-give': a.auth }, null, t0 + 15 * 60 * 1000 + 1)[0], 404);
  const b = mk('bbbbbbbb', t0);
  for (let i = 0; i < 5; i++) assert.strictEqual(hub.giveForOperator('GET', 'bbbbbbbb', true, { 'x-kh-give': 'guess' + i }, null, t0)[0], 404);
  assert.strictEqual(hub.giveForOperator('GET', 'bbbbbbbb', true, { 'x-kh-give': b.auth }, null, t0)[0], 404);
  // a withdrawn request is gone
  const d = mk('dddddddd', t0);
  assert.strictEqual(hub.giveForDevice('DELETE', V, 'dddddddd', null, t0)[0], 200);
  assert.strictEqual(hub.giveForOperator('GET', 'dddddddd', true, { 'x-kh-give': d.auth }, null, t0)[0], 404);
});

test('the form page is served with a policy that lets only its own script run', () => {
  const out = hub.route('GET', '/give/a1b2c3d4', {}, '', {});
  assert.strictEqual(out[0], 200);
  assert.strictEqual(out[2], 'html');
  assert.ok(out[1].includes('<script>') && !/src=/.test(out[1]));
  assert.strictEqual(hub.route('GET', '/give/not-an-id', {}, '', {})[0], 404);
});
