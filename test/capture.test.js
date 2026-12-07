'use strict';
// Pure functions only: nothing here writes a file, opens a socket or sends a
// request. The answers a service gives are built here, by hand.
const test = require('node:test');
const assert = require('node:assert');
const capture = require('../lib/capture.js');
const { perform } = require('../lib/http-action.js');
const { scrubber } = require('../lib/scrub.js');

const NEW_KEY = 'tok_live_7Qm2ZpR8vT4xLc9A';
const STORED = 'sk_test_9fA3xQ7LmZ2pR8vT';
const SPEC = { path: 'data.token', name: 'SERVICE_TTS_DEV', dest: ['api.example.com'], scope: 'text to speech only' };

const answer = (body, status, type, extraHeaders) => async () => ({
  status: status || 200,
  headers: new Map([['content-type', type || 'application/json']].concat(extraHeaders || [])),
  body: (async function* () { yield Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)); })()
});
const REQ = { url: 'https://api.example.com/keys', method: 'POST', headers: {} };

test('what may be asked for: a path into the answer and a name, one to four of them', () => {
  assert.deepStrictEqual(capture.parseSpec(SPEC).map((s) => [s.path, s.name]), [['data.token', 'SERVICE_TTS_DEV']]);
  assert.strictEqual(capture.parseSpec([SPEC, Object.assign({}, SPEC, { name: 'OTHER', path: 'keys.0.secret' })]).length, 2);
  for (const bad of [[], 'data.token', [null], { name: 'X' }, { path: '', name: 'X' }, { path: 'a..b', name: 'X' },
    { path: 'a b', name: 'X' }, { path: '$.a', name: 'X' }, { path: 'a[0]', name: 'X' }]) {
    assert.throws(() => capture.parseSpec(bad), /capture:/, JSON.stringify(bad));
  }
  assert.throws(() => capture.parseSpec([SPEC, SPEC]), /same name/);
  assert.throws(() => capture.parseSpec([SPEC, SPEC, SPEC, SPEC, SPEC].map((s, i) => Object.assign({}, s, { name: 'K' + i }))), /one to 4/);
});

test('a value is found by its path, through objects and lists, and nowhere else', () => {
  const doc = { data: { token: NEW_KEY, n: 3 }, keys: [{ secret: 'a' }, { secret: NEW_KEY }] };
  assert.strictEqual(capture.pick(doc, 'data.token'), NEW_KEY);
  assert.strictEqual(capture.pick(doc, 'keys.1.secret'), NEW_KEY);
  assert.strictEqual(capture.pick(doc, 'data.missing'), undefined);
  assert.strictEqual(capture.pick(doc, 'keys.x.secret'), undefined);
  assert.strictEqual(capture.pick(doc, 'data.token.deeper'), undefined);
  assert.strictEqual(capture.pick(doc, 'constructor'), undefined, 'only what the answer itself carries');
});

test('the outline of an answer names paths and sizes and carries no value', () => {
  const doc = { data: { token: NEW_KEY, id: 42, live: true, nothing: null }, list: [NEW_KEY, 'b', 'c', 'd', 'e'] };
  const out = capture.outline(doc).join('\n');
  assert.ok(out.includes('data.token: text of ' + NEW_KEY.length + ' characters'));
  assert.ok(out.includes('data.id: number') && out.includes('data.live: boolean') && out.includes('data.nothing: null'));
  assert.ok(out.includes('list: list of 5'));
  assert.ok(!out.includes(NEW_KEY), 'no value in the outline');
});

test('all the keys asked for are taken, or none is', () => {
  const ok = capture.take(JSON.stringify({ data: { token: '  ' + NEW_KEY + ' ' } }), [SPEC]);
  assert.deepStrictEqual(ok, { ok: true, values: { SERVICE_TTS_DEV: NEW_KEY }, paths: { SERVICE_TTS_DEV: 'data.token' } });
  const two = [SPEC, Object.assign({}, SPEC, { name: 'SECOND', path: 'data.other' })];
  const half = capture.take(JSON.stringify({ data: { token: NEW_KEY } }), two);
  assert.strictEqual(half.ok, false);
  assert.match(half.reason, /no key at data\.other \(nothing there\)/);
  assert.ok(Array.isArray(half.outline) && !half.outline.join('\n').includes(NEW_KEY));
  assert.match(capture.take(JSON.stringify({ data: { token: 'short' } }), [SPEC]).reason, /too short/);
  assert.match(capture.take(JSON.stringify({ data: { token: 12345678901 } }), [SPEC]).reason, /not text/);
  assert.match(capture.take('<html>welcome</html>', [SPEC]).reason, /not JSON/);
  assert.strictEqual(capture.take('"just a string"', [SPEC]).ok, false);
});

test('an answer that carries the new key comes back with it masked, plain or encoded, body and headers', async () => {
  const b64 = Buffer.from(NEW_KEY).toString('base64');
  const body = { data: { token: NEW_KEY, echo: 'Bearer ' + NEW_KEY, packed: b64 }, also: STORED };
  let asked = 0;
  const take = (text) => { asked++; return capture.take(text, [SPEC]); };
  const got = await perform(REQ, scrubber({ OLD: STORED }), answer(body, 201, 'application/json', [['location', 'https://api.example.com/keys/' + NEW_KEY]]), false, false, take);
  assert.strictEqual(asked, 1);
  assert.strictEqual(got.status, 201);
  assert.ok(!got.body.includes(NEW_KEY) && !got.body.includes(b64), 'the new key is nowhere in the body');
  assert.ok(got.body.includes('[key:SERVICE_TTS_DEV]'));
  assert.ok(!got.body.includes(STORED) && got.body.includes('[key:OLD]'), 'stored values are still masked');
  assert.ok(!got.headers.location.includes(NEW_KEY) && got.headers.location.includes('[key:SERVICE_TTS_DEV]'));
  assert.strictEqual(got.withheld, undefined);
});

test('when the key is not where it was said to be, the text of the answer is not returned at all', async () => {
  const body = { result: { secret: NEW_KEY } };
  const got = await perform(REQ, scrubber({}), answer(body), false, false, (text) => capture.take(text, [SPEC]));
  assert.strictEqual(got.body, '');
  assert.match(got.withheld.reason, /no key at data\.token/);
  assert.ok(got.withheld.outline.join('\n').includes('result.secret: text of'));
  assert.ok(!JSON.stringify(got).includes(NEW_KEY), 'the new key is nowhere in what comes back');
  const html = await perform(REQ, scrubber({}), answer('<html>' + NEW_KEY + '</html>', 200, 'text/html'), false, false, (text) => capture.take(text, [SPEC]));
  assert.ok(html.body === '' && !JSON.stringify(html).includes(NEW_KEY));
  const broke = await perform(REQ, scrubber({}), answer(body), false, false, () => { throw new Error('boom ' + NEW_KEY); });
  assert.ok(broke.body === '' && !JSON.stringify(broke).includes(NEW_KEY), 'a failure while taking withholds too');
});

test('an answer that made no key is returned as any other, and nothing is looked for in it', async () => {
  let asked = 0;
  const got = await perform(REQ, scrubber({ OLD: STORED }), answer({ error: 'quota exceeded for ' + STORED }, 429), false, false, () => { asked++; return { ok: false }; });
  assert.strictEqual(asked, 0, 'an error answer carries no new key');
  assert.strictEqual(got.status, 429);
  assert.ok(got.body.includes('quota exceeded') && got.body.includes('[key:OLD]') && !got.body.includes(STORED));
  const plain = await perform(REQ, scrubber({}), answer({ ok: true }));
  assert.strictEqual(plain.body, '{"ok":true}', 'without capture nothing changes');
});
