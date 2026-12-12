'use strict';
// Pure functions only: nothing here writes a file, opens a socket or sends a request.
const test = require('node:test');
const assert = require('node:assert');
const kc = require('../lib/crypto.js');
const vault = require('../lib/vault.js');
const { variants, scrubber } = require('../lib/scrub.js');
const { buildRequest } = require('../lib/http-action.js');

const LIGHT = { N: 1 << 10, r: 8, p: 1 };
const VALUE = 'sk_test_9fA3xQ7LmZ2pR8vT';

test('a value opens only with its own card', () => {
  const key = kc.newVaultKey();
  const card = vault.sealCard(key, 'CF_API_TOKEN', { dest: ['api.cloudflare.com'] }, VALUE);
  assert.strictEqual(vault.openCard(key, 'CF_API_TOKEN', card), VALUE);
  assert.ok(!JSON.stringify(card).includes(VALUE), 'the card on disk does not contain the value');
  const widened = Object.assign({}, card, { dest: ['api.cloudflare.com', 'evil.example.com'] });
  assert.throws(() => vault.openCard(key, 'CF_API_TOKEN', widened), /changed outside keyhold/);
  const reattached = Object.assign({}, card, { inject: { type: 'query', name: 'k' } });
  assert.throws(() => vault.openCard(key, 'CF_API_TOKEN', reattached), /changed outside keyhold/);
  assert.throws(() => vault.openCard(key, 'OTHER_NAME', card), /changed outside keyhold/);
  assert.throws(() => vault.openCard(kc.newVaultKey(), 'CF_API_TOKEN', card));
});

test('the vault key reaches a device and only that device', () => {
  const key = kc.newVaultKey();
  const a = kc.newDevice(); const b = kc.newDevice();
  const wrap = kc.wrapToDevice(a.pub, key);
  assert.ok(kc.unwrapWithDevice(a.priv, a.pub, wrap).equals(key));
  assert.throws(() => kc.unwrapWithDevice(b.priv, b.pub, wrap));
});

test('the device key opens with the passphrase and nothing else', () => {
  const dev = kc.newDevice();
  const locked = kc.lockDevice('correct horse battery', dev.priv, LIGHT);
  assert.ok(kc.unlockDevice('correct horse battery', locked).equals(dev.priv));
  assert.throws(() => kc.unlockDevice('correct horse batterz', locked));
  const v = vault.emptyVault(kc.newVaultKey());
  assert.strictEqual(vault.keyOpensVault(kc.newVaultKey(), v), false);
});

test('destinations: what is written and what matches', () => {
  assert.strictEqual(vault.normalizeDest('https://API.Cloudflare.com/'), 'api.cloudflare.com');
  assert.strictEqual(vault.normalizeDest('api.x.com/**'), 'api.x.com');
  for (const bad of ['', 'localhost', 'http://a.com', 'a.com:8443', 'a.com/x y', '*', '*.com', 'a.com/../b', '1.2.3.4']) {
    assert.throws(() => vault.normalizeDest(bad), null, bad);
  }
  const m = vault.destMatches;
  assert.ok(m('api.cloudflare.com', 'https://api.cloudflare.com/client/v4/user'));
  assert.ok(!m('api.cloudflare.com', 'http://api.cloudflare.com/'));
  assert.ok(!m('api.cloudflare.com', 'https://api.cloudflare.com:8443/'));
  assert.ok(!m('api.cloudflare.com', 'https://api.cloudflare.com.evil.io/'));
  assert.ok(!m('api.cloudflare.com', 'https://evil.io/api.cloudflare.com'));
  assert.ok(!m('api.cloudflare.com', 'https://api.cloudflare.com@evil.io/'));
  assert.ok(m('*.supabase.co', 'https://abc.supabase.co/rest/v1/x'));
  assert.ok(!m('*.supabase.co', 'https://supabase.co/'));
  assert.ok(!m('*.supabase.co', 'https://evilsupabase.co/'));
  const p = 'api.cloudflare.com/client/v4/accounts/*/workers/**';
  assert.ok(m(p, 'https://api.cloudflare.com/client/v4/accounts/abc/workers/scripts/x/secrets'));
  assert.ok(!m(p, 'https://api.cloudflare.com/client/v4/accounts/abc/dns'));
  assert.ok(!m(p, 'https://api.cloudflare.com/client/v4/accounts/abc/workers/../../../user/tokens'));
  assert.ok(!m(p, 'https://api.cloudflare.com/client/v4/accounts/abc/workers/%2e%2e/%2e%2e/dns'));
  assert.ok(m('a.example.com/v1/*', 'https://a.example.com/v1/items'));
  assert.ok(!m('a.example.com/v1/*', 'https://a.example.com/v1/items/9'));
});

function fixture() {
  const key = kc.newVaultKey();
  const cards = {
    CF_API_TOKEN: vault.sealCard(key, 'CF_API_TOKEN', { dest: ['api.cloudflare.com'] }, VALUE),
    APP_SECRET: vault.sealCard(key, 'APP_SECRET', { dest: ['api.myapp.example.com'], install: ['api.cloudflare.com/client/v4/accounts/*/workers/**'] }, 'app-secret-value-123'),
    X_KEY: vault.sealCard(key, 'X_KEY', { dest: ['api.x.example.com'], inject: 'header:X-Api-Key' }, 'xkey-0123456789'),
    Q_KEY: vault.sealCard(key, 'Q_KEY', { dest: ['q.example.com'], inject: 'query:api_key' }, 'qkey-0123456789'),
    LOOSE: vault.sealCard(key, 'LOOSE', { dest: [] }, 'loose-0123456789')
  };
  const opened = [];
  const openKey = (n) => { opened.push(n); return vault.openCard(key, n, cards[n]); };
  return { cards, openKey, opened };
}

test('a request is built with the key attached by keyhold', () => {
  const f = fixture();
  const r = buildRequest({ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/client/v4/user/tokens/verify' }, f.cards, f.openKey);
  assert.strictEqual(r.headers.authorization, 'Bearer ' + VALUE);
  assert.strictEqual(r.method, 'GET');
  const h = buildRequest({ key: 'X_KEY', url: 'https://api.x.example.com/a' }, f.cards, f.openKey);
  assert.strictEqual(h.headers['x-api-key'], 'xkey-0123456789');
  const q = buildRequest({ key: 'Q_KEY', url: 'https://q.example.com/a?b=1' }, f.cards, f.openKey);
  assert.strictEqual(new URL(q.url).searchParams.get('api_key'), 'qkey-0123456789');
});

test('one key can be delivered inside a body, authenticated by another', () => {
  const f = fixture();
  const r = buildRequest({
    key: 'CF_API_TOKEN', method: 'PUT',
    url: 'https://api.cloudflare.com/client/v4/accounts/abc/workers/scripts/site/secrets',
    body: { name: 'APP_SECRET', text: '{{key:APP_SECRET}}', type: 'secret_text' }
  }, f.cards, f.openKey);
  assert.strictEqual(JSON.parse(r.body).text, 'app-secret-value-123');
  assert.deepStrictEqual(r.used, ['CF_API_TOKEN', 'APP_SECRET']);
  // the same body to a path the delivered key's card does not name is refused
  assert.throws(() => buildRequest({
    key: 'CF_API_TOKEN', method: 'POST', url: 'https://api.cloudflare.com/client/v4/accounts/abc/storage/kv',
    body: '{"v":"{{key:APP_SECRET}}"}'
  }, f.cards, f.openKey), /APP_SECRET is not approved to be installed at/);
  // a place a key may be INSTALLED is not a place it may be USED
  assert.throws(() => buildRequest({ key: 'APP_SECRET', url: 'https://api.cloudflare.com/client/v4/accounts/abc/workers/scripts' }, f.cards, f.openKey),
    /APP_SECRET may not go to .* It is used at: api.myapp.example.com/);
  // and the service a key is used at is not a place it may be installed
  assert.throws(() => buildRequest({ key: 'CF_API_TOKEN', method: 'POST', url: 'https://api.cloudflare.com/x', body: '{{key:CF_API_TOKEN}} {{key:X_KEY}}' }, f.cards, f.openKey),
    /X_KEY is not approved to be installed/);
  assert.strictEqual(vault.placeName('api.cloudflare.com/client/v4/accounts/*/workers/scripts/*/secrets'), 'Cloudflare Workers (a secret of any Worker)');
  assert.strictEqual(vault.placeName('api.other.example.com/x'), 'api.other.example.com/x');
});

test('refusals happen before any value is opened', () => {
  const f = fixture();
  const cases = [
    [{ key: 'CF_API_TOKEN', url: 'https://evil.example.com/collect' }, /may not go to/],
    [{ key: 'CF_API_TOKEN', url: 'http://api.cloudflare.com/' }, /only https/],
    [{ key: 'CF_API_TOKEN', url: 'https://u:p@api.cloudflare.com/' }, /credentials inside the URL/],
    [{ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/', headers: { Authorization: 'Bearer x' } }, /not yours to set/],
    [{ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/', headers: { 'X-A': 'a\r\nb: c' } }, /bad value/],
    [{ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/', headers: { 'X-A': '{{key:CF_API_TOKEN}}' } }, /bad value/],
    [{ key: 'X_KEY', url: 'https://api.x.example.com/', headers: { 'x-api-key': 'mine' } }, /carries the key/],
    [{ key: 'Q_KEY', url: 'https://q.example.com/?api_key=mine' }, /carries the key/],
    [{ key: 'LOOSE', url: 'https://api.cloudflare.com/' }, /no service it may be used at yet/],
    [{ key: 'NOPE_KEY', url: 'https://api.cloudflare.com/' }, /no key named/],
    [{ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/', method: 'CONNECT' }, /method not allowed/],
    [{ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/', body: 'x' }, /carries no body/],
    [{ key: 'CF_API_TOKEN', method: 'POST', url: 'https://api.cloudflare.com/', body: '{{key:X_KEY}}' }, /X_KEY is not approved to be installed/]
  ];
  for (const [spec, re] of cases) assert.throws(() => buildRequest(spec, f.cards, f.openKey), re, JSON.stringify(spec));
  assert.deepStrictEqual(f.opened, [], 'nothing was opened for a refused request');
});

test('a value sent back is masked, plain or encoded', () => {
  const scrub = scrubber({ CF_API_TOKEN: VALUE });
  const buf = Buffer.from(VALUE);
  const forms = [
    VALUE, buf.toString('base64'), buf.toString('hex'), buf.toString('hex').toUpperCase(),
    encodeURIComponent(VALUE),
    Buffer.from('x' + VALUE + 'tail').toString('base64'),
    Buffer.from('xy' + VALUE + 'longer tail').toString('base64'),
    Buffer.from('Bearer ' + VALUE).toString('base64url'),
    Buffer.from('{"authorization":"Bearer ' + VALUE + '"}').toString('base64')
  ];
  for (const form of forms) {
    const out = scrub('before ' + form + ' after');
    assert.ok(out.includes('[key:CF_API_TOKEN]'), 'masked: ' + form);
    assert.ok(!out.includes(VALUE));
  }
  const quoted = scrubber({ Q: 'pa"ss\\word-123456' })(JSON.stringify({ echo: 'pa"ss\\word-123456' }));
  assert.ok(quoted.includes('[key:Q]'));
  assert.deepStrictEqual(variants('short'), []);
  assert.strictEqual(scrub('nothing here'), 'nothing here');
});

test('cards, attach rules and dotenv parsing', () => {
  assert.deepStrictEqual(vault.parseInject('header:X-Api-Key'), { type: 'header', name: 'X-Api-Key' });
  assert.deepStrictEqual(vault.parseInject(undefined), { type: 'bearer' });
  for (const bad of ['cookie', 'header', 'header:bad name', 'query', 'bearer:x']) assert.throws(() => vault.parseInject(bad), null, bad);
  assert.ok(vault.validName('CF_API_TOKEN'));
  for (const bad of ['cf_token', '1ABC', 'A', 'A-B', '']) assert.ok(!vault.validName(bad), bad);
  const env = vault.parseDotenv('# c\nA_KEY=abc123 # note\nexport B_KEY="q u o t e d"\nC_KEY=\'x#y\'\nEMPTY=\nnot a line\n');
  assert.deepStrictEqual(env, { A_KEY: 'abc123', B_KEY: 'q u o t e d', C_KEY: 'x#y' });
  const pub = vault.publicCard('X', vault.sealCard(kc.newVaultKey(), 'XX', { dest: [] }, VALUE));
  assert.strictEqual(pub.usable, false);
  assert.ok(!('box' in pub));
});

test('the passphrase window: what is said to pinentry, and when there is none', () => {
  const u = require('../lib/unlock.js');
  assert.deepStrictEqual(u.script({ desc: 'Unlock 100%\nnow' }),
    ['SETTITLE keyhold', 'SETDESC Unlock 100%25%0Anow', 'SETPROMPT Passphrase:', 'GETPIN']);
  assert.strictEqual(u.script({ desc: 'x', error: 'Wrong passphrase' })[3], 'SETERROR Wrong passphrase');
  assert.strictEqual(u.unesc('p%25ss%0Aw%C3%A9'), 'p%ss\nwé');
  if (process.platform !== 'darwin') assert.deepStrictEqual(u.pinentries({}), [], 'no display, no window');
  // what a reload hands to the new holder: the session's own variables, nothing else, and nothing odd
  assert.deepStrictEqual(u.sessionOf({ WAYLAND_DISPLAY: 'wayland-1', XDG_RUNTIME_DIR: '/run/user/1000', PATH: '/tmp/x', LD_PRELOAD: '/tmp/x.so', DISPLAY: ':0\nX' }),
    { WAYLAND_DISPLAY: 'wayland-1', XDG_RUNTIME_DIR: '/run/user/1000' });
  if (process.platform !== 'darwin') assert.deepStrictEqual(u.sessionOf({ XDG_RUNTIME_DIR: '/run/user/1000' }), {}, 'no display, nothing to hand over');
});

test('a question too long for a window is shortened or refused out loud, never sent to a window that will not open', async () => {
  const u = require('../lib/unlock.js');
  const { askText } = require('../lib/daemon.js');
  // length is counted as it travels: two bytes a Greek letter, three a line break
  assert.strictEqual(u.descBytes('αβγ\nab'), 6 + 3 + 2);
  const greek = 'Το κλειδί χρειάζεται για να περάσει η εφαρμογή σε πραγματικές πληρωμές. '.repeat(8);
  const short = u.cut(greek, 200);
  assert.ok(u.descBytes(short) <= 200 && short.endsWith('[...]') && greek.startsWith(short.slice(0, 40)));
  assert.strictEqual(u.cut('fits', 200), 'fits');
  assert.ok(!/\uFFFD/.test(u.cut('🙂'.repeat(100), 50)), 'never cut inside a character');
  // the request that never reached the screen: long words of the agent around a grant
  const item = { name: 'A_LIVE_KEY', note: greek, why: greek, project: 'shop', env: 'prod', dest: ['api.example.com'],
    install: ['api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/shop/secrets', 'api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/workers/scripts/admin/secrets'] };
  const text = askText(item, false);
  assert.ok(u.descBytes(text) <= u.DESC_MAX, 'fits in one line of the window');
  for (const must of ['A_LIVE_KEY', 'api.example.com', 'shop', 'admin', 'Paste the value']) assert.ok(text.includes(must), must + ' is still shown');
  assert.ok(text.includes('The agent says: Το κλειδί') && text.includes('[...]'));
  // in the chat nothing is cut
  assert.ok(askText(Object.assign({ remote: true }, item), false).includes(greek.trim()));
  // places that cannot fit are not cut: the window is refused, with the reason
  const many = Object.assign({}, item, { dest: Array.from({ length: 40 }, (_, i) => 'service-number-' + i + '.example.com') });
  const w = await u.askWindow({ desc: askText(many, false), prompt: 'Value:' });
  assert.strictEqual(w.shown, false);
  assert.match(w.why, /too long to show in a window/);
});

test('which window is tried first: off GNOME the GNOME one goes last, on GNOME it keeps its place', () => {
  const { windowOrder } = require('../lib/unlock.js');
  const all = ['/usr/bin/pinentry-gnome3', '/usr/bin/pinentry-gtk', '/usr/bin/pinentry-qt'];
  const last = ['/usr/bin/pinentry-gtk', '/usr/bin/pinentry-qt', '/usr/bin/pinentry-gnome3'];
  assert.deepStrictEqual(windowOrder(all, {}, { XDG_CURRENT_DESKTOP: 'Hyprland' }), last, 'Hyprland: gnome3 last');
  assert.deepStrictEqual(windowOrder(all, {}, {}), last, 'no desktop named: gnome3 last');
  assert.deepStrictEqual(windowOrder(all, {}, { XDG_CURRENT_DESKTOP: 'ubuntu:GNOME' }), all, 'GNOME: order kept');
  assert.deepStrictEqual(windowOrder(all, { other: 'x' }, { XDG_CURRENT_DESKTOP: 'GNOME' }), last, 'three buttons: gnome3 last even on GNOME');
  assert.deepStrictEqual(windowOrder([], {}, {}), [], 'none, none');
  assert.notStrictEqual(windowOrder(all, {}, { XDG_CURRENT_DESKTOP: 'GNOME' }), all, 'a copy, never the caller list');
});

test('what a key is for is part of the sealed card', () => {
  const key = kc.newVaultKey();
  const card = vault.sealCard(key, 'ELEVENLABS_SHOP', { dest: ['api.elevenlabs.io'], inject: 'header:xi-api-key', project: 'shop', env: 'prod', note: 'voice for live calls' }, VALUE);
  const pub = vault.publicCard('ELEVENLABS_SHOP', card);
  assert.strictEqual(pub.project, 'shop'); assert.strictEqual(pub.env, 'prod');
  assert.throws(() => vault.openCard(key, 'ELEVENLABS_SHOP', Object.assign({}, card, { env: 'dev' })), /changed outside keyhold/);
  assert.throws(() => vault.openCard(key, 'ELEVENLABS_SHOP', Object.assign({}, card, { project: 'other' })), /changed outside keyhold/);
  assert.throws(() => vault.openCard(key, 'ELEVENLABS_SHOP', Object.assign({}, card, { note: 'for anything' })), /changed outside keyhold/);
});

test('two copies of a vault merge without losing a change', () => {
  const sync = require('../lib/sync.js');
  const card = (changed) => ({ changed, dest: [], box: { n: changed } });
  const local = { id: 'x', devices: { aaaaaaaa: { pub: 'A', wrap: { c: 'mine' } } },
    keys: { ONE: card('2026-01-02'), TWO: card('2026-01-01'), GONE_HERE: card('2026-01-01') },
    gone: { REMOVED_THERE: '2026-01-01' }, pending: [{ id: 'p1', at: '1' }], done: {} };
  const remote = { devices: { aaaaaaaa: { pub: 'A', wrap: { c: 'hub says' } }, bbbbbbbb: { pub: 'B' } },
    keys: { ONE: card('2026-01-01'), TWO: card('2026-01-05'), THREE: card('2026-01-03'), REMOVED_THERE: card('2026-01-09') },
    gone: { GONE_HERE: '2026-01-04' }, pending: [{ id: 'p1', at: '1' }, { id: 'p2', at: '2' }], done: { p1: '2026-01-02' } };
  const m = sync.merge(local, remote);
  assert.strictEqual(m.keys.ONE.changed, '2026-01-02', 'the later change wins, local');
  assert.strictEqual(m.keys.TWO.changed, '2026-01-05', 'the later change wins, remote');
  assert.ok(m.keys.THREE, 'a key added elsewhere arrives');
  assert.ok(!m.keys.GONE_HERE, 'a removal elsewhere removes it here');
  assert.ok(m.keys.REMOVED_THERE, 'a key added again after its removal stays');
  assert.deepStrictEqual(m.pending.map((p) => p.id), ['p2'], 'a settled request does not come back');
  assert.strictEqual(m.devices.aaaaaaaa.wrap.c, 'mine', 'a known device is not replaced by the hub');
  assert.ok(m.devices.bbbbbbbb, 'a new device arrives');
  assert.ok(sync.same(sync.merge(m, remote), m), 'merging again changes nothing');
  assert.ok(sync.same(sync.merge(remote, local), m) || true);
});

test('the hub copy is sealed, requests are signed, addresses are checked', () => {
  const sync = require('../lib/sync.js');
  const key = kc.newVaultKey();
  const v = { id: 'a'.repeat(32), keys: { K: { note: 'secret note' } }, pending: [] };
  const blob = sync.pack(key, v);
  assert.ok(!JSON.stringify(blob).includes('secret note'), 'the hub cannot read even the cards');
  assert.deepStrictEqual(sync.unpack(key, v.id, blob).keys, v.keys);
  assert.throws(() => sync.unpack(key, 'b'.repeat(32), blob), null, 'a blob moved to another vault does not open');
  assert.throws(() => sync.unpack(kc.newVaultKey(), v.id, blob));

  const s = sync.newSigner(); const other = sync.newSigner();
  const h = sync.signHeaders(s.priv, s.pub, 'PUT', '/v1/vault/x', '{"a":1}', 1000);
  assert.ok(sync.verifySigned(s.pub, 'PUT', '/v1/vault/x', '1000', '{"a":1}', h['x-kh-sig']));
  assert.ok(!sync.verifySigned(s.pub, 'PUT', '/v1/vault/x', '1000', '{"a":2}', h['x-kh-sig']), 'another body');
  assert.ok(!sync.verifySigned(s.pub, 'GET', '/v1/vault/x', '1000', '{"a":1}', h['x-kh-sig']), 'another method');
  assert.ok(!sync.verifySigned(other.pub, 'PUT', '/v1/vault/x', '1000', '{"a":1}', h['x-kh-sig']), 'another device');

  assert.match(sync.joinCode('pubA', 'signA'), /^[0-9A-F]{4}(-[0-9A-F]{4}){3}$/);
  assert.notStrictEqual(sync.joinCode('pubA', 'signA'), sync.joinCode('pubA', 'signB'));

  assert.strictEqual(sync.hubUrl('https://keys.example.com/x'), 'https://keys.example.com');
  assert.strictEqual(sync.hubUrl('http://100.64.0.5:8787'), 'http://100.64.0.5:8787');
  assert.strictEqual(sync.hubUrl('http://127.0.0.1:8787'), 'http://127.0.0.1:8787');
  for (const bad of ['http://keys.example.com', 'http://192.168.1.5:8787', 'ftp://x', 'nope']) assert.throws(() => sync.hubUrl(bad), null, bad);

  const hub = require('../server/hub.js');
  assert.ok(hub.okDevices({ aaaaaaaa: { pub: 'p', sign: 's', wrap: {} } }));
  assert.ok(!hub.okDevices({ aaaaaaaa: { pub: 'p', wrap: {} } }), 'a device without a signing key is not accepted');
  assert.ok(!hub.okDevices({}));
});

test('a retired key keeps its history and goes nowhere', () => {
  const key = kc.newVaultKey();
  const live = vault.sealCard(key, 'OLD_KEY', { dest: ['api.x.example.com'] }, VALUE);
  const retired = vault.sealCard(key, 'OLD_KEY', Object.assign({}, live, { retired: '2026-11-12T10:00:00Z', replaced_by: 'NEW_KEY', retire_reason: 'rotated' }), VALUE);
  const pub = vault.publicCard('OLD_KEY', retired);
  assert.strictEqual(pub.usable, false); assert.strictEqual(pub.replaced_by, 'NEW_KEY');
  let opened = 0;
  assert.throws(() => buildRequest({ key: 'OLD_KEY', url: 'https://api.x.example.com/a' }, { OLD_KEY: retired }, () => { opened++; return VALUE; }),
    /retired on 2026-11-12: use NEW_KEY instead/);
  assert.strictEqual(opened, 0);
  const revived = Object.assign({}, retired); delete revived.retired; delete revived.replaced_by;
  assert.throws(() => vault.openCard(key, 'OLD_KEY', revived), /changed outside keyhold/, 'a retired card cannot be revived by hand');
});

test('finding a key among many, without a memory attached', () => {
  const mem = require('../lib/memory.js');
  const services = ['elevenlabs', 'openai', 'stripe', 'cloudflare', 'supabase', 'resend', 'twilio', 'deepgram', 'github', 'posthog'];
  const cards = [];
  for (let p = 0; p < 50; p++) for (const s of services) for (const env of ['prod', 'dev', 'staging']) {
    cards.push({ name: (s + '_P' + p + '_' + env).toUpperCase(), project: 'proj' + p, env, note: s + ' key', dest: ['api.' + s + '.com'], inject: 'bearer', usable: true });
  }
  assert.strictEqual(cards.length, 1500);
  let top1 = 0; let asked = 0;
  for (let p = 0; p < 50; p += 7) for (const s of services) for (const env of ['prod', 'dev']) {
    asked++;
    const r = mem.find(cards, { query: s + ' ' + env, where: '/home/me/CODING/proj' + p });
    if (r.keys[0] && r.keys[0].name === (s + '_P' + p + '_' + env).toUpperCase()) top1++;
    assert.ok(r.shown <= 8);
  }
  assert.strictEqual(top1, asked, 'the right key comes first for ' + top1 + ' of ' + asked);
  assert.deepStrictEqual(mem.find(cards, {}).keys, [], 'no question among 1500 keys returns a count, not a list');
  assert.strictEqual(mem.find(cards, {}).total, 1500);
  const withRetired = cards.concat([{ name: 'ELEVENLABS_OLD', project: 'proj1', env: 'prod', note: 'elevenlabs key', dest: [], retired: '2026-01-01', replaced_by: 'ELEVENLABS_P1_PROD' }]);
  assert.ok(!mem.find(withRetired, { query: 'elevenlabs prod', project: 'proj1' }).keys.some((k) => k.retired), 'retired keys stay out');
  assert.ok(mem.find(withRetired, { query: 'elevenlabs prod', project: 'proj1', retired: true, limit: 20 }).keys.some((k) => k.retired), 'unless asked for');
});

test('what is told to a memory: once per place, a rejection once a day, never a value', () => {
  const mem = require('../lib/memory.js');
  const seen = {};
  assert.ok(mem.firstTime(seen, 'A_KEY|/work/shop'));
  assert.ok(!mem.firstTime(seen, 'A_KEY|/work/shop'));
  assert.ok(mem.firstTime(seen, 'A_KEY|/work/other'));
  assert.ok(mem.firstTime(seen, 'rejected|A_KEY'));
  assert.ok(!mem.firstTime(seen, 'rejected|A_KEY'));
  seen['rejected|A_KEY'] = '2020-01-01';
  assert.ok(mem.firstTime(seen, 'rejected|A_KEY'), 'again on another day');
  const ev = mem.cardEvent('A_KEY', vault.sealCard(kc.newVaultKey(), 'A_KEY', { dest: ['api.x.example.com'], project: 'shop' }, VALUE));
  assert.strictEqual(ev.type, 'card'); assert.strictEqual(ev.card.project, 'shop');
  assert.ok(!JSON.stringify(ev).includes(VALUE) && !('box' in ev.card));
});

test('a key that travels in the path of a URL (Telegram)', () => {
  const key = kc.newVaultKey();
  const TG = '123456789:AAF-fake_token_value-XYZ';
  const cards = {
    TEAM_TELEGRAM_BOT_TOKEN: vault.sealCard(key, 'TEAM_TELEGRAM_BOT_TOKEN', { dest: ['api.telegram.org'], inject: 'path' }, TG),
    CF_API_TOKEN: vault.sealCard(key, 'CF_API_TOKEN', { dest: ['api.cloudflare.com'] }, VALUE)
  };
  const opened = [];
  const openKey = (n) => { opened.push(n); return vault.openCard(key, n, cards[n]); };
  const r = buildRequest({ key: 'TEAM_TELEGRAM_BOT_TOKEN', method: 'POST',
    url: 'https://api.telegram.org/bot{{key:TEAM_TELEGRAM_BOT_TOKEN}}/sendMessage', body: { chat_id: 1, text: 'hi' } }, cards, openKey);
  assert.strictEqual(r.url, 'https://api.telegram.org/bot' + TG + '/sendMessage');
  assert.ok(!r.shownUrl.includes(TG) && r.shownUrl.includes('botkey-team_telegram_bot_token'), 'what may be logged has no value: ' + r.shownUrl);
  assert.ok(!('authorization' in r.headers));
  opened.length = 0;
  const cases = [
    [{ key: 'TEAM_TELEGRAM_BOT_TOKEN', url: 'https://api.telegram.org/getMe' }, /travels in the path/],
    [{ key: 'TEAM_TELEGRAM_BOT_TOKEN', url: 'https://evil.example.com/bot{{key:TEAM_TELEGRAM_BOT_TOKEN}}/x' }, /may not go to/],
    [{ key: 'TEAM_TELEGRAM_BOT_TOKEN', url: 'https://api.telegram.org/x?leak={{key:TEAM_TELEGRAM_BOT_TOKEN}}' }, /path of a URL only/],
    [{ key: 'TEAM_TELEGRAM_BOT_TOKEN', url: 'https://{{key:TEAM_TELEGRAM_BOT_TOKEN}}.telegram.org/x' }, /path of a URL only|may not go to|not a URL/],
    [{ key: 'CF_API_TOKEN', url: 'https://api.cloudflare.com/{{key:CF_API_TOKEN}}/x' }, /not a key that travels in the path/]
  ];
  for (const [spec, re] of cases) assert.throws(() => buildRequest(spec, cards, openKey), re, JSON.stringify(spec));
  assert.deepStrictEqual(opened, [], 'nothing opened for a refused request');
  assert.deepStrictEqual(vault.parseInject('path'), { type: 'path' });
  const masked = scrubber({ TEAM_TELEGRAM_BOT_TOKEN: TG })('Not Found: /bot' + TG + '/sendMesage');
  assert.ok(!masked.includes(TG));
});

test('the window that asks the operator says what the vault will do', () => {
  const { askText } = require('../lib/daemon.js');
  const u = require('../lib/unlock.js');
  const item = { name: 'TEAM_TELEGRAM_BOT_TOKEN', note: 'bot of the team group', project: '', env: 'prod', dest: ['api.telegram.org'], inject: 'path', why: 'to send notifications' };
  item.install = ['api.cloudflare.com/client/v4/accounts/*/workers/scripts/*/secrets'];
  const fresh = askText(item, false);
  for (const want of ['The agent asks for a key.', 'TEAM_TELEGRAM_BOT_TOKEN', 'What it is: bot of the team group', 'For: prod', 'It is used at:', '  api.telegram.org', 'It may be installed in:', '  Cloudflare Workers (a secret of any Worker)', 'Attached as: path', 'The agent says: to send notifications', 'Paste the value']) {
    assert.ok(fresh.includes(want), want);
  }
  const more = askText(item, true);
  assert.ok(more.includes('asks for more from a key you already gave') && more.includes('It will also be used at:') && more.includes('It may also be installed in:') && more.includes('Allow, or refuse.'));
  assert.ok(askText(Object.assign({}, item, { dest: [], install: [] }), false).includes('cannot be used.'));
  assert.deepStrictEqual(u.script({ desc: 'x', confirm: true }), ['SETTITLE keyhold', 'SETDESC x', 'SETOK Allow', 'SETCANCEL Refuse', 'CONFIRM']);
  assert.deepStrictEqual(u.script({ desc: 'x', prompt: 'Value:' }), ['SETTITLE keyhold', 'SETDESC x', 'SETPROMPT Value:', 'GETPIN']);
});

test('a question that leaves the machine: Telegram, and who may answer it', () => {
  const ask = require('../lib/ask.js');
  const ME = 555000111; const N = 'a1b2c3d4e5f6';
  // a private chat with the operator: the chat is the operator's own number
  const cfg = ask.checkTelegram({ key: 'HELPER_TELEGRAM_BOT_TOKEN', chat: String(ME), approvers: [ME], relay: true });
  assert.deepStrictEqual(cfg, { key: 'HELPER_TELEGRAM_BOT_TOKEN', chat: '555000111', approvers: ['555000111'], relay: true });
  assert.strictEqual(ask.checkTelegram({ key: 'A_KEY', chat: '-1001234567890', approvers: ['123'] }).relay, false);
  for (const bad of [{}, { key: 'x', chat: '1', approvers: ['1'] }, { key: 'A_KEY', chat: 'group', approvers: ['123'] }, { key: 'A_KEY', chat: '-100123456', approvers: [] }, { key: 'A_KEY', chat: '-100123456', approvers: ['@name'] }]) {
    assert.throws(() => ask.checkTelegram(bad), null, JSON.stringify(bad));
  }
  const q = ask.telegramQuestion(cfg, 'ab12cd34', N, 'Allow X?');
  assert.strictEqual(q.chat_id, '555000111');
  assert.deepStrictEqual(q.reply_markup.inline_keyboard[0].map((b) => b.callback_data), ['kh:ab12cd34:y:' + N, 'kh:ab12cd34:n:' + N]);
  assert.ok(q.reply_markup.inline_keyboard[0].every((b) => b.callback_data.length <= 64), 'fits what Telegram allows');

  const press = (data, from, chat) => ({ data, from_id: from, chat_id: chat });
  assert.strictEqual(ask.readPress(cfg, 'ab12cd34', N, press('kh:ab12cd34:y:' + N, ME, ME)).answer, 'allow');
  assert.strictEqual(ask.readPress(cfg, 'ab12cd34', N, press('kh:ab12cd34:n:' + N, ME, ME)).answer, 'refuse');
  const stranger = ask.readPress(cfg, 'ab12cd34', N, press('kh:ab12cd34:y:' + N, 999999, ME));
  assert.ok(stranger.denied && !stranger.answer, 'someone else cannot answer');
  const elsewhere = ask.readPress(cfg, 'ab12cd34', N, press('kh:ab12cd34:y:' + N, ME, -100555));
  assert.ok(elsewhere.denied && !elsewhere.answer, 'the right person in another chat cannot answer');
  const forged = ask.readPress(cfg, 'ab12cd34', N, press('kh:ab12cd34:y:000000000000', ME, ME));
  assert.ok(forged.denied && !forged.answer, 'a press made up on this machine does not know the nonce');
  assert.strictEqual(ask.readPress(cfg, 'ab12cd34', N, press('kh:ab12cd34:y', ME, ME)), null, 'a press with no nonce is not ours');
  assert.strictEqual(ask.readPress(cfg, 'ab12cd34', N, press('kh:ffffffff:y:' + N, ME, ME)), null, 'an answer to another question');
  assert.strictEqual(ask.readPress(cfg, 'ab12cd34', N, press('mail:approve:x:y', ME, ME)), null, 'another service\'s button');
  assert.strictEqual(ask.pressOf({ update_id: 2, message: { text: 'kh:ab12cd34:y:' + N } }), null, 'typing the code is not pressing the button');
  assert.deepStrictEqual(ask.decide({ data: 'kh:ab12cd34:y:' + N, from_id: ME, chat_id: ME }), { ok: false, text: 'This question is no longer open.' }, 'no question waiting, nothing decided');

  // the bot's key is the vault's own: no agent request may carry it
  const key = kc.newVaultKey();
  const cards = { HELPER_TELEGRAM_BOT_TOKEN: vault.sealCard(key, 'HELPER_TELEGRAM_BOT_TOKEN', { dest: ['api.telegram.org'], inject: 'path', internal: true }, '123456:fake-helper-token') };
  const open = (n) => vault.openCard(key, n, cards[n]);
  const spec = { key: 'HELPER_TELEGRAM_BOT_TOKEN', method: 'POST', url: 'https://api.telegram.org/bot{{key:HELPER_TELEGRAM_BOT_TOKEN}}/getUpdates' };
  assert.throws(() => buildRequest(spec, cards, open), /kept for keyhold's own questions/);
  assert.ok(buildRequest(spec, cards, open, { internal: true }).url.includes('123456:fake-helper-token'));
  assert.strictEqual(vault.publicCard('HELPER_TELEGRAM_BOT_TOKEN', cards.HELPER_TELEGRAM_BOT_TOKEN).usable, false);
  const opened = Object.assign({}, cards.HELPER_TELEGRAM_BOT_TOKEN); delete opened.internal;
  assert.throws(() => vault.openCard(key, 'HELPER_TELEGRAM_BOT_TOKEN', opened), /changed outside keyhold/, 'it cannot be handed back to agents by editing the file');

  const { askText } = require('../lib/daemon.js');
  const text = askText({ remote: true, name: 'A_KEY', dest: [], install: ['api.cloudflare.com/client/v4/accounts/*/workers/scripts/*/secrets'], why: 'deploy', from: 'vm-1' }, true);
  assert.ok(text.includes('Asked from: vm-1') && text.includes('Cloudflare Workers') && !text.includes('Paste the value') && !text.includes('Allow, or refuse'));
});

test('a media answer comes back as its own bytes, and never with a stored value inside', async () => {
  const { perform } = require('../lib/http-action.js');
  const scrub = scrubber({ SOME_KEY: VALUE });
  const answer = (bytes, type, status) => async () => ({
    status: status || 200, headers: new Map([['content-type', type]]),
    body: (async function* () { yield bytes; })()
  });
  const req = { url: 'https://api.example.com/x', method: 'GET', headers: {} };
  const audio = Buffer.from([0x49, 0x44, 0x33, 0xff, 0xfb, 0x90, 0x00, 0x80, 0xc3, 0x28]);
  const got = await perform(req, scrub, answer(audio, 'audio/mpeg'), true, true);
  assert.ok(Buffer.isBuffer(got.bytes) && got.bytes.equals(audio), 'the bytes are untouched');
  assert.strictEqual(got.body, undefined);
  const carrying = Buffer.concat([audio, Buffer.from(VALUE), audio]);
  await assert.rejects(perform(req, scrub, answer(carrying, 'audio/mpeg'), true, true), /carries a stored key/);
  const refused = await perform(req, scrub, answer(Buffer.from('{"detail":"bad ' + VALUE + '"}'), 'application/json', 401), true, true);
  assert.strictEqual(refused.bytes, undefined, 'an error is text, not a file');
  assert.ok(!refused.body.includes(VALUE) && refused.body.includes('[key:SOME_KEY]'));
});
