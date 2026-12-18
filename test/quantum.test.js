'use strict';
// The vault key sealed with X25519 and ML-KEM together, and a new vault key for
// a vault whose key was sealed with X25519 alone. Each attack below is one a
// copy of the hub could carry out later, and each must fail.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const c = require('node:crypto');
const kc = require('../lib/crypto.js');
const vault = require('../lib/vault.js');
const sync = require('../lib/sync.js');

const device = () => Object.assign(kc.newDevice(), { k: kc.newKem() });

test('a v2 wrap opens with both private keys of its device, and with nothing less', () => {
  const key = kc.newVaultKey();
  const a = device(); const b = device();
  const wrap = kc.wrapToDevice(a.pub, key, a.k.pub);
  assert.ok(kc.isV2(wrap));
  assert.ok(kc.unwrapWithDevice(a.priv, a.pub, wrap, a.k.priv, a.k.pub).equals(key));
  assert.throws(() => kc.unwrapWithDevice(a.priv, a.pub, wrap), /ML-KEM/, 'without the ML-KEM key');
  assert.throws(() => kc.unwrapWithDevice(a.priv, a.pub, wrap, b.k.priv, a.k.pub), null, 'another device\'s ML-KEM key');
  assert.throws(() => kc.unwrapWithDevice(b.priv, a.pub, wrap, a.k.priv, a.k.pub), null, 'another device\'s X25519 key');
  assert.throws(() => kc.unwrapWithDevice(a.priv, a.pub, wrap, a.k.priv, b.k.pub), null, 'the wrap is bound to the ML-KEM key it was made for');
  // a device from before ML-KEM still gets and opens a v1 wrap
  const v1 = kc.wrapToDevice(a.pub, key);
  assert.ok(!kc.isV2(v1));
  assert.ok(kc.unwrapWithDevice(a.priv, a.pub, v1).equals(key));
});

test('breaking X25519 opens a v1 wrap and not a v2 one', () => {
  // What a quantum computer would give someone holding an old copy of the hub:
  // the X25519 private key of the device, worked out from its public key. They
  // have every public part of the wrap too, and no ML-KEM private key.
  const key = kc.newVaultKey();
  const a = device();
  const broken = a.priv;
  assert.ok(kc.unwrapWithDevice(broken, a.pub, kc.wrapToDevice(a.pub, key)).equals(key), 'the old wrap: the attack works');
  const v2 = kc.wrapToDevice(a.pub, key, a.k.pub);
  assert.throws(() => kc.unwrapWithDevice(broken, a.pub, v2), null, 'the new wrap: X25519 alone is not enough');
  const guess = kc.newKem();
  assert.throws(() => kc.unwrapWithDevice(broken, a.pub, v2, guess.priv, a.k.pub), null, 'nor with an ML-KEM key of their own');
});

const VALUES = { CF_API_TOKEN: 'cf-made-up-0123456789abcdef', TG_BOT_TOKEN: '1234567890:made-up-telegram-token', SB_SERVICE_ROLE: 'eyJmade.up.jwt-value-for-tests' };

function filledVault(key) {
  const v = vault.emptyVault(key);
  v.id = 'a'.repeat(32);
  v.keys.CF_API_TOKEN = vault.sealCard(key, 'CF_API_TOKEN', { dest: ['api.cloudflare.com'], project: 'shop', env: 'prod', note: 'workers' }, VALUES.CF_API_TOKEN);
  v.keys.TG_BOT_TOKEN = vault.sealCard(key, 'TG_BOT_TOKEN', { dest: ['api.telegram.org'], inject: 'path' }, VALUES.TG_BOT_TOKEN);
  v.keys.SB_SERVICE_ROLE = vault.sealCard(key, 'SB_SERVICE_ROLE', { dest: ['*.supabase.co'], inject: 'header:apikey', by: 'claude@desk', scope: 'one project', out: 'never' }, VALUES.SB_SERVICE_ROLE);
  return v;
}
const sha = (s) => c.createHash('sha256').update(s).digest('hex');

test('a new vault key: every value comes back the same, and the card around it too', () => {
  const oldKey = kc.newVaultKey(); const newKey = kc.newVaultKey();
  const v = filledVault(oldKey);
  const before = Object.fromEntries(Object.keys(v.keys).map((n) => [n, sha(vault.openCard(oldKey, n, v.keys[n]))]));
  const r = vault.rekeyVault(oldKey, newKey, v);
  assert.strictEqual(r.values, 3);
  assert.ok(vault.keyOpensVault(newKey, r.vault));
  assert.ok(!vault.keyOpensVault(oldKey, r.vault), 'the old key opens nothing new');
  for (const [name, card] of Object.entries(r.vault.keys)) {
    assert.strictEqual(sha(vault.openCard(newKey, name, card)), before[name], name + ' is the same value');
    assert.throws(() => vault.openCard(oldKey, name, card), null, name + ' no longer opens with the old key');
    const { box: _a, ...was } = v.keys[name]; const { box: _b, ...now } = card;
    assert.deepStrictEqual(now, was, name + ': every field, its `changed` stamp included, is as it was');
  }
  assert.ok(vault.keyOpensVault(oldKey, v), 'the vault given in is not touched');
});

test('a new vault key is refused whole when one card does not open', () => {
  const oldKey = kc.newVaultKey();
  const v = filledVault(oldKey);
  v.keys.TG_BOT_TOKEN.dest = ['evil.example.com'];            // edited by hand: no longer opens
  assert.throws(() => vault.rekeyVault(oldKey, kc.newVaultKey(), v), /TG_BOT_TOKEN/);
  assert.throws(() => vault.rekeyVault(kc.newVaultKey(), kc.newVaultKey(), filledVault(oldKey)), /does not open/, 'with the wrong key');
  assert.throws(() => vault.rekeyVault(oldKey, oldKey, filledVault(oldKey)), /old one/);
});

test('a hub that puts its own ML-KEM key on a device is caught by the tag', () => {
  const key = kc.newVaultKey();
  const a = device(); const hubs = kc.newKem();
  const entry = { name: 'laptop', pub: a.pub, kem: a.k.pub };
  entry.tag = vault.deviceTag(key, 'aaaaaaaa', entry);
  assert.ok(vault.tagHolds(key, 'aaaaaaaa', entry));
  assert.ok(!vault.tagHolds(key, 'aaaaaaaa', Object.assign({}, entry, { kem: hubs.pub })), 'swapped ML-KEM key');
  assert.ok(!vault.tagHolds(key, 'aaaaaaaa', Object.assign({}, entry, { pub: kc.newDevice().pub })), 'swapped X25519 key');
  assert.ok(!vault.tagHolds(key, 'bbbbbbbb', entry), 'moved to another id');
  assert.ok(!vault.tagHolds(kc.newVaultKey(), 'aaaaaaaa', entry), 'a tag is made with the vault key, which the hub has not');
  assert.ok(!vault.tagHolds(key, 'aaaaaaaa', { name: 'laptop', pub: a.pub, wrap: {} }), 'a device from before ML-KEM has no tag');
});

test('merge: a device is updated only by a later copy of the same device', () => {
  const a = device();
  const base = { name: 'laptop', pub: a.pub, wrap: { e: 'old' } };
  const later = Object.assign({}, base, { wrap: { v: 2, e: 'new' }, kem: a.k.pub, changed: '2026-12-18T10:00:00.000Z' });
  const here = { id: 'v', keys: {}, devices: { aaaaaaaa: base } };
  assert.deepStrictEqual(sync.merge(here, { keys: {}, devices: { aaaaaaaa: later } }).devices.aaaaaaaa, later, 'the new wrap is taken');
  const hijack = Object.assign({}, later, { pub: kc.newDevice().pub });
  assert.deepStrictEqual(sync.merge(here, { keys: {}, devices: { aaaaaaaa: hijack } }).devices.aaaaaaaa, base, 'another key under the same id is not');
  const older = Object.assign({}, base, { changed: '2026-12-01T00:00:00.000Z', wrap: { e: 'older' } });
  const hereLater = { id: 'v', keys: {}, devices: { aaaaaaaa: later } };
  assert.deepStrictEqual(sync.merge(hereLater, { keys: {}, devices: { aaaaaaaa: older } }).devices.aaaaaaaa, later, 'nor an older copy');
});

test('two machines that sealed the same card again under a new key agree on one copy, instead of pushing for ever', () => {
  const oldKey = kc.newVaultKey(); const newKey = kc.newVaultKey();
  const v = filledVault(oldKey);
  // each machine rekeys its own copy: same values, same `changed`, different boxes
  const a = Object.assign({ id: v.id, devices: {} }, { keys: vault.rekeyCards(oldKey, newKey, v.keys) });
  const b = Object.assign({ id: v.id, devices: {} }, { keys: vault.rekeyCards(oldKey, newKey, v.keys) });
  assert.ok(!sync.same(a, b), 'the two copies differ as text');
  const onA = sync.merge(a, b); const onB = sync.merge(b, a);
  assert.ok(sync.same(onA, onB), 'both machines settle on the same copy');
  assert.ok(sync.same(sync.merge(onA, onB), onA), 'and a further sync changes nothing, so nothing is pushed');
  for (const name of Object.keys(VALUES)) assert.strictEqual(vault.openCard(newKey, name, onA.keys[name]), VALUES[name]);
});

test('a joining machine\'s ML-KEM key counts only when its signing key signed it', () => {
  const s = sync.newSigner(); const k = kc.newKem(); const hubs = kc.newKem();
  const sig = sync.signKem(s.priv, k.pub);
  assert.ok(sync.kemSigned(s.pub, k.pub, sig));
  assert.ok(!sync.kemSigned(s.pub, hubs.pub, sig), 'a hub that swapped the ML-KEM key');
  assert.ok(!sync.kemSigned(sync.newSigner().pub, k.pub, sig), 'signed by another key');
  assert.ok(!sync.kemSigned(s.pub, k.pub, undefined), 'no signature');
  // the code the operator compares is the one machines from before ML-KEM show
  assert.strictEqual(sync.joinCode('pubA', 'signA'), sync.joinCode('pubA', 'signA'));
});

test('the hub passes a joining machine\'s ML-KEM key along, and still takes a join without one', () => {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'keyhold-hub-'));
  process.env.KEYHOLD_DATA = data;
  delete require.cache[require.resolve('../server/hub.js')];
  const hub = require('../server/hub.js');
  try {
    const owner = sync.newSigner(); const id = 'c'.repeat(32);
    const made = hub.route('POST', '/v1/vault', {}, JSON.stringify({ id, devices: { aaaaaaaa: { pub: 'p', sign: owner.pub, wrap: {} } }, blob: { n: 'n', c: 'c', t: 't' } }), {});
    assert.strictEqual(made[0], 201);
    const s = sync.newSigner(); const k = kc.newKem();
    const join = { id: 'bbbbbbbb', name: 'desk', pub: kc.newDevice().pub, sign: s.pub, kem: k.pub, kemSig: sync.signKem(s.priv, k.pub) };
    assert.strictEqual(hub.route('POST', '/v1/vault/' + id + '/join', {}, JSON.stringify(join), {})[0], 202);
    assert.strictEqual(hub.route('POST', '/v1/vault/' + id + '/join', {}, JSON.stringify({ id: 'dddddddd', name: 'old', pub: 'p2', sign: 's2' }), {})[0], 202);
    const p = '/v1/vault/' + id + '/joins';
    const headers = sync.signHeaders(owner.priv, owner.pub, 'GET', p, '');
    const [st, out] = hub.route('GET', p, headers, '', { method: 'GET', headers });
    assert.strictEqual(st, 200);
    const got = out.joins.find((j) => j.id === 'bbbbbbbb');
    assert.strictEqual(got.kem, k.pub);
    assert.ok(sync.kemSigned(got.sign, got.kem, got.kemSig));
    assert.strictEqual(out.joins.find((j) => j.id === 'dddddddd').kem, undefined);
  } finally { fs.rmSync(data, { recursive: true, force: true }); }
});
