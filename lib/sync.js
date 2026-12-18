'use strict';
// Sync with a hub. Every device holds the whole vault and works alone; the hub
// only passes changes along. What the hub stores is one sealed blob it cannot
// open (cards and values together, under the vault key) and the public part of
// the device list. A device proves itself to the hub by signing each request.
//
// The pure parts are first; the two functions that talk to the network are last.

const c = require('node:crypto');
const kc = require('./crypto.js');

const sha = (s) => c.createHash('sha256').update(s).digest('hex');

// Stable text of a value, keys sorted, for comparing two vaults.
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v === undefined ? null : v);
}

function shared(v) {
  return { keys: v.keys || {}, gone: v.gone || {}, pending: v.pending || [], done: v.done || {}, devices: v.devices || {}, left: v.left || {} };
}
const same = (a, b) => canon(shared(a)) === canon(shared(b));

function newer(a, b) {
  const out = Object.assign({}, a);
  for (const [k, t] of Object.entries(b || {})) if (!out[k] || String(t) > String(out[k])) out[k] = t;
  return out;
}

// Two copies of a vault become one. Per key the later change wins; a removal
// beats every change made before it; nothing is lost because one device was
// offline. A device already known locally keeps its identity (its X25519 key):
// the hub's copy of it is taken only when it is the same device changed later
// (a new wrap after the vault key changed, its ML-KEM key added), never a
// different key under the same id. A device the operator took out of the vault
// (`left`) stays out: the list of devices is otherwise a union, so without that
// note any machine that had not heard yet would bring it straight back.
//
// Two copies with the same `changed` stamp but different contents (every
// machine seals its cards again when the vault key changes, and the same value
// sealed twice never looks the same) are settled by their text, the same way
// on every machine. Were each machine to keep its own copy, each would push
// it at every sync and they would never agree.
function later(a, b) {
  const ta = String(a.changed || ''); const tb = String(b.changed || '');
  if (ta !== tb) return tb > ta ? b : a;
  return canon(b) > canon(a) ? b : a;
}
function merge(local, remote) {
  const gone = newer(local.gone, remote.gone);
  const done = newer(local.done, remote.done);
  const keys = {};
  const lk = local.keys || {}; const rk = remote.keys || {};
  for (const name of new Set([...Object.keys(lk), ...Object.keys(rk)])) {
    const a = lk[name]; const b = rk[name];
    const pick = !a ? b : !b ? a : later(a, b);
    if (gone[name] && String(gone[name]) >= String(pick.changed)) continue;
    keys[name] = pick;
  }
  const seen = new Set(); const pending = [];
  for (const p of [...(local.pending || []), ...(remote.pending || [])]) {
    if (!p || seen.has(p.id) || done[p.id]) continue;
    seen.add(p.id); pending.push(p);
  }
  pending.sort((x, y) => String(x.at).localeCompare(String(y.at)));
  const left = newer(local.left, remote.left);
  const devices = Object.assign({}, remote.devices || {});
  for (const [id, d] of Object.entries(local.devices || {})) {
    const r = devices[id];
    devices[id] = (r && d && r.pub === d.pub) ? later(d, r) : d;
  }
  for (const id of Object.keys(left)) delete devices[id];
  return Object.assign({}, local, { keys, gone, done, pending, devices, left });
}

const blobAad = (id) => 'keyhold/hub/v1:' + id;

function pack(vaultKey, v) {
  const body = { keys: v.keys || {}, gone: v.gone || {}, pending: v.pending || [], done: v.done || {}, left: v.left || {} };
  return kc.seal(vaultKey, Buffer.from(JSON.stringify(body)), blobAad(v.id));
}

function unpack(vaultKey, id, blob) {
  return JSON.parse(kc.open(vaultKey, blob, blobAad(id)).toString('utf8'));
}

function newSigner() {
  const kp = c.generateKeyPairSync('ed25519');
  return {
    pub: kc.b64(kp.publicKey.export({ type: 'spki', format: 'der' })),
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'der' })
  };
}

function signingText(method, path, time, body) {
  return [String(method).toUpperCase(), path, String(time), sha(body || '')].join('\n');
}

function signHeaders(signPriv, signPub, method, path, body, now) {
  const time = String(now || Date.now());
  const key = c.createPrivateKey({ key: signPriv, type: 'pkcs8', format: 'der' });
  return {
    'x-kh-device': signPub, 'x-kh-time': time,
    'x-kh-sig': c.sign(null, Buffer.from(signingText(method, path, time, body)), key).toString('base64')
  };
}

function verifySigned(signPub, method, path, time, body, sig) {
  try {
    const key = c.createPublicKey({ key: kc.unb64(signPub), type: 'spki', format: 'der' });
    return c.verify(null, Buffer.from(signingText(method, path, time, body)), key, kc.unb64(sig));
  } catch (_) { return false; }
}

// What the operator reads on the new device and types on the old one. It is
// computed from the keys themselves on both sides, so a hub that swapped the
// keys in between would show a different code.
function joinCode(pub, sign) {
  const h = sha(pub + '|' + sign).slice(0, 16).toUpperCase();
  return h.match(/.{4}/g).join('-');
}

// A joining device's ML-KEM key, signed with its signing key. The code above
// covers the signing key, so a signature that holds means the ML-KEM key came
// from the device the operator compared, not from the hub. The code itself
// stays as it was, so a machine and a hub from before ML-KEM still join.
const KEM_SIG = 'keyhold/kem/v1|';
function signKem(signPriv, kemPub) {
  return c.sign(null, Buffer.from(KEM_SIG + kemPub), c.createPrivateKey({ key: signPriv, type: 'pkcs8', format: 'der' })).toString('base64');
}
function kemSigned(signPub, kemPub, sig) {
  if (typeof kemPub !== 'string' || !kemPub || typeof sig !== 'string') return false;
  try { return c.verify(null, Buffer.from(KEM_SIG + kemPub), c.createPublicKey({ key: kc.unb64(signPub), type: 'spki', format: 'der' }), kc.unb64(sig)); }
  catch (_) { return false; }
}

// https everywhere; plain http only on this machine or inside a private mesh
// (100.64.0.0/10), where the blob is sealed and the requests are signed anyway.
function hubUrl(raw) {
  let u;
  try { u = new URL(String(raw)); } catch (_) { throw new Error('not a hub address: ' + raw); }
  const h = u.hostname;
  const privateNet = h === 'localhost' || h === '127.0.0.1' || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && privateNet)) throw new Error('the hub address must be https');
  return u.origin;
}

// ---- network -------------------------------------------------------------------

async function call(hub, method, path, body, signer, extra) {
  const text = body == null ? '' : JSON.stringify(body);
  const headers = Object.assign({ 'content-type': 'application/json' }, extra || {},
    signer ? signHeaders(signer.priv, signer.pub, method, path, text) : {});
  const res = await fetch(hub + path, {
    method, headers, body: body == null ? undefined : text,
    redirect: 'error', signal: AbortSignal.timeout(15000)
  });
  let data = {};
  try { data = await res.json(); } catch (_) {}
  return { status: res.status, data };
}

// Bring local and hub to the same state. `io` gives load() and save(vault);
// returns what happened. Never throws for an unreachable hub: a device that is
// offline simply keeps working and catches up later.
//
// After the vault key changed, the hub copy and this device can be on two
// different keys for a while. `io.recover(data)`, when given, is asked then:
// it returns { key, body } (the key this device uses from now on, and the hub's
// copy opened, with its cards sealed under that key) or null to refuse.
async function reconcile(hub, vaultKey, signer, io) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const id = io.load().id;
    let got;
    try { got = await call(hub, 'GET', '/v1/vault/' + id, null, signer); }
    catch (e) { return { ok: false, error: 'hub unreachable' }; }
    // Read the local copy only now: from here to the save nothing else runs,
    // so a change made while the hub was answering is never written over.
    let local = io.load();
    if (got.status !== 200) return { ok: false, error: 'hub answered ' + got.status + (got.data.error ? ': ' + got.data.error : '') };
    if (local.rev && got.data.rev < local.rev) return { ok: false, error: 'the hub offered an older vault than this device has seen; refused' };
    let remote;
    try { remote = Object.assign(unpack(vaultKey, local.id, got.data.blob), { devices: got.data.devices || {} }); }
    catch (_) {
      const r = io.recover ? io.recover(got.data) : null;
      if (!r) return { ok: false, error: 'the hub copy does not open with this vault key; refused' };
      vaultKey = r.key; local = io.load();
      remote = Object.assign(r.body, { devices: got.data.devices || {} });
    }

    const merged = merge(local, remote);
    const pulled = !same(local, merged);
    if (pulled || local.rev !== got.data.rev) { merged.rev = got.data.rev; io.save(merged); local = merged; }
    if (same(merged, remote)) return { ok: true, rev: got.data.rev, pulled, pushed: false };

    let put;
    try {
      put = await call(hub, 'PUT', '/v1/vault/' + local.id,
        { base: got.data.rev, devices: merged.devices, blob: pack(vaultKey, merged) }, signer);
    } catch (e) { return { ok: false, error: 'hub unreachable' }; }
    if (put.status === 200) {
      const now = io.load(); now.rev = put.data.rev; io.save(now);
      return { ok: true, rev: put.data.rev, pulled, pushed: true };
    }
    if (put.status !== 409) return { ok: false, error: 'hub answered ' + put.status };
  }
  return { ok: false, error: 'the vault kept changing on the hub; will try again' };
}

module.exports = {
  canon, same, merge, pack, unpack, newSigner, signHeaders, verifySigned, signingText,
  joinCode, signKem, kemSigned, hubUrl, call, reconcile
};
