'use strict';
// The holder. It is the only process that ever has the vault key, it takes it
// once on stdin when the vault is unlocked, and it keeps it in memory only. It
// answers on a socket that only this user can reach. No request returns a
// value except `reveal`, and every request that could widen what a key may do
// must carry the operator's passphrase, which is checked against the device
// key each time. An agent on the same account can ask; it cannot authorize.
//
// When a hub is set, the holder also keeps this device in step with it: after
// every change, at start, and every few minutes.
//
// Opened with the passphrase, it also keeps this device's own private keys, so
// that a new vault key made on another machine (`rotate`) is taken here at the
// next sync, with no passphrase asked again.

const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const c = require('node:crypto');
const kc = require('./crypto.js');
const vault = require('./vault.js');
const sync = require('./sync.js');
const { scrubber, MIN } = require('./scrub.js');
const http = require('./http-action.js');
const memory = require('./memory.js');
const windows = require('./unlock.js');
const ask = require('./ask.js');
const giving = require('./give.js');
const os = require('node:os');
const capture = require('./capture.js');

const MAX_REQ = 4 * 1024 * 1024;
const SYNC_EVERY_MS = 5 * 60 * 1000;
let KEY = null;
let SIGN = null;          // { priv, pub } once this device can sign for the hub
let DEV = null;           // { priv, kem }: this device's own private keys, when opened by the passphrase
let PREV = [];            // vault keys this holder used before a new one, to read a hub copy still on them
let lastSync = null;

function isOperator(pass) {
  if (typeof pass !== 'string' || !pass) return false;
  try { kc.unlockDevice(pass, vault.loadDevice().locked); return true; }
  catch (_) { return false; }
}
function needOperator(req) {
  if (!isOperator(req.pass)) { const e = new Error('operator_needed'); e.operator = true; throw e; }
}

// A window on this machine never gives up on the operator (decided
// 2026-12-11: a question that closed itself after a minute was missed again
// and again, and had to be asked anew). It stays until they answer, and a no
// is a button they press. The agent's call does not stay that long: after
// AGENT_WAIT_MS it is told the question is on the screen, and whatever was
// asked is carried out when the answer comes.
const AGENT_WAIT_MS = 70000;
let screens = 0;
async function onScreen(opts) {
  screens++;
  try { return await windows.askWindow(Object.assign({ forever: true }, opts)); }
  finally { screens--; }
}
const after = (ms, value) => new Promise((r) => { setTimeout(() => r(value), ms).unref(); });

// The operator's yes for something only they may grant: the passphrase when
// it came with the request (a terminal), otherwise a window on this machine
// that says what will happen. Where no window can open and the question is
// one that may leave the machine (`remote`), it goes to the operator through
// the channel, as a yes or no. None of these: refused.
async function operatorSays(req, text, opts) {
  if (isOperator(req.pass)) return;
  const w = await onScreen({ desc: text, confirm: true });
  if (w.shown) {
    if (w.answer === undefined) throw new Error('nobody answered yet: ask again when the operator is there');
    if (w.answer !== '') throw new Error('the operator did not allow it');
    return;
  }
  if (opts && opts.remote) {
    const r = await ask.askRemote(vaultCtx(vault.load()), { id: c.randomBytes(4).toString('hex'), text, timeoutMs: 70000 });
    if (r.asked) {
      if (r.answer === 'allow') return;
      throw new Error(r.answer === 'refuse' ? 'the operator did not allow it' : 'nobody answered yet: ask again when the operator is there');
    }
  }
  needOperator(req);
}

function note(entry) {
  try {
    fs.appendFileSync(vault.paths().log, JSON.stringify(Object.assign({ at: new Date().toISOString() }, entry)) + '\n', { mode: 0o600 });
  } catch (_) {}
}

function allValues(v) {
  const out = {};
  for (const [name, card] of Object.entries(v.keys)) {
    try { out[name] = vault.openCard(KEY, name, card); } catch (_) {}
  }
  return out;
}

function checkValue(value) {
  if (typeof value !== 'string' || value.trim().length < MIN) throw new Error('a value needs at least ' + MIN + ' characters');
  if (value.length > 16384 || /[\r\n]/.test(value.trim())) throw new Error('a value is one line, up to 16 KB');
  return value.trim();
}

// ---- hub -----------------------------------------------------------------------

let syncing = Promise.resolve();
function syncNow() {
  const hub = vault.loadHub();
  if (!hub || !SIGN) return Promise.resolve({ ok: false, error: 'no hub set on this device' });
  syncing = syncing.then(async () => {
    const before = cardStamps(vault.load());
    try { lastSync = Object.assign({ at: new Date().toISOString() }, await sync.reconcile(hub.url, KEY, SIGN, { load: vault.load, save: vault.save, recover })); }
    catch (e) { lastSync = { at: new Date().toISOString(), ok: false, error: e.message }; }
    // What another device changed is news to this machine's memory too.
    const now = vault.load();
    for (const [name, card] of Object.entries(now.keys)) if (before[name] !== card.changed) tell(name, now);
    return lastSync;
  });
  return syncing;
}
function cardStamps(v) { const out = {}; for (const [n, card] of Object.entries(v.keys || {})) out[n] = card.changed; return out; }
function tell(name, v, extra) { if (v.keys[name]) memory.emit(memory.cardEvent(name, v.keys[name], extra)); }
function changed(v) { vault.save(v); syncNow(); }

// ---- a new vault key ---------------------------------------------------------------

// The key this device signs with is sealed under the vault key, so it moves
// with it. The old box stays beside the new one (`was`) until the vault itself
// is saved on the new key: a holder that stops in between still finds one that
// opens with whichever key it comes back with. Coming back that way, the box
// may already be on the new key, and then there is nothing to move.
const SIGN_AAD = 'keyhold/sign/v1';
function moveSign(dev, oldKey, newKey) {
  if (!dev.sign || !dev.sign.box) return;
  try { kc.open(newKey, dev.sign.box, SIGN_AAD).fill(0); return; } catch (_) { /* not yet moved */ }
  let priv = null;
  for (const box of [dev.sign.box, dev.sign.was].filter(Boolean)) {
    try { priv = kc.open(oldKey, box, SIGN_AAD); break; } catch (_) { /* try the other */ }
  }
  if (!priv) throw new Error('the signing key of this device opens with neither the old nor the new vault key');
  dev.sign = { pub: dev.sign.pub, box: kc.seal(newKey, priv, SIGN_AAD), was: kc.seal(oldKey, priv, SIGN_AAD) };
  priv.fill(0);
  vault.saveDevice(dev);
}
function dropWas(dev) { if (dev.sign && dev.sign.was) { delete dev.sign.was; vault.saveDevice(dev); } }

// The hub copy did not open with the vault key. After `rotate` there are two
// honest reasons, and anything else is refused (null):
//   - this holder made the new key and the hub still has a copy on the old one
//     (a machine pushed in between): it is opened with the old key and its
//     cards are sealed again under the new one;
//   - another machine made a new key and wrapped it to this one: the key is
//     taken only if it opens the hub copy, and this device moves every card it
//     holds to it, changes the hub has not seen yet included.
function recover(data) {
  const id = vault.load().id;
  for (const old of PREV) {
    let body;
    try { body = sync.unpack(old, id, data.blob); } catch (_) { continue; }
    body.keys = vault.rekeyCards(old, KEY, body.keys);
    return { key: KEY, body };
  }
  const dev = vault.loadDevice();
  const mine = (data.devices || {})[dev.id];
  if (!mine || !mine.wrap || mine.pub !== dev.pub) return null;
  if (!DEV) throw new Error('the vault key was changed on another machine: keyhold lock, then keyhold unlock once with the passphrase, and this machine takes it');
  let next;
  try { next = kc.unwrapWithDevice(DEV.priv, dev.pub, mine.wrap, DEV.kem, dev.kem && dev.kem.pub); } catch (_) { return null; }
  if (next.equals(KEY)) return null;
  let body;
  try { body = sync.unpack(next, id, data.blob); } catch (_) { return null; }
  const r = vault.rekeyVault(KEY, next, vault.load());
  moveSign(dev, KEY, next);
  vault.save(r.vault);
  dropWas(dev);
  PREV.push(KEY); KEY = next;
  note({ op: 'adopt', values: r.values });
  return { key: KEY, body };
}

// This device's ML-KEM key goes into the vault the first time the holder runs
// with one, with the tag that says it is this device's (vault.deviceTag).
function stampSelf() {
  try {
    const dev = vault.loadDevice(); const v = vault.load();
    const mine = (v.devices || {})[dev.id];
    if (!mine || !dev.kem || !dev.kem.pub || mine.pub !== dev.pub) return;
    if (mine.kem === dev.kem.pub && vault.tagHolds(KEY, dev.id, mine)) return;
    mine.kem = dev.kem.pub;
    mine.tag = vault.deviceTag(KEY, dev.id, mine);
    mine.changed = new Date().toISOString();
    vault.save(v);
    note({ op: 'kem', device: dev.id });
  } catch (_) { /* a vault this code cannot read: unlock reports it */ }
}

function quantum(v) {
  const all = Object.entries(v.devices || {});
  let me = null; try { me = vault.loadDevice().id; } catch (_) {}
  const mine = me ? (v.devices || {})[me] : null;
  return {
    sealed: mine && kc.isV2(mine.wrap) ? 'x25519+ml-kem-768' : 'x25519',
    ready: all.filter(([id, d]) => vault.tagHolds(KEY, id, d)).length, devices: all.length
  };
}

// A key's first use from a place, and a service turning a key down, are the
// two things about a request worth telling the memory.
function remember(req, v, u, status) {
  const seen = vault.loadJson(vault.paths().seen, {});
  const card = vault.publicCard(req.key, v.keys[req.key]);
  const at = new Date().toISOString();
  let told = false;
  if (status === 401 || status === 403) {
    if (memory.firstTime(seen, 'rejected|' + req.key)) told = memory.emit({ type: 'rejected', name: req.key, at, host: u.hostname, status, card }) || true;
  } else if (status < 400 && req.where && memory.firstTime(seen, req.key + '|' + req.where)) {
    told = memory.emit({ type: 'used', name: req.key, at, where: String(req.where).slice(0, 300), card }) || true;
  }
  if (told) { try { vault.writeJson(vault.paths().seen, seen); } catch (_) {} }
}

async function waitingJoins(v) {
  const hub = vault.loadHub();
  if (!hub || !SIGN) throw new Error('no hub set on this device');
  const r = await sync.call(hub.url, 'GET', '/v1/vault/' + v.id + '/joins', null, SIGN);
  if (r.status !== 200) throw new Error('hub answered ' + r.status);
  return (r.data.joins || []).map((j) => Object.assign({}, j, { code: sync.joinCode(j.pub, j.sign) }));
}

// ---- asking the operator ---------------------------------------------------------

// What the window says. Everything that will be granted is spelled out by the
// vault itself; only the last line is the agent's own words, and is marked so.
function askText(item, have) {
  const whole = askLines(item, have, item.note, item.why);
  // In the chat the whole text goes as it is. A window takes one line of limited length (unlock.js,
  // DESC_MAX), and one that is too long never opens. What the operator grants (the name, where the
  // key is used, where it may be installed) is always shown whole; the agent's own words, its note
  // and its reason, are what gets shortened to make room.
  if (item.remote || windows.descBytes(whole) <= windows.DESC_MAX) return whole;
  const room = windows.DESC_MAX - windows.descBytes(askLines(item, have, item.note ? 'x' : '', item.why ? 'x' : ''));
  if (room < 60) return whole;   // the places alone do not fit: askWindow says so, nothing is cut
  const note = windows.cut(item.note, item.why ? Math.floor(room / 3) : room);
  const why = windows.cut(item.why, room - windows.descBytes(note));
  return askLines(item, have, note, why);
}
function askLines(item, have, note, why) {
  const install = item.install || [];
  const lines = [have ? 'The agent asks for more from a key you already gave.' : 'The agent asks for a key.', '', item.name];
  if (note) lines.push('What it is: ' + note);
  const what = [item.project, item.env].filter(Boolean).join(' / ');
  if (what) lines.push('For: ' + what);
  if (item.dest.length) lines.push('', have ? 'It will also be used at:' : 'It is used at:', ...item.dest.map((d) => '  ' + d));
  if (install.length) lines.push('', have ? 'It may also be installed in:' : 'It may be installed in:', ...install.map((d) => '  ' + vault.placeName(d)));
  if (!item.dest.length && !install.length) lines.push('', 'No service and no place yet: it will be stored but cannot be used.');
  if (item.inject && !have) lines.push('Attached as: ' + item.inject);
  if (why) lines.push('', 'The agent says: ' + why);
  if (item.from) lines.push('Asked from: ' + item.from);
  if (item.remote) return lines.join('\n');
  lines.push('', have ? 'Allow, or refuse.' : 'Paste the value to store it. Close this window to refuse.');
  return lines.join('\n');
}

function settleItem(v, id) {
  v.done = Object.assign({}, v.done, { [id]: new Date().toISOString() });
  v.pending = (v.pending || []).filter((p) => p.id !== id);
}

// Does the card already grant everything this request asks for?
function covered(card, item) {
  return !!card && item.dest.every((d) => (card.dest || []).includes(d)) &&
    (item.install || []).every((d) => (card.install || []).includes(d));
}

// Housekeeping at start, none of which grants anything: a request the vault
// has already granted is dropped, and a card from before use and installation
// were told apart has its installation places moved to where they belong
// (which only narrows what the key may do).
function tidy() {
  try {
    const v = vault.load();
    let dirty = false;
    for (const [name, card] of Object.entries(v.keys)) {
      const places = (card.dest || []).filter(vault.isKnownPlace);
      if (!places.length) continue;
      const value = vault.openCard(KEY, name, card);
      v.keys[name] = vault.sealCard(KEY, name, Object.assign({}, card, {
        dest: card.dest.filter((d) => !places.includes(d)), install: (card.install || []).concat(places)
      }), value);
      dirty = true;
    }
    // A request written before the two were told apart is read the same way.
    for (const q of v.pending || []) {
      const places = (q.dest || []).filter(vault.isKnownPlace);
      if (places.length) { q.dest = q.dest.filter((d) => !places.includes(d)); q.install = (q.install || []).concat(places); dirty = true; }
    }
    for (const p of (v.pending || []).filter((q) => covered(v.keys[q.name], q))) { settleItem(v, p.id); dirty = true; }
    if (dirty) vault.save(v);
  } catch (_) {}
}

// One window at a time. The operator's answer in the window is the grant:
// only this process opens it, and it shows what the vault will do, not what
// the agent claims.
//
// Two speeds. Beside the operator: a window on this machine. With nobody at
// the machine (no display), or when the request says so: the question leaves
// the machine through the channel the operator set up, and only a yes or no
// comes back. A key that has no value yet cannot be given that way.
function vaultCtx(v) {
  return { cards: v.keys, open: (n) => vault.openCard(KEY, n, v.keys[n]), scrub: scrubber(allValues(v)) };
}

async function reach(item, have, error) {
  const here = item.via !== 'remote' && windows.pinentries().length > 0;
  if (here) return onScreen({ desc: askText(item, have), prompt: 'Value:', confirm: have, error });
  if (!have) return { shown: false, why: 'a key that has no value yet can only be given at a machine with a screen' };
  const r = await ask.askRemote(vaultCtx(vault.load()), { id: item.id, text: askText(Object.assign({ remote: true }, item), have), timeoutMs: 70000 });
  if (!r.asked) return { shown: false, why: 'no channel is set up for asking the operator from this machine' };
  return { shown: true, answer: r.answer === 'allow' ? '' : r.answer === 'refuse' ? null : undefined };
}

// A key that has no value yet, asked for on a machine nobody sits at. The
// value must never be typed into the chat (it would pass through the chat's
// servers, stay in its history and be read by the bot). So the question in
// the chat carries a link to a form on the hub. What is typed there is sealed
// in the operator's browser with a secret that exists only in that link and
// here, the hub passes it along unread, and this vault comes to fetch it.
// The link works once and for fifteen minutes, whichever ends first.
const GIVE_MS = 15 * 60 * 1000;
const collecting = new Map();   // request id -> { stop }

function storeGiven(item, value) {
  const v = vault.load();
  if (v.keys[item.name]) throw new Error('there is already a key named ' + item.name);
  v.keys[item.name] = vault.sealCard(KEY, item.name, {
    dest: item.dest, install: item.install || [], inject: item.inject || 'bearer',
    note: item.note, project: item.project, env: item.env, by: 'operator@' + vault.whoIs('', os.hostname()).split('@')[1]
  }, checkValue(value));
  settleItem(v, item.id);
  for (const p of (v.pending || []).filter((q) => q.name === item.name && covered(v.keys[item.name], q))) settleItem(v, p.id);
  changed(v);
  note({ op: 'given', name: item.name, dest: v.keys[item.name].dest, install: v.keys[item.name].install });
  tell(item.name, v);
}

// Look on the hub for the sealed value until it is there, the request is
// withdrawn or its time is up. Runs on after the agent's call has returned,
// so a value given a few minutes later still lands.
async function collect(item, k, vaultId, hubUrl, until) {
  const st = { stop: false };
  collecting.set(item.id, st);
  try {
    while (!st.stop && Date.now() < until + 5000) {
      await new Promise((r) => setTimeout(r, 3000));
      if (st.stop) break;
      let g;
      try { g = await sync.call(hubUrl, 'GET', '/v1/vault/' + vaultId + '/give/' + item.id, null, SIGN); } catch (_) { continue; }
      if (g.status === 404) break;
      if (g.status !== 200 || !g.data.value) continue;
      try {
        storeGiven(item, giving.open(k.enc, item.id, 'value', g.data.value));
        // Nobody waiting on the question any more: say in the chat that it arrived.
        if (!ask.answerOutside(item.id, 'given')) ask.tellRemote(vaultCtx(vault.load()), 'The key ' + item.name + ' was given and is in the vault.').catch(() => {});
      } catch (e) {
        note({ op: 'given', name: item.name, refused: e.message });
        ask.tellRemote(vaultCtx(vault.load()), 'What was given for ' + item.name + ' was not accepted: ' + e.message + '. Ask the agent to send the form again.').catch(() => {});
      }
      break;
    }
  } finally { collecting.delete(item.id); k.enc.fill(0); }
}

async function giveRemote(item) {
  const r = ask.remote();
  const hub = vault.loadHub();
  if (!r || !r.cfg.form || !hub || !SIGN) return null;
  const vaultId = vault.load().id;
  const secret = giving.newSecret();
  const k = giving.derive(secret, item.id);
  const meta = giving.seal(k.enc, item.id, 'meta', JSON.stringify({
    name: item.name, note: item.note, project: item.project, env: item.env, dest: item.dest,
    install: (item.install || []).map(vault.placeName), why: item.why, from: item.from
  }));
  let put;
  try { put = await sync.call(hub.url, 'POST', '/v1/vault/' + vaultId + '/give', { id: item.id, ticket: giving.ticketHash(k.auth), meta }, SIGN); }
  catch (_) { put = null; }
  if (!put || put.status !== 201) {
    return { waiting: item.id, next: 'the form for the value could not be set up (the hub ' + (put ? 'answered ' + put.status : 'did not answer') + '). Tell the operator, and ask again later.' };
  }
  const url = giving.link(r.cfg.form, item.id, secret);
  secret.fill(0);
  collect(item, k, vaultId, hub.url, Date.now() + GIVE_MS).catch(() => {});
  const text = askText(Object.assign({ remote: true }, item), false) + '\n\nOpen the form to give its value. It is sealed on your phone and only your vault can open it. The link works once, for 15 minutes.';
  let a = {};
  try { a = await ask.askRemote(vaultCtx(vault.load()), { id: item.id, text, link: { text: 'Give the key', url }, timeoutMs: 85000 }); }
  catch (e) { a = { error: e.message }; }
  if (a.answer === 'refuse' || a.error) {
    const st = collecting.get(item.id); if (st) st.stop = true;
    sync.call(hub.url, 'DELETE', '/v1/vault/' + vaultId + '/give/' + item.id, null, SIGN).catch(() => {});
    if (a.error) return { waiting: item.id, next: 'the question could not be sent to the operator: ' + a.error };
    const v = vault.load(); settleItem(v, item.id); changed(v);
    note({ op: 'refused', name: item.name });
    return { refused: true, name: item.name, next: 'the operator refused. Do not ask again without telling them why you need it.' };
  }
  const now = vault.load().keys[item.name];
  if (now) return { approved: true, key: vault.publicCard(item.name, now) };
  return { waiting: item.id, next: 'the operator was sent a form for the value and has 15 minutes to fill it. Do not ask again: go on with other work, or tell them you are waiting, and look for ' + item.name + ' with key_list later.' };
}

let asking = Promise.resolve();
const shown = new Map();   // what is asked -> the id of the request whose window is open or queued
function askOperator(item) {
  // The same thing asked again while its window is still up: no second window.
  const what = [item.name, item.dest.join(), (item.install || []).join()].join('|');
  if (shown.has(what)) return Promise.resolve({ waiting: shown.get(what), next: 'this is already on the operator\'s screen and stays there until they answer. Do not ask again: go on with other work, and look for ' + item.name + ' with keys later.' });
  shown.set(what, item.id);
  const run = async () => {
    const held = vault.load().keys[item.name];
    // Answered meanwhile by an earlier window for the same key.
    if (held && covered(held, item)) { const v0 = vault.load(); settleItem(v0, item.id); changed(v0); return { approved: true, key: vault.publicCard(item.name, held) }; }
    const have = !!held;
    if (!have && !(item.via !== 'remote' && windows.pinentries().length > 0)) {
      const g = await giveRemote(item);
      if (g) return g;
    }
    let error = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const w = await reach(item, have, error);
      if (!w.shown || w.answer === undefined) return { waiting: item.id, next: (w.why || 'nobody answered yet') + '. It stays asked; ask again later or tell the operator.' };
      const v = vault.load();
      if (w.answer === null) {
        settleItem(v, item.id); changed(v);
        note({ op: 'refused', name: item.name });
        return { refused: true, name: item.name, next: 'the operator refused. Do not ask again without telling them why you need it.' };
      }
      const card = v.keys[item.name];
      try {
        if (card) {
          const value = vault.openCard(KEY, item.name, card);
          v.keys[item.name] = vault.sealCard(KEY, item.name, Object.assign({}, card, {
            dest: (card.dest || []).concat(item.dest), install: (card.install || []).concat(item.install || []),
            inject: item.inject || card.inject,
            note: card.note || item.note, project: card.project || item.project, env: card.env || item.env
          }), value);
        } else {
          v.keys[item.name] = vault.sealCard(KEY, item.name, {
            dest: item.dest, install: item.install || [], inject: item.inject || 'bearer',
            note: item.note, project: item.project, env: item.env, by: 'operator@' + vault.whoIs('', os.hostname()).split('@')[1]
          }, checkValue(w.answer));
        }
      } catch (e) { error = e.message; continue; }
      settleItem(v, item.id);
      // An older request for the same key that this grant already covers is answered too.
      for (const p of (v.pending || []).filter((q) => q.name === item.name && covered(v.keys[item.name], q))) settleItem(v, p.id);
      changed(v);
      note({ op: 'granted', name: item.name, dest: v.keys[item.name].dest, install: v.keys[item.name].install });
      tell(item.name, v);
      return { approved: true, key: vault.publicCard(item.name, v.keys[item.name]) };
    }
    return { waiting: item.id, next: 'the value given was not accepted three times: ' + (error || 'unknown') };
  };
  const done = asking.then(run, run).finally(() => shown.delete(what));
  asking = done.catch(() => {});
  return Promise.race([done, after(AGENT_WAIT_MS, { waiting: item.id, next: 'the question is on the operator\'s screen and stays there until they answer. Do not ask again: go on with other work, or tell them you are waiting, and look for ' + item.name + ' with keys later.' })]);
}

// ---- writing a key into a file ---------------------------------------------------

const me = (req) => vault.whoIs(req.agent, os.hostname());

function releaseText(name, card, file, as, who, remote) {
  const lines = ['The agent asks to write a key into a file.', '', name];
  if (card.note) lines.push('What it is: ' + card.note);
  const what = [card.project, card.env].filter(Boolean).join(' / ');
  if (what) lines.push('For: ' + what);
  if (card.scope) lines.push('Scope: ' + card.scope);
  lines.push('Made by: ' + (card.by || 'not recorded') + (card.created ? ', ' + String(card.created).slice(0, 10) : ''));
  if ((card.dest || []).length) lines.push('Used at: ' + card.dest.join(', '));
  lines.push('', 'File: ' + file, 'As: ' + as, 'Asked by: ' + who, '', 'Whoever can read that file can read the key.');
  if (!remote) lines.push('', 'Only now, always for this key, or refuse.');
  return lines.join('\n');
}

// The file a key may be written into: a dotenv file by name, in a folder that
// exists, a plain file when it is already there, and never one that git would
// take into a commit.
function envTarget(file) {
  file = String(file || '');
  if (!path.isAbsolute(file) || file !== path.normalize(file)) throw new Error('give the full path of the file');
  if (!vault.ENV_FILE_RE.test(path.basename(file))) throw new Error('a key is written only into a dotenv file: .env, .env.local, .dev.vars');
  const dir = path.dirname(file);
  if (!fs.statSync(dir).isDirectory()) throw new Error('no such folder: ' + dir);
  let text = '';
  let st = null;
  try { st = fs.lstatSync(file); } catch (_) {}
  if (st) {
    if (!st.isFile() || st.size > 1024 * 1024) throw new Error('not a dotenv file');
    text = fs.readFileSync(file, 'utf8');
  }
  try { require('node:child_process').execFileSync('git', ['-C', dir, 'check-ignore', '-q', '--', file], { stdio: 'ignore', timeout: 5000 }); }
  catch (e) { if (e.status === 1) throw new Error('git does not ignore that file, so the key would go into a commit: add it to .gitignore first'); }
  return { file, dir, text };
}

// 'allow' (this once), 'always', 'refuse', or undefined when nobody answered.
function askRelease(name, card, file, as, who, via) {
  const run = async () => {
    const here = via !== 'remote' && windows.pinentries().length > 0;
    if (here) {
      const w = await onScreen({ desc: releaseText(name, card, file, as, who, false), confirm: true, ok: 'Only now', other: 'Always for this key' });
      if (w.shown && w.answer === '' && !w.three) {
        // A window with two buttons only: the yes is followed by a second, smaller question.
        const again = await onScreen({ desc: name + '\n\nAllowed this once. Allow it every time from now on, without asking you?', confirm: true, ok: 'Always for this key', cancel: 'Only now' });
        return again.shown && again.answer === '' ? 'always' : 'allow';
      }
      if (w.shown) return w.answer === '' ? 'allow' : w.answer === 'other' ? 'always' : w.answer === null ? 'refuse' : undefined;
    }
    const r = await ask.askRemote(vaultCtx(vault.load()), { id: c.randomBytes(4).toString('hex'), text: releaseText(name, card, file, as, who, true), always: true, timeoutMs: 70000 });
    if (!r.asked) throw new Error('nobody can be asked from this machine: no screen and no channel set up');
    return r.answer;
  };
  const p = asking.then(run, run);
  asking = p.catch(() => {});
  return p;
}

// ---- requests ------------------------------------------------------------------

// ---- the code this holder runs ---------------------------------------------------

// A holder lives until shutdown, so after an update it is still running the
// code it started with. It can say so (status: stale) and hand the vault key
// to a fresh holder on the new code (reload), with no passphrase: the key
// goes from this process to its own child on a pipe, as it came.
function codeStamp() {
  try {
    const h = c.createHash('sha256');
    for (const f of fs.readdirSync(__dirname).filter((n) => n.endsWith('.js')).sort()) h.update(f).update(fs.readFileSync(path.join(__dirname, f)));
    return h.digest('hex').slice(0, 12);
  } catch (_) { return ''; }
}
const CODE = codeStamp();

async function reload(req) {
  const p = vault.paths();
  const { spawn } = require('node:child_process');
  const { ask: askHolder } = require('./client.js');
  let log = 'ignore';
  try { log = fs.openSync(p.daemonLog, 'a', 0o600); } catch (_) {}
  // Stop answering, so the new holder can take the socket. Requests already
  // being answered (this one) keep their connection.
  try { server.close(); } catch (_) {}
  try { fs.unlinkSync(p.sock); } catch (_) {}
  let child = null;
  try {
    // The new holder opens its windows in the session the reload was asked from (unlock.js, sessionOf).
    child = spawn(process.execPath, [__filename], { detached: true, stdio: ['pipe', 'ignore', log], env: Object.assign({}, process.env, windows.sessionOf(req && req.session)) });
    child.on('error', () => {});
    child.stdin.on('error', () => {});
    const dev = DEV ? { priv: DEV.priv.toString('base64'), kem: DEV.kem ? DEV.kem.toString('base64') : null } : null;
    child.stdin.end(JSON.stringify({ key: KEY.toString('base64'), sign: SIGN ? SIGN.priv.toString('base64') : null, dev }));
    child.unref();
  } catch (_) {}
  for (let i = 0; child && i < 40; i++) {
    await new Promise((r) => setTimeout(r, 250));
    const st = await askHolder({ op: 'status' }, 1500);
    if (st.ok && st.pid !== process.pid) {
      note({ op: 'reload', code: st.code });
      // Not shutdown(): the socket file is the new holder's now.
      setTimeout(() => { wipe(); process.exit(0); }, 300);
      return { ok: true, reloaded: true, code: st.code, keys: st.keys };
    }
  }
  // The new code did not come up: keep serving on the code that works.
  try { child && child.kill(); } catch (_) {}
  try { fs.unlinkSync(p.sock); } catch (_) {}
  openSocket();
  return { ok: false, error: 'the new code did not start, so the vault stays open on the code it was running (see ' + p.daemonLog + ')' };
}

// What a key an agent made has to say before it is stored: a free name, the
// service it is used at, what it is scoped to. Throws; stores nothing.
function madeCard(req, v) {
  if (!vault.validName(req.name)) throw new Error('a name looks like ELEVENLABS_TTS_DEV');
  if (v.keys[req.name]) throw new Error('there is already a key named ' + req.name + ': a new key takes a new name');
  const dest = (req.dest || []).map(vault.normalizeDest);
  if (!dest.length || dest.some(vault.isKnownPlace)) throw new Error('say the service the key is used at, e.g. api.elevenlabs.io');
  const scope = String(req.scope || '').trim();
  if (!scope) throw new Error('say what the key is scoped to: what it can do, and what it cannot');
  return { note: req.note, project: req.project, env: req.env, scope, dest, inject: vault.parseInject(req.inject), by: me(req) };
}

// Store a key an agent made and tell the operator. `how` is 'capture' when
// the holder took the value out of a service's answer itself, so the agent
// never read it; otherwise the agent handed the value over (key_add).
async function storeMade(v, name, fields, value, how) {
  v.keys[name] = vault.sealCard(KEY, name, fields, checkValue(value));
  changed(v);
  note(Object.assign({ op: 'make', name, by: fields.by, dest: fields.dest }, how ? { how } : {}));
  tell(name, v);
  const card = v.keys[name];
  const told = await ask.tellRemote(vaultCtx(v), [
    how === 'capture' ? 'An agent made a key at a service and the vault took it straight from the answer.' : 'An agent made a key and put it in the vault.', '', name,
    card.note ? 'What it is: ' + card.note : '', [card.project, card.env].filter(Boolean).join(' / ') ? 'For: ' + [card.project, card.env].filter(Boolean).join(' / ') : '',
    'Scope: ' + card.scope, 'Used at: ' + card.dest.join(', '), 'Made by: ' + fields.by
  ].filter((l, i) => l || i === 1).join('\n'));
  return { key: vault.publicCard(name, card), operator_told: told };
}

const ops = {
  status(req, v) {
    const hub = vault.loadHub();
    return {
      unlocked: true, keys: Object.keys(v.keys).length, pending: (v.pending || []).length,
      devices: Object.keys(v.devices || {}).length, hub: hub ? hub.url : null, sync: lastSync, pid: process.pid,
      // The code this holder is running, and whether the code on disk has moved on since.
      code: CODE, stale: codeStamp() !== CODE,
      // How the vault key is sealed to this device, and how many devices could take a new key sealed with ML-KEM.
      quantum: quantum(v)
    };
  },

  // With a question (words, a project, the place the agent works from) the
  // answer is the few cards that fit; without one, everything, or only a
  // count when there are too many to read.
  list(req, v) {
    const cards = Object.entries(v.keys).map(([n, card]) => vault.publicCard(n, card));
    const found = req.all ? { total: cards.length, shown: cards.length, keys: cards.sort((a, b) => a.name.localeCompare(b.name)) }
      : memory.find(cards, { query: req.query, project: req.project, env: req.env, where: req.where, limit: req.limit, retired: req.retired });
    return Object.assign(found, { pending: v.pending || [] });
  },

  // A new name with no destination and no description is harmless and needs
  // nobody: it can go nowhere until the operator binds it. Anything else, and
  // anything that says what a key is for, is the operator's.
  add(req, v) {
    if (!vault.validName(req.name)) throw new Error('a name looks like CF_API_TOKEN');
    const dest = req.dest || [];
    const inject = vault.parseInject(req.inject);
    const install = req.install || [];
    if (v.keys[req.name] || dest.length || install.length || inject.type !== 'bearer' || req.note || req.project || req.env) needOperator(req);
    v.keys[req.name] = vault.sealCard(KEY, req.name,
      { note: req.note, project: req.project, env: req.env, dest, install, inject }, checkValue(req.value));
    changed(v);
    note({ op: 'add', name: req.name, dest: v.keys[req.name].dest });
    tell(req.name, v);
    return vault.publicCard(req.name, v.keys[req.name]);
  },

  import(req, v) {
    const file = String(req.file || '');
    if (!path.isAbsolute(file)) throw new Error('give the full path of the file');
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > 1024 * 1024) throw new Error('not a dotenv file');
    const found = vault.parseDotenv(fs.readFileSync(file, 'utf8'));
    const want = Array.isArray(req.names) && req.names.length ? req.names : Object.keys(found);
    const imported = []; const skipped = [];
    // "FROM=TO" takes the variable FROM of the file and stores it under the
    // name TO, so a file's generic name can become one that says whose key it is.
    for (const entry of want) {
      const [raw, as] = String(entry).split('=');
      const name = String(as || raw).toUpperCase();
      if (!(raw in found)) { skipped.push({ name: raw, why: 'not in the file' }); continue; }
      if (!vault.validName(name)) { skipped.push({ name: raw, why: 'not a usable name' }); continue; }
      if (v.keys[name]) { skipped.push({ name, why: 'already in the vault' }); continue; }
      if (found[raw].length < MIN) { skipped.push({ name, why: 'too short to be a key' }); continue; }
      v.keys[name] = vault.sealCard(KEY, name, { dest: [] }, found[raw]);
      imported.push(name);
    }
    if (imported.length) { changed(v); note({ op: 'import', file, names: imported }); for (const n of imported) tell(n, v); }
    return { imported, skipped };
  },

  bind(req, v) {
    needOperator(req);
    const card = v.keys[req.name];
    if (!card) throw new Error('no key named ' + req.name);
    const value = vault.openCard(KEY, req.name, card);
    const remove = (req.remove || []).map(vault.normalizeDest);
    const dest = (card.dest || []).filter((d) => !remove.includes(d)).concat(req.add || []);
    const keep = (k) => (req[k] != null ? req[k] : card[k]);
    v.keys[req.name] = vault.sealCard(KEY, req.name, {
      note: keep('note'), project: keep('project'), env: keep('env'),
      dest, install: (card.install || []).concat(req.install || []), inject: keep('inject'), created: card.created,
      retired: card.retired, replaced_by: card.replaced_by, retire_reason: card.retire_reason, internal: card.internal,
      by: card.by, scope: keep('scope'), out: card.out
    }, value);
    changed(v);
    note({ op: 'bind', name: req.name, dest: v.keys[req.name].dest });
    tell(req.name, v);
    return vault.publicCard(req.name, v.keys[req.name]);
  },

  async rm(req, v) {
    if (!v.keys[req.name]) throw new Error('no key named ' + req.name);
    const card = v.keys[req.name];
    // The key the vault asks the operator through: without it the vault on a
    // machine nobody sits at can ask nothing any more, so a yes on a button
    // (which that very key carries) is not enough to remove it.
    if (card.internal && !isOperator(req.pass)) throw new Error(req.name + ' is the key the vault itself asks the operator through. Move the questions to another bot first (keyhold ask), or remove it with the passphrase in a terminal.');
    await operatorSays(req, 'Remove a key from the vault, on every machine.\n\n' + req.name + (card.note ? '\nWhat it is: ' + card.note : '') + '\n\nIts value is gone for good. To stop using a key but keep its history, retire it instead.', { remote: true });
    v = vault.load();
    if (!v.keys[req.name]) throw new Error('no key named ' + req.name);
    const was = vault.publicCard(req.name, v.keys[req.name]);
    delete v.keys[req.name];
    v.gone = Object.assign({}, v.gone, { [req.name]: new Date().toISOString() });
    changed(v);
    note({ op: 'rm', name: req.name });
    memory.emit({ type: 'removed', name: req.name, at: new Date().toISOString(), card: was });
    return { removed: req.name };
  },

  // A key that is no longer the one to use is retired, not deleted: its card
  // stays as history, says what took its place, and can go nowhere any more.
  async retire(req, v) {
    if (!v.keys[req.name]) throw new Error('no key named ' + req.name);
    if (req.by && !v.keys[req.by]) throw new Error('no key named ' + req.by + ' to take its place');
    if (v.keys[req.name].internal && !isOperator(req.pass)) throw new Error(req.name + ' is the key the vault itself asks the operator through. Move the questions to another bot first (keyhold ask).');
    await operatorSays(req, 'Retire a key, on every machine.\n\n' + req.name + (v.keys[req.name].note ? '\nWhat it is: ' + v.keys[req.name].note : '') + (req.by ? '\nIn its place: ' + req.by : '') + '\n\nIt stays in the vault as history and can be used nowhere any more.', { remote: true });
    v = vault.load();
    const card = v.keys[req.name];
    if (!card) throw new Error('no key named ' + req.name);
    if (req.by && !v.keys[req.by]) throw new Error('no key named ' + req.by + ' to take its place');
    const value = vault.openCard(KEY, req.name, card);
    const at = new Date().toISOString();
    v.keys[req.name] = vault.sealCard(KEY, req.name, Object.assign({}, card, { retired: at, replaced_by: req.by || '', retire_reason: req.reason || '' }), value);
    changed(v);
    note({ op: 'retire', name: req.name, by: req.by || null });
    const pub = vault.publicCard(req.name, v.keys[req.name]);
    memory.emit({ type: 'retired', name: req.name, at, replaced_by: req.by || '', reason: req.reason || '', card: pub });
    tell(req.name, v);
    return pub;
  },

  reveal(req, v) {
    needOperator(req);
    const card = v.keys[req.name];
    if (!card) throw new Error('no key named ' + req.name);
    note({ op: 'reveal', name: req.name });
    return { value: vault.openCard(KEY, req.name, card) };
  },

  // The agent's way to ask: it says what it needs and why, and the operator
  // is asked right then, in a window that shows exactly what would be granted.
  // A new key: the operator pastes its value there, and that is the approval.
  // A new place for a key already held: allow or refuse. Where no window can
  // open (no display), the request waits for `keyhold review` in a terminal.
  async propose(req, v) {
    if (!vault.validName(req.name)) throw new Error('a name looks like CF_API_TOKEN');
    // A place to install a key is not a service it is used at, whichever of
    // the two lists the agent wrote it in.
    const all = [...(req.dest || []), ...(req.install || [])].map(vault.normalizeDest);
    const install = [...new Set(all.filter((d, i) => vault.isKnownPlace(d) || i >= (req.dest || []).length))].sort();
    const dest = [...new Set(all.filter((d) => !install.includes(d)))].sort();
    const inject = req.inject ? vault.parseInject(req.inject) : null;
    const held = v.keys[req.name];
    if (held && covered(held, { dest, install })) return { approved: true, already: true, key: vault.publicCard(req.name, held) };
    v.pending = (v.pending || []).filter((p) => !(p.name === req.name && p.dest.join() === dest.join() && (p.install || []).join() === install.join()));
    if (v.pending.length >= 50) throw new Error('50 requests are already waiting for the operator');
    const item = {
      id: c.randomBytes(4).toString('hex'),
      name: req.name, dest, install,
      inject: inject ? inject.type + (inject.name ? ':' + inject.name : '') : null,
      note: String(req.note || '').slice(0, 300),
      project: String(req.project || '').slice(0, 100),
      env: String(req.env || '').slice(0, 20),
      why: String(req.why || '').slice(0, 500),
      at: new Date().toISOString()
    };
    v.pending.push(item);
    changed(v);
    return askOperator(Object.assign({ via: req.via === 'remote' ? 'remote' : undefined, from: os.hostname() }, item));
  },

  // A key the agent made itself (it logged in to the service and created one,
  // usually a narrow one for a single job). The agent has already seen the
  // value, so nothing is protected by asking: it is stored at once under a new
  // name, with who made it and what it is scoped to, and the operator is told.
  async make(req, v) {
    return storeMade(v, req.name, madeCard(req, v), req.value);
  },

  // Write a key's value into a dotenv file of a project. The agent names the
  // key and the file and never holds the value. A key the same agent made goes
  // at once; for any other the operator is asked, and may answer for good.
  async put(req, v) {
    const card = v.keys[req.name];
    if (!card) throw new Error('no key named ' + req.name);
    const as = String(req.var || req.name);
    if (!vault.ENV_VAR_RE.test(as)) throw new Error('not a variable name: ' + as);
    const target = envTarget(req.file);
    const who = me(req);
    const rule = vault.releaseRule(card, who);
    if (rule === 'never') {
      note({ op: 'put', name: req.name, file: target.file, who, refused: 'kept inside the vault' });
      throw new Error(req.name + ' stays inside the vault and is not written into files. If the work needs a key in a file, make a narrower one at the service and add it with key_add.');
    }
    if (rule === 'ask') {
      const said = await askRelease(req.name, card, target.file, as, who, req.via);
      if (said === undefined) throw new Error('nobody answered yet. Ask again later or tell the operator.');
      if (said === 'refuse') {
        note({ op: 'put', name: req.name, file: target.file, who, refused: 'operator' });
        throw new Error('the operator refused. If the work needs a key in a file, make a narrower one at the service and add it with key_add.');
      }
      if (said === 'always') {
        v = vault.load();
        const now = v.keys[req.name];
        if (!now) throw new Error('no key named ' + req.name);
        v.keys[req.name] = vault.sealCard(KEY, req.name, Object.assign({}, now, { out: 'always' }), vault.openCard(KEY, req.name, now));
        changed(v); tell(req.name, v);
      }
    }
    const live = vault.load().keys[req.name];
    const fresh = envTarget(target.file);
    fs.writeFileSync(fresh.file, vault.envWith(fresh.text, as, vault.openCard(KEY, req.name, live)), { mode: 0o600 });
    // The mode above counts only for a new file. One that was already there
    // (the agent made it, readable by all) now holds a key: owner only.
    try { fs.chmodSync(fresh.file, 0o600); } catch (_) {}
    note({ op: 'put', name: req.name, file: fresh.file, as, who, asked: rule === 'ask' });
    const seen = vault.loadJson(vault.paths().seen, {});
    if (memory.firstTime(seen, req.name + '|' + fresh.dir)) {
      memory.emit({ type: 'used', name: req.name, at: new Date().toISOString(), where: fresh.dir, card: vault.publicCard(req.name, live) });
      try { vault.writeJson(vault.paths().seen, seen); } catch (_) {}
    }
    return { written: fresh.file, as, asked: rule === 'ask' };
  },

  // The operator's standing answer for one key: its value may always be written
  // into files, never, or (ask) decided each time.
  async out(req, v) {
    const card = v.keys[req.name];
    if (!card) throw new Error('no key named ' + req.name);
    const to = String(req.to || '');
    if (!['always', 'never', 'ask'].includes(to)) throw new Error('say always, never or ask');
    await operatorSays(req, { always: 'Let ' + req.name + ' be written into files (a project\'s .env) whenever an agent asks, without asking you.',
      never: 'Keep ' + req.name + ' inside the vault: it is never written into a file.',
      ask: 'Ask you each time an agent wants ' + req.name + ' written into a file.' }[to]);
    v.keys[req.name] = vault.sealCard(KEY, req.name, Object.assign({}, card, { out: to === 'ask' ? '' : to }), vault.openCard(KEY, req.name, card));
    changed(v);
    note({ op: 'out', name: req.name, to });
    tell(req.name, v);
    return vault.publicCard(req.name, v.keys[req.name]);
  },

  settle(req, v) {
    needOperator(req);
    const ids = req.ids || [];
    const at = new Date().toISOString();
    v.done = Object.assign({}, v.done);
    for (const id of ids) v.done[id] = at;
    v.pending = (v.pending || []).filter((p) => !ids.includes(p.id));
    changed(v);
    return { pending: v.pending.length };
  },

  // Take every stored value out of a text. For a program that shows an agent
  // what a command printed (a shell): it hands the output over and gets it
  // back with a mark where a key was, in any of its encodings. No value ever
  // leaves the holder for this, and it tells nothing a caller could not
  // already learn by asking for the list. Only a hit is written to the log.
  scrub(req, v) {
    const text = String(req.text == null ? '' : req.text);
    const values = allValues(v);
    const out = scrubber(values)(text);
    const masked = out === text ? [] : Object.keys(values).filter((n) => out.split('[key:' + n + ']').length > text.split('[key:' + n + ']').length);
    if (masked.length) note({ op: 'scrub', masked, where: req.where || undefined });
    return { text: out, masked };
  },

  async http(req, v) {
    let built;
    try {
      built = http.buildRequest(req, v.keys, (name) => vault.openCard(KEY, name, v.keys[name]));
    } catch (e) {
      note({ op: 'http', key: req.key, refused: e.message });
      throw e;
    }
    const u = new URL(built.shownUrl);   // never the real URL: a key can sit in its path
    // A long answer goes whole into a file the agent names, instead of being
    // cut: a data file or a media file (audio, an image, a PDF: written as the
    // bytes that came), in a folder that exists, never a hidden one.
    let save = null; let media = false;
    if (req.save != null) {
      save = String(req.save);
      const parts = save.split(path.sep);
      if (!path.isAbsolute(save) || save !== path.normalize(save)) throw new Error('save: give the full path of the file');
      if (parts.some((p) => p.startsWith('.'))) throw new Error('save: not into a hidden file or folder');
      media = /\.(mp3|wav|m4a|ogg|opus|flac|png|jpe?g|webp|gif|mp4|webm|pdf)$/i.test(save);
      if (!media && !/\.(json|ndjson|txt|csv|xml|html|yaml|yml|md)$/i.test(save)) throw new Error('save: a data file (e.g. /tmp/answer.json) or a media file (e.g. /tmp/track.mp3)');
      if (!fs.statSync(path.dirname(save)).isDirectory()) throw new Error('save: no such folder');
      let st = null; try { st = fs.lstatSync(save); } catch (_) {}
      if (st && !st.isFile()) throw new Error('save: that path is not a plain file');
    }
    // A key this request will make at the service (capture.js): everything
    // that could refuse it is checked BEFORE the request leaves, because
    // afterwards the key exists and nobody else holds it.
    let specs = null;
    if (req.capture != null) {
      if (save) throw new Error('capture: not together with save. The answer comes back here, with the new key masked.');
      try {
        specs = capture.parseSpec(req.capture);
        for (const s of specs) madeCard(Object.assign({}, s, { agent: req.agent }), v);
      } catch (e) {
        note({ op: 'http', key: req.key, refused: e.message });
        throw e;
      }
    }
    let taken = null;
    const take = specs ? (text) => { taken = capture.take(text, specs); return taken; } : null;
    const res = await http.perform(built, scrubber(allValues(v)), undefined, !!save, media, take);
    const wrote = save && (!media || res.bytes !== undefined);
    note({ op: 'http', keys: built.used, method: built.method, host: u.hostname, path: u.pathname, status: res.status, where: req.where || undefined, saved: wrote ? save : undefined });
    remember(req, v, u, res.status);
    if (specs) {
      const names = specs.map((s) => s.name);
      if (res.withheld) {
        note({ op: 'capture', names, refused: res.withheld.reason });
        return Object.assign(res, { captured: [], next: 'NOTHING WAS STORED, and the answer is withheld because the new key is somewhere inside it: ' + res.withheld.reason + '. The key this request made at the service is held by nobody: revoke it there, then ask again with the right path (the outline shows where text sits in the answer).' });
      }
      if (!taken || !taken.ok) return Object.assign(res, { captured: [], next: 'nothing was captured: the service answered ' + res.status + ', so no key was made.' });
      // The request took time and the vault may have changed meanwhile: each
      // key is stored into the vault as it is now, not as it was.
      const captured = [];
      for (const s of specs) {
        const now = vault.load();
        const r = await storeMade(now, s.name, madeCard(Object.assign({}, s, { agent: req.agent }), now), taken.values[s.name], 'capture');
        captured.push({ name: s.name, path: s.path, operator_told: r.operator_told });
      }
      return Object.assign(res, { captured, next: 'stored as ' + names.join(', ') + ' and masked in this answer as [key:NAME]. You never held the value: use the key by its name.' });
    }
    if (!wrote) return save ? Object.assign(res, { next: 'nothing was saved: the answer was not a media file (an error or text), so it is returned here instead.' }) : res;
    if (media) {
      fs.writeFileSync(save, res.bytes, { mode: 0o600 });
      return { status: res.status, headers: res.headers, saved: save, bytes: res.bytes.length, truncated: false,
        next: 'the file holds the bytes exactly as the service sent them.' };
    }
    fs.writeFileSync(save, res.body, { mode: 0o600 });
    return { status: res.status, headers: res.headers, saved: save, bytes: Buffer.byteLength(res.body), truncated: res.truncated,
      next: 'the whole answer is in the file, with every stored value masked. Read from it what you need.' };
  },

  async sync() { return { sync: await syncNow() }; },

  // A new vault key. Every value is sealed again under it and compared byte for
  // byte with what the old key opened (vault.rekeyVault); it is then wrapped to
  // every device with X25519 and ML-KEM together. Copies of the vault taken
  // before, by anyone, stay on the old key: they open nothing that is changed
  // after this. The values themselves are the same; only a value replaced at its
  // service is new. The operator's to allow, as everything that touches every key.
  async rotate(req, v) {
    if (!DEV) throw new Error('this holder was not opened with the passphrase: keyhold lock, then keyhold unlock, then try again');
    if (screens > 0) throw new Error('another question is on the screen: answer it first, then try again');
    if (vault.loadHub()) {
      const s = await syncNow();
      if (!s.ok) throw new Error('the hub has to be in step first, so no change of another machine stays behind on the old key: ' + s.error);
      v = vault.load();
    }
    const unready = (vv) => Object.entries(vv.devices || {}).filter(([id, d]) => !vault.tagHolds(KEY, id, d));
    const names = (vv) => Object.entries(vv.devices || {}).map(([id, d]) => (d.name || '?') + ' (' + id + ')');
    const missing = unready(v);
    if (missing.length) throw new Error('these machines have no ML-KEM key in the vault yet: ' + missing.map(([id, d]) => (d.name || '?') + ' (' + id + ')').join(', ') + '. On each: update keyhold, then keyhold lock and keyhold unlock once. A machine that is gone: keyhold forget ID.');
    const shown = names(v);
    await operatorSays(req, 'Give the vault a new key.\n\nEvery value (' + Object.keys(v.keys).length + ') is sealed again under it and checked, and the new key goes to these machines only, sealed with X25519 and ML-KEM together:\n' + shown.join('\n') + '\n\nThe values themselves stay the same.');
    v = vault.load();
    if (names(v).join('|') !== shown.join('|') || unready(v).length) throw new Error('the machines of the vault changed while you were asked: ask again');

    const next = kc.newVaultKey();
    const r = vault.rekeyVault(KEY, next, v);
    const at = new Date().toISOString();
    const devices = {};
    for (const [id, d] of Object.entries(v.devices)) {
      const nd = Object.assign({}, d, { wrap: kc.wrapToDevice(d.pub, next, d.kem), changed: at });
      nd.tag = vault.deviceTag(next, id, nd);
      devices[id] = nd;
    }
    r.vault.devices = devices;
    // This machine opens its own new wrap before anything is written: the
    // check that the new key reaches a device at all.
    const dev = vault.loadDevice();
    let back;
    try { back = kc.unwrapWithDevice(DEV.priv, dev.pub, devices[dev.id].wrap, DEV.kem, dev.kem && dev.kem.pub); } catch (_) { back = null; }
    if (!back || !back.equals(next)) throw new Error('the new key did not open on this machine; nothing was changed');
    back.fill(0);
    moveSign(dev, KEY, next);
    vault.save(r.vault);
    dropWas(dev);
    PREV.push(KEY); KEY = next;
    note({ op: 'rotate', values: r.values, devices: shown });
    const s = vault.loadHub() ? await syncNow() : null;
    return { values: r.values, checked: r.values, devices: shown, sync: s };
  },

  // Keep this vault in step with a hub. The hub gets a sealed copy it cannot
  // open and this device's public keys; nothing secret leaves the machine.
  // The key this device signs with toward the hub is sealed under the vault
  // key, so it needs no passphrase of its own.
  async hub(req, v) {
    if (!req.url) { const h = vault.loadHub(); return { hub: h ? h.url : null, id: v.id, sync: lastSync }; }
    const url = sync.hubUrl(req.url);
    await operatorSays(req, 'Keep this vault in step with a hub.\n\n' + url + '\n\nThe hub stores a sealed copy of the vault that it cannot open, so your other machines can have the same keys. Each machine still has to be let in by you.');
    // A vault made before vaults had a name of their own gets one now: the hub
    // and every other machine know it by that.
    if (!/^[0-9a-f]{32}$/.test(String(v.id || ''))) v.id = c.randomBytes(16).toString('hex');
    const dev = vault.loadDevice();
    if (!dev.sign) {
      const s = sync.newSigner();
      dev.sign = { pub: s.pub, box: kc.seal(KEY, s.priv, 'keyhold/sign/v1') };
      vault.saveDevice(dev);
      SIGN = { priv: s.priv, pub: s.pub };
    }
    if (!SIGN) throw new Error('this device cannot sign yet: lock and unlock the vault once, then try again');
    v.devices[dev.id].sign = dev.sign.pub;
    vault.save(v);
    let r;
    try {
      r = await sync.call(url, 'POST', '/v1/vault', { id: v.id, devices: v.devices, blob: sync.pack(KEY, v) }, null, req.token ? { 'x-kh-token': String(req.token) } : {});
    } catch (_) { throw new Error('the hub did not answer at ' + url); }
    if (r.status !== 201 && r.status !== 409) throw new Error('the hub refused: ' + (r.data.error || r.status));
    vault.saveHub({ url });
    note({ op: 'hub', url, created: r.status === 201 });
    const s = await syncNow();
    return { hub: url, id: v.id, created: r.status === 201, sync: s };
  },

  // Where the operator gives the value of a new key when nobody sits at this
  // machine: the address of a form of their own. Whoever sets it decides where
  // a secret gets typed, so it is the operator's to allow.
  async form(req) {
    const cur = ask.config().telegram;
    if (!cur) throw new Error('set up the channel first (keyhold ask telegram ...)');
    if (!req.url && !req.off) return { form: cur.form || null };
    const next = ask.checkTelegram(Object.assign({}, cur, { form: req.off ? '' : req.url }));
    await operatorSays(req, req.off
      ? 'Stop sending a form for the value of a new key. A new key can then only be given at a machine with a screen.'
      : 'When an agent on this machine asks for a key that has no value yet, send you a link to this form, where you type the value:\n\n' + next.form + '\n\nAllow only if this address is yours.', { remote: true });
    vault.writeJson(vault.paths().ask, { telegram: next });
    note({ op: 'form', url: next.form || null });
    return { form: next.form || null };
  },

  // Where questions go when nobody sits at this machine. Setting it is itself
  // the operator's: a window here, or the passphrase from a terminal.
  async channel(req, v) {
    if (!req.telegram && !req.off) { const r = ask.remote(); return { channel: r ? { name: r.name, chat: r.cfg.chat, key: r.cfg.key, approvers: r.cfg.approvers } : null }; }
    // The address of the form for a new key belongs to the machine, not to the
    // bot: it stays when the bot changes.
    const cur = ask.config().telegram || {};
    const cfg = req.off ? null : ask.checkTelegram(Object.assign({ form: cur.form }, req.telegram));
    if (cfg) {
      if (!v.keys[cfg.key]) throw new Error('no key named ' + cfg.key);
      if (!vault.allowed(v.keys[cfg.key], 'https://api.telegram.org/bot/sendMessage')) throw new Error(cfg.key + ' is not a key used at api.telegram.org');
      // A bot that is not in the chat could never ask there: say so before
      // the operator is asked to allow a channel that would be silent.
      const there = await ask.tg(vaultCtx(v), cfg.key, 'getChat', { chat_id: cfg.chat });
      if (!there.ok) throw new Error('the bot of ' + cfg.key + ' cannot see the chat ' + cfg.chat + ' (' + (there.description || 'unknown') + '): add the bot to that chat first');
    }
    // Where the questions go is itself a question for the operator: a window
    // here, the passphrase from a terminal, or, on a machine with no screen,
    // the channel that is set up now (the last thing the old one is asked).
    await operatorSays(req, cfg
      ? 'Send the key vault\'s questions from this machine here from now on.\n\nTelegram, through the bot of the key ' + cfg.key + '\nChat: ' + cfg.chat + '\nWho may answer (Telegram user number): ' + cfg.approvers.join(', ') +
        (cfg.relay ? '\nAnswers arrive through the bot\'s own listener on this machine.' : '\nThe vault listens to that bot itself.') +
        '\n\nA question there can allow a key to be used or installed somewhere new. A value never goes there.' +
        '\nFrom now on only the vault uses ' + cfg.key + ': no agent can.'
      : 'Stop sending the key vault\'s questions outside this machine.', { remote: true });
    v = vault.load();
    if (!cfg) { try { fs.unlinkSync(vault.paths().ask); } catch (_) {} note({ op: 'channel', off: true }); return { channel: null }; }
    const ctx = vaultCtx(v);
    const info = await ask.tg(ctx, cfg.key, cfg.relay ? 'getMe' : 'getWebhookInfo', {});
    if (!info.ok) throw new Error('telegram did not answer for that bot: ' + (info.description || 'unknown'));
    if (!cfg.relay && info.result && info.result.url) throw new Error('that bot already has a listener (a webhook), so its answers go elsewhere: its listener must relay them (relay), or use a bot nothing else listens to');
    // The bot's key becomes the vault's own: an agent that could use it could
    // read or answer the vault's questions.
    const card = v.keys[cfg.key];
    if (!card.internal) {
      v.keys[cfg.key] = vault.sealCard(KEY, cfg.key, Object.assign({}, card, { internal: true }), vault.openCard(KEY, cfg.key, card));
      changed(v); tell(cfg.key, v);
    }
    vault.writeJson(vault.paths().ask, { telegram: cfg });
    note({ op: 'channel', name: 'telegram', chat: cfg.chat, relay: cfg.relay, key: cfg.key });
    ask.tellRemote(vaultCtx(vault.load()), 'From now on the key vault of ' + os.hostname() + ' asks you here.').catch(() => {});
    return { channel: { name: 'telegram', chat: cfg.chat, key: cfg.key, approvers: cfg.approvers, relay: cfg.relay } };
  },

  // A button press handed over by the bot's own listener. It is an answer
  // only if it carries the nonce of a question this process is waiting on.
  decide(req) {
    const r = ask.decide({ data: req.data, from_id: req.from_id, chat_id: req.chat_id, by: String(req.by || '').slice(0, 60) });
    note({ op: 'decide', ok: r.ok });
    return { decided: r.ok, text: r.text };
  },

  // Attach or detach the memory this machine tells about its keys. What is
  // attached is a command this holder will run for every event, so it is the
  // operator's to allow: a window here, or the passphrase from a terminal.
  async memory(req) {
    const p = vault.paths().memory;
    const command = Array.isArray(req.command) ? req.command.map(String) : null;
    if (!req.off && (!command || !command.length || command.some((a) => a.length > 500) || command.length > 12)) throw new Error('give the command that takes one event on standard input');
    await operatorSays(req, req.off
      ? 'Stop telling a memory about the keys of this vault.'
      : 'Tell a memory about the keys of this vault: what each key is for and what happens to it (never a value).\n\nEvery event is handed to this command on this machine:\n\n' + command.join(' '));
    if (req.off) { try { fs.unlinkSync(p); } catch (_) {} note({ op: 'memory', off: true }); return { memory: null }; }
    vault.writeJson(p, { command });
    note({ op: 'memory', command });
    return { memory: command, told: ops.retell(req, vault.load()).told };
  },

  // Say every card again, for a memory that was just attached.
  retell(req, v) {
    let told = 0;
    for (const name of Object.keys(v.keys)) { if (memory.emit(memory.cardEvent(name, v.keys[name]))) told++; }
    return { told };
  },

  devices(req, v) {
    const me = vault.loadDevice().id;
    return { devices: Object.entries(v.devices || {}).map(([id, d]) => ({ id, name: d.name, added: d.added, here: id === me, kem: vault.tagHolds(KEY, id, d), sealed: kc.isV2(d.wrap) ? 'x25519+ml-kem-768' : 'x25519' })) };
  },

  // Take a machine out of the vault: the hub stops answering it and it gets
  // no further change. It does NOT un-know what it already held: a machine
  // that was really used and is lost had every key, so those keys are then
  // replaced at their services. This machine cannot take itself out.
  async forget(req, v) {
    const id = String(req.id || '');
    const d = (v.devices || {})[id];
    if (!d) throw new Error('no machine with the id ' + id + ' in this vault (keyhold devices lists them)');
    if (id === vault.loadDevice().id) throw new Error('that is this machine; take it out from another one');
    await operatorSays(req, 'Take a machine out of the vault.\n\nMachine: ' + (d.name || '?') + '\nId: ' + id + '\nLet in: ' + String(d.added || '?').slice(0, 16).replace('T', ' ') + '\n\nIt will get no further change and the hub will stop answering it. What it already held stays with it: if the machine is lost, replace the keys at their services.', { remote: true });
    v = vault.load();
    if (!(v.devices || {})[id]) return { forgotten: id, already: true };
    delete v.devices[id];
    v.left = Object.assign({}, v.left, { [id]: new Date().toISOString() });
    vault.save(v);
    note({ op: 'forget', device: d.name, id });
    const s = await syncNow();
    return { forgotten: id, name: d.name, sync: s };
  },

  async joins(req, v) { return { joins: (await waitingJoins(v)).map((j) => ({ name: j.name, code: j.code })) }; },

  // Let a new device in: the vault key is sealed to its public keys. The code is
  // worked out here from the keys the hub handed over, so it only matches what
  // the operator reads on the new device if the hub handed over the right keys.
  // Its ML-KEM key counts only when signed by the signing key the code covers.
  async approve(req, v) {
    const want = String(req.code || '').toUpperCase().replace(/[^0-9A-F]/g, '');
    const j = (await waitingJoins(v)).find((x) => x.code.replace(/-/g, '') === want);
    if (!j) throw new Error('no device is waiting with that code');
    await operatorSays(req, 'Let a new machine into the vault.\n\nMachine: ' + j.name + '\nCode: ' + j.code + '\n\nAllow only if this code is the one shown on the new machine. It will then hold every key of the vault.', { remote: true });
    const kem = sync.kemSigned(j.sign, j.kem, j.kemSig) ? j.kem : null;
    const me = (v.devices || {})[vault.loadDevice().id];
    if (!kem && me && kc.isV2(me.wrap)) throw new Error('this vault\'s key is sealed with ML-KEM, and the waiting machine sent no signed ML-KEM key: update keyhold on it and on the hub, then join again');
    const at = new Date().toISOString();
    const entry = { name: j.name, pub: j.pub, sign: j.sign, wrap: kc.wrapToDevice(j.pub, KEY, kem), added: at, changed: at };
    if (kem) { entry.kem = kem; entry.tag = vault.deviceTag(KEY, j.id, entry); }
    v.devices[j.id] = entry;
    vault.save(v);
    note({ op: 'approve', device: j.name, code: j.code });
    const s = await syncNow();
    if (!s.ok) throw new Error('approved here, but the hub did not take it yet: ' + s.error);
    return { device: j.name };
  }
};

async function handle(line) {
  let req;
  try { req = JSON.parse(line); } catch (_) { return { ok: false, error: 'bad request' }; }
  if (req.op === 'lock') { setImmediate(shutdown); return { ok: true, locked: true }; }
  if (req.op === 'reload') return reload(req);
  const fn = Object.prototype.hasOwnProperty.call(ops, req.op) ? ops[req.op] : null;
  if (!fn) return { ok: false, error: 'unknown request' };
  try {
    const work = Promise.resolve().then(() => fn(req, vault.load()));
    work.catch(() => {});
    // Held up by a question on the operator's screen: the agent is told so and
    // the work goes on here, finished when the operator answers.
    for (;;) {
      const late = await Promise.race([work.then(() => false, () => false), after(AGENT_WAIT_MS + 10000, true)]);
      if (!late) break;
      if (screens > 0) return { ok: false, waiting: true, error: 'a question is on the operator\'s screen and stays there until they answer. What you asked is carried out when they say yes. Do not ask again: tell them you are waiting.' };
    }
    return Object.assign({ ok: true }, await work);
  } catch (e) {
    if (e.operator) await new Promise((r) => setTimeout(r, 1000));
    return { ok: false, error: e.message, operator_needed: !!e.operator, refused: !!e.refused };
  }
}

let server = null;
function wipe() {
  if (KEY) KEY.fill(0);
  if (SIGN) SIGN.priv.fill(0);
  if (DEV) { DEV.priv.fill(0); if (DEV.kem) DEV.kem.fill(0); }
  for (const k of PREV) k.fill(0);
}
function shutdown() {
  wipe();
  try { server && server.close(); } catch (_) {}
  try { fs.unlinkSync(vault.paths().sock); } catch (_) {}
  process.exit(0);
}

function openSocket() {
  const sock = vault.paths().sock;
  server = net.createServer((conn) => {
    let buf = '';
    conn.setEncoding('utf8');
    conn.on('data', async (d) => {
      buf += d;
      if (buf.length > MAX_REQ) { conn.destroy(); return; }
      const i = buf.indexOf('\n');
      if (i === -1) return;
      const line = buf.slice(0, i); buf = '';
      const out = await handle(line);
      conn.end(JSON.stringify(out) + '\n');
    });
    conn.on('error', () => {});
  });
  const old = process.umask(0o177);
  server.listen(sock, () => { process.umask(old); fs.chmodSync(sock, 0o600); });
  server.on('error', (e) => { console.error('keyhold: ' + e.message); process.exit(1); });
}

function listen() {
  openSocket();
  server.once('listening', () => { stampSelf(); tidy(); syncNow(); });
  setInterval(syncNow, SYNC_EVERY_MS).unref();
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

function main() {
  process.title = 'keyhold';
  let input = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { input += d; });
  process.stdin.on('end', () => {
    let given;
    try { given = JSON.parse(input); } catch (_) { given = {}; }
    input = '';
    KEY = Buffer.from(String(given.key || ''), 'base64');
    if (KEY.length !== 32 || !vault.keyOpensVault(KEY, vault.load())) {
      console.error('keyhold: that key does not open this vault');
      process.exit(1);
    }
    const dev = vault.loadDevice();
    if (given.dev && given.dev.priv) DEV = { priv: Buffer.from(given.dev.priv, 'base64'), kem: given.dev.kem ? Buffer.from(given.dev.kem, 'base64') : null };
    if (dev.sign && dev.sign.box) {
      // `was`: the box from before a new vault key, when the holder stopped between saving the two files.
      for (const box of [dev.sign.box, dev.sign.was].filter(Boolean)) {
        try { SIGN = { priv: kc.open(KEY, box, 'keyhold/sign/v1'), pub: dev.sign.pub }; break; } catch (_) { SIGN = null; }
      }
    } else if (given.sign && dev.sign) SIGN = { priv: Buffer.from(given.sign, 'base64'), pub: dev.sign.pub };
    const sock = vault.paths().sock;
    const probe = net.connect(sock);
    probe.on('connect', () => { probe.destroy(); console.error('keyhold: already unlocked'); process.exit(0); });
    probe.on('error', () => { try { fs.unlinkSync(sock); } catch (_) {} listen(); });
  });
}

if (require.main === module) main();
module.exports = { ops, handle, askText };
