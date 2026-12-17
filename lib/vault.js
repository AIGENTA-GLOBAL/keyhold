'use strict';
// The vault file and the rules of a card.
//
// vault.json holds only what may travel: public device keys, the vault key
// wrapped to each device, and one card per key. A card is readable by anyone
// (name, note, where the key may go, how it is attached); its value is sealed.
// The sealed value is bound to the card's destinations: a card edited by hand
// no longer opens, so only the unlocked vault can change where a key may go.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const c = require('node:crypto');
const kc = require('./crypto.js');

const NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const INJECT_TYPES = ['bearer', 'header', 'query', 'basic', 'body', 'path'];
const CHECK_AAD = 'keyhold/check/v1';

function paths() {
  const dir = process.env.KEYHOLD_HOME || path.join(os.homedir(), '.keyhold');
  const sock = process.env.KEYHOLD_SOCK ||
    (process.env.KEYHOLD_HOME ? path.join(dir, 'keyhold.sock')
      : path.join(process.env.XDG_RUNTIME_DIR || dir, 'keyhold.sock'));
  return {
    dir, sock,
    vault: path.join(dir, 'vault.json'),
    device: path.join(dir, 'device.json'),
    log: path.join(dir, 'use.log'),
    daemonLog: path.join(dir, 'daemon.log'),
    hub: path.join(dir, 'hub.json'),
    memory: path.join(dir, 'memory.json'),
    seen: path.join(dir, 'seen.json'),
    ask: path.join(dir, 'ask.json')
  };
}

// ---- pure rules --------------------------------------------------------------

function validName(name) { return typeof name === 'string' && NAME_RE.test(name); }

// "bearer" | "header:X-Api-Key" | "query:api_key" | "basic:username" | "body"
function parseInject(s) {
  if (s && typeof s === 'object') s = s.type + (s.name ? ':' + s.name : '');
  const str = String(s || 'bearer');
  const i = str.indexOf(':');
  const type = (i === -1 ? str : str.slice(0, i)).toLowerCase();
  const name = i === -1 ? '' : str.slice(i + 1);
  if (!INJECT_TYPES.includes(type)) throw new Error('unknown way to attach a key: ' + type);
  if (type === 'header' && !/^[A-Za-z0-9-]{1,64}$/.test(name)) throw new Error('header needs a name, like header:X-Api-Key');
  if (type === 'query' && !/^[A-Za-z0-9_.-]{1,64}$/.test(name)) throw new Error('query needs a parameter name, like query:api_key');
  if (type === 'basic' && !/^[^:\s]{1,128}$/.test(name)) throw new Error('basic needs a username, like basic:myuser');
  if ((type === 'bearer' || type === 'body' || type === 'path') && name) throw new Error(type + ' takes no name');
  return name ? { type, name } : { type };
}

// A destination is a host, optionally followed by a path pattern:
//   api.cloudflare.com
//   *.supabase.co
//   api.cloudflare.com/client/v4/accounts/*/workers/**
// `*` in a path is one segment, a trailing `/**` is everything below. https only,
// default port only, so neither a scheme nor a port is ever written.
function normalizeDest(d) {
  const s = String(d || '').trim().toLowerCase().replace(/^https:\/\//, '').replace(/\/+$/, '');
  const i = s.indexOf('/');
  const host = i === -1 ? s : s.slice(0, i);
  const p = i === -1 ? '' : s.slice(i);
  const hostOk = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host);
  if (!hostOk) throw new Error('not a destination host: ' + (host || '(empty)'));
  const pathOk = p === '/**' || (/^(\/([a-z0-9._~-]+|\*))+(\/\*\*)?$/.test(p) && !p.split('/').some((seg) => /^\.+$/.test(seg)));
  if (p && !pathOk) throw new Error('not a destination path: ' + p);
  return host + (p === '/**' ? '' : p);
}

function _hostMatches(pattern, host) {
  if (pattern.startsWith('*.')) return host.endsWith(pattern.slice(1)) && host.length > pattern.length - 1;
  return host === pattern;
}

function _pathMatches(pattern, pathname) {
  const want = pattern.split('/').filter(Boolean);
  const have = pathname.toLowerCase().split('/').filter(Boolean);
  const deep = want[want.length - 1] === '**';
  if (deep) want.pop();
  if (have.length < want.length || (!deep && have.length !== want.length)) return false;
  return want.every((seg, i) => seg === '*' || seg === have[i]);
}

// Does this exact URL fall inside one destination? Anything unusual in the URL
// (another scheme, a port, credentials in it) is simply not a match.
function destMatches(dest, url) {
  let u;
  try { u = url instanceof URL ? url : new URL(String(url)); } catch (_) { return false; }
  if (u.protocol !== 'https:' || u.port || u.username || u.password) return false;
  const i = dest.indexOf('/');
  const host = i === -1 ? dest : dest.slice(0, i);
  if (!_hostMatches(host, u.hostname.toLowerCase())) return false;
  return i === -1 ? true : _pathMatches(dest.slice(i), u.pathname);
}

// A card names two different things. Where the key is USED: the service it
// speaks to (a Telegram token is used at api.telegram.org and nowhere else).
// And where it may be INSTALLED: the places it may be put so that an
// application can use it later (a secret of a Worker, of a repository).
// Installing a key somewhere does not change where it is used.
function allowed(card, url) { return (card.dest || []).some((d) => destMatches(d, url)); }
function installable(card, url) { return (card.install || []).some((d) => destMatches(d, url)); }

const PLACES = [
  [/^api\.cloudflare\.com\/client\/v4\/accounts\/\*\/workers\/scripts\/\*\/secrets$/, 'Cloudflare Workers (a secret of any Worker)'],
  [/^api\.cloudflare\.com\/client\/v4\/accounts\/\*\/pages\/projects\/\*$/, 'Cloudflare Pages (a secret of any project)'],
  [/^api\.github\.com\/repos\/.*\/actions\/secrets/, 'GitHub Actions secrets'],
  [/^api\.supabase\.com\/v1\/projects\/\*\/secrets$/, 'Supabase (secrets of any project)'],
  [/^api\.vercel\.com\/.*\/env$/, 'Vercel environment variables']
];
// A name a person recognises for a place, or the pattern itself.
function placeName(pattern) {
  const hit = PLACES.find(([re]) => re.test(pattern));
  return hit ? hit[1] : pattern;
}
const isKnownPlace = (pattern) => PLACES.some(([re]) => re.test(pattern));

// What a sealed value is bound to: where it may go, how it is attached, and
// what it says it is for. Changing any of it without the vault key leaves a
// value that no longer opens, so a card cannot be relabelled by hand either.
function cardAad(name, card) {
  const inj = parseInject(card.inject);
  const bound = ['keyhold/key/v1', name, [...(card.dest || [])].sort(), inj.type, inj.name || '',
    card.note || '', card.project || '', card.env || '', card.retired || '', card.replaced_by || ''];
  if ((card.install || []).length) bound.push([...card.install].sort());
  if (card.internal) bound.push('internal');
  // Who made the key, what it is scoped to and whether it may be written into
  // a file are part of what it is, so they are bound too (when present, so a
  // card from before them still opens).
  if (card.by || card.scope || card.out) bound.push({ by: card.by || '', scope: card.scope || '', out: card.out || '' });
  return JSON.stringify(bound);
}

function sealCard(vaultKey, name, card, value) {
  const out = {
    note: String(card.note || '').slice(0, 500),
    project: String(card.project || '').slice(0, 100),
    env: String(card.env || '').slice(0, 20),
    dest: [...new Set((card.dest || []).map(normalizeDest))].sort(),
    install: [...new Set((card.install || []).map(normalizeDest))].sort(),
    // A key kept for keyhold's own use (the bot it asks the operator through).
    // No agent may use it: it could otherwise read or answer its own question.
    internal: card.internal ? true : undefined,
    inject: parseInject(card.inject),
    created: card.created || new Date().toISOString(),
    changed: new Date().toISOString()
  };
  // A retired key stays in the vault as history: what it was, when it stopped,
  // what took its place. It can no longer be sent anywhere.
  if (card.retired) {
    out.retired = String(card.retired);
    out.replaced_by = String(card.replaced_by || '').slice(0, 64);
    out.retire_reason = String(card.retire_reason || '').slice(0, 300);
  }
  // The identity of a key beside its name: who made it (agent@machine), and
  // what it is scoped to in the words of whoever made it.
  if (card.by) out.by = String(card.by).slice(0, 100);
  if (card.scope) out.scope = String(card.scope).slice(0, 300);
  // May its value be written into a file (a project's .env)? 'always' and
  // 'never' are the operator's standing answers; nothing means: ask.
  if (card.out === 'always' || card.out === 'never') out.out = card.out;
  out.box = kc.seal(vaultKey, Buffer.from(value, 'utf8'), cardAad(name, out));
  return out;
}

function openCard(vaultKey, name, card) {
  try { return kc.open(vaultKey, card.box, cardAad(name, card)).toString('utf8'); }
  catch (_) { throw new Error('the card of ' + name + ' was changed outside keyhold and no longer opens'); }
}

// What anyone may see of a card.
function publicCard(name, card) {
  const inj = parseInject(card.inject);
  const out = {
    name, note: card.note || '', project: card.project || '', env: card.env || '', dest: card.dest || [],
    install: card.install || [],
    inject: inj.type + (inj.name ? ':' + inj.name : ''),
    usable: (card.dest || []).length > 0 && !card.retired && !card.internal
  };
  if (card.internal) out.internal = true;
  if (card.retired) { out.retired = card.retired; out.replaced_by = card.replaced_by || ''; out.retire_reason = card.retire_reason || ''; }
  if (card.by) out.made_by = card.by;
  if (card.scope) out.scope = card.scope;
  out.made = card.created || '';
  out.files = card.out || 'ask';
  return out;
}

function parseDotenv(text) {
  const out = {};
  for (const raw of String(text).split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(raw);
    if (!m) continue;
    let v = m[2].trim();
    const q = v[0];
    if ((q === '"' || q === "'") && v.lastIndexOf(q) > 0) v = v.slice(1, v.lastIndexOf(q));
    else v = v.replace(/\s+#.*$/, '');
    if (v) out[m[1]] = v;
  }
  return out;
}

// ---- writing a key into a file -------------------------------------------------

// Who is asking, as far as it can be said: the agent's own name for itself and
// this machine. Processes of one account cannot be told apart for certain, so
// this is a label for the record and for the one rule below, not a proof.
function whoIs(agent, machine) {
  const a = String(agent || '').toLowerCase();
  return (/^[a-z0-9_-]{1,40}$/.test(a) ? a : 'agent') + '@' + String(machine || '').toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 50);
}

// May this key's value be written into a file for `who`? 'go', 'never' or 'ask'.
//   - a key the vault keeps for itself, or a retired one: never
//   - the operator said never: never
//   - the one asking made the key: it has already seen the value, so go
//   - the operator said always: go
//   - anything else: ask the operator, who may answer once or for good
function releaseRule(card, who) {
  if (!card || card.internal || card.retired || card.out === 'never') return 'never';
  if (card.by && who && card.by === who && !card.by.startsWith('operator@')) return 'go';
  if (card.out === 'always') return 'go';
  return 'ask';
}

const ENV_FILE_RE = /^(\.env(\.[A-Za-z0-9_.-]+)?|\.dev\.vars)$/;
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,99}$/;

// The text of a dotenv file with VAR set to value: the line that already sets
// it is replaced where it stands, otherwise one is added at the end.
function envWith(text, name, value) {
  if (!ENV_VAR_RE.test(name)) throw new Error('not a variable name: ' + name);
  if (/[\r\n]/.test(value)) throw new Error('a value is one line');
  const plain = /^[A-Za-z0-9_.:\/+=@~-]+$/.test(value);
  const line = name + '=' + (plain ? value : '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"');
  const lines = String(text || '').split(/\r?\n/);
  const re = new RegExp('^\\s*(?:export\\s+)?' + name + '\\s*=');
  const at = lines.findIndex((l) => re.test(l));
  if (at !== -1) { lines[at] = line; return lines.join('\n'); }
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines.concat(line).join('\n') + '\n';
}

function emptyVault(vaultKey) {
  return {
    v: 1, devices: {}, keys: {}, pending: [],
    check: kc.seal(vaultKey, Buffer.from('keyhold'), CHECK_AAD)
  };
}

function keyOpensVault(vaultKey, vault) {
  try { return kc.open(vaultKey, vault.check, CHECK_AAD).toString() === 'keyhold'; }
  catch (_) { return false; }
}

// ---- a new vault key -------------------------------------------------------------

// Every card sealed again under a new key, and nothing else about it changed:
// not its fields and not its `changed` stamp, so a merge with a copy that was
// never rekeyed still picks the card that was really changed last. Each value
// is opened again under the new key and compared byte for byte with what the
// old key opened. One card that does not open, or does not compare, and the
// whole rekey is refused: a vault is never left half on one key.
function rekeyCards(oldKey, newKey, keys) {
  const out = {};
  for (const [name, card] of Object.entries(keys || {})) {
    const aad = cardAad(name, card);
    let value;
    try { value = kc.open(oldKey, card.box, aad); }
    catch (_) { throw new Error('the card of ' + name + ' does not open with the current vault key; nothing was changed'); }
    const box = kc.seal(newKey, value, aad);
    let back;
    try { back = kc.open(newKey, box, aad); } catch (_) { back = null; }
    const same = !!back && back.equals(value);
    value.fill(0); if (back) back.fill(0);
    if (!same) throw new Error('the value of ' + name + ' did not come back the same under the new key; nothing was changed');
    out[name] = Object.assign({}, card, { box });
  }
  return out;
}

// The whole vault on a new key: its cards and the check that says a key is
// the right one. Returns the new vault and how many values were compared.
function rekeyVault(oldKey, newKey, v) {
  if (!keyOpensVault(oldKey, v)) throw new Error('the current vault key does not open this vault; nothing was changed');
  if (oldKey.equals(newKey)) throw new Error('the new vault key is the old one');
  const keys = rekeyCards(oldKey, newKey, v.keys);
  const out = Object.assign({}, v, { keys, check: kc.seal(newKey, Buffer.from('keyhold'), CHECK_AAD) });
  return { vault: out, values: Object.keys(keys).length };
}

// What says a device's ML-KEM key really is that device's. The device list
// travels to the hub in the clear, so a hub could put its own ML-KEM key on a
// device; a vault key wrapped to it would then rest on X25519 alone. The tag is
// made with the vault key, which the hub never has, and a new vault key is
// wrapped only to devices whose tag holds.
function _tagKey(vaultKey) { return Buffer.from(c.hkdfSync('sha256', vaultKey, Buffer.alloc(0), 'keyhold/device-tag/v1', 32)); }
function deviceTag(vaultKey, id, d) {
  return c.createHmac('sha256', _tagKey(vaultKey)).update(JSON.stringify(['keyhold/device/v1', id, d.pub || '', d.kem || ''])).digest('base64');
}
function tagHolds(vaultKey, id, d) {
  if (!d || !d.kem || typeof d.tag !== 'string') return false;
  const want = Buffer.from(deviceTag(vaultKey, id, d)); const got = Buffer.from(d.tag);
  return want.length === got.length && c.timingSafeEqual(want, got);
}

// ---- disk --------------------------------------------------------------------

function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }

function writeJson(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function exists() { const p = paths(); return fs.existsSync(p.vault) && fs.existsSync(p.device); }
function load() { return readJson(paths().vault); }
function save(vault) { writeJson(paths().vault, vault); }
function loadDevice() { return readJson(paths().device); }
function saveDevice(dev) { writeJson(paths().device, dev); }
function loadHub() { try { return readJson(paths().hub); } catch (_) { return null; } }
function saveHub(hub) { writeJson(paths().hub, hub); }
function loadJson(file, fallback) { try { return readJson(file); } catch (_) { return fallback; } }

module.exports = {
  paths, validName, parseInject, normalizeDest, destMatches, allowed, installable, placeName, isKnownPlace, cardAad,
  sealCard, openCard, publicCard, parseDotenv, emptyVault, keyOpensVault, rekeyCards, rekeyVault, deviceTag, tagHolds,
  whoIs, releaseRule, envWith, ENV_FILE_RE, ENV_VAR_RE,
  exists, load, save, loadDevice, saveDevice, loadHub, saveHub, loadJson, writeJson, NAME_RE
};
