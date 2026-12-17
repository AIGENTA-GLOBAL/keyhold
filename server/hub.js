'use strict';
// The hub. It keeps, per vault, one sealed blob it cannot open and the public
// list of devices, and it hands the newest copy to any device that signs for
// it. It never sees a passphrase, a vault key or a value, and it never calls
// anything: all it does is store a few kilobytes when something changes.
//
// It also passes one more thing along: the value of a new key, from the
// operator's phone to a machine nobody sits at. A device of the vault leaves a
// sealed note of what is asked; the operator opens a form here, the form seals
// the value in the browser, and the device comes to fetch it. Both pieces are
// sealed with a secret that is only ever in the link's '#' part, which a
// browser does not send, so the hub cannot open either. See lib/give.js.
// Self-contained on purpose (no imports from ../lib), so the image is one file.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const c = require('node:crypto');

const DATA = process.env.KEYHOLD_DATA || '/data';
const PORT = parseInt(process.env.PORT || '8787', 10);
const TOKEN = process.env.KEYHOLD_HUB_TOKEN || '';
const MAX_BODY = 4 * 1024 * 1024;
const SKEW_MS = 5 * 60 * 1000;
const JOIN_TTL_MS = 15 * 60 * 1000;
const GIVE_TTL_MS = 15 * 60 * 1000;
const ID_RE = /^[0-9a-f]{32}$/;

const sha = (s) => c.createHash('sha256').update(s).digest('hex');
const file = (id) => path.join(DATA, id + '.json');

function load(id) { try { return JSON.parse(fs.readFileSync(file(id), 'utf8')); } catch (_) { return null; } }
function anyVault() { try { return fs.readdirSync(DATA).some((f) => /^[0-9a-f]{32}\.json$/.test(f)); } catch (_) { return false; } }
function save(id, rec) {
  fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
  const tmp = file(id) + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(rec), { mode: 0o600 });
  fs.renameSync(tmp, file(id));
}

function signedBy(rec, req, pathname, body) {
  const pub = String(req.headers['x-kh-device'] || '');
  const time = String(req.headers['x-kh-time'] || '');
  const sig = String(req.headers['x-kh-sig'] || '');
  if (!pub || !sig || Math.abs(Date.now() - Number(time)) > SKEW_MS) return false;
  if (!Object.values(rec.devices || {}).some((d) => d && d.sign === pub)) return false;
  try {
    const key = c.createPublicKey({ key: Buffer.from(pub, 'base64'), type: 'spki', format: 'der' });
    const text = [req.method, pathname, time, sha(body || '')].join('\n');
    return c.verify(null, Buffer.from(text), key, Buffer.from(sig, 'base64'));
  } catch (_) { return false; }
}

function okDevices(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  const all = Object.entries(d);
  return all.length > 0 && all.length <= 64 && all.every(([id, x]) =>
    /^[0-9a-f]{8}$/.test(id) && x && typeof x.pub === 'string' && typeof x.sign === 'string' && x.wrap && typeof x.wrap === 'object');
}
const okBlob = (b) => b && typeof b.n === 'string' && typeof b.c === 'string' && typeof b.t === 'string';
const sameToken = (a, b) => a.length === b.length && c.timingSafeEqual(Buffer.from(a), Buffer.from(b));

function liveJoins(rec) {
  return (rec.joins || []).filter((j) => Date.now() - j.at < JOIN_TTL_MS && !(rec.devices || {})[j.id]);
}

// ---- the value of a new key, passed along sealed ---------------------------------

// request id -> { vault, ticket (sha256 hex of the ticket), meta, until, value, bad }
// In memory only: a request lives fifteen minutes and is used once, so a
// restart losing it costs one more tap, and nothing sealed ever touches disk.
const gives = new Map();
const okSealed = (s, max) => typeof s === 'string' && s.length >= 40 && s.length <= max && /^[A-Za-z0-9+/]+={0,2}$/.test(s);

function liveGive(id, now) {
  const g = gives.get(id);
  if (!g) return null;
  if (g.until < (now || Date.now())) { gives.delete(id); return null; }
  return g;
}

// The form shows a ticket. A wrong one is counted; five and the request is gone.
function ticketOk(id, g, ticket) {
  const have = sha(String(ticket || ''));
  if (have.length === g.ticket.length && c.timingSafeEqual(Buffer.from(have), Buffer.from(g.ticket))) return true;
  g.bad += 1;
  if (g.bad >= 5) gives.delete(id);
  return false;
}

// What a device of the vault does: leave a request, look for its value, withdraw it.
function giveForDevice(method, vault, reqId, body, now) {
  if (method === 'POST' && !reqId) {
    const b = body || {};
    if (!/^[0-9a-f]{8}$/.test(b.id) || !/^[0-9a-f]{64}$/.test(b.ticket) || !okSealed(b.meta, 16 * 1024)) return [400, { error: 'bad request' }];
    for (const id of [...gives.keys()]) liveGive(id, now);
    if ([...gives.values()].filter((g) => g.vault === vault).length >= 20) return [429, { error: 'too many open' }];
    const until = now + GIVE_TTL_MS;
    gives.set(b.id, { vault, ticket: b.ticket, meta: b.meta, until, value: null, bad: 0 });
    return [201, { until }];
  }
  const g = reqId && liveGive(reqId, now);
  if (!g || g.vault !== vault) return [404, { error: 'not found' }];
  if (method === 'DELETE') { gives.delete(reqId); return [200, { gone: true }]; }
  if (method !== 'GET') return [405, { error: 'method' }];
  if (!g.value) return [200, { value: null }];
  gives.delete(reqId);                       // handed over once
  return [200, { value: g.value }];
}

// What the operator's browser does: read what is asked, give the value, once.
function giveForOperator(method, reqId, info, headers, body, now) {
  const g = liveGive(reqId, now);
  const closed = [404, { error: 'this link is no longer open' }];
  if (!g) return closed;
  if (method === 'GET' && info) {
    if (!ticketOk(reqId, g, headers['x-kh-give'])) return closed;
    if (g.value) return [409, { error: 'already given' }];
    return [200, { meta: g.meta, seconds: Math.max(0, Math.round((g.until - now) / 1000)) }];
  }
  if (method === 'POST' && !info) {
    const b = body || {};
    if (!ticketOk(reqId, g, b.ticket)) return closed;
    if (g.value) return [409, { error: 'already given' }];
    if (!okSealed(b.value, 64 * 1024)) return [400, { error: 'bad value' }];
    g.value = b.value;                       // one use: nothing more is taken
    return [200, { ok: true }];
  }
  return [405, { error: 'method' }];
}

// Returns [status, body]. Pure of the socket, so it can be read top to bottom.
function route(method, pathname, headers, bodyText, req) {
  if (method === 'GET' && pathname === '/healthz') return [200, { ok: true }];
  const now = Date.now();
  let body = null;

  // The operator's side, the only part meant to face the internet.
  const pub = /^\/give\/([0-9a-f]{8})(\/info)?$/.exec(pathname);
  if (pub) {
    if (method === 'GET' && !pub[2]) return [200, PAGE, 'html'];
    if (bodyText) { try { body = JSON.parse(bodyText); } catch (_) { return [400, { error: 'bad json' }]; } }
    return giveForOperator(method, pub[1], !!pub[2], headers, body, now);
  }

  if (bodyText) { try { body = JSON.parse(bodyText); } catch (_) { return [400, { error: 'bad json' }]; } }

  if (method === 'POST' && pathname === '/v1/vault') {
    // With a token set, a new vault needs it. With none, the hub belongs to
    // whoever puts the first vault on it and takes no second one: right for a
    // hub one person runs for their own machines.
    const allowed = TOKEN ? sameToken(String(headers['x-kh-token'] || ''), TOKEN) : !anyVault();
    if (!allowed) return [403, { error: TOKEN ? 'hub token needed' : 'this hub already holds its one vault' }];
    if (!body || !ID_RE.test(body.id) || !okDevices(body.devices) || !okBlob(body.blob)) return [400, { error: 'bad vault' }];
    if (load(body.id)) return [409, { error: 'exists' }];
    save(body.id, { rev: 1, devices: body.devices, blob: body.blob, joins: [], at: Date.now() });
    return [201, { rev: 1 }];
  }

  const gv = /^\/v1\/vault\/([0-9a-f]{32})\/give(?:\/([0-9a-f]{8}))?$/.exec(pathname);
  if (gv) {
    const rec = load(gv[1]);
    if (!rec) return [404, { error: 'not found' }];
    if (!signedBy(rec, req, pathname, bodyText)) return [403, { error: 'not a device of this vault' }];
    return giveForDevice(method, gv[1], gv[2] || '', body, now);
  }

  const m = /^\/v1\/vault\/([0-9a-f]{32})(\/join|\/joins)?$/.exec(pathname);
  if (!m) return [404, { error: 'not found' }];
  const id = m[1]; const rec = load(id);
  if (!rec) return [404, { error: 'not found' }];

  // A device that is not in yet asks to be let in. Knowing the vault id is the
  // only thing it needs; what it gets is nothing until a device inside approves.
  if (m[2] === '/join' && method === 'POST') {
    const j = body || {};
    if (!/^[0-9a-f]{8}$/.test(j.id) || typeof j.pub !== 'string' || typeof j.sign !== 'string' || j.pub.length > 200 || j.sign.length > 200) return [400, { error: 'bad join' }];
    const joins = liveJoins(rec).filter((x) => x.id !== j.id);
    if (joins.length >= 5) return [429, { error: 'too many waiting' }];
    // A machine's ML-KEM key and its signature are passed along as they came,
    // when they look like what they say; the machine that approves checks them.
    const kem = typeof j.kem === 'string' && j.kem.length <= 2400 && typeof j.kemSig === 'string' && j.kemSig.length <= 200 ? { kem: j.kem, kemSig: j.kemSig } : {};
    joins.push(Object.assign({ id: j.id, name: String(j.name || '').slice(0, 64), pub: j.pub, sign: j.sign, at: Date.now() }, kem));
    rec.joins = joins; save(id, rec);
    return [202, { waiting: true }];
  }

  if (!signedBy(rec, req, pathname, bodyText)) return [403, { error: 'not a device of this vault' }];

  if (m[2] === '/joins' && method === 'GET') return [200, { joins: liveJoins(rec) }];
  if (m[2]) return [404, { error: 'not found' }];

  if (method === 'GET') return [200, { rev: rec.rev, devices: rec.devices, blob: rec.blob }];

  if (method === 'PUT') {
    if (!body || !okDevices(body.devices) || !okBlob(body.blob)) return [400, { error: 'bad vault' }];
    if (body.base !== rec.rev) return [409, { rev: rec.rev }];
    rec.rev += 1; rec.devices = body.devices; rec.blob = body.blob; rec.at = Date.now();
    rec.joins = liveJoins(rec);
    save(id, rec);
    return [200, { rev: rec.rev }];
  }
  return [405, { error: 'method' }];
}

// ---- the form ---------------------------------------------------------------------

// One page for every request: what makes it this request's is in the address
// (the id) and after the '#' (the secret), which never reaches this server.
// The script does what lib/give.js does, with the browser's own WebCrypto.
const STYLE = [
  'body{font-family:system-ui,sans-serif;background:#14161a;color:#e8e8e8;margin:0;padding:1rem;max-width:34rem;margin-inline:auto}',
  'h1{font-size:1.3rem}',
  '.card{background:#1d2026;border:1px solid #2c313a;border-radius:.6rem;padding:.9rem;margin:.6rem 0}',
  '.name{font-size:1.15rem;font-weight:700;word-break:break-all}',
  '.row{margin-top:.55rem;font-size:1rem;line-height:1.4}',
  '.dim{color:#9aa4b2}.bad{color:#ff7b72}.good{color:#7ee787}',
  'input,button{font-size:1rem;padding:.7rem;border-radius:.4rem;border:1px solid #3a4048;background:#101216;color:#e8e8e8;width:100%;box-sizing:border-box;margin-top:.5rem}',
  'button{background:#2563eb;border-color:#2563eb;color:#fff;font-weight:600}',
  'button:disabled{opacity:.5}',
  '.result{margin-top:.6rem;font-size:1rem;min-height:1.3em}'
].join('\n');

const SCRIPT = `
const app = document.getElementById('app');
const id = location.pathname.split('/')[2] || '';
const secretHex = location.hash.slice(1);
try { history.replaceState(null, '', location.pathname); } catch (e) {}
const te = (s) => new TextEncoder().encode(s);
const fromHex = (h) => new Uint8Array((h.match(/../g) || []).map((x) => parseInt(x, 16)));
const toHex = (buf) => Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
const fromB64 = (s) => Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0));
const toB64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); };
let K = null;
function show(cls, text) { app.className = 'card ' + cls; app.textContent = text; }
function row(label, value) {
  if (!value) return null;
  const d = document.createElement('div'); d.className = 'row';
  const l = document.createElement('span'); l.className = 'dim'; l.textContent = label + ': ';
  d.appendChild(l); d.appendChild(document.createTextNode(value)); return d;
}
async function derive() {
  const ikm = await crypto.subtle.importKey('raw', fromHex(secretHex), 'HKDF', false, ['deriveKey', 'deriveBits']);
  const salt = te(id);
  const enc = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: te('keyhold/give/enc/v1') }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const auth = toHex(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: te('keyhold/give/auth/v1') }, ikm, 256));
  return { enc, auth };
}
async function load() {
  if (!/^[0-9a-f]{8}$/.test(id) || !/^[0-9a-f]{64}$/.test(secretHex)) return show('bad', 'This link is not complete. Open it again from the message.');
  if (!window.crypto || !crypto.subtle) return show('bad', 'This browser cannot seal the value. Open the link in another browser.');
  try {
    K = await derive();
    const r = await fetch('/give/' + id + '/info', { headers: { 'x-kh-give': K.auth }, cache: 'no-store' });
    if (r.status === 409) return show('dim', 'This key has already been given.');
    if (!r.ok) return show('bad', 'This link is no longer open. It works once, for fifteen minutes. Ask for a new one.');
    const j = await r.json();
    const raw = fromB64(j.meta);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: te('meta:' + id) }, K.enc, raw.slice(12));
    const m = JSON.parse(new TextDecoder().decode(plain));
    app.className = ''; app.textContent = '';
    const card = document.createElement('div'); card.className = 'card';
    const name = document.createElement('div'); name.className = 'name'; name.textContent = m.name; card.appendChild(name);
    for (const el of [row('What it is', m.note), row('For', [m.project, m.env].filter(Boolean).join(' / ')), row('Used at', (m.dest || []).join(', ')),
      row('May be installed in', (m.install || []).join(', ')), row('The agent says', m.why), row('Asked from', m.from)]) if (el) card.appendChild(el);
    const note = document.createElement('div'); note.className = 'row dim';
    note.textContent = 'What you type is sealed here, on this device, and only your vault can open it. This link works once and closes in ' + Math.max(1, Math.round(j.seconds / 60)) + ' minutes.';
    card.appendChild(note); app.appendChild(card);
    const input = document.createElement('input'); input.id = 'val'; input.type = 'password'; input.autocomplete = 'off'; input.autocapitalize = 'off'; input.spellcheck = false; input.placeholder = 'Paste the value of the key here';
    const go = document.createElement('button'); go.id = 'go'; go.textContent = 'Give it to the vault'; go.addEventListener('click', give);
    const res = document.createElement('div'); res.id = 'res'; res.className = 'result';
    app.appendChild(input); app.appendChild(go); app.appendChild(res);
  } catch (e) { show('bad', 'This link could not be opened. Open it again from the message.'); }
}
async function give() {
  const input = document.getElementById('val'); const go = document.getElementById('go'); const res = document.getElementById('res');
  const value = input.value.trim();
  if (value.length < 8) { res.className = 'result bad'; res.textContent = 'That is too short to be a key.'; return; }
  go.disabled = true; res.className = 'result dim'; res.textContent = 'sealing and sending...';
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te('value:' + id) }, K.enc, te(value)));
    const all = new Uint8Array(12 + ct.length); all.set(iv, 0); all.set(ct, 12);
    const r = await fetch('/give/' + id, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ticket: K.auth, value: toB64(all) }) });
    input.value = '';
    if (r.ok) { app.textContent = ''; show('good', 'Given. The vault takes it within a few seconds. You can close this page.'); return; }
    res.className = 'result bad'; res.textContent = r.status === 409 ? 'This key has already been given.' : 'This link is no longer open. Ask for a new one.'; 
  } catch (e) { res.className = 'result bad'; res.textContent = 'It was not sent. Check the connection and try again.'; go.disabled = false; }
}
load();
`;

const PAGE = '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
  '<meta name="robots" content="noindex, nofollow">\n<title>A key for the vault</title>\n<style>' + STYLE + '</style>\n</head>\n<body>\n' +
  '<h1>A key for your vault</h1>\n<div id="app" class="card dim">opening...</div>\n<script>' + SCRIPT + '</script>\n</body>\n</html>\n';

const b64sha = (s) => c.createHash('sha256').update(s).digest('base64');
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'x-robots-tag': 'noindex, nofollow',
  // Only this page's own script and style run, and it may talk to this server alone.
  'content-security-policy': "default-src 'none'; script-src 'sha256-" + b64sha(SCRIPT) + "'; style-src 'sha256-" + b64sha(STYLE) + "'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
};

function serve() {
  if (!TOKEN) console.log('keyhold hub: no KEYHOLD_HUB_TOKEN set, so this hub takes one vault, the first one put on it');
  const server = http.createServer((req, res) => {
    const chunks = []; let size = 0;
    req.on('data', (d) => { size += d.length; if (size > MAX_BODY) { req.destroy(); return; } chunks.push(d); });
    req.on('end', () => {
      let out;
      try {
        const pathname = new URL(req.url, 'http://hub').pathname;
        out = route(req.method, pathname, req.headers, Buffer.concat(chunks).toString('utf8'), req);
      } catch (e) { out = [500, { error: 'hub error' }]; console.error(e && e.message); }
      if (out[2] === 'html') { res.writeHead(out[0], PAGE_HEADERS); res.end(out[1]); return; }
      res.writeHead(out[0], { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(out[1]));
    });
  });
  server.listen(PORT, '0.0.0.0', () => console.log('keyhold hub on :' + PORT + ', data in ' + DATA));
  for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
}

if (require.main === module) serve();
module.exports = { route, okDevices, okBlob, liveJoins, giveForDevice, giveForOperator, gives, PAGE, SCRIPT };
