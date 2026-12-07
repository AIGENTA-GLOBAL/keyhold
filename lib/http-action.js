'use strict';
// The one way a key leaves the vault: inside a request this module builds.
// The agent says which key, which method, which URL, which body. It never
// writes the part that carries the key, and a request to anywhere a card does
// not name is refused before any value is opened.

const vault = require('./vault.js');
const { scrubber } = require('./scrub.js');

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];
const FORBIDDEN_HEADERS = ['authorization', 'proxy-authorization', 'cookie', 'host',
  'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer'];
const PLACEHOLDER = /\{\{key:([A-Z][A-Z0-9_]{1,63})\}\}/g;
const MAX_BODY_IN = 1024 * 1024;

function refuse(msg) { const e = new Error(msg); e.refused = true; return e; }

// What stands in a URL where a key will go, while the URL is being checked
// and whenever it is written down. The value itself is put in last and is
// never logged.
const standIn = (name) => 'key-' + name.toLowerCase();
const pathSafe = (v) => String(v).replace(/[^A-Za-z0-9\-._~!$&'()*+,;=:@]/g, (ch) => encodeURIComponent(ch));

// spec:    { key, method, url, headers?, body? }   what the agent asked for
// cards:   name -> card                            the public cards
// openKey: name -> value                           called only after every check passed
// Returns { url, shownUrl, method, headers, body, used }. shownUrl is the URL
// with stand-ins where keys are: the only form that may be logged.
function buildRequest(spec, cards, openKey, own) {
  const s = spec || {};
  const method = String(s.method || 'GET').toUpperCase();
  if (!METHODS.includes(method)) throw refuse('method not allowed: ' + method);

  // Some services carry the key in the path (Telegram: /bot<token>/method).
  // The agent writes {{key:NAME}} there; it is checked as a stand-in.
  const rawUrl = String(s.url || '');
  const inUrl = [...new Set([...rawUrl.matchAll(PLACEHOLDER)].map((m) => m[1]))];
  let url;
  try { url = new URL(rawUrl.replace(PLACEHOLDER, (_, n) => standIn(n))); } catch (_) { throw refuse('not a URL: ' + rawUrl.replace(PLACEHOLDER, '{{key}}')); }
  if (url.protocol !== 'https:') throw refuse('only https destinations');
  if (url.username || url.password) throw refuse('no credentials inside the URL');
  for (const n of inUrl) {
    if ((url.host + url.search + url.hash).includes(standIn(n))) throw refuse('a key may stand in the path of a URL only, not in the host or the query');
  }

  const body = s.body == null ? null : (typeof s.body === 'string' ? s.body : JSON.stringify(s.body));
  if (body != null && Buffer.byteLength(body) > MAX_BODY_IN) throw refuse('body over 1 MB');
  if (body != null && (method === 'GET' || method === 'HEAD')) throw refuse(method + ' carries no body');

  if (!vault.validName(s.key)) throw refuse('name the key to use, like CF_API_TOKEN');
  const names = [s.key];
  for (const n of inUrl) if (!names.includes(n)) names.push(n);
  if (body) for (const m of body.matchAll(PLACEHOLDER)) if (!names.includes(m[1])) names.push(m[1]);

  const inj = {};
  for (const name of names) {
    const card = cards[name];
    if (!card) throw refuse('no key named ' + name);
    if (card.retired) throw refuse(name + ' was retired on ' + String(card.retired).slice(0, 10) + (card.replaced_by ? ': use ' + card.replaced_by + ' instead' : ' and nothing took its place: ask the operator'));
    if (card.internal && !(own && own.internal)) throw refuse(name + ' is kept for keyhold\'s own questions to the operator and is not yours to use');
    // The key that authenticates the request (or sits in its URL) is being
    // USED, and must be going to its own service. A key placed in the body of
    // a request that another key authenticates is being INSTALLED somewhere,
    // and must be going to a place its card allows installing it.
    const where = url.hostname + url.pathname;
    if (name !== s.key && !inUrl.includes(name)) {
      if (!vault.installable(card, url)) {
        throw refuse(name + ' is not approved to be installed at ' + where + '. ' +
          ((card.install || []).length ? 'Its card allows installing it in: ' + card.install.map(vault.placeName).join(', ') : 'Its card names no place to install it') +
          '. Ask the operator with key_propose (install).');
      }
    } else {
      if (!(card.dest || []).length) throw refuse(name + ' has no service it may be used at yet: ask the operator with key_propose (dest)');
      if (!vault.allowed(card, url)) throw refuse(name + ' may not go to ' + where + '. It is used at: ' + card.dest.join(', '));
    }
    inj[name] = vault.parseInject(card.inject);
  }
  for (const n of inUrl) {
    if (inj[n].type !== 'path') throw refuse(n + ' is not a key that travels in the path of a URL (its card says: ' + inj[n].type + ')');
  }
  const primary = inj[s.key];
  if (primary.type === 'body' && !(body && body.includes('{{key:' + s.key + '}}'))) {
    throw refuse(s.key + ' travels in the body: write {{key:' + s.key + '}} where it belongs');
  }
  if (primary.type === 'path' && !inUrl.includes(s.key)) {
    throw refuse(s.key + ' travels in the path: write {{key:' + s.key + '}} where it belongs in the URL');
  }

  const headers = {};
  for (const [k, v] of Object.entries(s.headers || {})) {
    const lk = String(k).toLowerCase();
    if (!/^[a-z0-9-]{1,64}$/.test(lk)) throw refuse('bad header name: ' + k);
    if (FORBIDDEN_HEADERS.includes(lk)) throw refuse('the header ' + k + ' is not yours to set');
    if (primary.type === 'header' && lk === primary.name.toLowerCase()) throw refuse('the header ' + k + ' carries the key and is not yours to set');
    if (/[\r\n]/.test(String(v)) || String(v).includes('{{key:')) throw refuse('bad value for header ' + k);
    headers[lk] = String(v);
  }
  if (primary.type === 'query' && url.searchParams.has(primary.name)) {
    throw refuse('the parameter ' + primary.name + ' carries the key and is not yours to set');
  }

  // Every check has passed. Only now is anything opened.
  const opened = {};
  const valueOf = (name) => (name in opened ? opened[name] : (opened[name] = openKey(name)));
  const value = valueOf(s.key);
  if (primary.type === 'bearer') headers.authorization = 'Bearer ' + value;
  else if (primary.type === 'header') headers[primary.name.toLowerCase()] = value;
  else if (primary.type === 'basic') headers.authorization = 'Basic ' + Buffer.from(primary.name + ':' + value).toString('base64');
  else if (primary.type === 'query') url.searchParams.set(primary.name, value);

  const shownUrl = (() => { const u = new URL(url); if (primary.type === 'query') u.searchParams.set(primary.name, standIn(s.key)); return u.toString(); })();
  let realUrl = url.toString();
  for (const n of inUrl) realUrl = realUrl.split(standIn(n)).join(pathSafe(valueOf(n)));

  let outBody = body;
  if (body) {
    const json = /json/i.test(headers['content-type'] || '') || /^\s*[{[]/.test(body);
    outBody = body.replace(PLACEHOLDER, (_, name) => {
      const v = valueOf(name);
      return json ? JSON.stringify(v).slice(1, -1) : v;
    });
    if (json && !headers['content-type']) headers['content-type'] = 'application/json';
  }
  if (!headers['user-agent']) headers['user-agent'] = 'keyhold';

  return { url: realUrl, shownUrl, method, headers, body: outBody, used: names };
}

const KEEP_HEADERS = /^(content-type|location|retry-after|link|etag|x-ratelimit-.*|ratelimit-.*|cf-ray|x-request-id)$/i;
const MAX_READ = 2 * 1024 * 1024;
const MAX_RETURN = 100 * 1024;
const MAX_SAVE = 25 * 1024 * 1024;

// Send it and hand back only scrubbed text. A redirect is reported, never
// followed: following one would carry the key to a host no card names.
// `whole` reads an answer to be written into a file: nothing is cut short of
// MAX_SAVE, because half a JSON document is worth nothing to whoever reads it.
// `raw` is for a media file (audio, an image): the bytes come back untouched,
// because text decoding destroys them. Bytes cannot be masked, so an answer
// that carries a stored value is refused whole, and a cut one is refused too.
// An error or a text answer still comes back as scrubbed text, never as a file.
// `take` is for a key that is born in this answer (capture.js): it is handed
// the answer's text before anything is returned and says which values in it
// are the new keys. They are masked like stored ones. When it cannot find
// them, the text is NOT returned at all: the new key is somewhere inside it.
const TEXTUAL = /^(text\/|application\/(json|problem\+json|xml|x-ndjson))/i;
async function perform(req, scrub, fetchImpl, whole, raw, take) {
  const f = fetchImpl || fetch;
  let res;
  try {
    res = await f(req.url, {
      method: req.method, headers: req.headers,
      body: req.body == null ? undefined : req.body,
      redirect: 'manual', signal: AbortSignal.timeout(60000)
    });
  } catch (e) {
    // A network error can quote the URL, and the URL can hold a key.
    throw new Error('the request did not go through: ' + scrub(String((e && e.cause && e.cause.code) || (e && e.name) || 'network error')));
  }
  const headers = {};
  res.headers.forEach((v, k) => { if (KEEP_HEADERS.test(k)) headers[k] = scrub(v); });

  const chunks = []; let size = 0; let cut = false;
  if (res.body) {
    for await (const chunk of res.body) {
      size += chunk.length;
      if (size > (whole ? MAX_SAVE : MAX_READ)) { cut = true; break; }
      chunks.push(Buffer.from(chunk));
    }
  }
  const type = String(res.headers.get('content-type') || '');
  if (raw && res.status >= 200 && res.status < 300 && !TEXTUAL.test(type)) {
    if (cut) throw new Error('the answer is larger than ' + Math.round(MAX_SAVE / 1024 / 1024) + ' MB, so it was not saved');
    const bytes = Buffer.concat(chunks);
    for (const enc of ['latin1', 'utf8']) {
      const seen = bytes.toString(enc);
      if (scrub(seen) !== seen) throw new Error('the answer carries a stored key, so it was not saved');
    }
    return { status: res.status, headers, bytes, truncated: false };
  }
  if (raw) whole = false;   // not a media answer after all: return it as text, cut like any other
  let plain = Buffer.concat(chunks).toString('utf8');
  if (take && res.status >= 200 && res.status < 300) {
    let got;
    try { got = cut ? { ok: false, reason: 'the answer was too long to read whole' } : take(plain); }
    catch (_) { got = { ok: false, reason: 'the answer could not be read' }; }
    if (!got || !got.ok) {
      return { status: res.status, headers, body: '', truncated: false,
        withheld: { reason: (got && got.reason) || 'nothing could be taken from the answer', outline: (got && got.outline) || undefined } };
    }
    const fresh = scrubber(got.values);
    plain = fresh(plain);
    for (const k of Object.keys(headers)) headers[k] = fresh(headers[k]);
  }
  let text = scrub(plain);
  if (!whole && text.length > MAX_RETURN) { text = text.slice(0, MAX_RETURN); cut = true; }
  const out = { status: res.status, headers, body: text, truncated: cut };
  // An answer cut in the middle must say so in words, and say the way out:
  // asked again the same way it would only be cut again.
  if (cut && !whole) out.next = 'the answer was longer than ' + Math.round(MAX_RETURN / 1024) + ' KB and was CUT, so it is incomplete and may not parse. Do not repeat the same request. Ask once more with `save` set to a file path: the whole answer is written there and you read what you need from the file (jq, a small script).';
  return out;
}

module.exports = { buildRequest, perform, METHODS, PLACEHOLDER, standIn };
