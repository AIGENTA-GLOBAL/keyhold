'use strict';
// A key that is born inside an answer. Some services make a key and hand it
// back in the body of the very request that asked for it. Read by the agent,
// that value would cross the conversation once before key_add could store it.
// So the agent says beforehand where in the answer the new key will be and
// what to call it; the holder takes it out before the answer is returned, and
// the agent gets the answer with a mark in its place.
//
// Everything here is pure: what was asked for, where a value sits in a parsed
// answer, and what the answer looks like without its values. The holder does
// the storing (daemon.js) and the reading of the answer (http-action.js).

const { MIN } = require('./scrub.js');

const MAX_SPECS = 4;
const SEG_RE = /^[A-Za-z0-9_-]{1,64}$/;

// capture: one {path, name, dest, scope, ...} or a list of up to four.
// Returns the list as plain objects, or throws saying what is wrong. Whether a
// name is free and a destination allowed is the holder's question, not this
// one's: this only says the request is well formed.
function parseSpec(capture) {
  const list = Array.isArray(capture) ? capture : [capture];
  if (!list.length || list.length > MAX_SPECS) throw new Error('capture: one to ' + MAX_SPECS + ' keys in one answer');
  const seen = new Set();
  return list.map((c) => {
    if (!c || typeof c !== 'object' || Array.isArray(c)) throw new Error('capture: each one is {path, name, dest, scope}');
    const path = String(c.path == null ? '' : c.path);
    const segs = path.split('.');
    if (!path || segs.some((s) => !SEG_RE.test(s))) throw new Error('capture: path is where the new key sits in the JSON answer, e.g. data.token or keys.0.secret');
    const name = String(c.name == null ? '' : c.name);
    if (seen.has(name)) throw new Error('capture: two keys cannot take the same name');
    seen.add(name);
    return { path, name, dest: c.dest, scope: c.scope, inject: c.inject, note: c.note, project: c.project, env: c.env };
  });
}

// The value at a dotted path, or undefined. A number walks into a list.
function pick(obj, path) {
  let at = obj;
  for (const seg of String(path).split('.')) {
    if (at == null || typeof at !== 'object') return undefined;
    if (Array.isArray(at)) { if (!/^\d+$/.test(seg)) return undefined; at = at[Number(seg)]; }
    else { if (!Object.prototype.hasOwnProperty.call(at, seg)) return undefined; at = at[seg]; }
  }
  return at;
}

// A value fit to be a key: one line of text, long enough that masking it
// never blanks ordinary words (the same rule a stored value answers to).
function fit(value) {
  return typeof value === 'string' && value.trim().length >= MIN && value.length <= 16384 && !/[\r\n]/.test(value.trim());
}

// What an answer is shaped like, with no value in it: every path, and the
// kind and size of what sits there. It is what the agent gets when the key
// was not where it said, so it can see where it should have looked.
function outline(obj, max) {
  const out = [];
  const limit = max || 60;
  const walk = (v, at, depth) => {
    if (out.length >= limit) return;
    if (v !== null && typeof v === 'object' && depth < 6) {
      const keys = Array.isArray(v) ? v.slice(0, 3).map((_, i) => String(i)) : Object.keys(v);
      if (!keys.length) { out.push((at || '(top)') + ': ' + (Array.isArray(v) ? 'empty list' : 'empty object')); return; }
      if (Array.isArray(v) && v.length > 3) out.push(at + ': list of ' + v.length + ' (first 3 shown)');
      for (const k of keys) walk(Array.isArray(v) ? v[Number(k)] : v[k], at ? at + '.' + k : k, depth + 1);
      return;
    }
    const kind = v === null ? 'null' : typeof v === 'string' ? 'text of ' + v.length + ' characters' : typeof v === 'object' ? 'more below' : typeof v;
    out.push((at || '(top)') + ': ' + kind);
  };
  walk(obj, '', 0);
  if (out.length >= limit) out.push('(more paths not shown)');
  return out;
}

// Take the asked-for keys out of an answer's text.
// All of them, or none: { ok: true, values: {NAME: value}, paths: {NAME: path} }
// or { ok: false, reason, outline? }. When it is not ok the caller must not
// return the answer's text, because the new key is somewhere inside it.
function take(text, specs) {
  let doc;
  try { doc = JSON.parse(String(text)); } catch (_) { return { ok: false, reason: 'the answer is not JSON, so nothing could be taken from it' }; }
  if (doc === null || typeof doc !== 'object') return { ok: false, reason: 'the answer is not a JSON object or list' };
  const values = {}; const paths = {}; const bad = [];
  for (const s of specs) {
    const v = pick(doc, s.path);
    if (fit(v)) { values[s.name] = v.trim(); paths[s.name] = s.path; }
    else bad.push(s.path + (v === undefined ? ' (nothing there)' : typeof v === 'string' ? ' (too short or more than one line)' : ' (not text)'));
  }
  if (bad.length) return { ok: false, reason: 'no key at ' + bad.join(', '), outline: outline(doc) };
  return { ok: true, values, paths };
}

module.exports = { parseSpec, pick, fit, outline, take, MAX_SPECS };
