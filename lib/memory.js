'use strict';
// What the vault tells a memory about its keys, and finding a key without one.
//
// keyhold keeps values and rules. Knowing which key belongs to which work is a
// memory's job: every change to a card and every turn of a key's life (first
// use in a place, a rejection by its service, retirement, replacement) is sent
// as one small JSON event to a command the operator names, so a memory system
// can learn it and bring the right key back from what the work is about. No
// event ever carries a value.
//
// With no memory attached, `find` is the plain fallback: words against cards.

const { spawn } = require('node:child_process');
const vault = require('./vault.js');

// ---- pure ----------------------------------------------------------------------

function cardEvent(name, card, extra) {
  const pub = vault.publicCard(name, card);
  pub.install_names = (pub.install || []).map(vault.placeName);
  return Object.assign({ type: 'card', name, at: new Date().toISOString(), card: pub }, extra || {});
}

function words(s) {
  return String(s || '').toLowerCase().split(/[^a-z0-9α-ωά-ώ]+/).filter((w) => w.length >= 2);
}

// How well a card answers a question. The place the agent works from counts
// most when it names the card's project; then the words of the question
// against the project, the name, the note and the service.
function score(card, q) {
  let s = 0;
  const project = String(card.project || '').toLowerCase();
  const hay = {
    project: words(card.project), env: words(card.env), name: words(card.name),
    note: words(card.note), dest: words((card.dest || []).join(' '))
  };
  if (project && words(q.where).includes(project)) s += 6;
  for (const w of words(q.query)) {
    if (hay.project.includes(w)) s += 5;
    if (hay.env.includes(w)) s += 3;
    if (hay.name.includes(w)) s += 4;
    if (hay.dest.includes(w)) s += 3;
    if (hay.note.includes(w)) s += 2;
  }
  if (q.project || q.env) s += 1;   // a card that passed the filter answers, even with no words
  return s;
}

// cards: the public cards. Returns { total, shown, keys }. Retired keys stay out
// unless asked for. A project or an environment, when given, is a filter and
// not a hint. With nothing to go on and many keys, it returns none and says
// how many there are, because a list of hundreds answers nothing.
function find(cards, q) {
  q = q || {};
  const limit = Math.max(1, Math.min(50, q.limit || 8));
  const is = (a, b) => String(a || '').toLowerCase() === String(b).toLowerCase();
  // A key the vault keeps for its own use is not one an agent can use, so it is not shown to one.
  const live = cards.filter((c) => !c.internal && (q.retired || !c.retired) && (!q.project || is(c.project, q.project)) && (!q.env || is(c.env, q.env)));
  const asked = !!(q.query || q.project || q.env);
  const ranked = live.map((c) => ({ c, s: score(c, q) }))
    .filter((x) => !asked || x.s > 0)
    .sort((a, b) => b.s - a.s || a.c.name.localeCompare(b.c.name));
  if (!asked && live.length > 20 && !ranked.some((x) => x.s > 0)) return { total: live.length, shown: 0, keys: [] };
  const keys = ranked.slice(0, limit).map((x) => x.c);
  return { total: live.length, shown: keys.length, keys };
}

// First use of a key from a place is worth remembering once; a rejection once a day.
function firstTime(seen, key) {
  const day = new Date().toISOString().slice(0, 10);
  if (seen[key] === day || (seen[key] && !key.startsWith('rejected|'))) return false;
  seen[key] = day;
  return true;
}

// ---- side effects ----------------------------------------------------------------

function emit(event) {
  const cfg = vault.loadJson(vault.paths().memory, null);
  if (!cfg || !Array.isArray(cfg.command) || !cfg.command.length) return false;
  try {
    const child = spawn(cfg.command[0], cfg.command.slice(1), { detached: true, stdio: ['pipe', 'ignore', 'ignore'] });
    child.on('error', () => {});
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify(event));
    child.unref();
    return true;
  } catch (_) { return false; }
}

module.exports = { cardEvent, find, score, words, firstTime, emit };
