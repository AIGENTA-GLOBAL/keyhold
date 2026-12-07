'use strict';
// Take every stored value out of text before it goes back to the agent.
// A service can send a key back (an echo endpoint, an error that quotes the
// request), plain or encoded. Each value is searched for as it is and in the
// common encodings, including base64 at all three byte alignments, which is
// how a value looks when it sits inside a larger encoded blob.

const MIN = 8; // shorter values would match ordinary text everywhere

function _b64Aligned(buf) {
  const out = [];
  for (let off = 0; off < 3; off++) {
    let s = Buffer.concat([Buffer.alloc(off), buf]).toString('base64');
    const pad = (s.match(/=+$/) || [''])[0].length;
    s = s.slice(0, s.length - pad);
    if (pad) s = s.slice(0, -1);              // the last char also carries what follows
    s = s.slice(off === 0 ? 0 : off + 1);     // the first chars also carry what precedes
    if (s.length >= MIN) out.push(s);
  }
  return out;
}

function variants(value) {
  const v = String(value);
  if (v.length < MIN) return [];
  const buf = Buffer.from(v, 'utf8');
  const set = new Set([v]);
  for (const s of _b64Aligned(buf)) {
    set.add(s);
    set.add(s.replace(/\+/g, '-').replace(/\//g, '_'));
  }
  set.add(buf.toString('hex'));
  set.add(buf.toString('hex').toUpperCase());
  set.add(encodeURIComponent(v));
  set.add(JSON.stringify(v).slice(1, -1));
  return [...set].filter((s) => s.length >= MIN);
}

// values: { NAME: value }. Longest variants go first so a short one never
// leaves the tail of a long one behind.
function scrubber(values) {
  const list = [];
  for (const [name, value] of Object.entries(values || {})) {
    for (const s of variants(value)) list.push([s, '[key:' + name + ']']);
  }
  list.sort((a, b) => b[0].length - a[0].length);
  return (text) => {
    let out = String(text == null ? '' : text);
    for (const [s, mark] of list) if (out.includes(s)) out = out.split(s).join(mark);
    return out;
  };
}

module.exports = { variants, scrubber, MIN };
