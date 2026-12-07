'use strict';
// Giving the value of a new key from anywhere, through the hub, without the
// hub (or the chat the link travels in the clear of) being able to read it.
//
// The vault makes one secret per request. The link the operator opens carries
// it after the '#', the part of an address a browser never sends to a server.
// From that secret both sides derive the same two things: a key, and a ticket.
//   - With the key the vault seals what the form will show (what is asked and
//     why), and the form, in the operator's browser, seals the value typed.
//   - The ticket is what the form shows the hub to be let at this one request.
// The hub stores the two sealed pieces and the hash of the ticket. It can pass
// them along and nothing else. Everything here is pure; lib/daemon.js talks to
// the hub, server/hub.js serves the form, and the same steps are written once
// more in the form's own script with the browser's WebCrypto.

const c = require('node:crypto');

const INFO_ENC = 'keyhold/give/enc/v1';
const INFO_AUTH = 'keyhold/give/auth/v1';

function newSecret() { return c.randomBytes(32); }

// secret: Buffer(32). id: the request id. -> { enc: Buffer(32), auth: hex(64) }
function derive(secret, id) {
  const salt = Buffer.from(String(id), 'utf8');
  return {
    enc: Buffer.from(c.hkdfSync('sha256', secret, salt, Buffer.from(INFO_ENC), 32)),
    auth: Buffer.from(c.hkdfSync('sha256', secret, salt, Buffer.from(INFO_AUTH), 32)).toString('hex')
  };
}

// The hub keeps only this of the ticket.
const ticketHash = (auth) => c.createHash('sha256').update(String(auth)).digest('hex');

// iv(12) | ciphertext | tag(16), base64. `what` is 'meta' or 'value': a piece
// sealed as one can never be opened as the other, or for another request.
function seal(enc, id, what, text) {
  const iv = c.randomBytes(12);
  const ci = c.createCipheriv('aes-256-gcm', enc, iv);
  ci.setAAD(Buffer.from(what + ':' + id));
  const ct = Buffer.concat([ci.update(Buffer.from(String(text), 'utf8')), ci.final()]);
  return Buffer.concat([iv, ct, ci.getAuthTag()]).toString('base64');
}

function open(enc, id, what, sealed) {
  const raw = Buffer.from(String(sealed), 'base64');
  if (raw.length < 12 + 16) throw new Error('not a sealed piece');
  const de = c.createDecipheriv('aes-256-gcm', enc, raw.subarray(0, 12));
  de.setAAD(Buffer.from(what + ':' + id));
  de.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([de.update(raw.subarray(12, raw.length - 16)), de.final()]).toString('utf8');
}

// The address the operator opens. The secret sits after the '#'.
function link(form, id, secret) { return String(form).replace(/\/+$/, '') + '/' + id + '#' + secret.toString('hex'); }

module.exports = { newSecret, derive, ticketHash, seal, open, link, INFO_ENC, INFO_AUTH };
