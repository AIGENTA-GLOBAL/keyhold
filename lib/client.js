'use strict';
// One request to the holder, one answer. A holder that is not there means the
// vault is locked, and that is reported as such rather than as an error.

const net = require('node:net');
const vault = require('./vault.js');

function ask(req, timeoutMs) {
  return new Promise((resolve) => {
    const conn = net.connect(vault.paths().sock);
    let buf = '';
    const t = setTimeout(() => { conn.destroy(); resolve({ ok: false, error: 'no answer from keyhold' }); }, timeoutMs || 90000);
    conn.setEncoding('utf8');
    conn.on('connect', () => conn.write(JSON.stringify(req) + '\n'));
    conn.on('data', (d) => { buf += d; });
    conn.on('end', () => {
      clearTimeout(t);
      try { resolve(JSON.parse(buf)); } catch (_) { resolve({ ok: false, error: 'bad answer from keyhold' }); }
    });
    conn.on('error', () => {
      clearTimeout(t);
      resolve({ ok: false, locked: true, error: vault.exists()
        ? 'the vault is locked: the operator runs `keyhold unlock` in a terminal'
        : 'no vault on this machine yet: the operator runs `keyhold init` in a terminal' });
    });
  });
}

module.exports = { ask };
