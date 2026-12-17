'use strict';
// Opening the vault. The holder starts locked at every boot and is opened by
// the passphrase once; after that the vault key lives only in the holder's
// memory until shutdown or `keyhold lock`.
//
// When an agent's request finds the vault locked, the operator is asked right
// then, in a passphrase window. The window is pinentry, the same small program
// GnuPG uses on every system, so there is no interface of our own to trust or
// to port. It is started from fixed system paths, never through PATH or the
// `pinentry` wrapper script (which reads a file the user account can write).

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const kc = require('./crypto.js');
const vault = require('./vault.js');

const PINENTRY = [
  '/usr/bin/pinentry-gnome3', '/usr/bin/pinentry-gtk', '/usr/bin/pinentry-qt',
  '/usr/bin/pinentry-gtk-2', '/usr/bin/pinentry-qt5',
  '/opt/homebrew/bin/pinentry-mac', '/usr/local/bin/pinentry-mac'
];

function hasDisplay(env) {
  const e = env || process.env;
  return process.platform === 'darwin' || !!(e.WAYLAND_DISPLAY || e.DISPLAY);
}

// The desktop session a window opens in. The holder keeps the environment it was started with for
// as long as it lives, and a holder started where no window could open (or in a session that has
// since ended) can never show one. So `keyhold reload`, run by the operator's side from the session
// they sit in, hands these to the new holder. Names from this list only, and plain short values.
const SESSION_VARS = ['WAYLAND_DISPLAY', 'DISPLAY', 'XDG_RUNTIME_DIR', 'XAUTHORITY', 'XDG_CURRENT_DESKTOP', 'DESKTOP_SESSION', 'XDG_SESSION_TYPE', 'DBUS_SESSION_BUS_ADDRESS', 'HYPRLAND_INSTANCE_SIGNATURE', 'SWAYSOCK'];
function sessionOf(env) {
  const out = {};
  if (!env || typeof env !== 'object' || !hasDisplay(env)) return out;
  for (const k of SESSION_VARS) {
    const v = env[k];
    if (typeof v === 'string' && v && v.length <= 300 && !/[\0-\x1f]/.test(v)) out[k] = v;
  }
  return out;
}

function pinentries(env) {
  if (!hasDisplay(env)) return [];
  return PINENTRY.filter((p) => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch (_) { return false; } });
}

// Assuan, the line protocol pinentry speaks.
const esc = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const unesc = (s) => Buffer.from(String(s).replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1').toString('utf8');

// A line of Assuan is at most 1000 bytes, and what a window says goes in ONE line (SETDESC), with
// every line break written as three bytes and every letter outside ASCII as two or more. A pinentry
// that gets a longer line shows no window at all and says nothing: the operator sees an empty
// screen and the agent is told nobody answered (seen 2026-12-13: a request whose reason and note
// were a few sentences of Greek never reached the screen, three times in a row). So the length is
// counted here, in bytes as sent, and a text that cannot fit is never handed to a pinentry:
// `cut` shortens a free text to a number of bytes, and askWindow refuses out loud what is too long.
const LINE_MAX = 1000;
const DESC_MAX = LINE_MAX - Buffer.byteLength('SETDESC ') - 2;
const descBytes = (s) => Buffer.byteLength(esc(s == null ? '' : s));
function cut(text, bytes) {
  const s = String(text == null ? '' : text);
  if (descBytes(s) <= bytes) return s;
  const mark = ' [...]';
  const points = Array.from(s);
  let lo = 0; let hi = points.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (descBytes(points.slice(0, mid).join('') + mark) <= bytes) lo = mid; else hi = mid - 1;
  }
  return lo > 0 ? points.slice(0, lo).join('').trimEnd() + mark : '';
}

// opts: { desc, prompt?, error?, confirm?, ok?, other? }. With `confirm` the
// window asks yes or no instead of asking for text; `other` adds a third
// button (a second kind of yes), which a pinentry that has none simply leaves out.
const FOREVER_S = 2000000;
function script(opts) {
  const out = ['SETTITLE keyhold', 'SETDESC ' + esc(opts.desc)];
  // Some windows close themselves after a minute (the macOS one) and report
  // that exactly like a refusal. They are told to wait longer than this
  // question does, so the wait always ends here, as "nobody answered", and a
  // refusal is only ever a button the operator pressed.
  //
  // A question marked `forever` has no end: it stays on the screen until the
  // operator presses something. The window still needs a number, because one
  // of them takes "none" as a minute: 23 days, the most that fits where a
  // window counts in milliseconds.
  if (opts.forever) out.push('SETTIMEOUT ' + FOREVER_S);
  else if (opts.timeoutMs) out.push('SETTIMEOUT ' + (Math.ceil(opts.timeoutMs / 1000) + 30));
  if (opts.confirm) {
    out.push('SETOK ' + esc(opts.ok || 'Allow'));
    if (opts.other) out.push('SETNOTOK ' + esc(opts.other));
    out.push('SETCANCEL ' + esc(opts.cancel || 'Refuse'), 'CONFIRM');
  }
  else {
    out.push('SETPROMPT ' + esc(opts.prompt || 'Passphrase:'));
    if (opts.error) out.push('SETERROR ' + esc(cut(opts.error, 400)));
    out.push('GETPIN');
  }
  return out;
}

// Resolves what was typed ('' for a yes in a confirm window, 'other' for the
// third button), null when the operator closed or refused it, undefined when
// nobody answered in time. A question marked `forever` has no "in time": it
// waits for the operator.
// Rejects when this pinentry could not run at all.
function askPin(bin, opts) {
  return new Promise((resolve, reject) => {
    const todo = script(opts);
    const last = todo[todo.length - 1];
    let child;
    try { child = spawn(bin, [], { stdio: ['pipe', 'pipe', 'ignore'] }); }
    catch (e) { reject(e); return; }
    let buf = ''; let pin = null; let sent = null; let settled = false; let greeted = false;
    const finish = (err, val) => {
      if (settled) return; settled = true;
      clearTimeout(timer);
      try { child.stdin.end('BYE\n'); } catch (_) {}
      err ? reject(err) : resolve(val);
    };
    const timer = opts.forever ? null : setTimeout(() => { try { child.kill(); } catch (_) {} finish(null, undefined); }, opts.timeoutMs || 120000);
    const next = () => {
      sent = todo.shift();
      if (sent === undefined) { finish(null, pin); return; }
      child.stdin.write(sent + '\n');
    };
    child.stdout.setEncoding('latin1');
    child.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (line.startsWith('D ')) { pin = unesc(line.slice(2)); continue; }
        if (line.startsWith('OK')) {
          if (!greeted) { greeted = true; next(); continue; }
          if (sent === last) { finish(null, pin == null ? '' : pin); return; }
          next(); continue;
        }
        if (line.startsWith('ERR')) {
          // 83886194: pinentry's "not confirmed", the third button. 83886142: the
          // window closed itself after waiting, which is nobody answering, not a no.
          // Anything else is a no.
          if (sent === last) {
            if (/^ERR 83886142\b/.test(line)) { finish(null, undefined); return; }
            finish(null, opts.other && /^ERR 83886194\b/.test(line) ? 'other' : null); return;
          }
          next();
        }
      }
    });
    child.on('error', (e) => finish(e));
    // An answer (yes, no, or nobody in time) always comes as OK/ERR BEFORE the process ends. A pinentry that exits
    // without one never showed a window (seen 2026-11-26 on Hyprland: the operator saw nothing and the request was
    // recorded as refused). So it is not a no: it cannot run here, and the next one is tried. 'close', not 'exit':
    // 'exit' can come before the last line of output has been read, and that answer would be lost.
    child.on('close', () => { finish(new Error(greeted ? 'pinentry exited without an answer' : 'pinentry did not start')); });
  });
}

// Ask through whichever passphrase window this machine has. Returns
// { shown: false } when there is none (no display, no pinentry).
//
// A question with a third answer needs a window that can show three buttons.
// The GNOME one cannot (it has two and drops the third without a word), so
// the others are tried first, and the result says whether three were shown.
//
// Off GNOME (Hyprland, Sway, KDE...) the GNOME one goes last for every question: it opens through gcr-prompter,
// which outside GNOME may never come to the front, and the operator then sees nothing.
const TWO_BUTTONS = /pinentry-gnome3$/;
function windowOrder(all, opts, env) {
  const e = env || process.env;
  const onGnome = /gnome/i.test(String(e.XDG_CURRENT_DESKTOP || '') + ' ' + String(e.DESKTOP_SESSION || ''));
  const gnomeLast = (opts && opts.other) || !onGnome;
  return gnomeLast ? all.filter((b) => !TWO_BUTTONS.test(b)).concat(all.filter((b) => TWO_BUTTONS.test(b))) : all.slice();
}
async function askWindow(opts) {
  // Too long for a window: said, with the numbers, instead of a window that never opens.
  const n = descBytes(opts && opts.desc);
  if (n > DESC_MAX) return { shown: false, long: true, why: 'the question is too long to show in a window (' + n + ' bytes, and a window takes ' + DESC_MAX + '): ask for fewer places in one request' };
  const bins = windowOrder(pinentries(), opts);
  for (const bin of bins) {
    try { return { shown: true, answer: await askPin(bin, opts), three: !!opts.other && !TWO_BUTTONS.test(bin) }; }
    catch (_) { /* this pinentry cannot run here, try the next */ }
  }
  return { shown: false };
}

// What the passphrase opens on this device: the vault key, the key this
// device signs with toward the hub when one is set, and the device's own
// private keys, which the holder keeps so it can open a new vault key that
// another machine wraps to this one (see `recover` in daemon.js).
//
// Only one thing here is about the passphrase: opening the device key. An
// error from that step is marked `wrong`. Anything else (a file this code
// cannot read, a device that is not in the vault) says what it is, so it is
// never reported to the operator as a mistyped passphrase.
function keyFromPassphrase(pass) {
  const broken = (what) => new Error('the vault files on this machine could not be read (' + what + '); this is not about the passphrase');
  let dev; let mine;
  try { dev = vault.loadDevice(); mine = vault.load().devices[dev.id]; } catch (e) { throw broken(e.message); }
  if (!mine) throw new Error('this device is not in the vault');
  if (!dev.locked || typeof dev.locked !== 'object' || !dev.locked.s || !dev.pub || !mine.wrap) throw broken('device.json or vault.json is not in a form this version knows');
  let priv;
  try { priv = kc.unlockDevice(pass, dev.locked); }
  catch (_) { const e = new Error('wrong passphrase'); e.wrong = true; throw e; }
  // The device's ML-KEM key, locked by the passphrase like the X25519 one. A
  // device from before ML-KEM gets one here, the first time its passphrase is
  // typed on this code; the holder then puts its public half in the vault.
  let kem = null;
  if (dev.kem && dev.kem.locked) {
    try { kem = kc.unlockDevice(pass, dev.kem.locked); } catch (e) { throw broken('the ML-KEM key of this device did not open: ' + e.message); }
  } else {
    let k = null;
    try { k = kc.newKem(); } catch (_) { k = null; }   // an older Node: this device stays on X25519 alone
    if (k) { dev.kem = { pub: k.pub, locked: kc.lockDevice(pass, k.priv) }; vault.saveDevice(dev); kem = k.priv; }
  }
  let key;
  try { key = kc.unwrapWithDevice(priv, dev.pub, mine.wrap, kem, dev.kem && dev.kem.pub); } catch (e) { throw broken('the vault key did not open with this device: ' + e.message); }
  let sign = null;
  // A signing key from before it was sealed under the vault key.
  if (dev.sign && dev.sign.locked) { try { sign = kc.unlockDevice(pass, dev.sign.locked); } catch (_) { sign = null; } }
  return { key, sign, dev: { priv, kem } };
}

async function startHolder(secret) {
  const { ask } = require('./client.js');
  const p = vault.paths();
  const log = fs.openSync(p.daemonLog, 'a', 0o600);
  const child = spawn(process.execPath, [path.join(__dirname, 'daemon.js')],
    { detached: true, stdio: ['pipe', 'ignore', log], env: process.env });
  const dev = secret.dev ? { priv: secret.dev.priv.toString('base64'), kem: secret.dev.kem ? secret.dev.kem.toString('base64') : null } : null;
  child.stdin.end(JSON.stringify({ key: secret.key.toString('base64'), sign: secret.sign ? secret.sign.toString('base64') : null, dev }));
  secret.key.fill(0);
  if (secret.sign) secret.sign.fill(0);
  if (secret.dev) { secret.dev.priv.fill(0); if (secret.dev.kem) secret.dev.kem.fill(0); }
  child.unref();
  fs.closeSync(log);
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 100));
    const r = await ask({ op: 'status' }, 2000);
    if (r.ok) return r;
  }
  throw new Error('the holder did not start, see ' + p.daemonLog);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ageMs = (file) => { try { return Date.now() - fs.statSync(file).mtimeMs; } catch (_) { return Infinity; } };

const WAITING = 'the passphrase window is on the operator\'s screen and stays there until they answer. Tell them you are waiting, and try again after they have typed it.';
// Is the process that wrote this mark still running?
function held(gate) {
  let pid;
  try { pid = Number(fs.readFileSync(gate, 'utf8')); } catch (_) { return false; }
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}

// One window at a time, however many requests arrive while it is open, and no
// new window for a while after the operator closed one.
async function unlockByWindow(why) {
  const { ask } = require('./client.js');
  const p = vault.paths();
  const gate = p.sock + '.asking';
  const closed = p.sock + '.dismissed';
  const manual = 'the vault is locked: the operator runs `keyhold unlock` in a terminal';

  if (ageMs(closed) < 30000) return { ok: false, locked: true, error: 'the operator closed the passphrase window. Tell them what you need the key for before trying again.' };
  const bins = pinentries();
  if (!bins.length) return { ok: false, locked: true, error: manual };

  // The window waits for the operator as long as it takes (decided 2026-12-11), so "one is open"
  // is not a matter of how old the mark is: it is open while the process that opened it lives.
  if (held(gate)) {
    for (let i = 0; i < 60 && held(gate); i++) await sleep(1000);
    const st = await ask({ op: 'status' }, 2000);
    return st.ok ? st : { ok: false, locked: true, waiting: true, error: WAITING };
  }
  try { fs.writeFileSync(gate, String(process.pid), { mode: 0o600 }); } catch (_) {}
  try {
    let error = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      let pin; let ran = false;
      for (const bin of bins) {
        try { pin = await askPin(bin, { desc: 'Unlock the key vault' + (why ? ' (' + why + ')' : '') + '. It stays open until this computer shuts down.', error, forever: true }); ran = true; break; }
        catch (_) { /* this pinentry cannot run here, try the next */ }
      }
      if (!ran) return { ok: false, locked: true, error: manual };
      // undefined: the window went away by itself, which is nobody answering and not a no
      if (pin === undefined) return { ok: false, locked: true, waiting: true, error: WAITING };
      if (pin === null) { try { fs.writeFileSync(closed, ''); } catch (_) {} return { ok: false, locked: true, error: 'the operator closed the passphrase window' }; }
      let key;
      try { key = keyFromPassphrase(pin); }
      catch (e) {
        if (e.wrong) { error = 'Wrong passphrase'; continue; }
        return { ok: false, locked: true, error: e.message };
      }
      return await startHolder(key);
    }
    return { ok: false, locked: true, error: 'wrong passphrase three times' };
  } finally {
    try { fs.unlinkSync(gate); } catch (_) {}
  }
}

module.exports = { unlockByWindow, startHolder, keyFromPassphrase, askPin, askWindow, windowOrder, pinentries, hasDisplay, sessionOf, cut, descBytes, DESC_MAX, script, esc, unesc };
