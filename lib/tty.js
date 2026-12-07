'use strict';
// Questions asked on the terminal itself, never through a pipe. What is typed
// here is not echoed, so a program driving this command from outside neither
// sees nor supplies it.
//
// The terminal is /dev/tty when it can be opened. After `su` it often cannot
// (the terminal still belongs to the account that logged in), and then the
// terminal this command was started on is used directly: its input and its
// error stream, but only if both really are a terminal.

const fs = require('node:fs');
const tty = require('node:tty');

// The terminal the command was started on is read through ONE stream for the
// life of the process. A second stream on the same descriptor never receives
// what is typed (seen on a machine reached through ssh and su: the second
// question waited for ever).
let started = null;
function startedOn() {
  if (!started) { started = new tty.ReadStream(0); started.pause(); }
  return started;
}

// Returns { input, out, own } or throws when there is no terminal. `own` says
// the input was opened here and is closed after the question.
function openTty() {
  try {
    const fd = fs.openSync('/dev/tty', 'r+');
    return { input: new tty.ReadStream(fd), out: fd, own: true };
  } catch (_) { /* fall through to the terminal the command was started on */ }
  if (tty.isatty(0) && tty.isatty(2)) return { input: startedOn(), out: 2, own: false };
  throw new Error('this needs a real terminal: run it yourself, in your own terminal window');
}

function question(prompt, hidden) {
  return new Promise((resolve, reject) => {
    let t;
    try { t = openTty(); } catch (e) { reject(e); return; }
    const input = t.input;
    fs.writeSync(t.out, prompt);
    input.setRawMode(true);
    let buf = '';
    const onData = (chunk) => {
      for (const ch of chunk.toString('utf8')) {
        const code = ch.charCodeAt(0);
        if (ch === '\r' || ch === '\n') { done(null, buf); return; }
        if (code === 3 || code === 4) { done(new Error('cancelled')); return; }
        if (code === 127 || code === 8) {
          if (buf.length) { buf = buf.slice(0, -1); if (!hidden) fs.writeSync(t.out, '\b \b'); }
          continue;
        }
        if (code < 32) continue;
        buf += ch;
        if (!hidden) fs.writeSync(t.out, ch);
      }
    };
    const onError = (e) => done(e);
    function done(err, val) {
      input.removeListener('data', onData);
      input.removeListener('error', onError);
      try { input.setRawMode(false); } catch (_) {}
      if (t.own) { input.destroy(); } else input.pause();
      fs.writeSync(t.out, '\n');
      err ? reject(err) : resolve(val);
    }
    input.on('data', onData);
    input.on('error', onError);
    input.resume();
  });
}

function say(text) {
  let fd = null;
  try { fd = fs.openSync('/dev/tty', 'r+'); } catch (_) {}
  if (fd === null) { process.stderr.write(text + '\n'); return; }
  fs.writeSync(fd, text + '\n');
  fs.closeSync(fd);
}

// Let the process end: nothing is listening on the terminal any more.
function release() { if (started) { try { started.destroy(); } catch (_) {} started = null; } }

module.exports = {
  ask: (prompt) => question(prompt, false),
  secret: (prompt) => question(prompt, true),
  say, release
};
