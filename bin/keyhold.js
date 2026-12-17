#!/usr/bin/env node
'use strict';
// keyhold: the operator's side. Everything that grants (a destination, a new
// value over an old one, what a key is for, a new device, showing a value)
// asks for the passphrase on the terminal. The agent's side is `keyhold mcp`,
// which can only ask.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const c = require('node:crypto');
const kc = require('../lib/crypto.js');
const vault = require('../lib/vault.js');
const sync = require('../lib/sync.js');
const unlock = require('../lib/unlock.js');
const { ask } = require('../lib/client.js');
const tty = require('../lib/tty.js');

const HELP = `keyhold: keys an agent can use and never read

  keyhold list [WORDS...]          what each key is for and where it may go;
                                   with words, only the keys that fit them
  keyhold review                   go through what the agent asked for
  keyhold add NAME [--to DEST]... [--as HOW] [--for PROJECT] [--env ENV] [--note TEXT]
                                   type a value in, hidden
  keyhold import FILE [NAME]...    take values from a dotenv file (they can go
                                   nowhere until you bind them)
  keyhold bind NAME DEST...        allow a key to go to a destination
  keyhold unbind NAME DEST...
  keyhold as NAME HOW              how the key is attached to a request
  keyhold describe NAME [--for PROJECT] [--env ENV] [--note TEXT]
  keyhold show NAME                print a value, on a terminal only
  keyhold retire NAME [--by OTHER] [--note WHY]
                                   stop using a key but keep its history
  keyhold files NAME always|never|ask
                                   may an agent have this key written into a
                                   project's .env: always, never, or ask you
  keyhold rm NAME
  keyhold log [N]                  the last uses

  keyhold init                     make a new vault on this machine
  keyhold agent-machine --bot-file FILE --bot-var VAR --bot-name NAME --chat ID --approver ID
                                   one step for a machine an agent works on alone:
                                   a vault, its bot's key taken from a file, and
                                   questions sent through that bot (answers relayed
                                   by the bot's own listener)
  keyhold unlock | lock | status   (it also unlocks by itself on first use)
  keyhold unlock --stdin           the passphrase comes as one line on standard
                                   input (for an unlock page of your own)
  keyhold reload                   after an update: the open vault moves to the
                                   new code, with no passphrase

  keyhold hub URL                  keep this vault in step with a hub
  keyhold join URL VAULT_ID        bring this machine into an existing vault
  keyhold approve [CODE]           let a waiting machine in
  keyhold devices | sync
  keyhold forget DEVICE_ID         take a machine out of the vault
  keyhold rotate                   a new vault key: every value sealed again and
                                   checked, the key wrapped to every machine with
                                   X25519 and ML-KEM (each machine needs this code
                                   and one unlock with its passphrase first)
  keyhold memory [COMMAND...|off]  tell a memory system about every key and
                                   every turn of its life (never a value)
  keyhold ask [telegram KEY CHAT APPROVER... | off]
                                   where questions go when nobody is at the
                                   machine (an agent working on its own)
  keyhold form [URL | off]         the page where you type the value of a new key
                                   such an agent asks for (it gets the link only)

  keyhold mcp                      the agent's door (an MCP server on stdio)

  DEST  a host, or a host and a path:  api.cloudflare.com
        *.supabase.co     api.github.com/repos/me/*/actions/secrets/**
  HOW   bearer (default) | header:X-Api-Key | query:api_key | basic:user | body
        path  (the key sits in the URL, as Telegram wants: /bot<key>/sendMessage)
`;

function die(msg) { process.stderr.write('keyhold: ' + msg + '\n'); process.exit(1); }

function stdinLine() {
  return new Promise((resolve) => {
    let buf = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (d) => { if (buf.length < 4096) buf += d; });
    process.stdin.on('end', () => resolve(buf.split(/\r?\n/)[0]));
    process.stdin.on('error', () => resolve(''));
  });
}

function flags(argv) {
  const out = { _: [], to: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--to') out.to.push(argv[++i]);
    else if (a === '--as') out.as = argv[++i];
    else if (a === '--note') out.note = argv[++i];
    else if (a === '--for') out.project = argv[++i];
    else if (a === '--env') out.env = argv[++i];
    else out._.push(a);
  }
  return out;
}

async function must(req) {
  const r = await ask(req);
  if (r.locked && vault.exists() && !req._again) { await cmds.unlock(); return must(Object.assign(req, { _again: true })); }
  if (!r.ok) die(r.operator_needed ? 'wrong passphrase' : r.error);
  return r;
}

// Something only the operator may grant. Where a window can open, the holder
// asks there and no passphrase is typed; where it cannot (a machine with no
// screen), the passphrase is asked here.
async function granted(req) {
  let r = await ask(req, 100000);
  if (r.locked && vault.exists()) { await cmds.unlock(); r = await ask(req, 100000); }
  if (!r.ok && r.operator_needed) r = await ask(Object.assign({}, req, { pass: await tty.secret('passphrase: ') }), 100000);
  if (!r.ok) die(r.operator_needed ? 'wrong passphrase' : r.error);
  return r;
}

async function startHolder(secret) {
  try { return await unlock.startHolder(secret); }
  catch (e) { die(e.message); }
}

// A new vault is sealed with X25519 and ML-KEM together from its first key.
async function makeVault(pass) {
  const dev = kc.newDevice(); const kem = kc.newKem();
  const key = kc.newVaultKey();
  const id = c.randomBytes(4).toString('hex');
  const v = vault.emptyVault(key);
  v.id = c.randomBytes(16).toString('hex');
  const at = new Date().toISOString();
  v.devices[id] = { name: os.hostname(), pub: dev.pub, kem: kem.pub, wrap: kc.wrapToDevice(dev.pub, key, kem.pub), added: at, changed: at };
  v.devices[id].tag = vault.deviceTag(key, id, v.devices[id]);
  vault.saveDevice({ v: 1, id, pub: dev.pub, locked: kc.lockDevice(pass, dev.priv), kem: { pub: kem.pub, locked: kc.lockDevice(pass, kem.priv) } });
  vault.save(v);
  await startHolder({ key, sign: null, dev: { priv: dev.priv, kem: kem.priv } });
}

// A new passphrase, typed twice. On a terminal it is read there; started
// with no terminal (by an agent, on a machine with a screen) it is asked in
// the passphrase window, so the operator never has to open a terminal for it.
async function newPassphrase() {
  if (!process.stdin.isTTY && unlock.pinentries().length) {
    let error = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      const first = await unlock.askWindow({ desc: 'Choose the passphrase for the key vault on this machine. It is asked once after each start, and nobody can recover it for you. At least 10 characters.', prompt: 'New passphrase:', error, timeoutMs: 180000 });
      if (!first.shown || first.answer == null) die('no passphrase was chosen');
      if (first.answer.length < 10) { error = 'Use at least 10 characters'; continue; }
      const again = await unlock.askWindow({ desc: 'Type the same passphrase once more.', prompt: 'Once more:', timeoutMs: 180000 });
      if (!again.shown || again.answer == null) die('no passphrase was chosen');
      if (again.answer === first.answer) return first.answer;
      error = 'The two did not match';
    }
    die('the passphrase was not chosen in three tries');
  }
  const a = await tty.secret('passphrase: ');
  if (a.length < 10) die('use at least 10 characters');
  if (a !== await tty.secret('once more:  ')) die('they differ');
  return a;
}

// Bring this machine into a vault that lives on a hub: ask to be let in, show
// the code the operator compares on a machine that is already in, and wait.
async function joinVault(url, id, pass) {
  const dev = kc.newDevice(); const s = sync.newSigner(); const kem = kc.newKem();
  const devId = c.randomBytes(4).toString('hex');
  let r;
  // The ML-KEM key goes signed by the signing key, which the code below covers.
  const ask1 = { id: devId, name: os.hostname(), pub: dev.pub, sign: s.pub, kem: kem.pub, kemSig: sync.signKem(s.priv, kem.pub) };
  try { r = await sync.call(url, 'POST', '/v1/vault/' + id + '/join', ask1); }
  catch (e) { die('the hub did not answer at ' + url); }
  if (r.status !== 202) die('the hub refused: ' + (r.data.error || r.status));
  const code = sync.joinCode(dev.pub, s.pub);
  tty.say('\nOn a machine that is already in, run:\n\n  keyhold approve ' + code + '\n\nwaiting (15 minutes)...');
  // Started with no terminal: the operator has nowhere to read the code, so it
  // is shown in a window of this machine, to be compared with the code in the
  // question they get where the machine is let in. Not waited on.
  if (!process.stdin.isTTY && unlock.pinentries().length) {
    unlock.askWindow({ desc: 'This machine asks to come into your key vault.\n\nIts code:  ' + code + '\n\nYou will be asked to let it in, on a machine that is already in or on your phone. Allow there only if the question shows this same code.', confirm: true, ok: 'I see it', cancel: 'Close', timeoutMs: 600000 }).catch(() => {});
  }
  for (let i = 0; i < 300; i++) {
    await new Promise((res) => setTimeout(res, 3000));
    let g;
    try { g = await sync.call(url, 'GET', '/v1/vault/' + id, null, s); } catch (_) { continue; }
    if (g.status !== 200) continue;
    const mine = (g.data.devices || {})[devId];
    if (!mine) continue;
    let key; let body;
    try { key = kc.unwrapWithDevice(dev.priv, dev.pub, mine.wrap, kem.priv, kem.pub); body = sync.unpack(key, id, g.data.blob); }
    catch (_) { die('the hub handed over a vault this machine cannot open; nothing was stored'); }
    const v = Object.assign(vault.emptyVault(key), body, { id, devices: g.data.devices, rev: g.data.rev });
    vault.saveDevice({ v: 1, id: devId, pub: dev.pub, locked: kc.lockDevice(pass, dev.priv), kem: { pub: kem.pub, locked: kc.lockDevice(pass, kem.priv) }, sign: { pub: s.pub, box: kc.seal(key, s.priv, 'keyhold/sign/v1') } });
    vault.save(v);
    vault.saveHub({ url });
    await startHolder({ key, sign: s.priv, dev: { priv: dev.priv, kem: kem.priv } });
    console.log('this machine is in: ' + Object.keys(v.keys).length + ' keys');
    // The window that showed the code may still be open; it must not keep
    // this command alive once the machine is in.
    if (!process.stdin.isTTY) setTimeout(() => process.exit(0), 500).unref();
    return;
  }
  die('nobody approved in time; run the same command again');
}

function describe(k) {
  const what = [k.project, k.env].filter(Boolean).join(' / ');
  return k.name + '  [' + k.inject + ']' + (what ? '  ' + what : '') + (k.note ? '  ' + k.note : '');
}

const cmds = {
  async init() {
    if (vault.exists()) die('there is already a vault here (' + vault.paths().dir + ')');
    tty.say('One passphrase protects this machine\'s copy of the vault. It is asked the first\ntime the vault is used after a start, and whenever you grant something.\nNobody can recover it for you.');
    await makeVault(await newPassphrase());
    console.log('vault made and unlocked: ' + vault.paths().dir);
  },

  // Everything a machine without a screen needs, with the passphrase typed once.
  async 'agent-machine'(argv) {
    const opt = (name) => { const i = argv.indexOf('--' + name); return i >= 0 ? argv[i + 1] : null; };
    const file = opt('bot-file'); const from = opt('bot-var'); const name = opt('bot-name'); const chat = opt('chat'); const approver = opt('approver');
    const hub = opt('join'); const vaultId = opt('vault');
    if (!file || !from || !vault.validName(name) || !chat || !approver) die('keyhold agent-machine --bot-file FILE --bot-var VAR --bot-name NAME --chat ID --approver ID [--join HUB_URL --vault VAULT_ID]');
    if (hub && !/^[0-9a-f]{32}$/.test(vaultId || '')) die('--join needs --vault VAULT_ID');
    let pass;
    if (!vault.exists()) {
      tty.say('Choose the passphrase of this machine\'s vault. It is asked once after each start of the machine.\nNobody can recover it for you.');
      pass = await newPassphrase();
      // With --join the machine comes into the operator's existing vault
      // (the same keys as their other machines) instead of starting its own.
      if (hub) await joinVault(sync.hubUrl(hub), vaultId, pass);
      else { await makeVault(pass); console.log('vault made: ' + vault.paths().dir); }
    } else {
      pass = await tty.secret('passphrase: ');
      if (!(await ask({ op: 'status' }, 2000)).ok) {
        try { await startHolder(unlock.keyFromPassphrase(pass)); } catch (_) { die('wrong passphrase'); }
      }
    }
    const have = (await must({ op: 'list', all: true })).keys.some((k) => k.name === name);
    if (!have) {
      const r = await must({ op: 'import', file: path.resolve(file), names: [from + '=' + name] });
      if (!r.imported.includes(name)) die('could not take ' + from + ' from ' + file + ': ' + ((r.skipped[0] || {}).why || 'unknown'));
      console.log('took the bot\'s key from ' + file + ' as ' + name + ' (nobody saw it)');
    }
    await must({ op: 'bind', name, add: ['api.telegram.org'], inject: 'path', note: 'the bot this machine asks the operator through', pass });
    const r = await must({ op: 'channel', telegram: { key: name, chat, approvers: [approver], relay: true }, pass });
    console.log('questions from this machine go to Telegram chat ' + r.channel.chat + ', answered by ' + r.channel.approvers.join(', '));
    console.log('only the vault can use ' + name + ' from now on');
  },

  // `--stdin` takes the passphrase as one line on standard input, for a
  // program the operator types it into (an unlock page on a machine with no
  // screen). It is never an argument, so it never shows in a process list.
  //
  // `--window [WHY]` asks in the passphrase window instead of the terminal, and
  // is what happens by itself when there is no terminal. `--json` prints the
  // outcome for a program: the agent's door runs this command in a new
  // process each time, so the code that opens the vault is always the code
  // on disk and never what a long-running program loaded hours ago.
  async unlock(argv) {
    argv = argv || [];
    const json = argv.includes('--json');
    const out = (r) => { if (json) { process.stdout.write(JSON.stringify(r) + '\n'); if (!r.ok) process.exitCode = 1; } else if (r.ok) console.log('unlocked: ' + r.keys + ' keys'); else die(r.error); };
    if (!vault.exists()) return out({ ok: false, error: 'no vault here yet: keyhold init, or keyhold join' });
    const st0 = await ask({ op: 'status' }, 2000);
    if (st0.ok) { if (json) out(st0); else console.log('already unlocked'); return; }
    const piped = argv.includes('--stdin');
    const w = argv.indexOf('--window');
    if (w !== -1 || (!piped && !process.stdin.isTTY)) {
      const why = w !== -1 && argv[w + 1] && !argv[w + 1].startsWith('--') ? argv[w + 1] : '';
      return out(await unlock.unlockByWindow(why));
    }
    let secret;
    try { secret = unlock.keyFromPassphrase(piped ? await stdinLine() : await tty.secret('passphrase: ')); }
    catch (e) { die(e.message); }
    const st = await startHolder(secret);
    console.log('unlocked: ' + st.keys + ' keys' + (st.pending ? ', ' + st.pending + ' waiting for review' : ''));
  },

  async lock() { const r = await ask({ op: 'lock' }); console.log(r.ok ? 'locked' : 'was not unlocked'); },

  // After an update: the running holder hands the vault to a fresh one on the
  // new code. No passphrase, and if the new code does not start the old one
  // keeps serving.
  async reload() {
    const r = await ask({ op: 'reload', session: unlock.sessionOf(process.env) }, 20000);
    if (r.locked) die('the vault is locked: it will start on the current code when it is next opened');
    if (!r.ok) die(r.error === 'unknown request' ? 'this holder is from before reload existed: keyhold lock, then open it once more' : r.error);
    console.log('reloaded: now running the code on disk (' + r.code + '), ' + r.keys + ' keys');
  },

  async status() {
    const r = await ask({ op: 'status' }, 2000);
    if (!r.ok) { console.log(vault.exists() ? 'locked (opens on first use)' : 'no vault here yet'); return; }
    console.log('unlocked: ' + r.keys + ' keys, ' + r.pending + ' waiting for review, ' + r.devices + ' device(s)');
    if (r.hub) console.log('hub: ' + r.hub + (r.sync ? (r.sync.ok ? '  in step (' + r.sync.at + ')' : '  not in step: ' + r.sync.error) : ''));
    else console.log('hub: none, this vault lives on this machine only');
    if (r.stale) console.log('the code on disk is newer than what is running: keyhold reload');
    if (r.quantum) console.log('vault key sealed to this machine with ' + r.quantum.sealed + '; machines with an ML-KEM key: ' + r.quantum.ready + ' of ' + r.quantum.devices);
  },

  async list(argv) {
    const query = (argv || []).join(' ');
    const r = await must(query ? { op: 'list', query, retired: true, limit: 30 } : { op: 'list', all: true });
    if (!r.keys.length) console.log(query ? 'no key fits: ' + query : '(no keys yet)');
    for (const k of r.keys) {
      console.log(describe(k) + (k.retired ? '  RETIRED ' + k.retired.slice(0, 10) + (k.replaced_by ? ', use ' + k.replaced_by : '') : ''));
      console.log('    used at:      ' + (k.dest.length ? k.dest.join(', ') : '(nowhere yet: cannot be used)'));
      if ((k.install || []).length) console.log('    installed in: ' + k.install.map(vault.placeName).join(', '));
      if (k.scope) console.log('    scope:        ' + k.scope);
      if (k.made_by) console.log('    made by:      ' + k.made_by + (k.made ? ', ' + k.made.slice(0, 10) : ''));
      if (k.files !== 'ask') console.log('    into files:   ' + k.files);
    }
    if (query && r.total > r.shown) console.log('\n' + r.shown + ' of ' + r.total + ' keys');
    if (r.pending.length) console.log('\n' + r.pending.length + ' waiting for review: keyhold review');
  },

  async add(argv) {
    const f = flags(argv);
    const name = f._[0];
    if (!vault.validName(name)) die('a name looks like CF_API_TOKEN');
    const dest = f.to.map(vault.normalizeDest);
    const inject = vault.parseInject(f.as);
    const value = await tty.secret('value of ' + name + ' (hidden): ');
    const pass = await tty.secret('passphrase: ');
    const r = await must({ op: 'add', name, value, dest, inject, note: f.note, project: f.project, env: f.env, pass });
    console.log('stored ' + r.name + (r.dest.length ? ', may go to: ' + r.dest.join(', ') : ', no destination yet'));
  },

  async import(argv) {
    if (!argv[0]) die('which file?');
    const r = await must({ op: 'import', file: path.resolve(argv[0]), names: argv.slice(1) });
    for (const n of r.imported) console.log('stored ' + n + ' (no destination yet)');
    for (const s of r.skipped) console.log('skipped ' + s.name + ': ' + s.why);
  },

  async bind(argv) {
    const [name, ...dest] = argv;
    if (!name || !dest.length) die('keyhold bind NAME DEST...');
    const add = dest.map(vault.normalizeDest);
    const r = await must({ op: 'bind', name, add, pass: await tty.secret('passphrase: ') });
    console.log(r.name + ' may go to: ' + r.dest.join(', '));
  },

  async unbind(argv) {
    const [name, ...dest] = argv;
    if (!name || !dest.length) die('keyhold unbind NAME DEST...');
    const r = await must({ op: 'bind', name, remove: dest, pass: await tty.secret('passphrase: ') });
    console.log(r.name + ' may go to: ' + (r.dest.join(', ') || '(nowhere)'));
  },

  async as(argv) {
    const [name, how] = argv;
    if (!name || !how) die('keyhold as NAME HOW');
    const r = await must({ op: 'bind', name, inject: vault.parseInject(how), pass: await tty.secret('passphrase: ') });
    console.log(r.name + ' is attached as ' + r.inject);
  },

  async describe(argv) {
    const f = flags(argv);
    if (!f._[0] || (f.note == null && f.project == null && f.env == null)) die('keyhold describe NAME [--for PROJECT] [--env ENV] [--note TEXT]');
    const r = await must({ op: 'bind', name: f._[0], note: f.note, project: f.project, env: f.env, pass: await tty.secret('passphrase: ') });
    console.log(describe(r));
  },

  async review() {
    const r = await must({ op: 'list', all: true });
    if (!r.pending.length) { console.log('nothing is waiting'); return; }
    const have = new Set(r.keys.map((k) => k.name));
    const todo = []; const settled = [];
    for (const p of r.pending) {
      tty.say('\n' + p.name + (have.has(p.name) ? '' : '  (not in the vault yet)'));
      if (p.project || p.env) tty.say('  it is for:      ' + [p.project, p.env].filter(Boolean).join(' / '));
      if (p.note) tty.say('  note:           ' + p.note);
      if (p.dest.length) tty.say('  used at:        ' + p.dest.join(', '));
      if ((p.install || []).length) tty.say('  installed in:   ' + p.install.map(vault.placeName).join(', '));
      if (p.inject) tty.say('  attached as:    ' + p.inject);
      if (p.why) tty.say('  the agent says: ' + p.why);
      const a = (await tty.ask('  allow? [y] yes  [n] no  [s] skip for now: ')).trim().toLowerCase();
      if (a === 's' || a === '') continue;
      settled.push(p.id);
      if (a !== 'y') continue;
      const about = { note: p.note || undefined, project: p.project || undefined, env: p.env || undefined };
      if (have.has(p.name)) todo.push(Object.assign({ op: 'bind', name: p.name, add: p.dest, install: p.install || [], inject: p.inject || undefined }, about));
      else {
        const value = await tty.secret('  value of ' + p.name + ' (hidden, empty to skip): ');
        if (!value) { settled.pop(); continue; }
        todo.push(Object.assign({ op: 'add', name: p.name, value, dest: p.dest, install: p.install || [], inject: p.inject || 'bearer' }, about));
        have.add(p.name);
      }
    }
    if (!settled.length) return;
    const pass = await tty.secret('\npassphrase: ');
    for (const t of todo) { await must(Object.assign(t, { pass })); console.log('done: ' + t.name); }
    await must({ op: 'settle', ids: settled, pass });
  },

  async show(argv) {
    if (!argv[0]) die('keyhold show NAME');
    if (!process.stdout.isTTY) die('a value is shown on a terminal only');
    const r = await must({ op: 'reveal', name: argv[0], pass: await tty.secret('passphrase: ') });
    tty.say(r.value);
  },

  async retire(argv) {
    const f = flags(argv);
    const by = argv.includes('--by') ? argv[argv.indexOf('--by') + 1] : '';
    const name = f._.filter((x) => x !== '--by' && x !== by)[0];
    if (!name) die('keyhold retire NAME [--by OTHER] [--note WHY]');
    const r = await granted({ op: 'retire', name, by, reason: f.note });
    console.log(r.name + ' is retired' + (r.replaced_by ? ', ' + r.replaced_by + ' takes its place' : ''));
  },

  async files(argv) {
    if (!argv[0] || !['always', 'never', 'ask'].includes(argv[1])) die('keyhold files NAME always|never|ask');
    const r = await granted({ op: 'out', name: argv[0], to: argv[1] });
    console.log(r.name + ': into files ' + r.files);
  },

  // Where the vault sends what it knows about keys (never a value): a command
  // that reads one JSON event on stdin. A change here is the operator's.
  async memory(argv) {
    const p = vault.paths().memory;
    if (!argv.length) { const m = vault.loadJson(p, null); console.log(m && m.command ? m.command.join(' ') : 'no memory attached'); return; }
    if (!vault.exists()) die('no vault here yet');
    if (argv[0] === 'off') { await granted({ op: 'memory', off: true }); console.log('memory detached'); return; }
    const r = await granted({ op: 'memory', command: argv });
    console.log('memory attached; told it about ' + r.told + ' keys');
  },

  async rm(argv) {
    if (!argv[0]) die('keyhold rm NAME');
    const r = await granted({ op: 'rm', name: argv[0] });
    console.log('removed ' + r.removed);
  },

  async log(argv) {
    const n = parseInt(argv[0] || '20', 10) || 20;
    let lines = [];
    try { lines = fs.readFileSync(vault.paths().log, 'utf8').trim().split('\n'); } catch (_) {}
    console.log(lines.slice(-n).join('\n') || '(nothing yet)');
  },

  // Put this vault on a hub. The hub gets a sealed copy and this device's
  // public keys; the passphrase and the vault key never leave this machine.
  // The yes is a window where there is one, the passphrase where there is not.
  async hub(argv) {
    if (!argv[0]) { const r = await must({ op: 'hub' }); console.log(r.hub ? r.hub + '\nvault ' + r.id : 'no hub set'); return; }
    if (!vault.exists()) die('no vault here yet: keyhold init');
    const r = await granted({ op: 'hub', url: sync.hubUrl(argv[0]), token: argv[1] });
    console.log(r.created ? 'this vault is now on the hub' : 'this vault was already on the hub');
    console.log(r.sync && r.sync.ok ? 'in step' : 'not in step yet: ' + ((r.sync || {}).error || 'unknown'));
    console.log('\nto bring another machine in, run there:\n  keyhold join ' + r.hub + ' ' + r.id);
  },

  async join(argv) {
    if (vault.exists()) die('there is already a vault here (' + vault.paths().dir + ')');
    if (!argv[0] || !/^[0-9a-f]{32}$/.test(argv[1] || '')) die('keyhold join URL VAULT_ID');
    const url = sync.hubUrl(argv[0]); const id = argv[1];
    tty.say('Choose the passphrase for this machine (it may be the same as on your others).');
    await joinVault(url, id, await newPassphrase());
  },

  async approve(argv) {
    if (!argv[0]) {
      const r = await must({ op: 'joins' });
      if (!r.joins.length) console.log('no machine is waiting');
      for (const j of r.joins) console.log(j.code + '  ' + j.name);
      return;
    }
    const r = await granted({ op: 'approve', code: argv[0] });
    console.log(r.device + ' is in');
  },

  async ask(argv) {
    if (!argv.length) {
      const r = await must({ op: 'channel' });
      console.log(r.channel ? r.channel.name + ', chat ' + r.channel.chat + ', through ' + r.channel.key + ', answered by ' + r.channel.approvers.join(', ') : 'questions stay on this machine');
      return;
    }
    if (argv[0] === 'off') { await granted({ op: 'channel', off: true }); console.log('questions stay on this machine'); return; }
    const rest = argv.filter((a) => a !== '--relay');
    if (rest[0] !== 'telegram' || rest.length < 4) die('keyhold ask telegram KEY CHAT APPROVER... [--relay]');
    const r = await granted({ op: 'channel', telegram: { key: rest[1], chat: rest[2], approvers: rest.slice(3), relay: argv.includes('--relay') } });
    console.log('questions from this machine go to Telegram chat ' + r.channel.chat);
  },

  async devices() {
    const r = await must({ op: 'devices' });
    for (const d of r.devices) console.log(d.id + '  ' + (d.name || '') + (d.here ? '  (this machine)' : '') + '  ' + (d.added || '') + '  ' + d.sealed + (d.kem ? '' : ', no ML-KEM key yet'));
  },

  // The form the operator gets a link to when an agent on a machine with no
  // screen asks for a key that has no value yet.
  async form(argv) {
    if (!argv[0]) { const r = await must({ op: 'form' }); console.log(r.form || 'no form: a new key can only be given at a machine with a screen'); return; }
    const r = await granted(argv[0] === 'off' ? { op: 'form', off: true } : { op: 'form', url: argv[0] });
    console.log(r.form ? 'a new key is given at ' + r.form : 'no form');
  },

  async forget(argv) {
    if (!/^[0-9a-f]{8}$/.test(argv[0] || '')) die('keyhold forget DEVICE_ID   (keyhold devices lists them)');
    const r = await granted({ op: 'forget', id: argv[0] });
    console.log(r.already ? 'it was already out' : (r.name || r.forgotten) + ' is out of the vault' + (r.sync && !r.sync.ok ? ' (the hub has not heard yet: ' + r.sync.error + ')' : ''));
  },

  async sync() {
    const r = await must({ op: 'sync' });
    console.log(r.sync.ok ? 'in step, version ' + r.sync.rev : 'not in step: ' + r.sync.error);
  },

  async rotate() {
    const r = await granted({ op: 'rotate' });
    console.log('new vault key: ' + r.checked + ' of ' + r.values + ' values sealed again and checked the same');
    console.log('sealed with X25519 and ML-KEM to: ' + r.devices.join(', '));
    if (r.sync) console.log(r.sync.ok ? 'the hub has it; the other machines take it at their next sync' : 'the hub has not taken it yet: ' + r.sync.error);
  },

  async mcp() { require('../mcp/server.js').serve(); },

  // One tool call of the agent's door, in a process of its own: the name as
  // the argument, the arguments as JSON on standard input, the answer as JSON.
  async tool(argv) {
    let args = {};
    const text = await new Promise((resolve) => {
      let buf = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (d) => { if (buf.length < 8 * 1024 * 1024) buf += d; });
      process.stdin.on('end', () => resolve(buf));
      process.stdin.on('error', () => resolve(''));
    });
    try { args = text.trim() ? JSON.parse(text) : {}; } catch (_) { process.stdout.write(JSON.stringify({ ok: false, error: 'bad arguments' }) + '\n'); return; }
    const r = await require('../mcp/server.js').runTool(argv[0], args);
    await new Promise((resolve) => process.stdout.write(JSON.stringify(r) + '\n', resolve));
  }
};

(async () => {
  const [cmd, ...argv] = process.argv.slice(2);
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') { process.stdout.write(HELP); return; }
  if (!Object.prototype.hasOwnProperty.call(cmds, cmd)) die('no such command: ' + cmd + ' (keyhold help)');
  try { await cmds[cmd](argv); }
  catch (e) { die(e.message); }
  finally { tty.release(); }
})();
