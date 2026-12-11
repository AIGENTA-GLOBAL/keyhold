'use strict';
// Pure functions only: nothing here writes a file, opens a socket or sends a request.
const test = require('node:test');
const assert = require('node:assert');
const kc = require('../lib/crypto.js');
const vault = require('../lib/vault.js');
const ask = require('../lib/ask.js');

const DUMMY = 'dummy-value-for-tests-0123456789';

test('who made a key, its scope and its standing answer are bound to the value', () => {
  const key = kc.newVaultKey();
  const card = vault.sealCard(key, 'EL_TTS_DEV', { dest: ['api.elevenlabs.io'], by: 'helper@server', scope: 'text to speech only' }, DUMMY);
  assert.strictEqual(vault.openCard(key, 'EL_TTS_DEV', card), DUMMY);
  for (const forged of [{ by: 'operator@server' }, { scope: 'everything' }, { out: 'always' }]) {
    assert.throws(() => vault.openCard(key, 'EL_TTS_DEV', Object.assign({}, card, forged)), /changed outside keyhold/);
  }
  const pub = vault.publicCard('EL_TTS_DEV', card);
  assert.strictEqual(pub.made_by, 'helper@server');
  assert.strictEqual(pub.scope, 'text to speech only');
  assert.strictEqual(pub.files, 'ask');
});

test('a card from before these fields still opens', () => {
  const key = kc.newVaultKey();
  const card = vault.sealCard(key, 'OLD_KEY', { dest: ['api.example.com'] }, DUMMY);
  assert.strictEqual(card.by, undefined);
  assert.strictEqual(card.out, undefined);
  assert.strictEqual(vault.openCard(key, 'OLD_KEY', card), DUMMY);
});

test('into a file: the maker goes, the operator\'s answer stands, the rest is asked', () => {
  const who = vault.whoIs('Helper', 'Server');
  assert.strictEqual(who, 'helper@server');
  assert.strictEqual(vault.whoIs('not a name!', 'server'), 'agent@server');
  const rule = (card, w) => vault.releaseRule(card, w === undefined ? who : w);
  assert.strictEqual(rule({ by: 'helper@server' }), 'go');
  assert.strictEqual(rule({ by: 'helper@laptop' }), 'ask');          // same name, another machine
  assert.strictEqual(rule({ by: 'other@server' }), 'ask');
  assert.strictEqual(rule({}), 'ask');
  assert.strictEqual(rule({ by: 'operator@server' }, 'operator@server'), 'ask');   // nobody is the operator by saying so
  assert.strictEqual(rule({ out: 'always' }), 'go');
  assert.strictEqual(rule({ out: 'never' }), 'never');
  assert.strictEqual(rule({ by: 'helper@server', out: 'never' }), 'never');   // the operator's never wins
  assert.strictEqual(rule({ by: 'helper@server', internal: true }), 'never');
  assert.strictEqual(rule({ out: 'always', retired: '2026-01-01' }), 'never');
  assert.strictEqual(rule(undefined), 'never');
});

test('a dotenv file gets the variable where it stands, or at the end', () => {
  assert.strictEqual(vault.envWith('', 'A_KEY', DUMMY), 'A_KEY=' + DUMMY + '\n');
  assert.strictEqual(vault.envWith('X=1\n\n', 'A_KEY', DUMMY), 'X=1\nA_KEY=' + DUMMY + '\n');
  assert.strictEqual(vault.envWith('X=1\nA_KEY=old\nY=2\n', 'A_KEY', DUMMY), 'X=1\nA_KEY=' + DUMMY + '\nY=2\n');
  assert.strictEqual(vault.envWith('export A_KEY = old\n', 'A_KEY', DUMMY), 'A_KEY=' + DUMMY + '\n');
  assert.strictEqual(vault.envWith('A_KEY_2=keep\n', 'A_KEY', DUMMY), 'A_KEY_2=keep\nA_KEY=' + DUMMY + '\n');
  const odd = 'a b"c\\d#e';
  assert.strictEqual(vault.parseDotenv(vault.envWith('', 'A_KEY', 'plain#hash value'))['A_KEY'], 'plain#hash value');
  assert.ok(vault.envWith('', 'A_KEY', odd).startsWith('A_KEY="'));
  assert.throws(() => vault.envWith('', 'A-KEY', DUMMY), /not a variable name/);
  assert.throws(() => vault.envWith('', 'A_KEY', 'two\nlines'), /one line/);
});

test('only dotenv files are written', () => {
  for (const ok of ['.env', '.env.local', '.env.development.local', '.dev.vars']) assert.ok(vault.ENV_FILE_RE.test(ok), ok);
  for (const no of ['env', 'config.json', '.envrc', '.env/', '.bashrc', 'a.env', '.env local']) assert.ok(!vault.ENV_FILE_RE.test(no), no);
});

test('the third answer exists only for a question that offered it', () => {
  const cfg = ask.checkTelegram({ key: 'BOT_TOKEN', chat: '-1001234567890', approvers: ['111222333'] });
  const id = 'a1b2c3d4'; const nonce = '0123456789ab';
  const two = ask.telegramQuestion(cfg, id, nonce, 'q');
  assert.deepStrictEqual(two.reply_markup.inline_keyboard[0].map((b) => b.text), ['Allow', 'Refuse']);
  const three = ask.telegramQuestion(cfg, id, nonce, 'q', true);
  assert.deepStrictEqual(three.reply_markup.inline_keyboard[0].map((b) => b.text), ['Only now', 'Always for this key', 'Refuse']);
  const press = (letter, from) => ({ data: 'kh:' + id + ':' + letter + ':' + nonce, from_id: from || '111222333', chat_id: '-1001234567890' });
  assert.deepStrictEqual(ask.readPress(cfg, id, nonce, press('a'), true), { answer: 'always' });
  assert.deepStrictEqual(ask.readPress(cfg, id, nonce, press('y'), true), { answer: 'allow' });
  assert.deepStrictEqual(ask.readPress(cfg, id, nonce, press('n'), true), { answer: 'refuse' });
  assert.deepStrictEqual(ask.readPress(cfg, id, nonce, press('a')), { denied: true });
  assert.deepStrictEqual(ask.readPress(cfg, id, nonce, press('a', '999'), true), { denied: true });
});

// A question on the operator's screen does not close itself (decided 2026-12-11).
test('a window marked forever is told to wait, and is not ended by the clock', async () => {
  const u = require('../lib/unlock.js');
  const fsx = require('node:fs'); const osx = require('node:os'); const pathx = require('node:path');
  assert.deepStrictEqual(u.script({ desc: 'x', confirm: true, forever: true, timeoutMs: 50 }),
    ['SETTITLE keyhold', 'SETDESC x', 'SETTIMEOUT 2000000', 'SETOK Allow', 'SETCANCEL Refuse', 'CONFIRM']);
  // A stand-in window that answers yes only after a while: longer than timeoutMs.
  const dir = fsx.mkdtempSync(pathx.join(osx.tmpdir(), 'kh-win-'));
  const bin = pathx.join(dir, 'slow-window');
  fsx.writeFileSync(bin, '#!/bin/sh\necho "OK ready"\nwhile read line; do\n  case "$line" in\n    CONFIRM) sleep 0.4; echo OK;;\n    BYE) exit 0;;\n    *) echo OK;;\n  esac\ndone\n', { mode: 0o755 });
  try {
    assert.strictEqual(await u.askPin(bin, { desc: 'x', confirm: true, forever: true, timeoutMs: 50 }), '');
    assert.strictEqual(await u.askPin(bin, { desc: 'x', confirm: true, timeoutMs: 50 }), undefined);
  } finally { fsx.rmSync(dir, { recursive: true }); }
});
