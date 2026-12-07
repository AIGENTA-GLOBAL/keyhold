'use strict';
// Pure functions only: nothing here writes a file, opens a socket or sends a request.
const test = require('node:test');
const assert = require('node:assert');
const ask = require('../lib/ask.js');

const BASE = { key: 'BOT_TOKEN', chat: '-1001234567890', approvers: ['111222333'] };

test('the form for a new key is a plain https address, or there is none', () => {
  assert.strictEqual(ask.checkTelegram(BASE).form, undefined);
  assert.strictEqual(ask.checkTelegram(Object.assign({}, BASE, { form: 'https://keys.example.com/unlock/give' })).form, 'https://keys.example.com/unlock/give');
  for (const bad of ['http://keys.example.com/give', 'https://user:pw@keys.example.com/give', 'https://keys.example.com/give?x=1', 'https://keys.example.com/give#x', 'not an address', 'javascript:alert(1)']) {
    assert.throws(() => ask.checkTelegram(Object.assign({}, BASE, { form: bad })), /form/, bad);
  }
});

test('a question for a value carries a link and a refusal, never a yes', () => {
  const cfg = ask.checkTelegram(BASE);
  const id = 'a1b2c3d4'; const nonce = '0123456789ab';
  const q = ask.telegramQuestion(cfg, id, nonce, 'A key is asked for', false, { text: 'Give the key', url: 'https://keys.example.com/unlock/give?id=a1b2c3d4&n=ff' });
  const rows = q.reply_markup.inline_keyboard;
  assert.strictEqual(rows.length, 2);
  assert.deepStrictEqual(rows[0], [{ text: 'Give the key', url: 'https://keys.example.com/unlock/give?id=a1b2c3d4&n=ff' }]);
  assert.strictEqual(rows[1][0].text, 'Refuse');
  assert.ok(!JSON.stringify(q).includes(':y:') && !JSON.stringify(q).includes(':a:'));
  // the link's secret is not the secret of the buttons
  assert.ok(!rows[0][0].url.includes(nonce));
});

test('with no question waiting, an answer from outside is kept for the one that polls and reports nothing settled', () => {
  assert.strictEqual(ask.answerOutside('ffffffff', 'given'), false);
});
