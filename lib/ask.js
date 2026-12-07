'use strict';
// Asking the human, one layer above the machine.
//
// There are two speeds. An agent working beside its operator asks in a window
// on that machine. An autonomous agent, on a machine nobody sits at, cannot:
// its question has to leave the machine and reach the operator wherever they
// are. Where it goes is a channel, chosen by configuration, never built in:
// today Telegram, tomorrow an app of our own, each one a small module with the
// same shape:
//
//   ask(ctx, cfg, question) -> 'allow' | 'refuse' | undefined (nobody answered)
//
// A channel carries a question and a yes or no. It never carries a value: a
// key that has no value yet can only be given at a machine with a screen.
//
// Telegram has two ways to hear the answer. A bot that nothing else listens to
// is polled here. A bot that already has a listener (an agent's own bot, as
// a team's assistant) cannot be polled twice: its listener hands the button press to the
// vault (`decide`), the way it hands a mail approval to the mail service. In
// both, the press must carry a nonce that exists only in this process and in
// the message Telegram shows the operator, so a relayed press cannot be made
// up by a program on this machine.

const c = require('node:crypto');
const vault = require('./vault.js');
const http = require('./http-action.js');

function config() { return vault.loadJson(vault.paths().ask, {}); }

// ---- Telegram: pure parts ------------------------------------------------------------

function checkTelegram(cfg) {
  const k = cfg || {};
  if (!vault.validName(k.key)) throw new Error('name the key of the bot that asks, like HELPER_TELEGRAM_BOT_TOKEN');
  if (!/^-?\d{5,20}$/.test(String(k.chat))) throw new Error('the chat is a number: a group like -1001234567890, or a person for a private chat');
  const approvers = [].concat(k.approvers || []).map(String);
  if (!approvers.length || !approvers.every((a) => /^\d{3,20}$/.test(a))) throw new Error('name who may answer, by Telegram user number');
  // Where the operator gives the value of a new key: a page of their own, on
  // https, that hands it to the vault. The chat only carries the link.
  let form = '';
  if (k.form) {
    let u; try { u = new URL(String(k.form)); } catch (_) { throw new Error('the form is a web address'); }
    if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) throw new Error('the form is a plain https address, like https://example.org/unlock/give');
    form = u.origin + u.pathname;
  }
  const out = { key: k.key, chat: String(k.chat), approvers, relay: !!k.relay };
  if (form) out.form = form;
  return out;
}

// `always` adds a third answer: yes, and do not ask again for this. `link`
// replaces the yes with a button that opens a page (where a value is typed,
// which must never be typed into the chat): the only answer left is no.
function telegramQuestion(cfg, id, nonce, text, always, link) {
  const no = { text: 'Refuse', callback_data: 'kh:' + id + ':n:' + nonce };
  if (link) return { chat_id: cfg.chat, text: String(text).slice(0, 3500), reply_markup: { inline_keyboard: [[{ text: link.text, url: link.url }], [no]] } };
  const row = [{ text: always ? 'Only now' : 'Allow', callback_data: 'kh:' + id + ':y:' + nonce }];
  if (always) row.push({ text: 'Always for this key', callback_data: 'kh:' + id + ':a:' + nonce });
  row.push(no);
  return { chat_id: cfg.chat, text: String(text).slice(0, 3500), reply_markup: { inline_keyboard: [row] } };
}

const SAID = { allow: 'Allowed', always: 'Allowed, always for this key', refuse: 'Refused', given: 'The key was given' };

// What one button press means for the question `id`. press: { data, from_id,
// chat_id }. Only our own button, with this question's nonce, in the
// configured chat, by a named approver, is an answer. A press by anyone else
// is told so and changes nothing.
function readPress(cfg, id, nonce, press, always) {
  const p = press || {};
  const m = /^kh:([0-9a-f]{8}):([yna]):([0-9a-f]{12})$/.exec(String(p.data || ''));
  if (!m || m[1] !== id) return null;
  const same = m[3].length === String(nonce).length && c.timingSafeEqual(Buffer.from(m[3]), Buffer.from(String(nonce)));
  if (!same || String(p.chat_id) !== cfg.chat || !cfg.approvers.includes(String(p.from_id))) return { denied: true };
  if (m[2] === 'a' && !always) return { denied: true };   // an answer this question never offered
  return { answer: m[2] === 'y' ? 'allow' : m[2] === 'a' ? 'always' : 'refuse' };
}

const pressOf = (update) => {
  const cq = update && update.callback_query;
  if (!cq) return null;
  return {
    data: cq.data, from_id: cq.from && cq.from.id, chat_id: cq.message && cq.message.chat && cq.message.chat.id,
    message_id: cq.message && cq.message.message_id, query: cq.id, by: (cq.from && (cq.from.first_name || cq.from.username)) || ''
  };
};

// ---- Telegram: the network -------------------------------------------------------------

// ctx: { cards, open(name), scrub }. Every call goes through the same request
// builder as an agent's, so the bot's key is held to its own card and nothing
// that comes back can carry it. The bot's key is the vault's own: no agent may
// use it, or it could answer its own question.
async function tg(ctx, key, method, body) {
  const built = http.buildRequest({ key, method: 'POST', url: 'https://api.telegram.org/bot{{key:' + key + '}}/' + method, body: body || {} },
    ctx.cards, ctx.open, { internal: true });
  const res = await http.perform(built, ctx.scrub);
  try { return JSON.parse(res.body); } catch (_) { return { ok: false, description: 'telegram answered ' + res.status }; }
}

const waiting = new Map();   // question id -> { nonce, cfg, resolve }
let offset = 0;

async function settleMessage(ctx, cfg, message, text, answer, by) {
  if (!message) return;
  await tg(ctx, cfg.key, 'editMessageText', {
    chat_id: cfg.chat, message_id: message,
    text: String(text).slice(0, 3400) + '\n\n' + (SAID[answer] || 'Refused') + (by ? ' by ' + by : '')
  }).catch(() => {});
}

async function askTelegram(ctx, cfg, question) {
  const nonce = c.randomBytes(6).toString('hex');
  const always = !!question.always;
  const only = question.link ? ['refuse'] : null;   // with a link, a yes is not a button
  const sent = await tg(ctx, cfg.key, 'sendMessage', telegramQuestion(cfg, question.id, nonce, question.text, always, question.link));
  if (!sent.ok) throw new Error('telegram did not take the question: ' + (sent.description || 'unknown'));
  const message = sent.result && sent.result.message_id;
  const timeoutMs = question.timeoutMs || 70000;

  if (cfg.relay) {
    const answer = await new Promise((resolve) => {
      const t = setTimeout(() => { waiting.delete(question.id); resolve(undefined); }, timeoutMs);
      waiting.set(question.id, { nonce, cfg, always, only, resolve: (a, by) => { clearTimeout(t); waiting.delete(question.id); resolve({ a, by }); } });
    });
    if (!answer) return undefined;
    await settleMessage(ctx, cfg, message, question.text, answer.a, answer.by);
    return answer.a;
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (outside.has(question.id)) {
      const a = outside.get(question.id); outside.delete(question.id);
      await settleMessage(ctx, cfg, message, question.text, a, '');
      return a;
    }
    const got = await tg(ctx, cfg.key, 'getUpdates', { offset, timeout: 10, allowed_updates: ['callback_query'] });
    if (!got.ok) throw new Error('telegram does not hand answers to this bot: ' + (got.description || 'unknown') + ' (a bot that already has a listener must relay them)');
    for (const u of got.result || []) {
      offset = Math.max(offset, u.update_id + 1);
      const press = pressOf(u);
      let r = press && readPress(cfg, question.id, nonce, press, always);
      if (r && !r.denied && only && !only.includes(r.answer)) r = { denied: true };
      if (!r) continue;
      await tg(ctx, cfg.key, 'answerCallbackQuery', { callback_query_id: press.query, text: r.denied ? 'Not yours to answer.' : SAID[r.answer] });
      if (r.denied) continue;
      await settleMessage(ctx, cfg, message, question.text, r.answer, press.by);
      return r.answer;
    }
  }
  return undefined;
}

// A button press handed over by the bot's own listener. Returns what the
// listener should tell the person who pressed.
function decide(press) {
  const m = /^kh:([0-9a-f]{8}):/.exec(String((press || {}).data || ''));
  const w = m && waiting.get(m[1]);
  if (!w) return { ok: false, text: 'This question is no longer open.' };
  const r = readPress(w.cfg, m[1], w.nonce, press, w.always);
  if (!r || r.denied || (w.only && !w.only.includes(r.answer))) return { ok: false, text: 'Not yours to answer.' };
  w.resolve(r.answer, press.by || '');
  return { ok: true, text: SAID[r.answer] };
}

// News for the operator that needs no answer (an agent made a key). Never a value.
async function tellTelegram(ctx, cfg, text) {
  const sent = await tg(ctx, cfg.key, 'sendMessage', { chat_id: cfg.chat, text: String(text).slice(0, 3500) });
  return !!sent.ok;
}

const CHANNELS = { telegram: { check: checkTelegram, ask: askTelegram, tell: tellTelegram } };

// Which remote channel is set up, if any: { name, cfg }.
function remote() {
  const all = config();
  for (const name of Object.keys(CHANNELS)) {
    if (all[name]) { try { return { name, cfg: CHANNELS[name].check(all[name]) }; } catch (_) {} }
  }
  return null;
}

async function askRemote(ctx, question) {
  const r = remote();
  if (!r) return { asked: false };
  return { asked: true, channel: r.name, answer: await CHANNELS[r.name].ask(ctx, r.cfg, question) };
}

async function tellRemote(ctx, text) {
  const r = remote();
  if (!r) return false;
  try { return await CHANNELS[r.name].tell(ctx, r.cfg, text); } catch (_) { return false; }
}

// An answer that did not come as a button press: the operator gave the value
// of a key on the form, so the question in the chat is settled from here.
const outside = new Map();
function answerOutside(id, answer) {
  const w = waiting.get(id);
  if (w) { w.resolve(answer, ''); return true; }
  outside.set(id, answer);
  setTimeout(() => outside.delete(id), 120000).unref();
  return false;
}

module.exports = { config, remote, askRemote, tellRemote, decide, answerOutside, tg, checkTelegram, telegramQuestion, readPress, pressOf, CHANNELS };
