'use strict';
// Pure functions only: nothing here writes a file, opens a socket or sends a request.
const test = require('node:test');
const assert = require('node:assert');
const kc = require('../lib/crypto.js');
const sync = require('../lib/sync.js');

const dev = (name) => ({ name, pub: 'p-' + name, wrap: 'w-' + name, added: '2026-11-18T00:00:00.000Z' });

test('a machine taken out of the vault stays out, whichever copy is merged', () => {
  const both = { a: dev('laptop'), b: dev('server'), x: dev('desk') };
  const here = { id: 'v', keys: {}, devices: { a: both.a, b: both.b }, left: { x: '2026-11-18T02:00:00.000Z' } };
  const stale = { id: 'v', keys: {}, devices: both };                   // a machine that has not heard

  const fromHere = sync.merge(here, stale);
  assert.deepStrictEqual(Object.keys(fromHere.devices).sort(), ['a', 'b']);
  assert.deepStrictEqual(fromHere.left, here.left);

  const fromStale = sync.merge(stale, here);                             // the other direction: it learns
  assert.deepStrictEqual(Object.keys(fromStale.devices).sort(), ['a', 'b']);
  assert.deepStrictEqual(fromStale.left, here.left);
  assert.ok(sync.same(fromHere, fromStale));
  assert.ok(!sync.same(here, stale));                                    // so the one that knows pushes
});

test('a machine let in later is not touched by an older removal', () => {
  const a = { id: 'v', keys: {}, devices: { a: dev('laptop') }, left: { x: '2026-11-18T02:00:00.000Z' } };
  const b = { id: 'v', keys: {}, devices: { a: dev('laptop'), y: dev('desk') } };
  assert.deepStrictEqual(Object.keys(sync.merge(a, b).devices).sort(), ['a', 'y']);
});

test('the note of who left travels inside the sealed copy, and an old copy has none', () => {
  const key = kc.newVaultKey();
  const v = { id: 'vault-1', keys: {}, devices: {}, left: { x: '2026-11-18T02:00:00.000Z' } };
  assert.deepStrictEqual(sync.unpack(key, 'vault-1', sync.pack(key, v)).left, v.left);
  assert.deepStrictEqual(sync.unpack(key, 'vault-1', sync.pack(key, { id: 'vault-1', keys: {} })).left, {});
  // a copy written before this existed merges as if nobody had left
  const old = { keys: {}, gone: {}, pending: [], done: {}, devices: { a: dev('laptop') } };
  assert.deepStrictEqual(sync.merge({ id: 'v', keys: {}, devices: { a: dev('laptop') } }, old).left, {});
});
