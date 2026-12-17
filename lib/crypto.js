'use strict';
// The cryptography of the vault, all of it, as pure functions over buffers.
// Nothing here touches disk or the network. Built only on node:crypto:
//   values        AES-256-GCM under the vault key, bound to their card (AAD)
//   vault key     wrapped to each device: X25519 + ML-KEM-768, both secrets
//                 through HKDF-SHA256, then AES-256-GCM (wrap v2). The older
//                 wrap (v1) is X25519 alone and is still opened.
//   device keys   wrapped by the operator's passphrase: scrypt + AES-256-GCM
//
// Why two key exchanges: the vault key travels to the hub wrapped to each
// device. A copy taken today could be opened later by whoever can break X25519
// (a quantum computer could). ML-KEM-768 is made to resist that, X25519 is
// proven against everything else; a v2 wrap opens only with both secrets, so
// breaking one of them is not enough.

const c = require('node:crypto');

const SCRYPT = { N: 1 << 17, r: 8, p: 1, maxmem: 512 * 1024 * 1024 };

const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => Buffer.from(String(s), 'base64');

function seal(key, plaintext, aad) {
  const nonce = c.randomBytes(12);
  const ci = c.createCipheriv('aes-256-gcm', key, nonce);
  ci.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([ci.update(plaintext), ci.final()]);
  return { n: b64(nonce), c: b64(ct), t: b64(ci.getAuthTag()) };
}

// Throws when the key is wrong or when the box or its AAD was changed.
function open(key, box, aad) {
  const de = c.createDecipheriv('aes-256-gcm', key, unb64(box.n));
  de.setAAD(Buffer.from(aad));
  de.setAuthTag(unb64(box.t));
  return Buffer.concat([de.update(unb64(box.c)), de.final()]);
}

function newVaultKey() { return c.randomBytes(32); }

function newDevice() {
  const kp = c.generateKeyPairSync('x25519');
  return {
    pub: b64(kp.publicKey.export({ type: 'spki', format: 'der' })),
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'der' })
  };
}

// The second key of a device, for ML-KEM-768. Node has it in node:crypto from
// 24.7; an older Node says so here instead of failing somewhere deeper.
function newKem() {
  if (typeof c.encapsulate !== 'function') throw new Error('this Node has no ML-KEM (node:crypto encapsulate): update Node to 24.7 or later');
  const kp = c.generateKeyPairSync('ml-kem-768');
  return {
    pub: b64(kp.publicKey.export({ type: 'spki', format: 'der' })),
    priv: kp.privateKey.export({ type: 'pkcs8', format: 'der' })
  };
}

function _wrapKey(shared, ephPub, devPub) {
  return Buffer.from(c.hkdfSync('sha256', shared,
    Buffer.concat([unb64(ephPub), unb64(devPub)]), 'keyhold/wrap/v1', 32));
}

// Both secrets go in, and the salt binds every public part of the exchange,
// so a wrap cannot be turned toward another device or another ML-KEM key.
function _wrapKey2(xShared, kemShared, ephPub, devPub, kemPub, kemCt) {
  return Buffer.from(c.hkdfSync('sha256', Buffer.concat([xShared, kemShared]),
    Buffer.concat([unb64(ephPub), unb64(devPub), unb64(kemPub), kemCt]), 'keyhold/wrap/v2', 32));
}

function _dh(privateKey, pub) {
  return c.diffieHellman({ privateKey, publicKey: c.createPublicKey({ key: unb64(pub), type: 'spki', format: 'der' }) });
}

// Seal the vault key so that only the holder of this device's private keys
// opens it. Given the device's ML-KEM key the wrap is v2 (both exchanges);
// without one it is v1, X25519 alone, which is all a device from before v2 has.
function wrapToDevice(devPub, vaultKey, kemPub) {
  const eph = c.generateKeyPairSync('x25519');
  const ephPub = b64(eph.publicKey.export({ type: 'spki', format: 'der' }));
  const shared = _dh(eph.privateKey, devPub);
  if (!kemPub) return Object.assign({ e: ephPub }, seal(_wrapKey(shared, ephPub, devPub), vaultKey, 'keyhold/wrap/v1'));
  const { sharedKey, ciphertext } = c.encapsulate(c.createPublicKey({ key: unb64(kemPub), type: 'spki', format: 'der' }));
  const key = _wrapKey2(shared, sharedKey, ephPub, devPub, kemPub, ciphertext);
  return Object.assign({ v: 2, e: ephPub, k: b64(ciphertext) }, seal(key, vaultKey, 'keyhold/wrap/v2'));
}

const isV2 = (wrap) => !!(wrap && wrap.v === 2);

function unwrapWithDevice(devPriv, devPub, wrap, kemPriv, kemPub) {
  const shared = _dh(c.createPrivateKey({ key: devPriv, type: 'pkcs8', format: 'der' }), wrap.e);
  if (!isV2(wrap)) return open(_wrapKey(shared, wrap.e, devPub), wrap, 'keyhold/wrap/v1');
  if (!kemPriv || !kemPub) throw new Error('this wrap needs the ML-KEM key of the device');
  const ct = unb64(wrap.k);
  const kemShared = c.decapsulate(c.createPrivateKey({ key: kemPriv, type: 'pkcs8', format: 'der' }), ct);
  return open(_wrapKey2(shared, kemShared, wrap.e, devPub, kemPub, ct), wrap, 'keyhold/wrap/v2');
}

function _passKey(passphrase, salt, params) {
  const p = params || SCRYPT;
  return c.scryptSync(Buffer.from(String(passphrase), 'utf8'), salt, 32,
    { N: p.N, r: p.r, p: p.p, maxmem: SCRYPT.maxmem });
}

// A device private key at rest. `params` exists so tests can run a light scrypt.
function lockDevice(passphrase, devPriv, params) {
  const p = params || SCRYPT;
  const salt = c.randomBytes(16);
  return Object.assign({ s: b64(salt), N: p.N, r: p.r, p: p.p },
    seal(_passKey(passphrase, salt, p), devPriv, 'keyhold/device/v1'));
}

function unlockDevice(passphrase, locked) {
  return open(_passKey(passphrase, unb64(locked.s), locked), locked, 'keyhold/device/v1');
}

module.exports = {
  seal, open, newVaultKey, newDevice, newKem, wrapToDevice, unwrapWithDevice, isV2,
  lockDevice, unlockDevice, b64, unb64, SCRYPT
};
