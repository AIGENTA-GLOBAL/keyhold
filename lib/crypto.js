'use strict';
// The cryptography of the vault, all of it, as pure functions over buffers.
// Nothing here touches disk or the network. Built only on node:crypto:
//   values        AES-256-GCM under the vault key, bound to their card (AAD)
//   vault key     wrapped to each device: X25519 + HKDF-SHA256 + AES-256-GCM
//   device key    wrapped by the operator's passphrase: scrypt + AES-256-GCM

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

function _wrapKey(shared, ephPub, devPub) {
  return Buffer.from(c.hkdfSync('sha256', shared,
    Buffer.concat([unb64(ephPub), unb64(devPub)]), 'keyhold/wrap/v1', 32));
}

// Seal the vault key so that only the holder of this device's private key opens it.
function wrapToDevice(devPub, vaultKey) {
  const eph = c.generateKeyPairSync('x25519');
  const ephPub = b64(eph.publicKey.export({ type: 'spki', format: 'der' }));
  const shared = c.diffieHellman({
    privateKey: eph.privateKey,
    publicKey: c.createPublicKey({ key: unb64(devPub), type: 'spki', format: 'der' })
  });
  return Object.assign({ e: ephPub }, seal(_wrapKey(shared, ephPub, devPub), vaultKey, 'keyhold/wrap/v1'));
}

function unwrapWithDevice(devPriv, devPub, wrap) {
  const shared = c.diffieHellman({
    privateKey: c.createPrivateKey({ key: devPriv, type: 'pkcs8', format: 'der' }),
    publicKey: c.createPublicKey({ key: unb64(wrap.e), type: 'spki', format: 'der' })
  });
  return open(_wrapKey(shared, wrap.e, devPub), wrap, 'keyhold/wrap/v1');
}

function _passKey(passphrase, salt, params) {
  const p = params || SCRYPT;
  return c.scryptSync(Buffer.from(String(passphrase), 'utf8'), salt, 32,
    { N: p.N, r: p.r, p: p.p, maxmem: SCRYPT.maxmem });
}

// The device private key at rest. `params` exists so tests can run a light scrypt.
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
  seal, open, newVaultKey, newDevice, wrapToDevice, unwrapWithDevice,
  lockDevice, unlockDevice, b64, unb64, SCRYPT
};
