# Changelog

## 1.1.1 (2026-12-18)

### Fixed

- **Machines kept pushing after `keyhold rotate`.** After a new vault key,
  every machine seals its cards again. The values are the same and so is
  their `changed` stamp, but the sealed boxes differ, because the same value
  sealed twice never looks the same. On such a tie each machine kept its own
  copy and pushed it at every sync, so the hub version kept climbing. Values
  were never at risk. A tie is now settled by the text of the two copies, the
  same way on every machine, and a further sync pushes nothing.

Every machine needs 1.1.1 for the pushing to stop. After `git pull`, run
`keyhold reload`. It asks for no passphrase.

## 1.1.0 (2026-12-18)

The vault key is now sealed against "harvest now, decrypt later".

Every machine receives the vault key wrapped to it, and the hub keeps those
wraps. Until now a wrap was X25519 alone. A copy of the hub taken today would
open on the day someone can break X25519, for example with a quantum computer.
From 1.1 a wrap needs two secrets: one from X25519 and one from ML-KEM-768
(FIPS 203). Breaking one of them is not enough.

### New

- **Hybrid wrap (v2).** The vault key is wrapped with X25519 and ML-KEM-768
  together: both shared secrets go through HKDF-SHA256, and every public part
  of the exchange is bound into the derivation. Built on `node:crypto` only.
  The project still has no dependencies.
- **`keyhold rotate`.** Makes a new vault key and seals every value again
  under it. Each value is opened under the new key and compared byte for byte
  with what the old key opened. If one value does not match, nothing is
  written. The new key goes to every machine with the hybrid wrap.
- **Machines take a new key by themselves.** The other machines pick up the new
  vault key at their next sync, with no passphrase. A change they had not yet
  synced comes along too.
- **Each machine gets an ML-KEM key** the first time it is unlocked on 1.1. The
  key is locked by the same passphrase, and nothing else is asked.
- `keyhold status` and `keyhold devices` show how the vault key is sealed to
  each machine.

### Protections that come with it

- The device list travels to the hub in the clear. A hub could put its own
  ML-KEM key on a device, so each device's ML-KEM key carries a tag made with
  the vault key, which the hub never has. A new vault key is wrapped only to
  devices whose tag holds.
- A joining machine signs its ML-KEM key with the signing key that the join
  code already covers. The code the operator compares is the same as in 1.0.
- Once a vault is on the hybrid wrap, a machine that cannot take one is not let
  in.
- If a rotation is cut off between writing the two files, the machine recovers
  on the next start.

### Upgrading a vault from 1.0

1. Update keyhold on every machine. On each one, run `keyhold lock`, then
   `keyhold unlock` once with its passphrase.
2. When `keyhold status` says `machines with an ML-KEM key: N of N`, run
   `keyhold rotate` on one machine.
3. Update the hub (`server/hub.js`) before you let a new machine join. The
   rotation itself works with a 1.0 hub.

While some machines still run 1.0, they put their old list of devices back on
the hub at every sync. That removes the ML-KEM keys of the others until every
machine runs 1.1. Nothing is lost, and it stops once all of them run 1.1.

### Requirements

Node 24.7 or newer. `crypto.encapsulate` and `crypto.decapsulate` appeared in
24.7.0.

## 1.0.0 (2026-12-13)

First open-source release. A vault for API keys that agents use and never
read: cards bound to their values, destinations that only the operator can
widen, an MCP server for agents, sync through a hub that cannot read the vault,
questions to the operator through a window or Telegram, and a form for giving
a new key from a phone.
