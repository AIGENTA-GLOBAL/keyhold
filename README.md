# keyhold

Keys an agent can use and never read.

An open-source project of [AIGENTA Foundation](https://aigenta.org/open-source/keyhold).

keyhold is a vault for API keys, made for working with AI agents. The agent
names a key and a request. keyhold attaches the key, sends the request and
returns the answer with every stored value masked. The value never enters the
agent's context, its commands or its files.

Node 24.7 or newer (for ML-KEM in `node:crypto`), no dependencies. Developed on
Linux; macOS is supported through `pinentry-mac` and is less tested. What
changed between versions: [CHANGELOG.md](CHANGELOG.md).

## How it holds

- **A card per key.** Name, note, project, environment, where the key is used,
  where it may be installed, how it is attached. Anyone can read a card. The
  value is sealed (AES-256-GCM) and bound to its card, so a card that someone
  edits by hand no longer opens.
- **Destinations belong to the operator.** A key goes only to the hosts and
  paths on its card. Only the operator can change them, with the passphrase or
  a yes in a window. The agent can ask (`key_propose`). It cannot grant.
- **No command carries a key.** keyhold has no "run this with the key in the
  environment". A value leaves the vault only inside a request that keyhold
  builds itself.
- **Nothing from the OS keychain.** There is one vault key. It is wrapped to
  each device with X25519 and ML-KEM-768 together, so a copy of the hub taken
  today stays closed even to someone who later breaks X25519 (a quantum
  computer could). The device keys are wrapped by the passphrase (scrypt). The
  vault file holds only ciphertext and public keys, so you can copy it anywhere.
  A vault from before ML-KEM moves over with `keyhold rotate`: a new vault key,
  every value sealed again and checked byte for byte, wrapped to every machine
  with both. Each machine needs the new code and one unlock with its
  passphrase first, and a hub needs the new code before a machine can join.
- **One process holds the key.** The holder (`lib/daemon.js`) gets the vault key
  at unlock, keeps it in memory only, and answers on a socket that only your
  user can reach.

## Install

```
git clone <this repository> keyhold && cd keyhold
npm link                    # puts `keyhold` on PATH (no packages are fetched)
npm test
```

A passphrase window needs `pinentry`, the program GnuPG uses: on Linux
`pinentry-gnome3`, `-gtk`, `-qt` or `-gtk-2`; on macOS `brew install
pinentry-mac`. Without one, keyhold asks on the terminal.

Connect an agent through MCP. For Claude Code:

```
claude mcp add keyhold -s user -- node /path/to/keyhold/bin/keyhold.js mcp
```

Set `KEYHOLD_AGENT=<name>` in that server's environment to give the agent a
name. That name goes on the card of every key the agent makes.

## Use

```
keyhold init                       # once per machine: make a vault, choose a passphrase
keyhold add CF_API_TOKEN --to api.cloudflare.com --for myapp --env prod
keyhold import .env                # values come in with no destination
keyhold bind NAME api.example.com  # let a key go somewhere
keyhold review                     # answer what the agent asked for
keyhold list [WORDS...]
keyhold status | lock | unlock     # it also unlocks by itself on first use
keyhold reload                     # after a code update, with no passphrase
keyhold help                       # every command
```

A destination is a host, or a host and a path: `api.cloudflare.com`,
`*.supabase.co`, `api.github.com/repos/me/*/actions/secrets/**`.
A key is attached as `bearer` (default), `header:X-Api-Key`, `query:api_key`,
`basic:user`, `body` or `path` (in the URL, as Telegram wants:
`/bot<key>/sendMessage`).

## The agent's tools

`keyhold mcp` is an MCP server on stdio. No tool returns a value or takes a
passphrase, and no tool can change where a key may go.

| Tool | What it does |
|---|---|
| `keys` | Lists the cards that match a query, project or environment. |
| `key_http` | Sends an HTTPS request that carries a key and returns the answer masked. It can `save` a long answer to a file, or `capture` a new key from the answer. |
| `key_propose` | Asks the operator for a key, or for a new place to use or install one. |
| `key_import` | Moves values from a dotenv file into the vault without reading them. |
| `key_add` | Stores a key the agent made itself at a service, with its scope. |
| `key_put` | Writes a key into a project's dotenv file. |

Each call runs in a new process with the code on disk. If you update keyhold,
a long agent session uses the new code without a restart.

## A key in a project's file

Some work needs a key in a dotenv file (`.env.local`). The agent asks keyhold
to write it there (`key_put`) and never holds the value. Three rules decide
whether keyhold writes it:

- A key the agent made itself at the service (`key_add`) is written at once,
  because the agent has already seen it. The card records who made it and what
  it is scoped to, and keyhold tells the operator.
- For any other key, keyhold asks the operator, in a window or through the
  channel. The operator answers: only now, always for this key, or refuse.
  "Always" is kept on the card and is not asked again.
- `keyhold files NAME never` keeps a key inside the vault for good.

keyhold writes only dotenv files, and never one that git would commit.

## A key that is born in an answer

Some services make a key and return it in the body of the request that asked
for it. If the agent read that answer, the value would pass through the
conversation before `key_add` could store it. So `key_http` takes a `capture`:
where in the JSON answer the new key will be (`data.token`), the name to store
it under, the service it is used at and what it is scoped to. The holder takes
the value out before the answer is returned, stores it as a key the agent made,
tells the operator, and returns the answer with a mark in its place.

- keyhold checks everything that could refuse the new key (a taken name, no
  destination, no scope) before the request leaves.
- If no key is at the path, keyhold stores nothing and does not return the text
  of the answer, because the new key is somewhere inside it. The agent gets the
  outline of the answer (paths and sizes, no values) and is told to revoke the
  key at the service and ask again.
- An error answer made no key. It comes back like any other answer.

## What a command printed

A program that shows an agent the output of a command (a shell, for example)
can send that text to the holder (`{"op":"scrub","text":...}` on the socket).
It gets the text back with a mark wherever a stored value was, plain or
encoded. No value leaves the holder for this. Only a hit is written to the log.

## More than one machine

Every machine holds the whole vault and works alone. A hub passes changes
between them. The hub stores one sealed blob it cannot open and the public
list of devices. Each device signs its requests.

```
keyhold hub http://hub.example:8787 [TOKEN]   # on the first machine
keyhold join http://hub.example:8787 VAULT_ID  # on a new machine: it shows a code
keyhold approve CODE                           # on a machine that is already in
keyhold devices | sync | forget DEVICE_ID
keyhold rotate                                 # a new vault key, for every machine
```

The holder syncs at start, after every change and every five minutes. To run
the hub, see [server/README.md](server/README.md).

## Agents that work alone

An agent on a machine where nobody is at the screen cannot get a yes in a
window. Its questions go to the operator through a channel. Today that channel
is a Telegram bot:

```
keyhold ask telegram BOT_KEY CHAT_ID APPROVER_ID... [--relay]
keyhold agent-machine --bot-file FILE --bot-var VAR --bot-name NAME --chat ID --approver ID [--join HUB --vault ID]
keyhold form https://keys.example.com/give     # a page for giving the value of a new key from a phone
```

A channel carries a question and a yes or no, never a value. To give the
value of a new key from a phone, use the form. The hub serves the form, the
browser seals the value, and the hub cannot read it (`lib/give.js`).

## Memory

`keyhold memory COMMAND...` names a program that gets one JSON event on stdin
for every change to a card and every event in a key's life: first use in a
place, a rejection by its service, retirement. An event never carries a
value. A memory system can learn from these events which key belongs to which
work.

## Files

Everything lives in `~/.keyhold` (or `$KEYHOLD_HOME`):

| File | What it holds |
|---|---|
| `vault.json` | Cards, sealed values, public device keys, the vault key wrapped to each device |
| `device.json` | This device's private keys, locked by the passphrase |
| `use.log` | One line per use of a key, never a value |
| `hub.json`, `ask.json`, `memory.json` | Hub address, channel, memory command |

The socket is `$XDG_RUNTIME_DIR/keyhold.sock` (or `$KEYHOLD_SOCK`).

## Repository layout

```
bin/keyhold.js      the operator's command line
mcp/server.js       the agent's tools (MCP on stdio)
lib/daemon.js       the holder: the only process with the vault key
lib/crypto.js       all cryptography, pure functions over node:crypto
lib/vault.js        the vault file and the rules of a card
lib/http-action.js  builds the request that carries a key
lib/scrub.js        masks stored values in text, plain and encoded
lib/capture.js      takes a new key out of an answer
lib/unlock.js       the passphrase window (pinentry) and starting the holder
lib/sync.js         sync with a hub: merge, seal, signed requests
lib/ask.js          asking the operator through a channel (Telegram)
lib/give.js         giving a value through the hub's form
lib/memory.js       events for a memory system, and key search
lib/client.js       one request to the holder's socket
lib/tty.js          hidden input on the terminal
server/             the hub (see server/README.md)
test/               node --test
```

## What it does not stop

- A valid key used for the wrong thing at an allowed destination. Narrow the
  token at the provider, and narrow the path on the card.
- A service that sends a key back transformed in a way no mask expects.
- Another program running as the same user that reads the holder's memory or
  replaces keyhold's own code. To stop that, run the holder under its own
  account.
- An agent that says it is another agent. keyhold cannot tell apart programs
  of one account, so "made by" is a record, not a proof.
- A key that an agent made with more access than the scope it wrote on the
  card. keyhold tells the operator about every such key, and the operator can
  retire it.
- A copy of the hub taken before a vault moved to the hybrid wrap. It holds
  the old vault key wrapped with X25519 alone, and the values as they were
  then. `keyhold rotate` protects everything after it. A value that was in
  such a copy, and that will still be valid in ten years, is replaced at its
  service.

## License

MIT. See [LICENSE](LICENSE).
