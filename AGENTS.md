# keyhold: guide for agents

This guide is for an AI agent that works in this repository or uses keyhold.
Read `README.md` for what keyhold is. `server/README.md` covers the hub.

## If you are using keyhold (not changing it)

- Find keys with the `keys` tool. Choose a key by the project and environment
  on its card, not by its name. If no card clearly fits the work, ask the
  operator.
- Make requests with `key_http`. Do not write the `Authorization` header
  yourself. For a key that travels in the URL path, write `{{key:NAME}}` there.
- If a key is missing or not allowed where you need it, use `key_propose`.
  Do not look for keys in dotenv files, shell history or the chat.
- When an application needs a key in its `.env`, use `key_put`. Never write a
  value yourself.
- A key you create at a service goes in with `key_add`, or with `capture` on
  the `key_http` call that creates it. After that, do not keep the value
  anywhere.

## If you are changing keyhold

Setup: Node 24.7+ (ML-KEM in `node:crypto`). No `npm install` is needed, because the project has no
dependencies.

```
npm test                      # node --test test/*.test.js, about one second
node bin/keyhold.js help
```

Tests never touch a real vault. When you try something by hand, set
`KEYHOLD_HOME` to a throwaway folder so the holder and socket are separate
from the operator's:

```
export KEYHOLD_HOME=$(mktemp -d)
node bin/keyhold.js init
```

Never run commands against the operator's own `~/.keyhold`. Do not run
`keyhold show`, and never print, log or commit a value. A test value is a
made-up string.

### Where things are

| You want to change | Look in |
|---|---|
| A command of the operator | `bin/keyhold.js` (`cmds`) |
| A tool of the agent | `mcp/server.js` (`TOOLS`, `request`) and the matching op in `lib/daemon.js` (`ops`) |
| What a request may carry and where it may go | `lib/http-action.js`, `lib/vault.js` (`normalizeDest`, `parseInject`) |
| Masking of answers | `lib/scrub.js` |
| Encryption, wrapping, the passphrase | `lib/crypto.js` (pure), `lib/unlock.js` |
| Sync between machines | `lib/sync.js` (client), `server/hub.js` (hub) |
| Questions to the operator when nobody is at the machine | `lib/ask.js` |
| The phone form for a new value | `lib/give.js` and the inline script in `server/hub.js` (the same steps, written twice) |

An agent's tool call goes through these processes:
`mcp/server.js` → `keyhold tool NAME` (a new process) → socket → `lib/daemon.js`.
The MCP server does no work itself, so a long agent session always uses the
code on disk. After you change holder code, `keyhold reload` moves a running
holder to the new code.

### Invariants: do not break these

1. **No value ever reaches the agent.** No tool returns one, no answer leaves
   the holder unscrubbed, and no log line contains one. `reveal` exists only
   for `keyhold show`, on a terminal.
2. **Only the operator can widen a key.** Anything that adds a destination or
   an install place, changes a card's description or allows file writes needs
   `needOperator` (the passphrase, or a yes in a window or channel). An agent
   on the same account can ask. It must never be able to authorize.
3. **The card is bound to the value.** Every field that limits a key is part
   of the AAD of its sealed value (`vault.sealCard`). If you add such a field,
   add it to the AAD, and add a test that editing the field by hand makes the
   card fail to open.
4. **The hub stays blind.** `server/hub.js` never gets a vault key, a
   passphrase, a value or a card name. It stays one file with no imports
   from `../lib`.
5. **Zero dependencies.** Use only Node's standard library. A new package
   needs the maintainers' agreement first.
6. **No secret in an argument.** Passphrases and values come from the
   terminal, stdin or pinentry. They never come from argv or the environment,
   so they never show in a process list.
7. **pinentry from fixed paths only** (`lib/unlock.js`). Never use PATH and
   never use the `pinentry` wrapper.

Any change to one of these needs a test in `test/` that shows the old attack
fails.

### Style

- Comments say why, in plain sentences. Each file opens with a comment that
  says what it is responsible for. Keep that comment true.
- Pure functions first, the parts that touch disk or network last (see
  `lib/sync.js`).
- Error messages are for a person: they say what happened and what to do.
- Examples in code and tests use made-up names and numbers
  (`api.example.com`, `-1001234567890`), never real accounts, chats,
  machines or addresses.
