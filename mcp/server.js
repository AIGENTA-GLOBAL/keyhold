'use strict';
// The agent's door: an MCP server on stdio. No tool returns a value, none
// takes a passphrase, and none can change where a key may go. One takes a
// value in: key_add, for a key the agent made itself and so already holds.

const { ask } = require('../lib/client.js');
const vault = require('../lib/vault.js');
const { unlockByWindow } = require('../lib/unlock.js');
const path = require('node:path');
const { spawn } = require('node:child_process');

const TOOLS = [
  {
    name: 'keys',
    description: 'List the keys in the vault. Each card says what the key is for (project, environment, note), where it may be sent and how it is attached. Values are never shown. Several keys can belong to the same service (one for a production project, one for local development): choose by the project and environment on the card, never by guessing from the name, and ask the operator when no card clearly fits the work at hand.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'What you need the key for, in words: the service, the project, the task. With many keys in the vault, a call without a query returns only a count.' },
        project: { type: 'string', description: 'Only keys of this project' },
        env: { type: 'string', description: 'Only keys of this environment (prod, dev, staging)' },
        retired: { type: 'boolean', description: 'Include retired keys, to see what replaced them' },
        limit: { type: 'number', description: 'How many to return (default 8)' }
      }
    }
  },
  {
    name: 'key_http',
    description: 'Make an HTTPS request that carries a key. You name the key; keyhold attaches it (you never write the Authorization header yourself) and sends the request only to the service the key is used at. For a key that travels in the URL path (its card says: path) write {{key:NAME}} there. To INSTALL a second key somewhere (put it as a secret of a Worker, a repository), write {{key:OTHER}} in the body of a request that the first key authenticates: that works only for a place the second key\'s card allows installing it. Redirects are reported, not followed. The response comes back with every stored value masked.',
    inputSchema: {
      type: 'object',
      properties: {
        key: { type: 'string', description: 'Name of the key that authenticates the request, e.g. CF_API_TOKEN' },
        method: { type: 'string', enum: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'] },
        url: { type: 'string', description: 'Full https URL' },
        headers: { type: 'object', description: 'Extra headers (not Authorization, Cookie or the header that carries the key)' },
        body: { description: 'Request body: a string, or an object sent as JSON' },
        save: { type: 'string', description: 'Full path of a data file (.json, .txt, .csv ...) to write the whole answer into, instead of getting it back here. Use it when the answer may be long (a list of everything): an answer returned here is cut at 100 KB. A media file (.mp3, .wav, .png, .jpg, .webp, .mp4, .pdf ...) is written as the bytes the service sent, for an answer that is audio, an image or a document: such an answer is never returned here, and one that carries a stored key is not saved.' },
        capture: {
          description: 'For a request that MAKES a new key at the service and gets it back in the JSON answer (create a token, a narrower key): say here where the new key will sit and what to call it, and keyhold stores it straight from the answer. You get the answer with the new key masked and never hold its value. Not together with save. If no key is at the path, nothing is stored and the answer is withheld (you get its outline, not its text): revoke the key at the service and ask again with the right path.',
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Where the new key sits in the JSON answer, dotted: data.token, result.value, keys.0.secret' },
            name: { type: 'string', description: 'A new name that tells it apart, e.g. ELEVENLABS_TTS_DEV' },
            dest: { type: 'array', items: { type: 'string' }, description: 'The service(s) the new key is used at, e.g. api.elevenlabs.io' },
            scope: { type: 'string', description: 'What the new key can do and what it cannot, as you set it in this request' },
            inject: { type: 'string', description: 'How the service expects it: bearer (default), header:NAME, query:NAME, basic:USER, body, path' },
            note: { type: 'string', description: 'What the key is, for the card' },
            project: { type: 'string', description: 'Which project it was made for' },
            env: { type: 'string', description: 'Which environment: prod, dev, staging, local' }
          },
          required: ['path', 'name', 'dest', 'scope']
        }
      },
      required: ['key', 'url']
    }
  },
  {
    name: 'key_propose',
    description: 'Ask the operator for a key you need, or for more from a key they already gave: another service it is used at (dest), or another place it may be installed (install). The operator is asked right away in a window and the answer comes back with this call: approved, refused, or still waiting when no window could be shown. Say why in plain words.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Key name, e.g. CF_API_TOKEN' },
        dest: { type: 'array', items: { type: 'string' }, description: 'The service(s) the key is USED at: a host or host/path pattern, e.g. api.telegram.org' },
        install: { type: 'array', items: { type: 'string' }, description: 'Place(s) the key may be INSTALLED in, as the API path that stores it, e.g. api.cloudflare.com/client/v4/accounts/*/workers/scripts/*/secrets' },
        inject: { type: 'string', description: 'How the service expects it: bearer (default), header:NAME, query:NAME, basic:USER, body' },
        note: { type: 'string', description: 'What the key is, for the card' },
        project: { type: 'string', description: 'Which project the key belongs to, e.g. shop' },
        env: { type: 'string', description: 'Which environment: prod, dev, staging' },
        why: { type: 'string', description: 'Why you need it, shown to the operator' }
      },
      required: ['name', 'why']
    }
  },
  {
    name: 'key_import',
    description: 'Move values from a dotenv file into the vault by name, without reading them yourself. Imported keys have no destination and cannot be used until the operator binds them (follow with key_propose).',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Absolute path of the dotenv file' },
        names: { type: 'array', items: { type: 'string' }, description: 'Which variables; all of them when omitted' }
      },
      required: ['file']
    }
  },
  {
    name: 'key_add',
    description: 'Put into the vault a key that YOU made (you logged in to the service and created it, usually a narrow one for a single job). It is stored at once, with who made it and what it is scoped to, and the operator is told. Give it a new name that says what it is for. Never use this for a key someone gave you or one you found in a file: for those use key_import or key_propose. After this call do not keep the value anywhere else.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'A new name that tells it apart, e.g. ELEVENLABS_TTS_DEV' },
        value: { type: 'string', description: 'The key, exactly as the service showed it' },
        dest: { type: 'array', items: { type: 'string' }, description: 'The service(s) the key is used at, e.g. api.elevenlabs.io' },
        scope: { type: 'string', description: 'What the key can do and what it cannot, as you set it at the service (permissions, limits, which account or workspace)' },
        inject: { type: 'string', description: 'How the service expects it: bearer (default), header:NAME, query:NAME, basic:USER, body, path' },
        note: { type: 'string', description: 'What the key is, for the card' },
        project: { type: 'string', description: 'Which project it was made for' },
        env: { type: 'string', description: 'Which environment: prod, dev, staging, local' }
      },
      required: ['name', 'value', 'dest', 'scope']
    }
  },
  {
    name: 'key_put',
    description: 'Write a key into a dotenv file of a project (.env, .env.local, .dev.vars), for an application that reads it from there. You name the key and the file; keyhold writes the value and you never hold it. A key you made yourself is written at once. For any other key the operator is asked, and may allow it once, allow it for good, or refuse; if they refuse, or the card says files: never, make a narrower key at the service and add it with key_add. The file must be ignored by git.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Name of the key' },
        file: { type: 'string', description: 'Absolute path of the dotenv file' },
        var: { type: 'string', description: 'The variable name in the file, when it differs from the key name (e.g. ELEVENLABS_API_KEY)' }
      },
      required: ['name', 'file']
    }
  }
];

// The agent's own name for itself, set by whoever starts this server
// (KEYHOLD_AGENT=helper). It goes on the card of a key the agent makes.
const AGENT = process.env.KEYHOLD_AGENT || 'agent';

function request(name, a) {
  if (name === 'keys') return { op: 'list', query: a.query, project: a.project, env: a.env, retired: a.retired, limit: a.limit, where: process.cwd() };
  if (name === 'key_http') return { op: 'http', agent: AGENT, key: a.key, method: a.method, url: a.url, headers: a.headers, body: a.body, save: a.save, capture: a.capture, where: process.cwd() };
  if (name === 'key_propose') return { op: 'propose', name: a.name, dest: a.dest, install: a.install, inject: a.inject, note: a.note, project: a.project, env: a.env, why: a.why };
  if (name === 'key_import') return { op: 'import', file: a.file, names: a.names };
  if (name === 'key_add') return { op: 'make', agent: AGENT, name: a.name, value: a.value, dest: a.dest, scope: a.scope, inject: a.inject, note: a.note, project: a.project, env: a.env };
  if (name === 'key_put') return { op: 'put', agent: AGENT, name: a.name, file: a.file, var: a.var };
  return null;
}

// One tool call, done by the code that is on disk now. A locked vault is
// opened on the spot: the operator gets a passphrase window, and the request
// goes through once they have typed it. A holder still running older code
// than this is asked to hand over to a fresh one, and the request is retried.
async function runTool(name, a) {
  const req = request(name, a || {});
  if (!req) return { ok: false, error: 'no such tool' };
  let r = await ask(req);
  if (r.locked && vault.exists()) {
    // The passphrase window stays on the operator's screen until they answer. This call does not
    // wait that long: after about a minute the agent is told so, and the vault opens when they type.
    const window = unlockByWindow(name === 'key_http' ? 'an agent wants to use ' + String((a || {}).key || 'a key') : 'an agent asked for the key list');
    window.catch(() => {});
    const opened = await Promise.race([window, new Promise((res) => { setTimeout(() => res({ ok: false, locked: true, waiting: true, error: 'the passphrase window is on the operator\'s screen and stays there until they answer. Tell them you are waiting, and try again after they have typed it.' }), 70000).unref(); })]);
    if (!opened.ok) return opened;
    r = await ask(req);
  }
  if (!r.ok && r.error === 'unknown request') {
    const re = await ask({ op: 'reload' }, 20000);
    if (re.ok) r = await ask(req);
    else return { ok: false, error: 'the key vault is running older code than this tool and could not reload by itself: the operator locks it and opens it once more' };
  }
  return r;
}

// This server lives as long as the agent's session, often for days, across
// updates of keyhold. So it does nothing itself: every call runs in a new
// process (`keyhold tool NAME`, arguments on standard input), which reads the
// files and speaks to the holder with the current code.
function call(name, a) {
  return new Promise((resolve) => {
    let out = '';
    let p;
    try { p = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'keyhold.js'), 'tool', String(name || '')], { stdio: ['pipe', 'pipe', 'ignore'], env: process.env }); }
    catch (_) { resolve({ ok: false, error: 'keyhold could not start' }); return; }
    p.stdout.setEncoding('utf8');
    p.stdout.on('data', (d) => { out += d; });
    p.on('error', () => resolve({ ok: false, error: 'keyhold could not start' }));
    p.on('close', () => { try { resolve(JSON.parse(out)); } catch (_) { resolve({ ok: false, error: 'keyhold gave no answer' }); } });
    p.stdin.on('error', () => {});
    p.stdin.end(JSON.stringify(a || {}));
  });
}

async function handle(msg) {
  if (msg.method === 'initialize') {
    return {
      protocolVersion: (msg.params && msg.params.protocolVersion) || '2024-11-05',
      capabilities: { tools: {} },
      serverInfo: { name: 'keyhold', version: require('../package.json').version },
      instructions: 'keyhold holds the operator\'s API keys. You use a key by name through key_http and never see its value. Do not look for credentials in dotenv files or ask for them in chat: check `keys`, and if one is missing or not allowed where you need it, use key_propose. Each card states the project and environment its key is for, who made it and what it is scoped to; use the key whose card matches the project you are working in, and never a production key for local development or the reverse. When an application needs a key in its dotenv file, use key_put, never write a value yourself. A key you made yourself at a service goes in with key_add.'
    };
  }
  if (msg.method === 'ping') return {};
  if (msg.method === 'tools/list') return { tools: TOOLS };
  if (msg.method === 'tools/call') {
    const r = await call(msg.params && msg.params.name, msg.params && msg.params.arguments);
    const { ok, ...rest } = r;
    return { content: [{ type: 'text', text: JSON.stringify(rest, null, 2) }], isError: !ok };
  }
  const e = new Error('method not found'); e.code = -32601; throw e;
}

function serve() {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', async (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch (_) { continue; }
      if (msg.id === undefined || msg.id === null) continue;   // a notification
      let out;
      try { out = { jsonrpc: '2.0', id: msg.id, result: await handle(msg) }; }
      catch (e) { out = { jsonrpc: '2.0', id: msg.id, error: { code: e.code || -32603, message: e.message } }; }
      process.stdout.write(JSON.stringify(out) + '\n');
    }
  });
}

if (require.main === module) serve();
module.exports = { serve, handle, runTool, TOOLS };
