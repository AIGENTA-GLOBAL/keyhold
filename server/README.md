# The keyhold hub

You need the hub only if you use keyhold on more than one machine, or give
keys from your phone. One machine with a vault does not need it.

The hub stores one sealed blob for each vault and the public list of its
devices. It cannot open the blob. It never sees a passphrase, a vault key or a
value, and it never connects to anything else. The hub is one file
(`hub.js`), runs on Node's standard library and imports nothing from `../lib`,
so the image contains only that file.

## What is in this folder

| File | What it is | When to use it |
|---|---|---|
| `hub.js` | The hub itself: sync API and the give form | Always |
| `Dockerfile` | `node:22-alpine`, runs as `node`, data in `/data`, port 8787 | Always (the compose files build it) |
| `docker-compose.tailnet.yml` | Hub on a private mesh address only, no proxy, no public name | **Start here.** Your machines are on Tailscale or Headscale. |
| `docker-compose.form.yml` | Sync on the mesh, plus the give form on a public name through Traefik. Only `/give/` is public. | You want to give the value of a new key from your phone to a machine with no screen (`keyhold form`). |
| `docker-compose.yml` | The whole hub behind Traefik on a public name, with a required token | Your machines are not on a private network. |

Every compose file runs the container read-only, with all capabilities
dropped and `no-new-privileges`, and keeps its data in the named volume
`keyhold-data`.

## Run it

Copy this folder to the server, then pick one:

```
# private mesh only
KEYHOLD_HUB_BIND=100.64.0.10 docker compose -f docker-compose.tailnet.yml up -d --build
#   machines use  http://100.64.0.10:8787

# mesh + public form   (variables in a .env next to the file)
docker compose -f docker-compose.form.yml up -d --build
#   machines use  http://<KEYHOLD_HUB_BIND>:8787
#   form:         https://<KEYHOLD_FORM_HOST>/give   ->  keyhold form <that address>

# public, behind Traefik
docker compose up -d --build
```

Without Docker: `KEYHOLD_DATA=./data PORT=8787 node hub.js`.

Then, on the first machine: `keyhold hub http://<address>:8787 [TOKEN]`. It
prints the `keyhold join ...` line to run on the other machines.

## Settings

| Variable | Used by | Meaning |
|---|---|---|
| `KEYHOLD_HUB_TOKEN` | `hub.js` | When set, putting a new vault on the hub needs this token. When empty, the hub accepts one vault, the first one put on it. This is safe for a hub that one person runs on a private network. |
| `KEYHOLD_DATA` | `hub.js` | Data folder (default `/data`) |
| `PORT` | `hub.js` | Listen port (default `8787`) |
| `KEYHOLD_HUB_BIND` | tailnet, form | The server's mesh address. The port is published only there. |
| `KEYHOLD_HUB_HOST` | `docker-compose.yml` | Public name Traefik answers on |
| `KEYHOLD_FORM_HOST` | form | Public name of the give form |
| `TRAEFIK_NETWORK` | form | The Docker network Traefik watches (e.g. `proxy`) |
| `TRAEFIK_ENTRYPOINT` | form | Traefik's HTTPS entry point (default `websecure`) |
| `TRAEFIK_CERTRESOLVER` | form | Traefik's certificate resolver (e.g. `letsencrypt`) |

`docker-compose.yml` assumes an external network named `proxy` and an entry
point named `websecure`. Change the labels if your Traefik setup uses other
names.

## The API

| Method and path | Who | What |
|---|---|---|
| `GET /healthz` | anyone | `{ ok: true }` |
| `POST /v1/vault` | first device (+ token) | Put a vault on the hub |
| `GET /v1/vault/:id` | signed device | The newest blob and device list |
| `PUT /v1/vault/:id` | signed device | A new blob. Refused (409) if `base` is not the current revision. |
| `POST /v1/vault/:id/join` | a new machine | Ask to be let in. The request expires after 15 minutes. |
| `GET /v1/vault/:id/joins` | signed device | Machines that are waiting to be let in |
| `POST/GET/DELETE /v1/vault/:id/give[/:req]` | signed device | Open a give request, collect its value, withdraw it |
| `GET /give/:req` | browser | The form page |
| `GET /give/:req/info`, `POST /give/:req` | browser with ticket | Read what is asked, give the sealed value, once |

A device signs `method \n path \n time \n sha256(body)` with Ed25519 and sends
`x-kh-device`, `x-kh-time` and `x-kh-sig`. The hub refuses a request if its
time is more than 5 minutes off.

Give requests live in memory only. Each one is used once, closes after 15
minutes, and is deleted after 5 wrong tickets. The secret that opens a give
request is in the link's `#` part. Browsers do not send that part to the
server, so the hub cannot open what it passes along. The form page is served
with a Content-Security-Policy that allows only its own script and style.

## Backups

The volume holds one `<vault id>.json` per vault. Each file is sealed, so you
can back it up anywhere. If you lose the hub, you lose no keys: every machine
holds the whole vault.
