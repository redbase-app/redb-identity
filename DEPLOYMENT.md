# redb.Identity: Deployment Guide

redb.Identity is an OIDC/OAuth2 identity server that runs as **Tsak modules** on the
[redb.Tsak](https://github.com/redbase-app/redb-tsak) Worker runtime. The backend is a set of `.tpkg` modules
(`identity.contracts` carrier, `identity.core` engine, `identity.http` facade, optional `identity.grpc` and
`identity.soap` facades) plus a `context.json`; the login/admin UI is a separate Blazor **BFF** (`redb.Identity.Web`).

You pick a distribution shape based on what you want bundled, from the OIDC backend alone to backend, Tsak
dashboard and Identity's own UI in one container.

---

## Port matrix

| Port | Service | In which artifacts |
|------|---------|--------------------|
| **9090** | Tsak Worker management API; in managed and full only on 127.0.0.1 inside the container, behind the dashboard | backend, (archive) |
| **5002** | **Identity OIDC** (HTTPS): `/connect/*`, `/.well-known/*`, userinfo | backend, managed, full, (archive) |
| **8085** | Tsak dashboard (manages the Worker) | managed, full, (archive) |
| **8087** | **Identity BFF**: login, consent, admin UI | full, web, (archive) |

The OIDC default in code is 8080; `context.json` pins it to **5002**. Every host port can be remapped
(`-p <host>:<container>`, or `PublicPort` in `context.json`).

---

## Artifacts

### Images (`ghcr.io/redbase-app/…`)

| Image | What's inside | Ports | Use it when |
|-------|---------------|-------|-------------|
| `redb-identity-backend` | Tsak Worker + Identity modules | 9090, 5002 | pure OIDC backend, you already have UIs |
| `redb-identity-managed` | + **Tsak dashboard** | 5002, **8085** | backend you want to **manage** via the Tsak dashboard |
| `redb-identity-full` | + **Identity BFF** | 5002, 8085, **8087** | everything: managed backend **and** Identity's own login UI |
| `redb-identity-web` | Identity BFF only | 8087 | scale/deploy the UI separately, point it at any backend |

Tags: `:<version>`, `:<version>-net10` and `:latest`. The images start on SQLite with a bundled self-signed
certificate for `localhost` (password `changeit`); call them with `curl -k` until you replace it ([HTTPS.md](HTTPS.md)).

### Archives (GitHub Release assets)

| Archive | What's inside | For |
|---------|---------------|-----|
| `redb-identity-<ver>-<rid>` | self-contained worker + dashboard + modules + BFF + start scripts | run the **full** stack without Docker |
| `redb-identity-modules-<ver>` | the `.tpkg` modules + `context.json` | **updating** an existing backend (drop into Worker `modules/`, hot-reload) |

> **Version coupling.** The backend, managed and full images are built on the Tsak Worker/stack image of the same
> release, and the modules are packed against that Worker. Deploy the modules onto the matching Tsak version.

---

## Run

Named volumes keep the state across a recreated container: the SQLite store (`/app/data`), the Identity Web key
ring and log, and the key rings of the Tsak worker and dashboard. Without them, every recreated container signs
all users out.

### Full (backend + dashboard + Identity UI)
```bash
docker run -d --name redb-identity-full \
  -p 8087:8087 -p 8085:8085 -p 5002:5002 \
  -e Tsak__Api__Host=127.0.0.1 -e Tsak__Web__AdminPassword=<dashboard-password> \
  -e Tsak__Contexts__identity.core__Override__Identity__SeedBackchannelClient__ClientSecret=<backchannel-secret> \
  -e Identity__BackchannelClient__ClientSecret=<backchannel-secret> \
  -v identity_data:/app/data \
  -v web_keys:/app/web-keys -v web_logs:/app/web-logs \
  -v dp_keys:/root/.aspnet/DataProtection-Keys \
  ghcr.io/redbase-app/redb-identity-full:latest
#  Identity login/admin : http://localhost:8087
#  Tsak dashboard       : http://localhost:8085
#  OIDC discovery       : https://localhost:5002/.well-known/openid-configuration
```

### Managed (backend + Tsak dashboard, no Identity UI)
```bash
docker run -d --name redb-identity-managed -p 8085:8085 -p 5002:5002 \
  -e Tsak__Api__Host=127.0.0.1 -e Tsak__Web__AdminPassword=<dashboard-password> \
  -v identity_data:/app/data -v dp_keys:/root/.aspnet/DataProtection-Keys \
  ghcr.io/redbase-app/redb-identity-managed:latest
```

### Backend only (OIDC, no UI)
```bash
docker run -d --name redb-identity-backend -p 5002:5002 -p 9090:9090 \
  -v identity_data:/app/data \
  ghcr.io/redbase-app/redb-identity-backend:latest
```

### Web BFF only (against an external backend)
```bash
docker run -d --name redb-identity-web -p 8087:8087 \
  -e Identity__Authority=https://your-backend:5002 \
  -e Identity__MetadataAddress=https://your-backend:5002/.well-known/openid-configuration \
  -e Identity__ApiBaseUrl=https://your-backend:5002 \
  -e Identity__BackchannelClient__ClientSecret=<same-as-backend> \
  -v web_keys:/app/keys -v web_logs:/app/logs \
  ghcr.io/redbase-app/redb-identity-web:latest
```

`your-backend` is the backend's public Issuer: the BFF calls it from the container and sends the browser to it,
so the name must resolve in both places and match the backend's `Issuer`, and the container must trust its
certificate. For a local check against a backend on the same Docker host with the bundled self-signed certificate,
set the backend's Issuer to `https://host.docker.internal:5002` (a name the certificate covers), run the BFF with
`--add-host host.docker.internal:host-gateway` and `-e Identity__AcceptAnyBackchannelCert=true`; that flag is for
development only. The `web` image runs as the non-root user `app` (uid 1654): a host
directory mounted on `/app/keys` or `/app/logs` instead of a named volume must be writable by that uid. The
`backend`, `managed` and `full` images run as root, like the Tsak images they are built on.

### Standalone archive (no Docker)
```bash
tar -xzf redb-identity-<ver>-linux-x64.tar.gz && cd redb-identity-<ver>-linux-x64
./scripts/start-full.sh          # worker(9090+5002) + dashboard(8085) + BFF(8087)
# or ./scripts/start-backend.sh  # OIDC backend only
```

### Update an existing backend (no redeploy)
```bash
# from redb-identity-modules-<ver>.zip:
cp *.tpkg context.json  <tsak-worker>/modules/
# The Tsak Worker hot-reloads the modules. OIDC stays on 5002.
```

---

## Configuration & secrets

**No secret ships in any artifact.** Supply them at deploy time through the Tsak layered configuration; the env
override form is `Tsak__Contexts__<context>__Override__…`. The annotated `context.sample.json` lists every setting.

Minimum to boot a real backend:
- **Issuer**: the public https URL, in both `identity.core` (`Identity:Issuer`) and `identity.http`
  (`IdentityTransport:Issuer`).
- **Backchannel secret**: the **same** value on both sides so the BFF can talk to the backend:
  - backend: `Tsak__Contexts__identity.core__Override__Identity__SeedBackchannelClient__ClientSecret`
  - BFF: `Identity__BackchannelClient__ClientSecret`
- **Tsak management API**: the images ship it without API keys. In `managed` and `full` it listens on 127.0.0.1
  inside the container (`Tsak__Api__Host=127.0.0.1`), where the dashboard reaches it, and the dashboard needs its
  password (`Tsak__Web__AdminPassword`); the compose files set both. In `backend` it answers on 9090 to whoever
  reaches the port: publish it only to a trusted network, or turn on Tsak's API keys (`Tsak:Auth`).
- **First administrator**: a fresh database has `admin` / `admin`. `Identity:SeedAdmin:Password` replaces it while
  it is still the default and never overwrites a changed password; on a database shared with the Tsak dashboard
  the account is the dashboard's too (README, "First administrator").

### Postgres instead of SQLite

The same image runs on Postgres through env overrides. `identity.core` and `identity.http` must share one redb
store, because the DataProtection key ring lives in it, so set both contexts:

```yaml
environment:
  Tsak__Contexts__identity.core__Override__Identity__RedbInstanceName: identity-pg
  Tsak__Contexts__identity.http__Override__RedbInstanceName:           identity-pg
  Tsak__Contexts__identity.core__Override__Redb__identity-pg__ConnectionString: "Host=postgres;Port=5432;Username=identity;Password=***;Database=identity;Pooling=true;Maximum Pool Size=10"
  Tsak__Contexts__identity.http__Override__Redb__identity-pg__ConnectionString: "Host=postgres;Port=5432;Username=identity;Password=***;Database=identity;Pooling=true;Maximum Pool Size=10"
```

Set `RedbInstanceName` and the connection string override only for `identity.core` and `identity.http`, the two
contexts that use the store. `identity.grpc` and `identity.soap` reach it through `identity.core`, and
`identity.contracts` uses none of it: the other contexts get no PostgreSQL connection string, so they open no
PostgreSQL pool. Every context with its own entry holds its own connection pool, and each
pool opens up to the `Maximum Pool Size` of its string (100 by default for PostgreSQL). The pools on one database are
the Identity contexts with an entry of their own, the node's own redb, the journal and, in the `full` image, the
dashboard process; keep the sum of their `Maximum Pool Size` below the server's `max_connections`, less the server's
other clients. Tsak's CONFIG_GUIDE ("Named redb instances and connection pools") counts the node's side.

Set the limit of a context's pool higher than the number of requests that write at the same time in it, by at least
one connection: a write can need a second connection for a moment, and when writes hold the whole pool they wait for
each other until the connection `Timeout` (15 seconds by default) and one of them fails. The 10 in the example suits
a light load. Raise it for a heavier one and check the sum above again.

### DataProtection key rings

The Identity server keeps its key ring in the database. The Tsak worker and dashboard keep theirs in
`/root/.aspnet/DataProtection-Keys`, hence the `dp_keys` volume for `managed` and `full`; the Identity Web BFF keeps
its own on `/app/keys` (`web`) or `/app/web-keys` (`full`). Upgrading a 4.3 container that had no volume on
`/root/.aspnet/DataProtection-Keys`: copy the ring out before removing the container, as described in
[UPGRADING.md](UPGRADING.md#dataprotection-key-ring).

### Signing keys

With `Identity:UsePropsSigningKeyStore=true` (the images set it) the keys that sign tokens and encrypt codes and
refresh tokens are kept in the database, one active key of each kind (`signing`, `encryption`) shared by every node.
A key is valid for `KeyLifetime` (90 days). The server rotates it by itself:

| `Identity:SigningKeyRotation:` | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Run the rotation job (leader-only, every `CheckInterval`). With `false` nothing is minted ahead; a key that reaches its end is still replaced at once. |
| `KeyLifetime` | `90.00:00:00` | Validity of a new key. Keys already stored keep the end date they were minted with. |
| `RotateBefore` | derived | How long before the active key's end its successor is minted. Unset: the longest token lifetime (refresh tokens included) + 5 minutes + `PublishAhead` + `CheckInterval`, about 14 days with the default lifetimes. |
| `PublishAhead` | `02:00:00` | How long the successor is published in the JWKS and trusted by every node before it signs. |
| `CheckInterval` | `01:00:00` | How often the job looks. |
| `RecheckInterval` | `00:10:00` | How often each node compares the stored keys with the ones it uses, so a key minted on another node is known here within this time. |

What an operator sees at a rotation:

- the log line `redb.Identity: signing key rotation: next kid=k_... published now, used from <time>, valid until <time>;
  current kid=k_... keeps signing until then and validates until <time>` (the same for `encryption`);
- in `GET /api/v1/identity/signing-keys` the next key with `isActive: true`, `inJwks: true` and a `notBefore` in the
  future, and the current key with `isActive: false` until its own `notAfter`;
- from `notBefore` on, tokens carry the new `kid`; tokens of the old key keep validating until the old key ends.

`KeyLifetime` not longer than `RotateBefore + PublishAhead` is refused at start: every key would be due the moment it
is minted. An explicit `RotateBefore` shorter than the derived value is accepted, logged at start and reported by the
health probe as Degraded with the warning `SigningKeyRotation.RotateBefore (...) is shorter than the ... the token
lifetimes need`: tokens issued in the uncovered tail before a rotation stop validating when the old key ends, so those
users sign in again.

`POST /api/v1/identity/signing-keys/rotate` with `{"kind":"signing"}` or `{"kind":"encryption"}` rotates at once, for
an emergency. The new key signs at once on the node that served the call; the other nodes take it within
`RecheckInterval`. Until then they do not know it: a token signed, or a code or refresh token encrypted, with it fails
on those nodes. Prefer the automatic rotation; after an explicit one on several nodes, expect up to `RecheckInterval`
of such failures or restart the other nodes.

If no active key of a kind is left inside its window (it reached its end without a rotation), the server mints one at
once, at start and on a running node alike, once across the cluster. Tokens signed and codes or refresh tokens
encrypted with the ended key stop working at that moment.

Versions without automatic rotation (4.8.0 and earlier, and the 4.7 line): rotate both kinds before the keys reach
90 days, `POST /api/v1/identity/signing-keys/rotate` with `{"kind":"signing"}`, then with `{"kind":"encryption"}`
(scope `identity:signing-keys:write`), then restart the other nodes one by one; `GET /api/v1/identity/signing-keys`
(scope `identity:signing-keys:read`) shows each key's `notAfter`. A version without the replacement of an ended key
does not start once its keys have ended: set `IsActive` to false on the ended active rows of the
`identity.signing_key` scheme and restart, and a new key of each kind is minted.

Federation / LDAP / dynamic-registration / MFA-recovery secrets: see `context.sample.json`.

---

## Verify signatures

All images and archives are cosign-signed; the public key `cosign.pub` is attached to every GitHub release:
```bash
cosign verify --key cosign.pub ghcr.io/redbase-app/redb-identity-backend:<ver>
cosign verify-blob --key cosign.pub \
  --bundle redb-identity-<ver>-linux-x64.tar.gz.bundle redb-identity-<ver>-linux-x64.tar.gz
```

---

## Build the modules yourself

```powershell
pwsh scripts/pack-tpkg.ps1 -TsakModules <tsak-worker>/modules
```
builds every `.tpkg` and copies them into the given Worker `modules/` directory; take `context.sample.json` as the
`context.json` next to them.
