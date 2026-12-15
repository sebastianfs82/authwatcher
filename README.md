# authwatcher

A small Go daemon that manages the OIDC clients of an identity provider from
Docker labels and configuration files, and publishes each client's ID and
secret to a secret store where the app reads them.

- Identity providers: [Pocket ID](https://pocket-id.org) v3 or later (authwatcher v0.1.x supports Pocket ID v2.19+).
  The provider is an interface, so authentik can follow.
- Secret stores: [Infisical](https://infisical.com), or none.

It works like [mcpwatcher](https://github.com/sebastianfs82/mcpwatcher) and
[databasewatcher](https://github.com/sebastianfs82/databasewatcher): labels on
the app container describe the client, and Traefik-style files describe clients
without a container.

---

## How it works

1. On startup, and on every container start or stop, file change and every
   `RECONCILE_INTERVAL`, authwatcher reads all definitions and makes the
   identity provider match them.
2. A client is found by its name. A missing one is created; an existing one is
   updated field by field. Fields authwatcher does not manage (logos, token
   lifetimes, federated credentials, back-channel logout, consent settings)
   are kept.
3. With a secret store, the client ID is written to the app's folder
   (`OIDC_CLIENT_ID`), and for confidential clients a secret
   (`OIDC_CLIENT_SECRET`): the one Pocket ID generates with a new client, or a
   newly generated one when the folder has none. **An existing secret is never
   replaced**, because a secret can only be read when it is created. It is
   only replaced when the stored client ID shows it belongs to another client.
   The app picks the values up on its next deploy.
4. When a container stops, its client is **disabled** (restricted to no group,
   so nobody can sign in) and restored when it starts again.
   `STOP_ACTION=keep` leaves it alone. Clients are never deleted for a
   stopped container: their secret could not be recovered.
5. A client removed from a configuration file is deleted.

### Ownership

authwatcher appends a marker to the client's notes (called the description
in Pocket ID v2),
`[authwatcher:docker]` or `[authwatcher:file]`. Only marked clients are
disabled or deleted. A client with the same name but no marker (created in the
UI or by Terraform) is adopted when `ADOPT_EXISTING=true` (default): it keeps
its client ID and secret, and only the fields the definition sets change.

If a source cannot be read (Docker unreachable, invalid configuration file),
its clients are left exactly as they are.

---

## Quick start

```yaml
services:
  authwatcher:
    image: ghcr.io/sebastianfs82/authwatcher:latest
    environment:
      POCKETID_URL: http://pocketid:1411
      POCKETID_API_KEY: ${POCKETID_API_KEY}
      DEFAULT_GROUPS: owner
      # Optional: publish client IDs and secrets to Infisical
      INFISICAL_URL: https://app.infisical.com
      INFISICAL_CLIENT_ID: ${INFISICAL_CLIENT_ID}
      INFISICAL_CLIENT_SECRET: ${INFISICAL_CLIENT_SECRET}
      INFISICAL_PROJECT_ID: ${INFISICAL_PROJECT_ID}
      INFISICAL_ENVIRONMENT: prod
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    restart: unless-stopped

  mealie:
    image: ghcr.io/mealie-recipes/mealie:latest
    environment:
      OIDC_CLIENT_ID: ${OIDC_CLIENT_ID}
      OIDC_CLIENT_SECRET: ${OIDC_CLIENT_SECRET}
    labels:
      pocketid.enabled: "true"
      pocketid.name: Mealie
      pocketid.callback-urls: https://mealie.example.com/login
```

Create the Pocket ID API key under **My account → Developers → API keys**
while signed in as an admin (turn on **API keys** under **Administration →
Configuration → Features** first). It needs the permissions *Clients · Read*,
*Clients · Write* and *Groups · Read*, but not *Admin access*. Keys from Pocket
ID v2 keep working after the upgrade with every permission of their admin.
Keys expire, so renew the key before its expiry date.

The Infisical identity uses Universal Auth and needs a project role that may
read and write secrets (`member`). The app's folder must exist.

---

## Docker labels

| Label | Default | Description |
| --- | --- | --- |
| `pocketid.enabled` | — | Must be `true` to manage a client for the container |
| `pocketid.name` | container name | Client name (max. 50 characters); the key authwatcher finds the client by |
| `pocketid.callback-urls` | — | **Required.** Comma-separated callback URLs. Custom schemes (`app://callback`) and `*` wildcards are allowed |
| `pocketid.logout-callback-urls` | — | Comma-separated post-logout redirect URLs |
| `pocketid.launch-url` | — | URL the Pocket ID dashboard opens |
| `pocketid.client-id` | generated | Client ID used when the client is created. It cannot change afterwards |
| `pocketid.description` | — | The client's notes in Pocket ID (the marker is appended; 150 characters in total) |
| `pocketid.public` | `false` | Public client: no secret, PKCE always on |
| `pocketid.pkce` | `DEFAULT_PKCE` (`true`) | Require PKCE |
| `pocketid.reauthenticate` | `false` | Users authenticate again on every sign-in |
| `pocketid.groups` | `DEFAULT_GROUPS` | Comma-separated group names allowed to sign in. The groups must exist |
| `pocketid.group-restricted` | `true` if there are groups | `false` lets every user sign in; the groups are then ignored |
| `pocketid.secret` | `true` with a secret store | `false` publishes nothing (e.g. an app that keeps the secret in its own settings) |
| `pocketid.secret.path` | `/<compose project>` | Secret store folder; defaults to the Docker Compose project name |
| `pocketid.secret.client-id-key` | `SECRET_CLIENT_ID_KEY` | Key for the client ID |
| `pocketid.secret.client-secret-key` | `SECRET_CLIENT_SECRET_KEY` | Key for the client secret |

The prefix is configurable with `LABEL_PREFIX`. Containers with invalid labels
are logged and skipped.

## Configuration files

`CONFIG_PATH` is a file or a directory of `*.yml`, `*.yaml` and `*.json` files
(not recursive). Changes are picked up immediately (inotify, or polling every
`WATCH_POLL_INTERVAL` where inotify is not available).

```yaml
clients:
  Gitea:
    callback_urls:
      - https://git.example.com/user/oauth2/Pocket%20ID/callback
    launch_url: https://git.example.com/user/oauth2/Pocket%20ID/redirect
    pkce: false
    # Publish the client ID and secret (only with a secret block)
    secret:
      path: /gitea
  Beszel:
    callback_urls: [https://monitor.example.com/api/oauth2-redirect]
    group_restricted: false
    enabled: true   # false ignores the entry (its client is then deleted)
```

Keys: `client_id`, `description`, `callback_urls`, `logout_callback_urls`,
`launch_url`, `public`, `pkce`, `reauthenticate`, `groups`, `group_restricted`,
`secret` (`path`, `client_id_key`, `client_secret_key`), `enabled`. Unknown
keys are an error.

Files are rendered as Go templates first: `{{ env "NAME" }}`,
`{{ envOr "NAME" "fallback" }}` and `{{ file "/run/secrets/x" }}`. Templates
are evaluated in YAML comments too, so don't write `{{` in a comment.

---

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `PROVIDER` | `pocketid` | Identity provider |
| `POCKETID_URL` | — | **Required.** Base URL of Pocket ID, e.g. `http://pocketid:1411` |
| `POCKETID_API_KEY` / `_FILE` | — | **Required.** API key of a Pocket ID admin |
| `SECRET_STORE` | `infisical` if `INFISICAL_URL` is set, else `none` | `infisical` or `none` |
| `INFISICAL_URL` | — | Base URL of Infisical |
| `INFISICAL_CLIENT_ID` | — | Universal Auth client ID |
| `INFISICAL_CLIENT_SECRET` / `_FILE` | — | Universal Auth client secret |
| `INFISICAL_PROJECT_ID` | — | Project (workspace) ID |
| `INFISICAL_ENVIRONMENT` | — | Environment slug, e.g. `prod` |
| `INFISICAL_TAG_IDS` | — | Comma-separated tag IDs attached to secrets authwatcher creates |
| `SECRET_CLIENT_ID_KEY` | `OIDC_CLIENT_ID` | Default key for the client ID |
| `SECRET_CLIENT_SECRET_KEY` | `OIDC_CLIENT_SECRET` | Default key for the client secret |
| `DOCKER_ENABLED` | `true` | Read Docker labels |
| `DOCKER_HOST` | Unix socket | e.g. a read-only socket proxy `tcp://proxy:2375` |
| `LABEL_PREFIX` | `PROVIDER` (`pocketid`) | Label prefix, named after the identity provider by default |
| `CONFIG_PATH` | — | Configuration file or directory |
| `WATCH_CONFIG` | `true` | Reload files on change |
| `WATCH_POLL_INTERVAL` | `5s` | Polling interval when inotify is unavailable; `0` disables |
| `DEFAULT_GROUPS` | — | Groups for clients that name none |
| `DEFAULT_PKCE` | `true` | PKCE for clients that do not say |
| `ADOPT_EXISTING` | `true` | Take over unmarked clients with the same name |
| `STOP_ACTION` | `disable` | `disable` or `keep` the client of a stopped container |
| `DRY_RUN` | `false` | Log every change without making it |
| `RECONCILE_INTERVAL` | `5m` | Full reconciliation interval; `0` disables |
| `DEBOUNCE` | `2s` | Collects the burst of events of a `compose up` |
| `HEALTH_ADDR` | `:8080` | Health endpoint address |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

An empty variable counts as unset.

## Health check

`GET /healthz` returns 200 when Docker (if used), the identity provider and
the secret store (if used) answer and the last reconciliation could read the
identity provider. Problems with single definitions are listed but do not fail
the check:

```json
{"docker":"ok","provider":"ok","secret_store":"ok","reconcile":{"last_run":"…","problems":["client \"x\": unknown group(s) family; create them in pocketid first"]}}
```

The image has a matching `HEALTHCHECK`.

## Secrets in logs

authwatcher never logs secret values. Pocket ID returns a secret only in the
response that creates it, and Infisical error messages never contain values.
