# Changelog

## v0.2.0

Requires Pocket ID v3. Stay on v0.1.x for Pocket ID v2.

- Uses the v3 admin API: `/api/admin/clients` and `/api/admin/user-groups`
  instead of `/api/oidc/clients` and `/api/user-groups`.
- Writes the ownership marker to the client's `notes`, which v3 calls the
  former `description` (the upgrade carries existing markers over).
- Updates clients with a JSON merge patch (`PATCH`) of the managed fields
  instead of reading and replacing the whole client, so fields authwatcher
  does not manage, including v3's `disabled`, stay as they are.
- Reads the message of problem details errors (`detail`).

## v0.1.0

First release.

- Manages Pocket ID (v2.19+) OIDC clients from Docker labels (`pocketid.*`) and
  from configuration files (file or directory of YAML/JSON, Go templates, live
  reload with polling fallback).
- Callback and logout URLs, launch URL, public/PKCE/re-authentication, allowed
  groups and group restriction, requested client ID. Unmanaged client fields
  are kept on update.
- Publishes `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` to Infisical (Universal
  Auth); generates a secret only when none is stored or the stored one belongs
  to another client.
- Ownership marker in the description; adopts existing clients with the same
  name (`ADOPT_EXISTING`). Stopped containers: client disabled (no group) or
  kept (`STOP_ACTION`). Clients removed from a file are deleted. `DRY_RUN`.
- `/healthz` endpoint and Docker `HEALTHCHECK`.
