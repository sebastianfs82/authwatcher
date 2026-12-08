# Changelog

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
