# Ferrowarden in front of OpenBao or HashiCorp Vault

A Compose file for Ferrowarden alone, with the KV backend, for a store you already run. The guide, step by step, is **[docs/deploy-kv.md](../../docs/deploy-kv.md)**.

| File | What it is |
|---|---|
| `docker-compose.yml` | The `ferrowarden` service, hardened as in the main `docker-compose.yml`. Configured by environment and secret files only |
| `.env.example` | The settings you change: the store's address, the mount and prefix, the ports. No secret |
| `policies/ferrowarden-read.hcl` | The policy of Ferrowarden's AppRole role, read-only |
| `policies/ferrowarden-managed.hcl` | The same, plus create and rotate under `agents/managed/` |
| `policies/ferrowarden-ui-admin.hcl` | The policy of the people who may sign in to the admin UI |

The policy files are exactly the `hcl` blocks of [kv-backend.md](../../docs/kv-backend.md#the-tokens-policy) and [admin-ui.md](../../docs/admin-ui.md#signing-in-through-the-kv-store) (a unit test keeps them identical), written for the mount `secret` and the prefix `agents/`.

You provide, in this directory and not in git: `ca/kv-ca.crt` (the store's CA certificate), `secrets/kv_role_id`, `secrets/kv_secret_id`, `secrets/ferrowarden_admin_key`, `certs/server.crt` and `certs/server.key`, and a `.env`. The guide shows how to make each.

CI brings this file up, unmodified, against a throwaway OpenBao on every pull request ([the deploy check](../../docs/cicd.md#deploy-check)).
