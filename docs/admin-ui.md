# Admin UI

This page describes the optional admin UI, the web interface for the operator of a Ferrowarden: how to turn it on and expose it safely, how sign-in works with each backend, and what each page does. It covers sign-in, a status page, **agent key management** (list, create, edit policy with a dry-run, revoke) and an **audit view**. Everything the UI does to keys goes through the same code as the [admin API](api-reference.md), so both behave identically.

The UI is **off by default**. When you turn it on, it listens on its own port, separate from the agent and admin API.

> **With the [KV backend](kv-backend.md) the UI signs in through the store**, not with a master password (a KV store has none): a userpass account of OpenBao or HashiCorp Vault, with login MFA, and a policy that says who may administer Ferrowarden. See [Signing in through the KV store](#signing-in-through-the-kv-store).

---

## What you get

- **Sign in with your Vaultwarden master password**, including two-step login (authenticator app, email code or YubiKey OTP). Vaultwarden itself checks the password; Ferrowarden has no password of its own to guard (unless you turn on [local accounts](#local-accounts), which are a file of accounts Ferrowarden does guard). With the KV backend, **sign in with an account of the store** (userpass, login MFA, a policy): [below](#signing-in-through-the-kv-store).
- A **status page**: vault locked or unlocked, vault backend, credential count, last sync, Ferrowarden version, whether this connection is HTTPS, whether the agent API listener serves TLS, agent key count, the **managed collection** (its name and id and whether it is usable, or that creating is off: [managed-credentials.md](managed-credentials.md)), whether payment cards are on, the **rotation reminders** (how many items are due within 7 days, overdue, or have a rotation pending for over a day, and when the daily check runs: counts only, never names; [managed-credentials.md](managed-credentials.md#rotation-reminders)), the [audit journal](events.md#the-audit-journal) and the [audit archive](audit-archive.md), security events dropped, the signed-in account and when your session ends. Three entries appear only when they apply: an **Internal CA** warning when the newest CA [ends within a year](operations.md#internal-ca-renewal), an **Unconfirmed saves** warning naming a store whose last save is [not confirmed on disk](operations.md#a-save-that-is-not-confirmed-on-disk), and **Disabled SSH targets** ([targets this version refuses to use](operations.md#ssh-targets-this-version-refuses-to-use), or that the targets could not be checked). A **Sign out** button.
- A **Notifications** section on the status page: which [push notifiers](notifications.md) are enabled (type and host only, never the URL or a token), which categories they cover, the counters (sent, failed, suppressed by the rate limits, dropped) and a **Send test notification** button that sends one test message to every sender and shows what each answered. It is a POST with the CSRF token and the same-origin check, needs no recent sign-in (it changes nothing), and accepts one test every 10 seconds.
- **Keys, policy editor and audit pages**, described under [Managing keys](#managing-keys) and [Audit view](#audit-view).
- No JavaScript, no external scripts, fonts or CDNs. Works at phone width and follows your system's light or dark setting. See [Appearance](#appearance).

The UI accepts the vault master password, so it is the most sensitive part of Ferrowarden. Read [What the UI does with your password](#what-the-ui-does-with-your-password) and the [threat model](security.md#16-the-admin-web-ui) before exposing it.

---

## Appearance

The UI follows the Ferrowarden brand kit: Paper and Deep Iron surfaces, Steel and Mist text, with copper kept for the mark, focus rings and small highlights. The **theme follows your system** (`prefers-color-scheme`); there is no toggle, because there is no JavaScript to remember one. The font is Inter, served from the UI's own origin together with the icons (`/ui/static/`, no session needed, cached for a day), so nothing is fetched from a third party and the browser never needs an outside connection to draw a page. Inter is under the SIL Open Font License (`src/ui/assets/fonts/OFL-Inter.txt`).

The layout is made for phones as well as desktops:

- The header shows the mark, the name and an "Admin" label; below about 720 px the navigation moves to its own row with 44 px tap targets, and a long account email is cut with an ellipsis instead of pushing the layout.
- The keys list becomes one card per key below about 720 px, and the audit list one card per event below about 1120 px (it has more columns). Wide screens keep a real table. Ids, request ids, URLs, patterns and placeholders wrap; they are never cut off.
- The audit filters, the key editor (the method checkboxes wrap in a grid, the action buttons wrap) and the Check policy results fit the screen without sideways scrolling.

The pages are served under the content security policy listed in [Sessions, CSRF and cookies](#sessions-csrf-and-cookies). Nothing inline is allowed: no `style=` attributes and no `<style>` blocks.

---

## Enabling it

Set `ui.bind` (an address and port). Empty, the default, means the UI is disabled.

```toml
# ferrowarden.toml
[ui]
bind = "0.0.0.0:3001"
```

or in the environment (`docker-compose.yml`):

```yaml
FERROWARDEN_UI__BIND: "0.0.0.0:3001"
```

| Config key | Environment variable | Default |
|---|---|---|
| `ui.bind` | `FERROWARDEN_UI__BIND` | *(empty: UI disabled)* |
| `vault.url` (was `ui.vaultwarden_url`) | `FERROWARDEN_VAULT__URL` | `https://vaultwarden` |
| `vault.ca_file` (was `ui.vaultwarden_ca_file`) | `FERROWARDEN_VAULT__CA_FILE` | *(empty; the Compose files set `/ca-public/ca.crt`)* |
| `ui.insecure_http` | `FERROWARDEN_UI__INSECURE_HTTP` | `false` |
| `ui.session_idle_minutes` | `FERROWARDEN_UI__SESSION_IDLE_MINUTES` | `15` |
| `ui.session_max_hours` | `FERROWARDEN_UI__SESSION_MAX_HOURS` | `8` |
| `ui.kv_login_mount` (KV backend only) | `FERROWARDEN_UI__KV_LOGIN_MOUNT` | `userpass` |
| `ui.kv_require_mfa` (KV backend only) | `FERROWARDEN_UI__KV_REQUIRE_MFA` | `true` |
| `ui.local_accounts` | `FERROWARDEN_UI__LOCAL_ACCOUNTS` | `false` (see [Local accounts](#local-accounts)) |
| `ui.local_accounts_file` | `FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE` | `ui_accounts.json` next to the approver store |

The two `ui.vaultwarden_*` names still work as deprecated aliases (a warning is logged); `vault.*` is also how the native vault backend reaches Vaultwarden ([native-vault.md](native-vault.md)). The status page shows the vault backend in use.

The two `ui.kv_*` settings apply only with `vault.backend = "kv"` and are checked at startup: `kv_login_mount` is the path of the userpass auth method (the same path rules as `vault.kv.mount`), and setting either to something other than its default with the native backend is a startup error. See [Signing in through the KV store](#signing-in-through-the-kv-store). `ui.local_accounts` and `ui.local_accounts_file` work with either backend; read [Local accounts](#local-accounts) before switching them on.

Then publish the port. In `docker-compose.yml` the mapping is commented out; for a reverse proxy on the same host, bind it to loopback:

```yaml
ports:
  - "127.0.0.1:3001:3001"
```

The UI is a **separate server**. The agent and admin API is never reachable on the UI port and the UI is never reachable on the API port, so an agent that can reach `:3000` cannot reach the sign-in page. Both listeners stop together on SIGTERM.

At startup the `startup` event records `ui_enabled`, `ui_tls` and `ui_insecure_http`.

### How Ferrowarden trusts Vaultwarden

The sign-in talks to Vaultwarden over HTTPS at `vault.url` (host `vaultwarden` on the `vault-internal` network: the `traefik` terminator in front of Vaultwarden, [tls.md](tls.md#the-terminator-in-front-of-vaultwarden)). That certificate comes from the stack's private CA, so Ferrowarden needs the CA certificate. It must **not** get the CA private key: anyone who holds the key can issue a certificate for `vaultwarden` and capture the master password.

So the `internal-certs` one-shot copies **only `ca.crt`** into a second volume, `internal-ca-public`, and Ferrowarden mounts that read-only at `/ca-public`. The `internal-pki` volume, which holds `ca.key`, is never mounted into Ferrowarden:

```sh
# The ferrowarden image has no shell or ls: list the volume with a throwaway container
# (the volume name is prefixed with your Compose project name).
docker run --rm -v ferrowarden_internal-ca-public:/ca-public:ro busybox ls -l /ca-public
# -rw-r--r-- 1 root root 639 ... ca.crt        <- and nothing else
```

The copy runs on every `docker compose up` (the one-shot is re-run), so an existing deployment gets the new volume the next time you start the stack, and a regenerated CA is picked up. The file is world-readable (`0644`) because Ferrowarden runs as UID 999; the key stays `0600` in `internal-pki`. When `vault.ca_file` is set, that CA is the **only** trust anchor for the Vaultwarden connection (the public roots are not used); certificate verification is never disabled.

If you run Ferrowarden without Docker, point `vault.ca_file` at your CA certificate, or leave it empty when Vaultwarden has a publicly trusted certificate. `vault.url` must be `https://` (plain `http://` is accepted for loopback addresses only, for tests).

---

## HTTPS is required

A request counts as **secure** if

- the UI listener itself serves TLS (`tls_enabled = true`: the UI uses the same certificate as the API), **or**
- the TCP peer is in `trusted_proxies` and its `X-Forwarded-Proto` is `https` (the rightmost value: the proxy nearest to Ferrowarden).

`X-Forwarded-Proto` from any other peer is ignored, because a client could send it.

If a request is not secure, every UI page except the static files (stylesheet, font, icons) answers `400` with a plain page explaining how to fix it. **The sign-in form is never rendered.** The refusal is a `ui_login` event with reason `insecure_transport`, throttled to one per 30 seconds (with a `suppressed` count).

Cookies are always `Secure`; browsers accept `Secure` cookies on `http://localhost`.

### Behind a reverse proxy (Pangolin and similar)

1. Terminate TLS at the proxy and forward to `ferrowarden:3001`.
2. Add the proxy's address to `trusted_proxies` (`FERROWARDEN_TRUSTED_PROXIES`, for example `172.17.0.1`). This is the same setting that makes `X-Forwarded-For` trusted for the client IP, which the lockouts below key on. Without it every client looks like the proxy and one attacker could lock everybody out.
3. Make the proxy send `X-Forwarded-Proto: https` (most do by default) and the original `Host` or `X-Forwarded-Host`. For the same-origin check, Ferrowarden compares the browser's `Origin` with `https://<Host>`; behind a trusted proxy it uses `X-Forwarded-Host` first when there is one.
4. Put the UI behind the proxy's own authentication if you can (an SSO rule, an IP allow-list). The master-password sign-in is a second layer, not a reason to expose the page to the internet. Do **not** add the UI path to an "authentication bypass" rule meant for the agent API.

Pangolin: create a resource that targets `http://ferrowarden:3001` (or `https://` when `tls_enabled`), enable its authentication, and make sure Ferrowarden's container sees the proxy's address as the TCP peer, then list that address in `trusted_proxies`.

### Local testing without TLS

`ui.insecure_http = true` serves the form over plain HTTP. Ferrowarden logs a startup warning and the `startup` event records it. Use it only on a machine you control (`docker-compose.test.yml` sets it for the integration tests).

---

## Signing in

`GET /ui/login` shows one field, the master password. There is **no email field**: Ferrowarden signs in as the account it already serves (the email the vault backend reports), and only that account.

What happens when you submit:

1. The request is checked: same-origin proof, CSRF token, then the **lockouts** (below). Nothing else runs if a check fails.
2. Ferrowarden asks Vaultwarden for the account's KDF settings (`prelogin`) and **bounds** them (PBKDF2 5 000 to 2 000 000 iterations; Argon2id 16 to 1024 MiB, 2 to 10 iterations, 1 to 16 lanes). Anything outside is refused, so a compromised server cannot make Ferrowarden burn CPU or memory.
3. It derives the Bitwarden login hash on a blocking thread, wipes the password, and sends **the hash** (not the password) to `POST /identity/connect/token`, exactly as the Bitwarden clients do.
4. Vaultwarden's answer decides: success, two-step required, wrong password, or an upstream problem.

On success Ferrowarden **drops Vaultwarden's response unread**: the access and refresh tokens and the encrypted vault keys in it are never deserialised or stored. All that survives is a Ferrowarden session.

### Two-step login

Supported second factors:

| Provider | Supported |
|---|---|
| Authenticator app (TOTP) | yes: a 6 to 8 digit code |
| Email code | yes: **Send code** asks Vaultwarden to email it; at most one request per minute |
| YubiKey OTP | yes: the 44-character code the key types |
| WebAuthn / FIDO2 | no: browsers bind it to Vaultwarden's own origin, so it cannot work here |
| Duo | no |
| Recovery code | no, deliberately: a successful recovery login **deletes all two-step providers** on the account |

If the account has none of the supported ones, the page says so. Add an authenticator app, an email address or a YubiKey to the account (in the web vault) to use the UI.

The pending sign-in (your verified password hash, waiting for the code) is kept in memory for **3 minutes** (Vaultwarden's own window), is bound to your client IP, allows **3 wrong codes**, and exists **once per account**: starting a new password sign-in for the same account replaces its older one, and never touches another account's. At most 16 accounts can be mid-sign-in at once; a 17th password step is refused (`429`, `login_locked_out` event, "Too many sign-ins are waiting") until one finishes or expires, and no one else's pending sign-in is dropped to make room. It is wiped on success, on the third wrong code and on logout. Expiry is checked lazily, not by a timer: an expired pending sign-in is dropped (and wiped) at the next request that presents its pending cookie, or when the next password sign-in needs the room. The password and hash never go into a cookie, form field or URL: the browser only holds a random id (`__Host-fw_pending`).

Codes are format-checked locally before anything is sent; a malformed code costs no attempt.

### The new-device email

Vaultwarden can email you when a new device signs in. Ferrowarden registers one device, `ferrowarden-admin-ui` (device type 22), with an identifier derived from the account email, so it stays the same across restarts and you get **at most one** such email, not one per sign-in. (That the email is sent once per device is Vaultwarden's behaviour, which this repository does not test.)

---

## Signing in through the KV store

With `vault.backend = "kv"` there is no master password, so the sign-in page asks for a **username and a password** and checks them with the store itself: a userpass account of OpenBao or HashiCorp Vault (the page says which: "Sign in with your OpenBao account"). Everything else about the sign-in is the same as above: the same routes (`/ui/login`, `/ui/login/2fa`), the same lockouts, one verification at a time, CSRF, same-origin proof and cookies.

What happens when you submit, in this order:

1. The request is checked: same-origin proof, CSRF token, the strict form (`csrf`, `username`, `password`, `next`), then the **lockouts**. An empty field is a `400` and is not counted. A username that is not 1 to 64 characters from `A-Z a-z 0-9 . _ @ -` (and not `.` or `..`) is refused here, with the message and the count of a wrong password, **before anything is asked of the store**: a password typed into the username box is never sent, logged or recorded.
2. `POST v1/auth/<ui.kv_login_mount>/login/<username>` with the password. The call carries **no token** (never Ferrowarden's own) and goes through the same TLS client as the backend: its CA is the only trust anchor, no proxy, no redirects, and the namespace header when `vault.kv.namespace` is set. A `400` or `403` is a wrong password (`invalid_credentials`, counted towards the lockouts); a `429` or any other failure is the store's, not yours, and is not counted. What the store says is never shown or put in an event.
3. If the store asks for **login MFA**, the page asks for the code of the authenticator app (below). If it does not, the sign-in is refused unless you set `ui.kv_require_mfa = false`.
4. The token the store issued is used **once**: `POST v1/sys/capabilities-self` for the sentinel path (below). It must include `update` (or `root`). Otherwise the answer is `403`, the event says `not_authorized` with the account, and the attempt counts towards the lockouts.
5. **Then, in every case, the token is revoked** (`POST v1/auth/token/revoke-self`) before Ferrowarden replies. Ferrowarden **keeps no token**: the session proves that the store accepted the sign-in, as the native sign-in does. (This is stricter than holding the token until sign-out: nothing a memory dump or a bug could find, and a signed-out or expired session leaves nothing behind in the store.) If the revoke itself fails, a warning is logged: the sign-in goes on if it succeeded and is refused if it did not; the token ends with its own lease.

### Who may sign in: the sentinel policy

Being able to log in to the store is not enough: the account must be allowed to **`update` a sentinel path** under the KV mount and prefix Ferrowarden uses, `<mount>/data/<prefix>.ferrowarden-admin`. The secret does not have to exist: the answer comes from the policy. Nothing is ever read from or written to it. Write a policy that grants only that:

```hcl
# ferrowarden-ui-admin: may administer Ferrowarden through the admin UI.
# Replace secret/ and agents/ with vault.kv.mount and vault.kv.prefix.
path "secret/data/agents/.ferrowarden-admin" {
  capabilities = ["update"]
}
```

```sh
vault policy write ferrowarden-ui-admin ferrowarden-ui-admin.hcl
vault write auth/userpass/users/alice password=@alice-password token_policies=ferrowarden-ui-admin
```

(`bao` instead of `vault` for OpenBao.) The account's token also needs the store's `default` policy (the default for a token): it is what lets the token ask `sys/capabilities-self` and revoke itself. A user whose token has `token_no_default_policy` cannot be authorised. Give the policy only to the people who may administer Ferrowarden; the policy that **Ferrowarden itself** signs in with ([kv-backend.md](kv-backend.md#the-tokens-policy)) is a different one and is never given to a person.

> **Warning: a policy for people who edit agent secrets can make them administrators.** A policy that grants `update` on the secrets under the prefix, such as
>
> ```text
> path "secret/data/agents/*" {
>   capabilities = ["create", "read", "update", "delete"]
> }
> ```
>
> also matches `secret/data/agents/.ferrowarden-admin`. A trailing `*` in a policy path matches any suffix, a name that starts with a dot included, and Ferrowarden asks only whether the token may `update` the sentinel path, so every holder of that policy can sign in to the admin UI. Do not give a policy like that to anyone you do not mean to make a Ferrowarden administrator. To keep the editors out, add a rule that denies the sentinel path to the editors' policy:
>
> ```text
> path "secret/data/agents/.ferrowarden-admin" {
>   capabilities = ["deny"]
> }
> ```
>
> The `deny` capability takes precedence over every other capability for the same path, in any policy attached to the token (the policy documentation of [OpenBao](https://openbao.org/docs/concepts/policies/) and [HashiCorp Vault](https://developer.hashicorp.com/vault/docs/concepts/policies) both say so). Put it in the editors' policy or in a policy given only to them, and never give it to an administrator, whose own `update` it would also cancel. The other way is to write the editors' paths without a pattern that reaches the sentinel, for example `secret/data/agents/svc-*` for names that start with a fixed word. Ferrowarden cannot check this for you: test it with `vault token capabilities` (or `bao token capabilities`) on an editor's token and the sentinel path, which must not list `update`.

### Login MFA

Ferrowarden requires the account's sign-in to go through the store's **login MFA** with **one TOTP method**: the page then asks for the code of the authenticator app, in one field. `sys/mfa/validate` is called with the request id the login returned, the method's id and the code, and **without a token**: the request id is what ties the call to the login (checked against OpenBao 2.7.3, the version CI tests; the call is the same in the HashiCorp Vault API documentation). The pending sign-in is the same as for Vaultwarden: 3 minutes, your client IP, **3 wrong codes**, one at a time, wiped on success and expiry. It is kept per username (case folded), so another account of the store that repeats its own password step cannot replace yours; the limit of 16 at once applies as above. A code is 6 to 8 digits; a malformed one costs no attempt. A TOTP code can be used once: the store refuses a second sign-in with the same code, so wait for the next one.

What the login MFA of the account may ask for: **exactly one** login enforcement may apply to the account, and it must list **exactly one** TOTP method. With two enforcements the store checks the code once for each, and a TOTP code can be used once, so the second check rejects a correct code as a replay; that holds even when both enforcements name the same method. An account whose login needs anything else (Duo, Okta, PingID, two TOTP methods, two enforcements) is refused with the same message as an account with an unsupported second factor (`two_factor_required`, `422`).

Setting it up, for one user (`vault` or `bao`; the API is the same on both):

```sh
# 1. A TOTP method (it prints method_id).
vault write identity/mfa/method/totp issuer=Ferrowarden period=30 key_size=20 algorithm=SHA1 digits=6

# 2. The user's entity, and its alias on the userpass mount.
vault write -field=id identity/entity name=alice            # prints the entity id
vault write identity/entity-alias name=alice canonical_id=<entity id> \
    mount_accessor="$(vault read -field=accessor sys/auth/userpass)"

# 3. The user's TOTP secret: the url is shown once, for an authenticator app.
vault write -field=url identity/mfa/method/totp/admin-generate method_id=<method id> entity_id=<entity id>

# 4. Require the method at login for these entities (a JSON body: it takes lists).
echo '{"mfa_method_ids": ["<method id>"], "identity_entity_ids": ["<entity id>"]}' |
    vault write identity/mfa/login-enforcement/ferrowarden-ui -
```

### `ui.kv_require_mfa`

`ui.kv_require_mfa` defaults to **`true`**: a sign-in that completes without a login-MFA step is refused (`403`, reason `second_factor_missing`) and its token is revoked. That is how a missing enforcement shows: an account that should have a second factor and has none cannot sign in, instead of signing in with a password alone. Setting it to `false` lets a password alone sign in, logs a **startup warning**, and the `startup` event records `ui_kv_require_mfa: false`. Do that only if the store's own policy (a Sentinel or an enforcement on the whole mount) keeps the second factor for you.

### What is recorded

Every `ui_login` event has `details.method`: `kv_userpass` here (`vaultwarden` for the master password). On a success and on a `not_authorized` refusal (the password was right) it also has `details.account`, the username. **Never on another failure**: the username is not shown in a failure that may have been a password typed into the wrong box. The reasons the KV sign-in adds are `second_factor_missing` and `not_authorized` (see [events.md](events.md)). The session shows the username in the navigation and records it, as `name (kv)`, as the approver of a decision made in the UI (`approval_granted` `details.approver`, `approver_enrol` `details.by`), where the Vaultwarden sign-in records the vault account's email. A local account is recorded as `name (local)`, so the two kinds are told apart.

A stale sign-in (the [ten-minute window](#recent-sign-in-for-sensitive-actions)) sends the browser back to the form of the method that signed it in, and brings it back to the page it wanted.

---

## Local accounts

> **Local accounts are less secure than signing in through the vault, and are not the recommended setup.** They exist for deployments that have no other way to sign in. They are **off by default**, and every page they touch says so.

With `ui.local_accounts = true` (either backend) the UI also accepts a **local account**: a name, a password and the code of an authenticator app, kept in a file of Ferrowarden's own. Why it is weaker than the vault sign-in:

- The vault (Vaultwarden, OpenBao, HashiCorp Vault) has its own lockouts, audit trail and policy for its accounts, and a person's access there ends when the account does. A local account is a second list of people, in a file on the data volume, that you have to keep.
- The file holds a password hash **and the TOTP secret**, which the server needs in a usable form: it is **not encrypted at rest**. Whoever can read the volume can try passwords offline and, with the secret, make codes. (The approvers' secrets have the same property: [read-write-credentials.md](read-write-credentials.md).)

What it does to keep the risk down:

- The password is stored as an **Argon2id** hash (m = 64 MiB, t = 3, p = 1, a random salt), checked on a blocking thread under the sign-in gate (one verification at a time). A name that does not exist costs the same hash, against a fixed dummy, so the time taken does not say which names exist.
- The second factor is mandatory: a TOTP code (SHA-1, 6 digits, 30 seconds, the step before and after accepted, compared in constant time), and **a code works once**: the step of the last accepted code is kept in the file, also across a restart.
- The [lockouts](#lockouts), the sign-in gate, the CSRF token, the same-origin proof and the `__Host-` cookies are the ones of the other sign-ins, shared. Every way of failing (unknown name, wrong password, wrong code, a replayed code, a name or a code of the wrong shape) gives the **same page** (`401`, "Invalid password or code.") and counts as **one** failure. The event says `invalid_credentials` for all of them, and never carries the name.
- The file is JSON, mode 0600, written atomically under a file lock ([the approver store's code](read-write-credentials.md)). A file that is there and is not valid, or that holds a hash that is not Argon2id with exactly those parameters, stops the start. It may not be the key file or the approver store: that is a startup error.

### Settings

| Config key | Environment variable | Default |
|---|---|---|
| `ui.local_accounts` | `FERROWARDEN_UI__LOCAL_ACCOUNTS` | `false` |
| `ui.local_accounts_file` | `FERROWARDEN_UI__LOCAL_ACCOUNTS_FILE` | `ui_accounts.json` in the directory of the approver store (itself next to `keys_file`) |

With neither `keys_file` nor `local_accounts_file` there is no file: the store is in memory, and the command line below cannot reach it. Keep `keys_file` on a volume, as for the approvers.

### The command line

Accounts are made, listed and removed from inside the container, like [approvers](read-write-credentials.md#approvers-and-their-codes); there is no admin API and no page for it.

```bash
# The password is read from standard input (one line, at least 12 characters),
# never from an argument, so it stays out of the process list and the shell history.
printf '%s\n' "$PASSWORD" | docker compose exec -T ferrowarden /app/ferrowarden ui-account add alice
docker compose exec ferrowarden /app/ferrowarden ui-account list
docker compose exec ferrowarden /app/ferrowarden ui-account remove alice
```

`add` prints the `otpauth://` link on **stdout, once** (add it to an authenticator app: SHA-1, 6 digits, 30 seconds) and its instructions on stderr. The name follows the same rule as a KV username: 1 to 64 characters from `A-Za-z0-9._@-`. The store holds up to 32 accounts. The commands work whether or not `ui.local_accounts` is on; when it is off, they say so on stderr.

### Signing in

The usual sign-in page then shows the warning and a link, **Sign in with a local account**, to `GET /ui/login/local`: one form with the username, the password and the authenticator code. The route exists only when `ui.local_accounts` is on; otherwise it is a `404`. The POST runs in the usual order: same-origin proof, CSRF token, the strict form (`csrf`, `username`, `password`, `code`, `next`), the lockouts, empty or malformed fields (a `400` for an empty one, not counted), the sign-in gate, the Argon2id check, and then the code. A session of this kind shows the username in the navigation, records it as the approver of a decision made in the UI, and sends a stale sign-in (the [ten-minute window](#recent-sign-in-for-sensitive-actions)) back to `/ui/login/local`.

### What it warns about

- A **startup log warning**, and `ui_local_accounts: true` in the `startup` event (`false` when they are off, or the UI is).
- A **banner** on every signed-in page and on both sign-in pages: "Local accounts are on. They are less secure than signing in through the vault and are not the recommended setup."
- `ui_login` events with `details.method` `local`, and `details.account` on a success only.

---

## Lockouts

Vaultwarden allows a burst of 10 logins per source IP, and **every** attempt Ferrowarden makes comes from one container IP. An attacker who hammered the UI could use up that budget and lock you out of your own vault. So Ferrowarden stops attackers first:

- **Per client IP:** 5 failures (wrong password or wrong second-factor code) within 15 minutes lock that IP for 15 minutes.
- **Global:** 10 failures within 15 minutes, from all IPs together, refuse **every password submission** for 15 minutes. A second-factor code for an already-pending sign-in is still accepted (its password was right), but its failures count towards both limits.

Both are checked **before** any key derivation or upstream call, so a locked-out request costs Vaultwarden nothing. A password submission is checked a second time once it has taken the one place for verifying (the sign-in gate), and the gate is not given up until the outcome of a failed attempt is counted, so a request that passed the first check just before another one's failure was counted is still refused: no attempt gets in over the limit. The page says only "invalid password or code" or "too many attempts"; the event says which limit applied (`details.scope`: `ip` or `global`). Tables are in memory, pruned, and capped.

The global limit means 10 bad guesses can block your own sign-in for 15 minutes; that is the price of protecting Vaultwarden's budget. Waiting it out, or restarting Ferrowarden, clears it. Failures caused by Vaultwarden itself (rate limited, unreachable) do not count.

---

## Sessions, CSRF and cookies

- Sessions live **in memory** (lost on restart; sign in again). The id is 32 random bytes from the OS RNG; only its **SHA-384** is stored, so a memory dump holds no usable cookie.
- Idle timeout `session_idle_minutes` (15), absolute limit `session_max_hours` (8), at most **8** concurrent sessions (the oldest is evicted). Signing in always issues a **new** id and ends the session the browser presented.
- Cookies: `__Host-fw_session`, `__Host-fw_pending`, `__Host-fw_login`: `HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain` (the `__Host-` prefix makes a browser refuse them otherwise, so a sibling subdomain cannot plant one). The session cookie has no `Max-Age`, so it dies with the browser.
- **Every POST** needs a CSRF token in a hidden `csrf` field, compared in constant time, **and** a same-origin proof: `Sec-Fetch-Site: same-origin`, or, when the browser sent no `Sec-Fetch-Site`, an `Origin` equal to the request's own origin. A POST with neither is refused. Signed-in pages use a per-session token; the sign-in forms use a pre-session token (double-submit: a random value in `__Host-fw_login` and in the form). A refusal is `403`, a `request_rejected` event, and nothing reaches Vaultwarden.
- Form bodies are parsed strictly: unknown or repeated fields, bad encodings and bodies over the limit are `400`. The limit is 8 KiB for the sign-in, two-step, sign-out and link-page forms, and 160 KiB for the key, policy, approval and approver forms.
- Every response carries `Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (no scripts at all, nothing inline), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store` (the static files, such as the hashed stylesheet, are cacheable for a day) and, on HTTPS, `Strict-Transport-Security`.

---

## What the UI does with your password

| Secret | Handling |
|---|---|
| Master password | Parsed straight into a `Zeroizing<String>`, moved into the key-derivation thread, wiped when that returns. Never logged, never in an event, never in a cookie, form field or URL. |
| Derived master key, login hash | `Zeroizing` buffers; the master key is wiped as soon as the hash exists. The hash is kept only inside a pending two-step login (wiped on removal) and is sent to Vaultwarden over HTTPS. The request body that carries it (and the second-factor code) is built in a wiped buffer, sized so that it is never moved; the HTTP library holds its own copy of the bytes it writes. |
| Vaultwarden tokens and vault keys | Never read: a successful response is dropped unread. |
| Vaultwarden error text | Never shown and never put in an event (a failed TOTP message contains the server time and IP). It is written to the server log at **debug** level only. |
| Session id, CSRF token | Random, OS RNG. Only the SHA-384 of the session id is stored. Never logged. The CSRF token is rendered into its own form, which is how CSRF protection works. |

The request body is read into a buffer Ferrowarden owns and wipes, but the HTTP stack's own read buffers (hyper, the TCP stack) are outside its control, as is any swap or core dump of the host. Run Ferrowarden with swap disabled or encrypted if that matters to you.

---

## Managing keys

All pages need a session. Every POST needs the per-session CSRF token and the same-origin proof, and its form is parsed strictly: a field that is not part of the form, or one given twice, is a `400`. The header navigation (Status, Keys, Approvals, Approvers, Audit, the signed-in account, Sign out) is on every signed-in page and marks the current page with `aria-current="page"`.

| Page | What it does |
|---|---|
| `/ui/keys` | Table of keys sorted by name: name, short id, created, methods, credential patterns (first three, with a count) and links to view/edit and revoke. |
| `/ui/keys/new` | **Create** (needs a recent sign-in). Name (1 to 128), credential patterns (one per line, blank lines ignored, each trimmed), optional patterns of credentials that need [approval](approvals.md), optional patterns of credentials the key may **create** and of credentials it may **rotate** ([managed-credentials.md](managed-credentials.md)) and one checkbox per method (`m_GET` to `m_OPTIONS`) plus **All methods** (`*`). Validation errors (the same messages as the API) appear next to the form with your input kept. The form is single use, see below. |
| `/ui/keys/new/draft/{draft_id}`, `/ui/keys/{id}/draft/{draft_id}` | An **unsaved form restored after a sign-in**, see [Unsaved changes survive a sign-in](#unsaved-changes-survive-a-sign-in). |
| `/ui/keys/{id}` | The key and its saved policy, and the editor (below). |
| `/ui/keys/{id}/revoke` | **Revoke** (needs a recent sign-in): a confirmation page naming the key, then a POST. |

### The create form is single use

The create form carries a hidden `form_id`: 32 random bytes (base64url), issued when the form is shown, kept in your session (at most 8 outstanding; they end with the session) and used up by the POST that creates the key. If the same form is sent again, which is what reloading the token page and answering "resend" does, **no second key is created**. The answer is a page saying that the form was already submitted (or expired), that the token cannot be shown again and where to go next (`409`). A POST with a missing, unknown or foreign form id gets the same page. A submission that fails validation creates nothing and keeps its id, so you can fix the form and send it again.

### The token is shown once

A successful create renders the **token page directly in the response to the POST**, with the token in a read-only text field you can select and copy (there is no clipboard script). There is no redirect, so the token is in no URL, no history entry and no `Location` header; the response is `Cache-Control: no-store`. It is not stored: only its hash is kept, so after you leave the page the only remedy for a lost token is to revoke the key and create another. The token is never in an event, a log line, a later page or the audit view.

### The policy editor and Check policy

On `/ui/keys/{id}` the form is pre-filled with the saved policy and has three actions:

- **Check policy** (no recent sign-in needed): a dry run through the same preview as `POST /v1/admin/keys/{id}/preview`. It shows the saved and the draft policy, the credentials the draft **gains** and **loses** (highlighted), the full list of credentials the draft reaches with their ready-made `{{vault:...}}` placeholders and `bound_to` hosts (names only, never values), and the allowed methods. Nothing is saved, no value is read, nothing is sent. The form stays filled in so you can adjust and check again.
- **Check request** (also no recent sign-in): method, URL, headers (`Name: value` per line, at most 50, no repeated name in any letter case) and a body (sent as a raw string) are checked against the *draft* with the same logic as a real forward, minus the live connection. The page says Allowed or Denied with the status, the reason code and the message.
- **Save policy** (needs a recent sign-in): applies the draft with the shared patch. If the draft **gives the key more access** you first get a confirmation page with the differences and a **Confirm save** button (a POST carrying `confirm=1` and the same draft); a narrowing change saves directly and redirects to the key with a "Policy saved" notice. **A save is bound to the policy you were looking at**: the form and the confirmation page carry a fingerprint of the saved policy, and the save is refused (page shown again with "This key's policy was changed by someone else while you were editing. Review the current policy and save again.", status `409`, your draft still in the form) if anyone saved a different policy meanwhile, including between the confirmation page and your click on **Confirm save**. Nothing is overwritten without notice, and a confirmation cannot be applied to a policy you did not review. "More access" is judged conservatively and without the vault: a method the saved policy lacks, or a credential pattern the saved patterns do not cover (so `lab_a*` under `lab_*` is covered, `lab*` is not). That also catches a pattern that matches nothing yet but would match a credential added later.

The form also has the key's **approval patterns** ([approvals.md](approvals.md)): one per line, matched like the credential patterns. Removing a pattern, or narrowing one so that names it matched are no longer covered, counts as giving the key more access, so it asks for confirmation like a wider credential list does. **Check policy** lists the credentials the draft reaches that would need approval and why (the vault item's field, the key's patterns, or both).

The form also has the key's **create patterns** ("Credentials this key may create"): one per line, matched like the credential patterns. They name what the key may ask Ferrowarden to create in the managed collection, separate from the credential patterns and the methods. Adding a pattern, or broadening one, counts as giving the key more access and asks for confirmation. The key's page shows them next to the others, and so does **Check policy** (a preview of a create request is not offered: the list is shown as it is).

The form also has the key's **rotate patterns** ("Credentials this key may rotate"): one per line, matched like the credential patterns. They name the credentials in the managed collection whose password the key may ask Ferrowarden to rotate. Adding a pattern, or broadening one, asks for confirmation, like the create patterns, and the key's page and **Check policy** show them.

A key with no policy (written by release 0.1.0) is no longer supported: the key file is refused when it is loaded, and the error names the key. Remove its entry and [create a new key](operations.md#keys-created-with-010). In a policy, an empty list means none.

## Recent sign-in for sensitive actions

Creating a key, revoking one, saving a policy change, deciding an approval (approve, deny, revoke a grant), aborting a rotation, enrolling or removing an approver and resetting an approver's lock need a sign-in within the last **10 minutes** (the "sudo window"; not configurable). A session is created at sign-in and remembers when; activity keeps the session alive but never extends the window. Viewing, Check policy, Check request and the audit view do not need it.

It is enforced on **both the GET of the form and the POST**. If the sign-in is older, the browser is redirected to `/ui/login?m=sudo&next=<path>` with the message "Sign in again to continue". After a successful sign-in (password and second factor if required) a new session is created, as always, and the browser goes to `next`. A POST that arrives stale (for instance a save after a long pause) is not processed, but what you typed is kept, see below. Pages with sensitive actions show "Signed in N minutes ago" and whether the window is open.

### Unsaved changes survive a sign-in

When a **Save policy**, **Confirm save** or **Create key** arrives after the window ran out, Ferrowarden parks the draft instead of discarding it: for a save, the patterns, the methods and the request-check fields; for a create, the name, the patterns and the methods. It then redirects to `/ui/login?m=sudo&next=/ui/keys/{id}/draft/{draft}` (or `/ui/keys/new/draft/{draft}`). The `{draft}` part is a random 32-byte id, not your text, and the path passes the `next` rules below.

After you sign in (including the second factor) you land on that URL, which shows the editor **filled in with your changes but not saved**, with the notice "Your unsaved changes were restored. Review them and save again." Then the normal path applies: you save with a fresh sign-in, and a change that gives the key more access still asks for confirmation. **Nothing is ever saved automatically.**

The parked drafts live in memory only: at most 16, for 15 minutes, used up by the first visit, and **bound to your client IP**. A draft that is missing, expired, already restored, for another key or from another address is not an error: you get the normal editor (or a blank create form) with a notice that the unsaved changes could not be restored. They are lost on restart. The request-check fields are wiped from memory when the draft goes.

`next` is validated, on the way in and again before the redirect: it must start with `/ui/`, be at most 200 characters, and consist only of ASCII letters, digits and `/ _ - .`. That rules out schemes, hosts, `//`, backslashes, any percent-encoding (so `%2f%2f` cannot decode into something else), `.` and `..` segments, query strings, and the sign-in and static paths. Anything else becomes `/ui/`. The sign-in form carries it in a hidden field that is re-validated on submit; for a two-step login it is kept **server-side in the pending login**, and the second-factor form does not accept a `next` field at all.

## Approvals

The **Approvals** page (`/ui/approvals`) lists the requests waiting for your decision and the grants that are live. The navigation shows a count next to the link while something waits. See [approvals.md](approvals.md) for what approval is and how a credential gets marked.

| Page | What it does |
|---|---|
| `/ui/approvals` | Approvals waiting (agent key, kind (`forward`, `create`, `rotate`, `card_use` or `ssh_exec`), credentials, method, target and path (or, for a create or a rotation, the collection involved; for SSH, whether it is to run a command or write a file, and the SSH target), when asked, when it closes, a Review link), the **rotations in progress** (credentials of the managed collection whose rotation was started and not yet committed or aborted, each with an **Abort rotation** button (only where the abort would be accepted; otherwise "needs manual repair in Vaultwarden"), which needs a recent sign-in, tells you to check which password the service accepts first, and removes the pending new password without touching the current one, keeping the discarded value in the item's password history: [managed-credentials.md](managed-credentials.md#a-rotation-that-is-stuck)) and live grants (key, credentials with the vault item each covers, target, who approved, when it ends, a **Revoke** button). |
| `/ui/approvals/{id}` | One approval, as the agent sent it: key, each credential and why it needs approval (vault field, key policy), method, scheme, host and port, path, the **full URL with placeholders**, request id, asked and closes. **Approve** with a preset (5, 15, 60 or 240 minutes) or a number of minutes from 1 to `approval.max_grant_minutes`, or **Deny**. Needs a recent sign-in on the GET and the POST. A **create** approval shows instead what the agent asked to have created: the credential name, the username, the URLs, the character set and length, whether the new item will need approval too, and the managed collection. It has **Approve and create** and **Deny** and **no duration**: it covers that one credential. A **rotate** approval shows the credential name, the managed collection it is in, and the length and character set of the new password; it has **Approve and start the rotation** and **Deny** and **no duration** either. A **card use** approval says it is a payment card and shows the key, the card, which of its values the request uses, any other credentials it uses, the method, target, path, the [whole request](approvals.md#what-a-one-request-approval-shows) (full URL, headers, body, captures) and request id, with placeholders and never a value; a forward that needs approval for every use shows the same; it has **Approve this one request** and **Deny** and **no duration**, and no grant follows ([approvals.md](approvals.md#cards-every-use)). An **SSH** approval ([approvals.md](approvals.md#ssh-commands)) shows the target and its `user@host:port`, the rule and whether it is a read or a write, the profile and the credentials. A one-request approval also shows the command's arguments and stdin as sent, and the plan for a `bind_file` rule. A read rule held only by its credentials gives a **timed grant**, with a duration. A write rule, or a credential that needs approval for every use (a card too), gives **Approve this one command** and no duration. A file write (`POST /v1/ssh/write-file`) has no rule or profile: it shows the path, mode, owner, group and template, and gives **Approve this one write**. Forward, card use and SSH approvals (not create or rotate) also have an optional **Not before** time, read in `approval.time_zone` and at most 24 hours ahead ([approvals.md](approvals.md#time-conditions)). |
| `/approvals/{id}?k=<token>` | The short link (what the prompt's link is: `<ui.public_url>/approvals/<id>?k=<token>`). It redirects to `/ui/approve/{id}?k=<token>` below, carrying the token on (only a value that is shaped like a token: nothing else of the query is repeated). Without a token it redirects to the page without one, which answers as for an approval that is not there. |
| `/approvals` | A short link to `/ui/approvals`; it needs a session like everything else. |
| `/ui/approve/{id}?k=<token>` | **The page behind a notification link. It needs no sign-in, and it needs the approval's link token as well as its id** (the agent is told the id of its own approval, so the id opens nothing). The same facts as `/ui/approvals/{id}`, SSH ones included (never a value), and a form: the approver's name, the current code from their authenticator app, and the same duration choice and **Not before** field as `/ui/approvals/{id}`. The link alone approves nothing; a right code does. The form sends the link token back in its body, has its own token (bound to that approval, 15 minutes) and needs the same-origin proof; **Deny** is offered without a code. Served only while the approval is pending and the token is its own: anything else (an unknown id, a missing or wrong token, a decided approval) is one neutral "no longer pending" page. A missing or wrong token never reaches the code check and costs no approver anything; it costs the client address one request of the page's rate limit. Wrong codes count towards a lockout (5 per client address and 10 in all, in 15 minutes). See [approvals.md](approvals.md#deciding). |

Approve, Deny and Revoke are POSTs with the session's CSRF token and the same-origin proof, parsed strictly like the key forms. A request that is already decided, expired or cleared answers `409` and changes nothing. The approver recorded is the vault account you signed in as: approving here asks for no code, because the sign-in is the proof. The page never shows a credential value: none has been read.

## Approvers

The **Approvers** page (`/ui/approvers`) is where the people whose one-time code an approval through the admin API or a notification link needs are enrolled ([read-write-credentials.md](read-write-credentials.md#approvers-and-their-codes)). It lists their names and the dates they were enrolled, never a secret. **Enrol** takes a name (1 to 64 letters, digits, `-`, `_` or `.`) and answers with the `otpauth://` link and the secret **once**: add it to an authenticator app (time-based, SHA-1, 6 digits, 30 seconds) before leaving the page, because it cannot be shown again. This build draws no QR code (it has no QR library): the link and the secret are shown as text, which every authenticator app can take. **Remove** ends an approver's codes at once.

Enrolling, removing and resetting a lock need a sign-in within the last 10 minutes (on the page and on every POST), the session's CSRF token and the same-origin proof. **There is no admin API for any of it**: with the admin key alone nobody can make an approver, and nobody can clear an approver's lock. The other way is `ferrowarden approver add NAME` (or `unlock NAME`) inside the container.

An approver that ten wrong codes within 30 days have locked is marked on the list, with a **Reset lock** button (`POST /ui/approvers/{name}/unlock`). It clears the lock and the record of wrong codes, so the approver accepts codes again and has its ten again; only press it once you know the wrong codes were not a guesser's, or have dealt with the guesser. The reset is an `approver_unlocked` event with your account.

## Audit view

`/ui/audit` lists the security events held in the in-memory ring buffer (the same data as `GET /v1/admin/audit`), newest first. Filters are GET parameters: `action` (a select of the known actions), `outcome` (`success`, `failure`, `unknown`), `key` (a key id or name, exact), `ip` (exact) and `limit` (25, 100 or 500; default 100). The query is parsed strictly: an unknown or repeated parameter, or a value that is not allowed, is a `400`. Columns: time, action, outcome (with the reason below it), key name and source IP, method and target host with the status, request id, and a `<details>` disclosure with the event as pretty-printed JSON. Everything is HTML-escaped (the JSON sits in a `<pre>`). Reading it emits an `audit_read` event. For history beyond the buffer use the [event sinks](events.md#sinks-and-configuration).

### Rendering safety

Every value comes through an auto-escaping template: key names, credential names, field names and placeholders (which can contain quotes, `<` and spaces), and event contents are never trusted. There is no JavaScript at all and the content security policy is unchanged.

## What is logged

Every UI action is a [security event](events.md) with a request ID and the client IP:

| Event | Meaning |
|---|---|
| `ui_login` | Sign-in attempt. Outcome `success`, `failure`, or `unknown` for step one of two-step. Reasons: `invalid_credentials`, `two_factor_required`, `two_factor_failed`, `login_locked_out`, `upstream_rate_limited`, `upstream_error`, `insecure_transport`, and with the KV backend `second_factor_missing` and `not_authorized`. `details.method` (`vaultwarden` or `kv_userpass`), `details.provider` for second-factor steps, and `details.account` (the KV username) on a success and on `not_authorized` only |
| `ui_two_factor_email_sent` | A code was requested (or the request failed) |
| `notify_test` | The Send test notification button was used (`details.via` is `ui`; outcome `failure` if a sender did not accept it) |
| `ui_logout` | Signed out |
| `ui_session_expired` | An expired session was detected |
| `key_create`, `key_revoke`, `key_policy_change`, `policy_preview`, `key_list`, `audit_read` | The same events as the admin API, with `ferrowarden.details.via` set to `"ui"` (the API sets `"api"`), so a SIEM can tell them apart. Never a token |
| `approval_granted`, `approval_denied`, `grant_revoked` | A decision on the Approvals pages, with `details.approver` (the vault account's email, or `name (kv)` / `name (local)`) and `details.via` `"ui"`. From the notification-link page, `details.via` is `"link"` and `details.approver` the approver's name (a refused code is the same event with outcome `failure`) |
| `approver_enrol`, `approver_remove`, `approver_unlocked` | An approver enrolled or removed, or a lock reset, on the Approvers page, with `details.approver` (the name), `details.by` (the signed-in account, as above) and `details.via` `"ui"`. Never a secret |
| `credential_rotate_abort` | An **Abort rotation** on the Approvals page, with `details.by` `"admin"`, `details.approver` and `details.via` `"ui"` |
| `request_rejected` | A UI POST refused for CSRF or origin (`details.error`: `csrf_check_failed`, `origin_check_failed`) |

Events never contain the password, the hash, a code, a token, a cookie or anything Vaultwarden said. The [SIEM examples](../examples/siem/README.md) have Wazuh rules and a LogQL query for them.

---

## Routes

Every path the UI serves, on `ui.bind`. The sections above describe what each page does; a unit test keeps this table and the router in step. Every `POST` needs a session, the per-session CSRF token and the same-origin proof, except the sign-in forms (which have their own login token) and the notification-link page (its own form token).

| Path | Methods | What |
|---|---|---|
| `/` and `/ui` | `GET` | Redirect to `/ui/` |
| `/ui/` | `GET` | The status page (vault, notifications, rotations), or the sign-in when there is no session |
| `/ui/login` | `GET`, `POST` | [Signing in](#signing-in) |
| `/ui/login/2fa` | `GET`, `POST` | [Two-step login](#two-step-login) |
| `/ui/login/local` | `GET`, `POST` | [Local accounts](#local-accounts) sign-in; only when they are on, a `404` otherwise |
| `/ui/logout` | `POST` | Sign out: ends the session |
| `/ui/keys` | `GET` | [Managing keys](#managing-keys) |
| `/ui/keys/new` | `GET`, `POST` | Create a key |
| `/ui/keys/new/draft/{draft_id}` | `GET` | An unsaved create form restored after a sign-in |
| `/ui/keys/{id}` | `GET`, `POST` | A key and its policy editor |
| `/ui/keys/{id}/draft/{draft_id}` | `GET` | An unsaved policy edit restored after a sign-in |
| `/ui/keys/{id}/revoke` | `GET`, `POST` | Revoke a key |
| `/ui/approvals` | `GET` | [Approvals](#approvals): pending approvals, active grants, rotations |
| `/ui/approvals/{id}` | `GET` | One approval |
| `/ui/approvals/{id}/approve` | `POST` | Approve it |
| `/ui/approvals/{id}/deny` | `POST` | Deny it |
| `/ui/grants/{id}/revoke` | `POST` | Revoke an active grant |
| `/ui/rotations/abort` | `POST` | Abort a pending rotation |
| `/ui/approvers` | `GET`, `POST` | [Approvers](#approvers): list and enrol |
| `/ui/approvers/{name}/remove` | `POST` | Remove an approver |
| `/ui/approvers/{name}/unlock` | `POST` | Reset an approver's lock |
| `/ui/approve/{id}` | `GET` | The page behind a notification link (no sign-in; needs `?k=<token>`) |
| `/ui/approve/{id}/approve` | `POST` | Approve from that page, with an approver's code |
| `/ui/approve/{id}/deny` | `POST` | Deny from that page |
| `/approvals` | `GET` | Redirect to `/ui/approvals` (the link form in approval prompts) |
| `/approvals/{id}` | `GET` | Redirect to `/ui/approve/{id}`, the page behind a notification link, with the link's `?k=<token>` (the short link form in approval prompts) |
| `/ui/audit` | `GET` | [Audit view](#audit-view) |
| `/ui/notify/test` | `POST` | Send a test notification (the status page's button) |
| `/ui/static/{file}` | `GET` | The UI's stylesheet and images |
| `/favicon.ico` | `GET` | The icon |

## Limits

- Screens are plain forms: no live updates, no bulk actions, no key renaming, no theme switch (the system setting decides).
- The audit view shows only what is in the ring buffer.
- Sessions do not survive a restart.
- No second-factor "remember this device" (Ferrowarden never sends `twoFactorRemember`).
- WebAuthn, Duo and recovery-code sign-in are not supported.
- The UI needs the vault backend to know the account email (the native backend looks it up from Vaultwarden). With the KV backend the account is the username that signed in.
- The KV sign-in supports userpass and one TOTP login-MFA method. Other auth methods of the store (LDAP, OIDC), and other MFA types are not supported. Local Ferrowarden accounts are a separate, opt-in sign-in: see [Local accounts](#local-accounts) and its security warning.

See also [Security Model §16](security.md#16-the-admin-web-ui) and [Operations](operations.md).
