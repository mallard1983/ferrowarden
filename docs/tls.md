# TLS

This page is for operators who secure the connection between an agent and Ferrowarden, and the connection to Vaultwarden's web vault. The proxy endpoint carries real credential values on every forwarded request, so that connection must be encrypted whenever the agent and Ferrowarden talk over a network. The page covers two ways to do that (a TLS reverse proxy, or Ferrowarden's own TLS), the web vault's certificate, how the internal CA behind the Vaultwarden connection is made and renewed, and the [crypto profiles](#crypto-profiles) that set what every TLS connection allows.

---

## Choosing an approach

| Approach | When to use |
|---|---|
| **Option A: behind a TLS proxy** (Pangolin, Caddy, Nginx, Traefik) | You already run a reverse proxy in your homelab, or you want a real certificate from Let's Encrypt without managing certificate rotation. Recommended. |
| **Option B: Ferrowarden's built-in TLS** with a local CA | There is no reverse proxy, you want a direct TLS connection, or the agent is on a different host with no proxy in between. |
| **No TLS** (`tls_enabled = false`) | Acceptable only when the agent and Ferrowarden run on the same host with no network hop, for example two containers on the same Docker network on the same machine. Ferrowarden logs a prominent warning. |

---

## Option A: behind a reverse proxy

When a TLS-terminating proxy sits in front of Ferrowarden, the proxy handles the certificate. Ferrowarden sees plain HTTP from the proxy.

### Pangolin

[Pangolin](https://github.com/fosrl/pangolin) is a self-hosted tunnelling and reverse proxy stack that provisions Let's Encrypt certificates automatically. It suits a homelab where you do not want to manage certificate rotation yourself.

**Architecture:**

![The agent connects over HTTPS to Pangolin, which holds a Let's Encrypt certificate on a public or LAN interface. Pangolin forwards plain HTTP to Ferrowarden on the internal Docker network. Both run on the same host, so the HTTP hop never leaves it.](diagrams/tls-pangolin.svg)

**When this is safe without internal TLS.** Pangolin and Ferrowarden must run on the same host (the same Docker Compose stack or the same machine). The HTTP hop between them is then on `localhost` or an internal bridge network, and never crosses a physical network segment. If they are on different hosts, that segment must also be encrypted (use a WireGuard tunnel, which Pangolin can provide).

**Ferrowarden configuration (`docker-compose.yml`):**

```yaml
ferrowarden:
  environment:
    # TLS is terminated at Pangolin; the Pangolin → ferrowarden hop is
    # on the same Docker network. No certificate files are needed here.
    FERROWARDEN_TLS_ENABLED: "false"
    FERROWARDEN_BIND_ADDR: "0.0.0.0:3000"
  # Do NOT expose ferrowarden's port to the host: only Pangolin needs it.
  # Remove the `ports:` section and let Pangolin reach it by service name.
  networks:
    - vault-internal
    - pangolin-network   # whatever network Pangolin uses to reach backends
```

Point Pangolin at `http://ferrowarden:3000` as the upstream. Pangolin provides the public HTTPS endpoint; your agent connects to Pangolin's URL.

**Match the target scheme to Ferrowarden.** If the Pangolin target (site resource) is configured as `https://…:3000`, Pangolin opens a TLS connection to Ferrowarden. A plaintext Ferrowarden then answers with something Pangolin cannot read, and Pangolin returns a bare `500 Internal Server Error`. Either set the target to `http://`, or keep it `https://` and enable Ferrowarden's built-in TLS (`FERROWARDEN_TLS_ENABLED=true` with a certificate; Pangolin accepts a self-signed or local-CA certificate). The second option encrypts the Pangolin → Ferrowarden hop too, which is what you want whenever that hop crosses a network. Both setups were tried by hand, end to end, behind Pangolin with a Let's Encrypt certificate (a manual check by the maintainer, not part of CI: CI tests the TLS stack of `docker-compose.test-tls.yml` only).

A `504 Gateway Timeout` from Pangolin usually means it cannot reach the port at all, for example because Ferrowarden is published on `127.0.0.1` only while Pangolin's connector reaches the host on another interface.

**Putting the site behind SSO.** Agents cannot complete an SSO login, so add a bypass rule (in Pangolin, a resource rule that allows a path without authentication) for the agent endpoints only:

| Path | Who calls it | Bypass SSO? |
|---|---|---|
| `{prefix}/v1/forward`, `{prefix}/v1/credentials` | Agents (`X-Agent-Key`) | Yes |
| `/health` | Monitoring | Optional |
| `{prefix}/v1/admin/*`, `{prefix}/v1/unlock` | Operator (`X-Admin-Key`) | No: call these from inside your network, or add a separate rule |

`{prefix}` is `api_prefix` (empty by default). A hard-to-guess prefix such as `/k7f3q9` means the bypass rule only matches a path that scanners do not know. That is a cheap extra layer; the agent key remains the real control.

**Rate limiting behind Pangolin.** Every request reaches Ferrowarden from Pangolin's connector address, so all agents would share one rate-limit bucket. Set `FERROWARDEN_TRUSTED_PROXIES` to that address (for a connector running on the Docker host and reaching a published port, typically the Docker bridge gateway, e.g. `172.17.0.1`) and Ferrowarden will rate-limit by the client IP in `X-Forwarded-For`. List only the proxy itself: any client in a wider range could forge the header.

**Testing through Pangolin with the test stack:** `docker-compose.test-tls.yml` serves the test stack's Ferrowarden over TLS on all interfaces; see the comments in that file.

### Generic proxy (Caddy, Nginx, Traefik)

The same pattern applies to any TLS-terminating proxy:

1. Set `FERROWARDEN_TLS_ENABLED=false` and remove the cert volume mounts.
2. Put the proxy on a shared Docker network with Ferrowarden.
3. Configure the proxy to forward to `http://ferrowarden:3000` (or the internal IP/hostname).
4. Do **not** expose Ferrowarden's port to the host — only the proxy should reach it.

---

## The Vaultwarden web vault

This section applies to the Vaultwarden stack only. The web vault (your password manager) is published separately from Ferrowarden, on `VAULTWARDEN_PUBLISH:VAULTWARDEN_PORT` (default `127.0.0.1:8443`). It always serves HTTPS, through the `traefik` service in front of Vaultwarden ([below](#the-terminator-in-front-of-vaultwarden)), by default with a certificate from the stack's internal CA (the `internal-pki` volume).

**Behind Pangolin (or any reverse proxy):** in `.env` set

```sh
VAULTWARDEN_PUBLISH=0.0.0.0
VAULTWARDEN_DOMAIN=https://vault.example.com
```

and point the proxy at `https://<this-host>:8443`. Add `VAULTWARDEN_TRUSTED_PROXIES=<the proxy's address>` too, so Vaultwarden sees each client's address rather than the proxy's ([below](#the-terminator-in-front-of-vaultwarden), "The client's address"). Pangolin accepts the internal-CA certificate on the backend and presents its own Let's Encrypt certificate to browsers. Putting the site behind SSO works for the browser; Bitwarden mobile/desktop apps and browser extensions cannot complete an SSO login, so if you use them through the proxy, bypass SSO for `/api/*`, `/identity/*`, `/notifications/*` and `/icons/*` (the web vault UI itself can stay behind SSO). Enable two-step login on your Vaultwarden account either way.

**Directly on your LAN:** set `VAULTWARDEN_PUBLISH` to the host's LAN address (or `0.0.0.0`), add the names and IPs you browse with to `VAULTWARDEN_CERT_SANS` (e.g. `localhost,127.0.0.1,vault.lan,192.168.1.20`), and install the internal CA on your devices to avoid certificate warnings:

```sh
docker compose run --rm internal-certs                     # (re)issues the cert with the new names
docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt  # the published CA bundle; then trust vault-ca.crt (see Option B, step 4)
docker compose restart traefik                             # serves the new certificate
```

The internal CA is valid only for the names it was made with ([Name constraints](#name-constraints-what-trusting-cacrt-means)). Set `VAULTWARDEN_CERT_SANS`, and `VAULTWARDEN_CERT_DOMAINS` for any domain you may add names under later, **before the first `docker compose up`**. A name added after the CA was made is outside it: `internal-certs` prepares a next CA that permits it, and the name reaches the certificate when that CA takes over, 30 days after it is first published ([Adding a name](#adding-a-name-or-a-domain)).

### The terminator in front of Vaultwarden

Vaultwarden does not serve TLS itself in the shipped stack. Its own TLS (Rocket, on rustls with the `ring` provider) has no post-quantum algorithms: no ML-KEM key exchange and no ML-DSA certificate (tested with Vaultwarden 1.37.5 in December 2026; see [cryptography.md](cryptography.md#why-ml-dsa-87-is-not-the-default)). So a TLS terminator, Traefik (`traefik:v3.8.1`, Go's `crypto/tls`), serves HTTPS for it:

```
ferrowarden ──https (vault-internal, as "vaultwarden")──▶ traefik ──http (vaultwarden-backend)──▶ vaultwarden-app:8080
web vault   ──https (VAULTWARDEN_PUBLISH:VAULTWARDEN_PORT)──▶ traefik
```

- **What it offers.** The post-quantum hybrid key exchanges `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, then pure `MLKEM1024`, then X25519 and the NIST curves; TLS 1.3 and 1.2. Ferrowarden's `compatible` profile gets `X25519MLKEM768`, `cnsa1` gets P-384 and `cnsa2` gets `MLKEM1024` ([Crypto profiles](#crypto-profiles)). The list is `curvePreferences` in `docker/traefik/dynamic.yml`. The certificate is the internal CA's, ECDSA P-384 or ML-DSA-87 (`PKI_ALGORITHM`).
- **Pure ML-KEM-1024 is listed by name.** Go supports it but leaves it out of its defaults, so `dynamic.yml` lists it, and with it Go's defaults, which a `curvePreferences` list replaces. Traefik accepts the name from 3.8.1 ([traefik/traefik#14453](https://github.com/traefik/traefik/pull/14453), issue [#14450](https://github.com/traefik/traefik/issues/14450)); 3.8.0 could not offer it, so `cnsa2` on the `vault` class could not reach Vaultwarden in 0.4.0. The deploy check runs Ferrowarden with `cnsa2` on the `vault` class and the ML-DSA-87 certificate on every run ([cicd.md](cicd.md#deploy-check)).
- **Only Traefik reaches Vaultwarden.** Vaultwarden is on two networks: `vaultwarden-backend` (`internal: true`, with Traefik and nothing else) and `vaultwarden-egress` (its own way out, for website icons, email and push notifications, with no other container and nothing published). It is not on `vault-internal`. On `vaultwarden-backend` Traefik calls it `vaultwarden-app`, a name that exists only there. Traefik joins `vault-internal` under the alias `vaultwarden`, so Ferrowarden's vault URL stays `https://vaultwarden` and the certificate's name is unchanged. The deploy check proves all of this on every run ([cicd.md](cicd.md#deploy-check)).
- **The hop to Vaultwarden is plain HTTP.** It is one Docker bridge with two members and no route out. TLS on it could only be classical (the same `ring` limit), and would need a second certificate for Vaultwarden and a CA in Traefik, to protect a link that recording would need the Docker host for. What crosses it is what Vaultwarden sees in any case: the sign-in and the vault as ciphertext; Ferrowarden decrypts only in its own process ([security.md](security.md)). Vaultwarden listens on all of its interfaces, so the Docker host itself (not other containers: `vaultwarden-egress` has no other member) can reach port 8080 at its address on `vaultwarden-egress`, as it can reach any container; there it bypasses Traefik's TLS and its handling of `X-Real-IP`. Treat local accounts on the Docker host as able to reach Vaultwarden directly.
- **No CA key within reach.** Traefik does not mount `internal-pki`, which holds the CA keys. `internal-certs` copies the server certificate and its key, and nothing else, to a volume of their own, `vaultwarden-tls` (`SERVER_TLS_DIR`), on every run, as one file, `vaultwarden.pem` (the certificate, then the key), so the pair is replaced in one rename and a run that stops part-way never leaves a certificate beside the wrong key. Traefik mounts that volume. A compromise of the process facing the network exposes the key of the certificate it serves, not the power to issue certificates under the CA. The deploy check verifies that this volume holds that one file only.
- **Configuration.** Two files, `docker/traefik/static-env` (the static configuration, as environment variables: entry points, the health check's `ping`, no version check and no usage statistics) and `docker/traefik/dynamic.yml` (the route and the certificates). No Docker socket, no labels, no dashboard or API. The static configuration is environment variables because Traefik takes it from one source only, and the trusted proxies below come from `.env`.
- **The client's address.** Vaultwarden keys its sign-in limits and its logs on the client's address, which it reads from `X-Real-IP`. Traefik sets that header to the address that connected, and drops any `X-Real-IP` or `X-Forwarded-*` the client sent, so no client can claim another's address. Behind a reverse proxy, that address is the proxy's, for every client. List the proxy in `VAULTWARDEN_TRUSTED_PROXIES` (`.env`, comma-separated IPs or CIDRs) and Traefik keeps the headers it sends. Use the address Traefik sees: the proxy's LAN address when it runs on another host; on the same host, the gateway of the `vault-web` network (`docker network inspect <project>_vault-web`), which is also every local process's address, so trust it only if nothing else on the host can reach the port.
- **Hardening.** Traefik runs as root (to read the root-owned, mode-0600 key in `vaultwarden-tls`) with all capabilities dropped, a read-only root filesystem and `no-new-privileges`. It binds port 443 through the container's `net.ipv4.ip_unprivileged_port_start` sysctl, not a capability. Vaultwarden, which no longer binds 443, runs with all capabilities dropped and a read-only root filesystem too (it writes `/data`, and `/tmp` on a tmpfs).
- **Starting it.** `docker compose up -d vaultwarden` starts Traefik as well (Vaultwarden depends on it), so the first-run steps in [setup.md](setup.md) are unchanged.

Traefik loads its certificates when it starts. After `internal-certs` issues a certificate again, restart it: `docker compose restart traefik`.

### The web vault's certificate

By default the web vault gets the same certificate as Ferrowarden: the internal CA's, with the names in `VAULTWARDEN_CERT_SANS`. That works while the CA is ECDSA P-384 (the default). **Browsers and the Bitwarden apps cannot use an ML-DSA-87 certificate**, so with `PKI_ALGORITHM=ml-dsa-87` give the web vault a certificate of its own:

1. Put a classical certificate (ECDSA or RSA) for the names you browse with, any intermediate certificates, and its key, in one file named `vaultwarden.pem` in a directory, for example `certs/web/`: `cat cert.pem chain.pem key.pem > certs/web/vaultwarden.pem`. One file means a replacement swaps the certificate and its key together (write it beside and rename it over the old one). Any CA your devices trust will do: your own, or a public one. On Linux hosts the file must belong to root (Traefik reads it as root, without capabilities): `sudo chown 0:0 certs/web/vaultwarden.pem && sudo chmod 600 certs/web/vaultwarden.pem`.
2. In `.env`:

   ```sh
   PKI_ALGORITHM=ml-dsa-87
   VAULTWARDEN_WEB_CERT_DIR=./certs/web
   VAULTWARDEN_CERT_SANS=
   ```

   `VAULTWARDEN_CERT_SANS=` (empty) leaves `vaultwarden` as the internal certificate's only name. Traefik picks a certificate by the name the client asks for: Ferrowarden asks for `vaultwarden` and gets the ML-DSA-87 one, and a browser asking for any other name (or none, for an IP address) gets the web vault's. A name in both would send that browser the ML-DSA-87 certificate.
3. `docker compose up -d`, then `docker compose restart traefik` when either certificate changes.

The deploy check runs exactly this setup in its `ml-dsa` stage. A public certificate needs no CA import on your devices. Traefik can get one itself from Let's Encrypt with the DNS-01 challenge, which works for a web vault that is not reachable from the internet; the shipped stack does not configure that yet.

### The internal CA: how it is made

The internal CA and the web vault's certificate are made by `ferrowarden internal-certs`, a subcommand of the same static binary that runs the proxy. The `internal-certs` service in `docker-compose.yml` runs it once on every `docker compose up`, from the Ferrowarden image. The default deployment therefore contains no Node.js, no shell and no openssl for this job, and the code that handles the CA key is the code you already run.

It is configured with these variables (set them in the service's `environment:`, or `VAULTWARDEN_CERT_SANS` and `PKI_ALGORITHM` in `.env`):

| Variable | Default | Meaning |
|---|---|---|
| `PKI_DIR` | `/pki` | The `internal-pki` volume: CA, certificate, keys. |
| `CA_PUBLIC_DIR` | `/ca-public` | The `internal-ca-public` volume: `ca.crt`, a PEM **bundle** of CA certificates (see [Renewing the CA](#renewing-the-ca)), nothing else and never a key. Ferrowarden mounts this one. |
| `VW_HOSTNAME` | `vaultwarden` | The certificate's subject and first name. |
| `PKI_ALGORITHM` | `ecdsa-p384` | The key algorithm of new CAs and of the Vaultwarden certificate: `ecdsa-p384` (ECDSA P-384 with SHA-384, CNSA 1.0) or `ml-dsa-87` (ML-DSA-87, FIPS 204, CNSA 2.0). Unset or empty is the default; anything else is an error and nothing is written. P-256 is not offered. **With `ml-dsa-87`, give the web vault its own certificate**: browsers cannot use ML-DSA ([The web vault's certificate](#the-web-vaults-certificate), [Why ML-DSA-87 is not the default](cryptography.md#why-ml-dsa-87-is-not-the-default)). A change of the setting rolls the CA over: see [Changing the algorithm](#changing-the-algorithm). |
| `VW_EXTRA_SANS` | empty | Comma-separated extra names and IP addresses. An entry with `:` is an IPv6 address, an entry of only digits and dots is an IPv4 address, anything else is a DNS name. Spaces are ignored and empty entries skipped. An entry that does not parse is an error that names it, and nothing is written. |
| `PKI_PERMITTED_DOMAINS` | empty | Comma-separated DNS domains a new CA permits besides the names above, each with every name below it ([Name constraints](#name-constraints-what-trusting-cacrt-means)). Compose sets it from `VAULTWARDEN_CERT_DOMAINS` in `.env`. Validated like a DNS name of `VW_EXTRA_SANS`; a wildcard (`*.example.lan`: write `example.lan`) or an IP address (list it in `VW_EXTRA_SANS`) is an error, and nothing is written. Stored in lower case. |

Files in `PKI_DIR`:

| File | Mode | What it is |
|---|---|---|
| `ca.crt` | 0644 | The current CA certificate: the configured algorithm (a CA made by an earlier release is ECDSA P-256 and is replaced, see [Changing the algorithm](#changing-the-algorithm)), `CN=ferrowarden-internal-ca-YYYY` (the year it was made; a CA from an earlier release is named `ferrowarden-internal-ca` and is kept as it is), valid 10 years, `CA:TRUE, pathlen:0`, and a critical name constraints extension that limits it to the configured names ([Name constraints](#name-constraints-what-trusting-cacrt-means); a CA from an earlier release has none until it is renewed). |
| `ca.key` | 0600 | The current CA private key (PKCS#8). It never leaves this volume. |
| `ca-next.crt`, `ca-next.key` | 0644, 0600 | The next CA, present only during the year before the current one ends, or while a change of algorithm or of the names is waiting to take effect. |
| `ca-next.published` | 0644 | When the next CA was first published, and which one (its SHA-384, written `sha384:<hex>`; a bare hex digest written before the tag is read as SHA-256): the 30 days before a switch, whatever its reason, count from there. Written with `pending` just before the bundle and confirmed just after, with the time read once the bundle is written (time the run spent before that gave clients nothing). A run that dies between the two is told apart from one that died before publishing, and keeps its pending time. Removed with the next CA. |
| `ca-previous.crt` | 0644 | The certificates (never the keys) of the CAs that were replaced, each kept until it expires. |
| `vaultwarden.crt` | 0644 | The server certificate: the configured algorithm, valid up to 825 days and never past the CA's end, `serverAuth` only, the names above as SANs. |
| `vaultwarden.key` | 0600 | The server private key (PKCS#8). |
| `internal-certs.lock` | 0600 | Empty. A run holds a lock on it from start to end, so a run by hand and the run at stack start never write at the same time: the second one logs `Another internal-certs run holds ...; waiting for it to finish` and starts when the first is done. |
| `vaultwarden.sans` | 0644 | The SAN list the certificate was issued for, for example `DNS:vaultwarden,DNS:localhost,IP:127.0.0.1`: the configured names the current CA permits. |

Every file is written to a temporary file in the same directory, synced and renamed, so a reader never sees a half-written file, and a private key is created with mode 0600 from its first byte. Only CA certificates are published to `CA_PUBLIC_DIR`, as one `ca.crt`, on every run. Nothing it prints or logs contains key material.

**Renewal rules.** The CA is created once and reused. That includes a CA made by an earlier release with openssl: an existing install keeps its CA, so Ferrowarden and anything you imported `ca.crt` into keep trusting it, and a certificate issued now under that CA verifies against it. The server certificate is issued again when:

- `vaultwarden.crt` or `vaultwarden.key` is missing;
- it is not valid now (for example its start date is in the future because the clock was ahead when it was issued), or would not verify against the current `ca.crt` 30 days from now: it is expiring, expired, or was signed by another CA (checked with rustls-webpki, for server authentication and for every configured name; a wildcard such as `*.example.test` is checked as an entry the certificate must contain, and needs at least two labels after `*.`: `*.test` is refused, because no client matches it);
- `vaultwarden.key` is unreadable or is not the key of `vaultwarden.crt`;
- `vaultwarden.sans` differs from the configured names that the current CA permits (a name it does not permit waits for the next CA: [Adding a name](#adding-a-name-or-a-domain));
- its key algorithm is not the configured one (`Vaultwarden certificate uses ECDSA P-256 with SHA-256; the configured algorithm is ECDSA P-384 with SHA-384`); or
- the CA was just created.

Each run says which: `[certs] Internal CA exists`, `[certs] Vaultwarden certificate is valid`, or the reason followed by `[certs] Issuing Vaultwarden certificate for ...`. Traefik loads the certificate at start, so restart it after a renewal (`docker compose restart traefik`).

**Renewing the CA.** The CA is renewed before it expires, in two phases with an overlap, so that nothing that trusts the published `ca.crt` stops working at the switch. See [Renewing the CA](#renewing-the-ca).

**A half-written CA.** If only one of `ca.crt` and `ca.key` exists, or `ca.key` is not the key of `ca.crt`, the command stops with an error that says which file is missing or wrong and changes nothing: it never makes a new CA beside an old file you may still need. Restore the missing file from a backup, or start over as below. A new CA is written as a pair: if the second file cannot be written, the first is removed again.

**Regenerating.** Delete `ca.crt` and `ca.key` from the `internal-pki` volume (or remove the volume) and run `docker compose up -d` again: a new CA and certificate are made and the public copy follows. Deleting only those two files keeps `ca-previous.crt`, so the published bundle still carries the CAs replaced before (until each expires); to publish only the new CA, delete `ca-previous.crt` too, or remove the volume. A next CA (`ca-next.*`) left in the volume was made before the new CA, so it ends before it: the run removes it ([below](#changing-the-algorithm)), and a new one is made when the new CA is a year from its end. Ferrowarden picks up the new CA on restart. Anyone who imported the old `ca.crt` must import the new one.

### Renewing the CA

The CA lives 10 years. `internal-certs` renews it ahead of time, using the clock of each run.

**It only runs when the stack starts.** `internal-certs` is a one-shot service: it runs at `docker compose up` (and when you run it by hand), not on a timer. A stack that stays up for a year without a restart is never checked. Restart it at least every few months, or run the check by hand, then restart Traefik (so it serves any new certificate) and Ferrowarden (it reads the CA bundle only when it starts):

```sh
docker compose run --rm internal-certs
docker compose restart traefik ferrowarden
```

Ferrowarden's own warning (below) is also checked only at its start. What each run does:

| When the current CA has | What `internal-certs` does |
|---|---|
| more than 365 days left | Nothing. |
| 365 days or less, and no next CA | **Prepare.** It makes a next CA (`ca-next.crt`, `ca-next.key`, named for the year it is made) and publishes `ca.crt` as a bundle of the current CA, then the next one. It logs the current CA's end date and what to do. The current CA keeps signing; the Vaultwarden certificate does not change. |
| 90 days or less, and a next CA published for 30 days ([the overlap](#renewing-the-ca)) | **Switch.** The next CA becomes `ca.crt` and `ca.key`. The old certificate becomes `ca-previous.crt` and its key is deleted. The Vaultwarden certificate is issued again under the new CA. The published bundle is now the new CA, then the previous one. |
| already expired | It makes a new CA and switches to it in the same run, and logs a warning that names the expired CA. Nothing trusts an expired CA anyway. |

**The overlap.** Whatever the reason for a switch (the CA is ending, the algorithm changed, a name was added), it happens only once the next CA has been in the published bundle for 30 days, counted from the run that first published it (recorded in `ca-next.published`). The one limit: a switch is not put off to less than 14 days before the current CA expires, because a switch needs a run and the Vaultwarden certificate expires with its CA. A next CA first published less than 44 days (30 + 14) before the current CA expires is therefore switched to 14 days before that expiry, and clients have only the time until then; the log says so (`... not the usual 30 days`). Even then the switch never happens on the run that first published the next CA, only on a later one. An expired CA is never kept to wait out the overlap: it is replaced on the first run after its expiry, by the published next CA if there is one (clients that imported it keep working), else by a new CA, at once. Going back from ML-DSA-87 to ECDSA P-384 is the other exception ([below](#changing-the-algorithm)).

A next CA made inside the 90 days (an install that was not running earlier) is therefore switched to 30 days after it is first published, not by the following run. The previous CA stays in the bundle, and `ca-previous.crt` in the volume, until its own end date, so a certificate it signed keeps verifying for clients that trust the bundle; after that both are removed. A certificate is never signed under an expired CA, and the Vaultwarden certificate never outlives the CA that signed it (its end date is the earlier of 825 days and the CA's end).

**What to do when the prepare line appears.** Two things, in this order:

1. **Restart Ferrowarden**, so it trusts both CAs. It reads the published bundle (`vault.ca_file`) only when it starts, so it keeps trusting the old CA alone until then. Once it has restarted with the bundle, a later restart of Traefik alone (which loads the new certificate after the switch) cannot break it. `docker compose up -d` does not restart containers that are already running, so use:

   ```sh
   docker compose run --rm internal-certs      # if the prepare line has not appeared yet
   docker compose restart ferrowarden
   ```

2. **Re-import the bundle wherever you imported `ca.crt`** (a browser, an operating system trust store, the Bitwarden CLI or another client of the web vault). Those clients trust only the old CA until you import the published bundle. Do it any time before the switch: 90 days before the end for a next CA made at the start of the renewal year; for one published later, the date its run logs:

   ```sh
   docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt   # the published bundle: both CAs
   ```

   then import it as in [Importing a bundle of two CAs](#importing-a-bundle-of-two-cas): most platforms need the file split into one certificate per file.

**After the switch line appears**, restart both containers: Traefik loads the new certificate only when it starts, and Ferrowarden reads the bundle only when it starts (and refreshes its `vault_ca_*` startup details):

```sh
docker compose restart traefik ferrowarden
```

A client that imported the bundle during the overlap keeps working across the switch and does not need to do anything again. A client that did not import it fails with a certificate error once Traefik serves the new certificate.

### Changing the algorithm

A CA whose key algorithm is not `PKI_ALGORITHM` is replaced through the same two phases, without waiting for its expiry. Every install made before 0.4.0 has a P-256 CA, so each one takes this path once after the upgrade. The same happens when you change `PKI_ALGORITHM`, and when the CA is one an operator supplied with another algorithm (RSA, for example). The wait exists so that clients can import the bundle before the old CA stops signing.

| Run | What `internal-certs` does |
|---|---|
| The first | **Prepare.** It makes a next CA with the configured algorithm and publishes `ca.crt` as a bundle of the current CA, then the next one. The log says: `The internal CA ... uses ECDSA P-256 with SHA-256, but the configured algorithm (PKI_ALGORITHM) is ecdsa-p384 (ECDSA P-384 with SHA-384). Created the next CA (...) with that algorithm; it is added to the published ca.crt bundle at the end of this run, which then says when the switch happens`. It records the time in `ca-next.published`, publishes the bundle, and only then logs the deadline: `The next CA ... is now in the published ca.crt bundle. ... the switch to the new CA happens on the first run on or after <date>`. A run that stops before publishing logs no date; the run that publishes logs one, counted from itself. The Vaultwarden certificate is issued again at once with the configured algorithm, signed by the **current** CA. During the overlap a P-384 leaf is therefore signed by the P-256 CA, and both CAs are in the published bundle, so clients that trust the bundle accept it. |
| Each later run, before the date | Nothing changes. The log says `Not switching to the next CA ... yet`, with the date. |
| The first on or after the date | **Switch.** The date is 30 days after the next CA was **first published** ([the overlap](#renewing-the-ca)), or 14 days before the current CA expires if that is earlier; it is never brought forward by the current CA's 90-day switch window. A run that made the next CA but stopped before publishing it does not start the 30 days: they start at the run that publishes it. A run that stopped after publishing but before confirming the record keeps its time. Republishing the same bundle (because the published file was lost, say) does not restart them. If `ca-next.published` itself is lost (or names another certificate) while the next CA is in the published bundle, when it was first published is not known, and the run records it as `unknown`. What happens then turns on why the CA is replaced, not on how much time it has left. When the current CA's algorithm is not `PKI_ALGORITHM` or it does not permit a configured name, the 30 days count from that run (capped, as always, at 14 days before the current CA expires), which can only delay the switch; it is never put off to the current CA's end, which can be years away. When the CA is replaced only because it is ending (a renewal: its algorithm and names are as configured), the switch is the latest one, 14 days before the current CA expires, never a new 30 days counted from that run. A next CA that is not in the published bundle is published again and its 30 days start then. The next CA becomes `ca.crt`, the old certificate is added to `ca-previous.crt` (its key is deleted) and stays in the bundle until it expires, exactly as at the expiry switch. The Vaultwarden certificate is issued again under the new CA. |

**The deadline is the date in the log**, not a fixed 30 days: the switch comes sooner only when the current CA expires less than 44 days after the next CA was first published (then 14 days before that expiry). Import the published bundle wherever you imported `ca.crt` before that date.

Both phases need a run, and `internal-certs` runs only when the stack starts ([above](#renewing-the-ca)). The switch waits for the first run on or after the date. Restart Ferrowarden after the first run, as in [What to do when the prepare line appears](#renewing-the-ca). Traefik loads the certificate at start, so restart it after each run that issues the certificate (`docker compose restart traefik`). Neither `docker compose up -d --build` nor a plain `up` restarts it when its image and settings did not change. **At the switch, restart both** (`docker compose restart traefik ferrowarden`), after a run that ended with `[certs] Done` (a failed run can leave `traefik`'s copy at the old certificate): Traefik then serves the certificate signed by the new CA, and Ferrowarden, which reads the bundle only when it starts, is sure to trust that CA even if it was not restarted after the first run.

**Going back from ML-DSA-87 to ECDSA P-384 switches at once.** That is the one exception to the wait. Clients that cannot verify ML-DSA-87 never trusted the current CA, and those clients are the reason to go back, so waiting 30 days would leave them out for 30 more days. In one run, a P-384 CA is made and becomes current, the Vaultwarden certificate is issued under it, and the ML-DSA-87 CA moves to `ca-previous.crt`, so certificates it signed keep verifying for clients that can. The log says `Switching at once, without waiting for the next CA to be published ...`. Anyone who imported the bundle must import it again then.

**A next CA (`ca-next.*`) with the wrong algorithm**, one whose name constraints do not permit every configured name ([Adding a name](#adding-a-name-or-a-domain)), or one that ends no more than 365 days after the current CA, has signed nothing, because it only ever sits beside the current CA. A release before 0.4.0 makes one during the renewal window, a change of `PKI_ALGORITHM` can leave one, and [regenerating](#the-internal-ca-how-it-is-made) the CA leaves one that ends before the new CA (switching to it would give a CA with less time left than the one it replaces, or, once it expired, stop every run). Such a next CA is removed, and the log says so, also when it has expired. A next CA made for the current CA ends years after it, so it stays; one made early for the algorithm or the names can end soon after the current CA, and stays while the current CA still has to be replaced for them. A new next CA is made in the same run only when one is due anyway (the current CA ends within a year, its own algorithm is not the configured one, or it does not permit every configured name). The certificate is removed before the key, so a run that stops part-way leaves `ca-next.key` alone, which the next run removes whatever `PKI_ALGORITHM` is by then; it ends the same as a run that did not stop.

**`ca-previous.crt` holds every CA that was replaced and has not expired**, not only the last one. Two switches in a row (P-256 to P-384, then P-384 to ML-DSA-87, say) keep both old CAs in the bundle until each one's own end.

**Upgrading from 0.3.0.** Ferrowarden and Traefik need nothing: Ferrowarden trusts the published bundle, and `docker compose up -d --build` rebuilds and restarts Ferrowarden and creates Traefik (new in 0.4.0) after that run, so it starts with the P-384 certificate issued by the first run. **Anywhere else you imported `ca.crt`** (a browser, an operating system trust store, the Bitwarden apps, another service), import the published bundle (the file you get from `docker compose cp ferrowarden:/ca-public/ca.crt ./vault-ca.crt`, see [Importing a bundle of two CAs](#importing-a-bundle-of-two-cas)) **before the switch date the first run logs**, 30 days after the upgrade at the latest. If you do not, the web vault's certificate stops being trusted there after the switch. Importing it once, after the first run, covers both the old and the new CA. At the switch, restart Traefik and Ferrowarden (`docker compose restart traefik ferrowarden`), so Traefik serves the certificate issued under the new CA and Ferrowarden trusts it.

**Going back to a release before 0.4.0 (0.3.x).** 0.3.x does not keep the overlap that 0.4.0 and later log: inside the current CA's 90-day switch window it switches to a published next CA on its first run, whatever date the later release gave. Before running 0.3.x against the `internal-pki` volume, make sure every client already trusts the published next CA (it has imported the published bundle), or let the later release make the switch first. Its Compose files have no `traefik` (Vaultwarden served TLS itself), so start them with `docker compose up -d --build --remove-orphans`: a plain `up` leaves `traefik` running, holding the web vault's published port and the name `vaultwarden`. 0.3.x has no `VAULTWARDEN_WEB_CERT_DIR` either: its Vaultwarden serves the internal certificate to browsers too. If you used a web vault certificate of your own, set `VAULTWARDEN_CERT_SANS` back to the names you browse with (or remove it, for `localhost,127.0.0.1`) in the same run of the later release that sets `PKI_ALGORITHM` back (below), so the internal certificate carries them (a name outside the current CA's name constraints is left out of the certificate by that run: first wait until the next CA has switched and the certificate carries the name, or [regenerate](#the-internal-ca-how-it-is-made) the CA, and only then go back), and import the published bundle on the devices that browse to the web vault before going back. 0.3.x cannot read an ML-DSA-87 key, so after `PKI_ALGORITHM=ml-dsa-87` has made an ML-DSA-87 CA (next or current), its `internal-certs` stops. Before going back, set `PKI_ALGORITHM` to `ecdsa-p384` (or leave it empty) and run the later release once: it removes an ML-DSA-87 next CA, or switches back from an ML-DSA-87 current CA at once. Then go back. An ECDSA P-384 CA needs nothing: 0.3.0 loads P-384 keys. But 0.3.0 keeps one replaced CA, not several: it publishes only the first certificate of `ca-previous.crt`, and at its own switch (when the current CA has 90 days left) it overwrites the file with the CA it replaces, which deletes the others from the volume. A later upgrade cannot publish them again. If you go back after two switches, or stay on 0.3.0 until its switch, copy `ca-previous.crt` out of the volume first (`docker compose cp internal-certs:/pki/ca-previous.crt ./ca-previous-backup.crt`, or from a backup of the `internal-pki` volume), and keep the CAs in it imported wherever they are still needed.

### Name constraints: what trusting `ca.crt` means

Importing the published `ca.crt` into a browser or an operating system trust store makes that device trust whatever the CA signs. So every CA `internal-certs` makes carries a **name constraints** extension (RFC 5280, section 4.2.1.10), marked critical, which limits the names it can vouch for. Whoever obtains `ca.key` can still sign certificates, but a device that trusts `ca.crt` and enforces the constraints refuses one for any other name, such as your bank's domain. The CA permits:

- **every DNS name configured when it is made**: `VW_HOSTNAME` and the DNS names of `VW_EXTRA_SANS` (`VAULTWARDEN_CERT_SANS`), each with every name below it (`vault.lan` permits `vault.lan` and `x.vault.lan`, but not `badvault.lan`; a wildcard `*.vault.lan` permits `vault.lan` and below);
- **every domain in `PKI_PERMITTED_DOMAINS`** (`VAULTWARDEN_CERT_DOMAINS` in `.env`), with every name below it;
- **each IP address of `VW_EXTRA_SANS`**, on its own (a /32 or /128), and no other address. When no IPv4 address is configured, all of IPv4 is excluded (`0.0.0.0/0`); when no IPv6 address is, all of IPv6 (`::/0`). Without a permitted or excluded IP subtree, IP addresses would not be constrained at all.

With the defaults (`localhost,127.0.0.1`), that is `vaultwarden`, `localhost` and the names below them, and `127.0.0.1`. You can read them with `openssl x509 -in vault-ca.crt -noout -ext nameConstraints`. Verifiers that enforce name constraints on a trust anchor refuse any other name: rustls-webpki, which Ferrowarden uses, and OpenSSL, which Node (the setup container's scripts) uses (both checked: the tests make a certificate for an outside name with the CA key and check that rustls-webpki refuses it; OpenSSL 3.5 refused the same with `permitted subtree violation` and `excluded subtree violation`). Browsers are not tested here. Current major browsers are understood to enforce name constraints on roots you import as well; a client that ignores the extension treats the CA as unconstrained, as before.

**A CA from an earlier release has no name constraints**, and stays as it is: it permits every name, and adding a name never replaces it. It gets constraints when it is next replaced, because every new CA has them: at its renewal in the year before it ends, or when [the algorithm changes](#changing-the-algorithm) (an install from 0.3.0, whose CA is P-256, gets a constrained P-384 CA on the switch date the first run logs, 30 days after the upgrade at the latest). To constrain it sooner, [regenerate](#the-internal-ca-how-it-is-made) the CA (every device must import the new `ca.crt` and remove the old CA from its trust store).

**A client that still trusts an earlier, unconstrained CA is not protected.** The published `ca.crt` keeps a replaced CA until it expires, so the bundle can hold one. A certificate signed with that CA's key for any name is accepted by a client that trusts it, and the new CA's constraints do not limit that. Once the switch has happened and Traefik serves the certificate from the new CA, the earlier CA signs nothing `internal-certs` made that is still in use. A [web vault certificate of your own](#the-web-vaults-certificate) (`VAULTWARDEN_WEB_CERT_DIR`) is not replaced by the switch: if the earlier CA signed it, replace it first, or browsers stop trusting the web vault. After that a client no longer needs the earlier CA, and removing it from the client's trust removes the exposure. The bundle itself keeps the earlier CA until its own end date, so importing the bundle again brings it back: remove it again each time. [Regenerating](#the-internal-ca-how-it-is-made) the CA (with `ca-previous.crt` removed as well, or the published bundle still carries the earlier CAs) gives a bundle with only the new, constrained CA, but it removes nothing from a client: remove the earlier CA from each client's trust store as well, then import the new `ca.crt`, so that clients hold only constrained CAs.

#### Adding a name or a domain

A DNS name under a domain the current CA permits needs nothing more: the certificate is issued again with it on the next run. **To add names freely later**, put the domain in `VAULTWARDEN_CERT_DOMAINS` (for example `VAULTWARDEN_CERT_DOMAINS=home.arpa`) **before the CA is made**: then `nas.home.arpa` or `vault.home.arpa` can be added to `VAULTWARDEN_CERT_SANS` at any time. An IP address cannot be permitted ahead: list each in `VAULTWARDEN_CERT_SANS`.

A name (or a domain in `VAULTWARDEN_CERT_DOMAINS`) that the current CA does not permit is handled like [a change of algorithm](#changing-the-algorithm), with the same overlap, so devices that trust the bundle keep working:

| Run | What `internal-certs` does |
|---|---|
| The first | **Prepare.** It makes a next CA whose constraints permit every configured name and publishes it in the `ca.crt` bundle. The log says `The internal CA ... does not permit DNS:vault.lan (its name constraints were set from the names configured when it was made). Created the next CA (...)`, then, once the bundle is published, the switch date. The certificate keeps the names the current CA permits; the log says which are left out and when they come: `Left DNS:vault.lan out of the Vaultwarden certificate for now: ... it is added when it replaces the current CA, on the first run on or after <date>`. |
| Each later run, before the date | Nothing changes. The log says `Not switching to the next CA ... yet`, and the `Left ... out` line again, with the date. |
| The first on or after the date | **Switch**, as for an algorithm change: 30 days after the next CA was first published, or 14 days before the current CA expires if that is earlier ([the overlap](#renewing-the-ca)). The certificate is issued again under the new CA, with every configured name. |

Import the published bundle on your devices before the date, as for any renewal ([Importing a bundle of two CAs](#importing-a-bundle-of-two-cas)), and restart Traefik and Ferrowarden at the switch. A certificate is never issued with a name its CA does not permit: every client would refuse it.

- **The names change again before the switch** (or a name is added while a next CA from the renewal waits for its switch). A next CA that does not permit the new configuration has signed nothing, so it is normally removed and a new one made, and the 30 days start again from its publication: devices that imported the removed one must import the bundle again, and until the new switch date they lose nothing, because the current CA keeps serving. This holds inside the 90-day switch window too: the new next CA is switched to 30 days after its publication, not on the following run.
- **Too close to the current CA's end for that**, the published next CA is **kept**. That is when the current CA expires less than 44 days from now (a replacement could not have its 30 days before the latest switch, 14 days before the expiry) or has already expired, and the next CA is in the published bundle and permits `VW_HOSTNAME` and every configured name the current CA permits. Replacing it then would switch to a CA devices had little or no time to import and cut off every device that imported the old one, for the names that did not change too. The log says `The next CA ... does not permit ... but it is kept`. It is switched to as planned; the names it does not permit stay out of the certificate (`The next CA does not permit it either`), and the run after the switch prepares a CA that permits them, switched to 30 days after its publication. A next CA that does not permit `VW_HOSTNAME` (the switch would leave no certificate to serve), that would lose a name the current CA permits, or that is not in the published bundle, is not kept: it is replaced as above, and the switch is then 14 days before the expiry, or at once if the current CA has expired.
- **A name removed** needs nothing: the CA still permits the others, and the certificate is issued again without it. Removing is not always undone for free, though: a CA made after the removal permits only the names configured then and the domains in `VAULTWARDEN_CERT_DOMAINS`. Putting the name back (a reverted `VW_HOSTNAME` included) under a domain the current CA permits, such as `nas.home.arpa` with `home.arpa` in `VAULTWARDEN_CERT_DOMAINS`, needs only the certificate issued again, on the next run; a name the current CA does not permit is adding a name outside it, with a next CA and a wait for its switch again. The old CA cannot sign it any more: a replaced CA's key is not kept.
- **A new `VW_HOSTNAME`** outside the CA is an error, not a certificate without it: the run prepares and publishes the next CA as above, issues nothing, and stops with `the internal CA ... does not permit the host name ... (VW_HOSTNAME)`. The certificate is issued at the switch. Until then **every run fails**, and `docker compose up` starts `traefik` and `ferrowarden` only after `internal-certs` succeeds: a stack that is running keeps running, but after a restart or a cold start the web vault and Ferrowarden stay down until the switch, up to 30 days. So do not change `VW_HOSTNAME` straight away: keep the old host name configured, add the new one to `VAULTWARDEN_CERT_SANS` (the run then publishes a next CA that permits it, and leaves only the new name out of the certificate), import the published bundle on your devices, and change `VW_HOSTNAME` once that next CA has been switched to and the certificate carries the new name. On a fresh install that no device trusts yet, regenerate the CA instead.
- **A fresh install** that no device trusts yet can skip the wait: regenerate the CA after changing the names.

### Importing a bundle of two CAs

The published `ca.crt` holds several certificates (current and next, or new and previous). Tools differ in what they do with a file that holds more than one, and several silently read only the first, so **split it into one certificate per file** and import each file. On Linux or macOS (this writes `ferrowarden-internal-ca-1.crt`, `-2.crt`, ... into a new empty directory):

```sh
mkdir vault-ca-split && cd vault-ca-split
awk '/-----BEGIN CERTIFICATE-----/ { n++ } n > 0 { print > ("ferrowarden-internal-ca-" n ".crt") }' ../vault-ca.crt
ls
```

Check the number of files against the number of certificates (`openssl crl2pkcs7 -nocrl -certfile ../vault-ca.crt | openssl pkcs7 -print_certs -noout | grep -c subject`). Then, on each platform:

- **Debian / Ubuntu:** `update-ca-certificates` reads **one certificate per `.crt` file**, so copy the split files; a bundle in one file would add only its first certificate.

  ```sh
  sudo cp ferrowarden-internal-ca-*.crt /usr/local/share/ca-certificates/
  sudo update-ca-certificates
  ```

  To drop the old CA later (after the previous CA has expired): `sudo rm /usr/local/share/ca-certificates/ferrowarden-internal-ca-*.crt`, copy the new split files and run `sudo update-ca-certificates --fresh`.
- **RHEL / Fedora / CentOS / Rocky and Arch Linux:** `update-ca-trust` and `trust extract-compat` take PEM files with several certificates, but splitting works as well: copy the split files into the `anchors` directory shown in [Option B, step 4](#step-4-trust-the-ca-on-each-connecting-machine) and run the same command.
- **macOS:** `security add-trusted-cert` takes one certificate per call:

  ```sh
  for f in ferrowarden-internal-ca-*.crt; do
    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$f"
  done
  ```
- **Windows (PowerShell, as administrator):** `certutil -addstore` and `Import-Certificate` read the first certificate of a PEM file, so split it and import each part:

  ```powershell
  $pem = Get-Content -Raw vault-ca.crt
  $i = 0
  [regex]::Matches($pem, '-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----') | ForEach-Object {
    $i++
    Set-Content -Path "ferrowarden-internal-ca-$i.crt" -Value $_.Value -Encoding ascii
  }
  Get-ChildItem ferrowarden-internal-ca-*.crt | ForEach-Object { certutil -addstore -f Root $_.FullName }
  ```
- **Browsers:** Chrome, Edge and Safari use the operating system's store, so follow the steps above. Firefox has its own store (Settings, Privacy & Security, View Certificates, Authorities, Import): import each split file, one at a time, and tick "Trust this CA to identify websites". Do not assume that a file with two certificates imported both: open the authority list and check that both are there.

**Crash safety.** The switch is a fixed order of atomic file writes: write `ca-previous.crt`; write the next key over `ca.key` (the commit point: the old key is not needed from there on, because nothing is signed under the old CA again); write the next certificate over `ca.crt`; remove `ca-next.key`, then `ca-next.crt`. Then the Vaultwarden certificate is issued again, with `vaultwarden.sans` as its own commit marker. A run that dies anywhere in this leaves a state the next run finishes, and no CA key that is still needed is ever removed.

**When something is wrong, it stops.** A next CA certificate without its key (whatever its algorithm), a key that is not the certificate's key, or a next CA with the configured algorithm that has already expired is an error that names the files and says how to start the next CA over (remove `ca-next.crt` and `ca-next.key`, then run again; the current CA is not touched). It is never replaced silently. A complete next CA with **another** algorithm, or one that ends no more than 365 days after the current CA and does not replace it early for its algorithm or names, expired or not, is not an error: it is removed as [above](#changing-the-algorithm). The other exception is `ca-next.key` without `ca-next.crt`. Only two interrupted steps leave that: a preparation that stopped between its two writes (the key is written first), and a removal of a wrong-algorithm next CA that stopped between its two removals (the certificate is removed first). The switch removes the key before the certificate, so it never does. Either way the key has signed nothing, so it is removed with a log line, and a new next CA is made when one is due.

**Ferrowarden warns when the CA needs attention.** At startup Ferrowarden reads the certificates in `vault.ca_file`. The `startup` event reports `vault_ca_certs` (how many), `vault_ca_not_after` (the latest end among them: the newest CA, which is the one that matters) and `vault_ca_renewal_due` (true when that end is within a year). When it is true, Ferrowarden logs a warning and the admin UI status page shows a line: `internal-certs` is not running, or the CA in `vault.ca_file` is your own and needs renewing. The renewal itself happens in `internal-certs`, a separate process that writes files Ferrowarden does not see, so it is `internal-certs` that logs the renewal; Ferrowarden raises no security event for it. See [operations.md](operations.md#internal-ca-renewal) for how to check and force it.

**The one-shot's hardening.** It runs with no network (`network_mode: none`), a read-only root filesystem, every capability dropped and `no-new-privileges`. It runs as root only because the `internal-pki` volume (also those made by earlier releases) is root-owned with mode-0600 keys, and so is the copy it writes for `traefik`, which runs as root; as root without `CAP_DAC_OVERRIDE` or `CAP_CHOWN` it can only write files it owns.

---

## Option B: built-in TLS with a local certificate authority

For direct TLS (no proxy), generate a local CA and sign a server certificate with it. Install the CA once on every machine that connects, and every certificate you issue from it later is trusted automatically: you do not need to distribute individual server certificates.

### Why a local CA instead of a bare self-signed certificate

A bare self-signed certificate (one that is both the CA and the server certificate) must be explicitly trusted on every client machine for every server you run. With a local CA:

- Install the CA certificate **once** on each machine.
- Issue as many server certificates as you need; they are all trusted immediately.
- When a certificate expires, replace only the server certificate. You do not need to trust anything again.

### Step 1: Generate the root CA

Run these commands once. Keep `ca.key` somewhere safe: anyone who has it can issue certificates that your machines trust.

**Linux/Mac:**
```sh
mkdir -p certs

# CA private key: keep this secret
openssl genrsa -out certs/ca.key 4096

# Self-signed CA certificate: 10 years is fine for a local CA
openssl req -x509 -new -nodes \
    -key certs/ca.key \
    -sha256 -days 3650 \
    -out certs/ca.crt \
    -subj "/CN=Homelab CA/O=Homelab"
```

**Windows (PowerShell):**
```powershell
New-Item -ItemType Directory -Force certs | Out-Null

openssl genrsa -out certs\ca.key 4096

openssl req -x509 -new -nodes `
    -key certs\ca.key `
    -sha256 -days 3650 `
    -out certs\ca.crt `
    -subj '/CN=Homelab CA/O=Homelab'
```

### Step 2: Generate the server certificate

Modern TLS stacks (curl, browsers, Go, Rust's rustls) reject certificates that do not include a Subject Alternative Name (SAN). The Common Name (CN) alone is no longer sufficient. The extension file below sets the SANs.

**Linux/Mac:**
```sh
# Server private key
openssl genrsa -out certs/server.key 2048

# Certificate signing request
openssl req -new \
    -key certs/server.key \
    -out certs/server.csr \
    -subj "/CN=ferrowarden"

# SAN extension file: list every hostname and IP the certificate should cover
cat > certs/server.ext << 'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@alt_names

[alt_names]
DNS.1=ferrowarden
DNS.2=ferrowarden.lan
# Add your server's IP or hostname here:
IP.1=192.168.1.100
EOF

# Sign with the CA: 825 days keeps macOS and iOS happy (they cap server certificates)
openssl x509 -req \
    -in certs/server.csr \
    -CA certs/ca.crt \
    -CAkey certs/ca.key \
    -CAcreateserial \
    -out certs/server.crt \
    -days 825 \
    -sha256 \
    -extfile certs/server.ext

# The container runs as UID 999, so it must own the key (Linux hosts only;
# Docker Desktop on macOS/Windows does not enforce host ownership)
sudo chown 999:999 certs/server.key
sudo chmod 400 certs/server.key   # after the chown, only root can change the mode
```

**Windows (PowerShell):**
```powershell
openssl genrsa -out certs\server.key 2048

openssl req -new `
    -key certs\server.key `
    -out certs\server.csr `
    -subj '/CN=ferrowarden'

# Write the extension file
@'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=@alt_names

[alt_names]
DNS.1=ferrowarden
DNS.2=ferrowarden.lan
IP.1=192.168.1.100
'@ | Set-Content certs\server.ext -Encoding UTF8

openssl x509 -req `
    -in certs\server.csr `
    -CA certs\ca.crt `
    -CAkey certs\ca.key `
    -CAcreateserial `
    -out certs\server.crt `
    -days 825 `
    -sha256 `
    -extfile certs\server.ext
```

Edit `server.ext` to match your environment: replace the IP address and add any further host names. If you reach Ferrowarden by IP address rather than host name, the IP entry is what matters.

### Step 3: Configure Ferrowarden

The cert and key go in `certs/` and are bind-mounted into the container by `docker-compose.yml` (this is already set up by default):

```yaml
volumes:
  - ./certs/server.crt:/run/certs/server.crt:ro
  - ./certs/server.key:/run/certs/server.key:ro
environment:
  FERROWARDEN_TLS_ENABLED: "true"
  FERROWARDEN_TLS_CERT_FILE: "/run/certs/server.crt"
  FERROWARDEN_TLS_KEY_FILE:  "/run/certs/server.key"
```

Ferrowarden does not need the CA certificate (`certs/ca.crt`), only the machines that connect to it do.

### Step 4: Trust the CA on each connecting machine

Do this on every machine where the agent runs (and any machine you will use to call the admin API). These commands import one certificate, as `certs/ca.crt` is here. The published `ca.crt` of the internal CA can hold two or three: use [Importing a bundle of two CAs](#importing-a-bundle-of-two-cas) for that file.

**Debian / Ubuntu:**
```sh
sudo cp certs/ca.crt /usr/local/share/ca-certificates/homelab-ca.crt
sudo update-ca-certificates
```

**RHEL / Fedora / CentOS / Rocky:**
```sh
sudo cp certs/ca.crt /etc/pki/ca-trust/source/anchors/homelab-ca.crt
sudo update-ca-trust
```

**Arch Linux:**
```sh
sudo cp certs/ca.crt /etc/ca-certificates/trust-source/anchors/homelab-ca.crt
sudo trust extract-compat
```

**Windows (PowerShell, as administrator):**
```powershell
# Option 1: certutil (reliable, works in all PowerShell versions)
certutil -addstore -f "Root" "certs\ca.crt"

# Option 2: PowerShell cmdlet
Import-Certificate -FilePath "certs\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
```

Both options install to the Machine store (all users). After installing, `curl`, `Invoke-RestMethod`, browsers and any other tool that uses the Windows certificate store trust certificates issued by this CA, and no `--cacert` flag is needed.

**macOS:**
```sh
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain certs/ca.crt
```

### Step 5: Verify

After starting the stack and trusting the CA:

```sh
# Should succeed without --cacert or -k
curl https://ferrowarden:3000/v1/admin/status \
  -H "X-Admin-Key: $(sudo cat secrets/ferrowarden_admin_key)"   # macOS/Windows: drop sudo
```

If you get a certificate error, check:
1. The hostname you are connecting to matches a DNS entry in `server.ext`.
2. The CA was installed correctly (`update-ca-certificates` or `certutil` returned success).
3. The CA certificate in `/usr/local/share/ca-certificates/` has a `.crt` extension (not `.pem`).

---

## Certificate rotation

Ferrowarden reads the certificate files at startup and does not reload them live. To rotate:

1. Replace `certs/server.crt` and `certs/server.key` with the new files. On a Linux host, give the new key the same ownership as before: `sudo chown 999:999 certs/server.key && sudo chmod 400 certs/server.key` (the old key is owned by UID 999, so replacing it needs `sudo` too).
2. Restart the ferrowarden container: `docker compose restart ferrowarden`

If you are rotating because the CA key is compromised, a new server certificate is not enough: whoever holds the old CA key can issue certificates that every machine trusting the old CA accepts. Make a new CA ([Step 1](#step-1-generate-the-root-ca)), issue the server certificate from it, install the new CA on every connecting machine, and **remove the old CA from each of their trust stores** ([Step 4](#step-4-trust-the-ca-on-each-connecting-machine) shows where they are). Then check on each machine that the old CA is no longer in its trust store, and that `curl https://<host>:3000/health` (no `--cacert`, no `-k`) still succeeds with the new certificate.

---

## Crypto profiles

Every TLS connection Ferrowarden makes or accepts is built with the `aws-lc-rs` backend, in one file (`src/tls.rs`), under a **crypto profile**. A profile fixes the protocol versions, the key-exchange groups and the cipher suites. A peer that does not meet the profile fails the handshake; nothing falls back to a weaker setting quietly.

| Profile | Versions | Key exchange | Cipher suites |
|---|---|---|---|
| `compatible` (default) | TLS 1.3 and 1.2 | X25519MLKEM768 (post-quantum hybrid, preferred), X25519, P-256, P-384, ML-KEM-1024 | The backend's defaults: AES-GCM and ChaCha20-Poly1305 |
| `cnsa1` | TLS 1.3 and 1.2 | P-384 only | AES-256-GCM with SHA-384 |
| `cnsa2` | TLS 1.3 only | ML-KEM-1024 only | `TLS13_AES_256_GCM_SHA384` |

With `compatible`, a peer that supports the hybrid key exchange gets it, which protects a recorded connection against a later quantum computer. A peer that does not gets a classical exchange. The `cnsa1` and `cnsa2` profiles follow the NSA's CNSA 1.0 and 2.0 suites. The NSA's advisory [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (PP-26-4956, December 2026) is the reason they are there.

Three points hold for every profile:

- **The listeners (API, admin UI, metrics) speak TLS 1.3 only.** A client that speaks only TLS 1.2 cannot connect to them directly; put a proxy that terminates TLS 1.2 in front, or update the client. To check a client, run `openssl s_client -connect host:port -tls1_3` from the machine, or `curl --tlsv1.3`.
- **The profile governs the handshake, not which certificates are trusted.** Chains are verified with every signature algorithm the backend supports, so a public CA's certificate verifies under `cnsa1` and `cnsa2` too. The trust rules of each connection (the public roots, plus or instead of a CA file) are unchanged.
- **`cnsa2` is pure ML-KEM-1024.** rustls has no hybrid of P-384 and ML-KEM-1024, so there is no classical exchange beside it. A server that does not offer ML-KEM-1024 cannot be reached under `cnsa2`.

### The `[crypto]` section

```toml
[crypto]
# The profile of every class below that is not set. Default "compatible".
profile = "compatible"

# Each class can override it. All optional.
listeners = "cnsa1"  # API, admin UI and metrics listeners, and the container health check
vault     = "compatible"  # Vaultwarden, the KV store, and the admin UI's sign-in through them
forward   = "compatible"  # forward targets (what agents call)
notify    = "compatible"  # Gotify, ntfy, the webhook
syslog    = "compatible"  # syslog over TLS
archive   = "compatible"  # the audit archive's S3-compatible store (audit-archive.md)
ssh       = "compatible"  # SSH connections to targets (the SSH client, [design](design/ssh-v0.5.0.md#cryptography-algorithms-and-the-crypto-profile))
```

In the environment: `FERROWARDEN_CRYPTO__PROFILE`, `FERROWARDEN_CRYPTO__LISTENERS`, `FERROWARDEN_CRYPTO__VAULT`, `FERROWARDEN_CRYPTO__FORWARD`, `FERROWARDEN_CRYPTO__NOTIFY`, `FERROWARDEN_CRYPTO__SYSLOG`, `FERROWARDEN_CRYPTO__ARCHIVE` and `FERROWARDEN_CRYPTO__SSH`. An unknown key in `[crypto]` or an unknown profile name stops the start with an error.

A strict profile on one class refuses what that class talks to. `cnsa1` on `forward` refuses a target that offers no P-384 or no AES-256-GCM with SHA-384; `cnsa2` on `forward` or `vault` refuses any server that does not offer TLS 1.3 with ML-KEM-1024. **Vaultwarden itself offers no ML-KEM** (1.37.5; its TLS runs on `ring`), so the shipped stack puts Traefik in front of it ([The terminator in front of Vaultwarden](#the-terminator-in-front-of-vaultwarden)): under `compatible` the connection gets `X25519MLKEM768`, under `cnsa1` P-384 and under `cnsa2` `MLKEM1024`. Traefik before 3.8.1 cannot offer `MLKEM1024`: with the 0.4.0 Compose file (`traefik:v3.8.0`), keep `vault` at `compatible` or `cnsa1`. A Vaultwarden you run without the terminator (an older Compose file, or your own) gives classical X25519 under `compatible`. Start with the classes you control (`listeners`), and raise the others one at a time. A class you leave unset follows `profile`, so raising `profile` raises every class you have not set.

**Check the syslog collector before raising its profile.** The other classes fail where you see it: a refused forward answers the agent with an error, a refused vault connection stops the unlock, and a refused notifier is counted as failed on the admin UI's status page. A syslog collector that cannot meet the profile fails more quietly: Ferrowarden keeps running and its health check stays green, but the security events for that collector are lost from then on. Two things show it: `ferrowarden_event_sink_failures_total{sink="syslog"}` rises with every event the sink fails to send ([metrics.md](metrics.md)), and the sink's warning in the log (at most once a minute) names the profile (`TLS handshake with the syslog server failed under crypto profile cnsa2`). Between connection attempts the sink waits (1 second, doubling up to a minute), and writes in that wait fail without trying. Their error repeats the last attempt's (`reconnect backoff in progress; the last attempt failed: TLS handshake ... cnsa2`), so whichever failure the warning shows, it names the profile. While the handshakes fail, each attempt is slow. The syslog sink has its own queue, and if events arrive faster than they fail, that queue fills. Events dropped there never reach the sink, so they are not in the sink's failure count. They are counted in `ferrowarden_events_dropped_total`, and the log warns that a remote sink fell behind. Watch both counters. Lowering the profile again resumes delivery; the events in between are not sent again. So before you raise `profile` or set `syslog`, check that the collector supports both the group and the cipher suite. For `cnsa2`, run `openssl s_client -connect collector:6514 -tls1_3 -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384`. This needs OpenSSL 3.5 or later on the machine you run it from. Older versions do not know `MLKEM1024`, and the command fails whatever the collector supports (`openssl version` shows yours). For `cnsa1`, which also allows TLS 1.2, the collector passes if either of these connects: `openssl s_client -connect collector:6514 -tls1_3 -groups secp384r1 -ciphersuites TLS_AES_256_GCM_SHA384` or `openssl s_client -connect collector:6514 -tls1_2 -groups secp384r1 -cipher ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384`. Then, after the change, check that new events arrive at the collector. If they cannot, set `syslog` to a profile the collector supports.

At start Ferrowarden logs one info line, `TLS crypto profiles`, with the default and the profile of each class, so you can check what is in force.

### What each connection negotiated

A profile says what may be negotiated; what a connection actually got is recorded too. Every key exchange Ferrowarden completes, inbound and outbound, is counted in `ferrowarden_tls_key_exchanges_total` by class, TLS version and key-exchange group ([metrics.md](metrics.md#the-metrics)). The labels come from fixed lists, never a host. A forward also records its own handshake in its event: `tls.version`, `tls.curve` (the group), `tls.cipher` and `ferrowarden.details.tls_post_quantum` ([events.md](events.md#schema-schema_version-1)). Each forward has a client and a connection of its own, so the fields describe that request's connection to that target.

The record is taken inside the handshake, from the key exchange that ran: the observation wraps the backend's groups and cipher suites, and changes nothing that is negotiated. Under TLS 1.3 the key exchange comes before the peer's certificate is checked, so a connection refused for its certificate is counted too (under TLS 1.2 the certificate is checked first, and such a connection is not): the metric says what peers agreed to, not how many connections succeeded. TLS 1.2 session resumption is off for Ferrowarden's clients, so that every TLS 1.2 connection makes a key exchange that can be counted. A resumed TLS 1.3 session still makes a fresh key exchange (rustls resumes only with `psk_dhe_ke`) and is counted like a full one.

Under `compatible`, the first time a class completes a key exchange with a classical group (X25519, P-256 or P-384), the log has a warning naming the class and the group: `a TLS peer of this class did not agree to a post-quantum key exchange`. It comes once per class and group while Ferrowarden runs, and it is a signal about the key exchange, like the counter: a connection that fails after it (a certificate refused, a peer that aborts) still takes the warning for its class and group, and a later successful one is not warned about again. The counter has every one, and for a forward the event says which target it was. `cnsa1` uses a classical group by design and `cnsa2` cannot fall back, so neither warns.

The container health check and `ferrowarden-mcp` are processes of their own. Their connections to Ferrowarden are counted on the server's side, under `listeners`.

### The MCP bridge

`ferrowarden-mcp` reads `FERROWARDEN_TLS_PROFILE` (`compatible`, `cnsa1` or `cnsa2`; unset or empty means `compatible`; any other value is a configuration error). It applies to the one connection the bridge makes, to Ferrowarden. See [mcp.md](mcp.md).

---

## Files summary

| File | Tracked in git | Description |
|---|---|---|
| `certs/ca.key` | No | CA private key: keep secret, never share |
| `certs/ca.crt` | No | CA certificate: distribute to connecting machines |
| `certs/server.key` | No | Server private key: stays on the Ferrowarden host |
| `certs/server.crt` | No | Server certificate: mounted into the container |
| `certs/server.csr` | No | Certificate signing request: not needed after signing |
| `certs/server.ext` | No | SAN extension file: keep for re-issuance |
| `certs/README.md` | Yes | This directory's index |
| `certs/web/vaultwarden.pem` | No | The web vault's own certificate chain and key, in one file, only with `VAULTWARDEN_WEB_CERT_DIR` ([The web vault's certificate](#the-web-vaults-certificate)) |
| `docker/traefik/static-env`, `docker/traefik/dynamic.yml` | Yes | The configuration of the TLS terminator in front of Vaultwarden |
