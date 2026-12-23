# CI/CD pipeline

This page describes how Ferrowarden is built, tested and released in CI. It is for contributors and maintainers; operators do not need it to run Ferrowarden.

> **Status:** the **GitHub Actions** workflow (`.github/workflows/test.yml`) runs on every pull request and every push to `main` of [github.com/mallard1983/ferrowarden](https://github.com/mallard1983/ferrowarden/actions) — formatting, clippy, unit tests and the full Docker integration suite. The **GitLab CI** file is still an untested draft; known unknowns are called out inline.

---

## What the pipeline needs to do

![Push, then build, then unit tests (Rust toolchain only), then integration tests (Docker Compose stack), then optionally a Docker image.](diagrams/ci-pipeline.svg)

The unit tests (run with `cargo test --locked --bins`) need only a Rust toolchain. CI also runs `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings`. Every `cargo` command in CI, the release and the `Dockerfile` that builds or tests has `--locked`: it fails when `Cargo.toml` and `Cargo.lock` disagree, instead of resolving other versions than the ones that were reviewed. The unit job also lints `docs/openapi.yaml` with Redocly CLI (`npx --yes @redocly/cli@2.83.0 lint docs/openapi.yaml`, rules in `redocly.yaml`); run the same command locally after editing the spec.

The integration tests (`tests/integration.rs`) require the full Docker Compose stack — Vaultwarden, ferrowarden and mock-api — all healthy and communicating. This makes integration tests significantly harder to run in CI than unit tests, and the two are separated below so unit tests can pass without a Docker environment.

---

## Option A: GitLab CI

Place `.gitlab-ci.yml` at the repo root. A draft is provided at `.gitlab-ci.yml` in this repository.

### Runner requirements

The unit test job requires only a standard GitLab runner with Docker executor.

The integration test job requires Docker-in-Docker (dind). The runner must have:
- Docker executor with privileged mode enabled, **or**
- A runner configured with the Docker socket mounted (`/var/run/docker.sock`)

For a self-hosted GitLab in a homelab, the easiest path is a runner registered with `--docker-privileged` and the dind service. See the [GitLab DinD docs](https://docs.gitlab.com/ee/ci/docker/using_docker_build.html).

### Secrets

The integration tests need an admin key and agent key at runtime. These are generated during stack setup (the pipeline runs `dev-setup.sh`), so they do not need to be pre-seeded as CI secrets. The admin key ends up in `secrets-test/ferrowarden_admin_key` after setup.

With the Docker executor, `localhost` in the job container is the job's own loopback, not the `docker` (dind) service where the Compose stack runs. The draft pipeline therefore sets `FERROWARDEN_URL`, `FERROWARDEN_UI_URL`, `FERROWARDEN_METRICS_URL`, the cards instance's URLs and `MOCK_API_URL` to `http://docker:<port>`, and sets `FERROWARDEN_TEST_PUBLISH=0.0.0.0` for that job only, so the compose file publishes the stack's ports on all interfaces of the service container (the default is `127.0.0.1`). Nothing else can reach a CI service container's network, but never set it outside a throwaway CI job.

> **Unknown:** Whether the job container can reach the published ports of the dind service in your runner setup. If the `until curl` health checks in `dev-setup.sh` time out, check the service alias and the network mode of the runner.

### Draft pipeline

See [`.gitlab-ci.yml`](../.gitlab-ci.yml).

---

## Option B: GitHub Actions

`.github/workflows/test.yml` is in use and passing. Its actions are pinned to commit SHAs and the token is read-only (`permissions: contents: read`).

### Services versus Docker Compose

GitHub Actions supports `services:` for simple containers but not Docker Compose stacks. The integration test workflow uses `docker compose` directly (the runner has Docker available).

`docker compose` (Compose v2) is available on the GitHub-hosted `ubuntu-latest` runners the workflow uses. If a runner image does not have it, install the `docker-compose-plugin` package.

### Secrets

GitHub Actions secrets are set in the repository settings. The admin key does not need to be pre-configured — `dev-setup.sh` generates it. No secrets are required in the CI environment for the tests to run.

### Pipeline

See [`.github/workflows/test.yml`](../.github/workflows/test.yml).

### Required checks

A pull request into `main` merges only when all of these pass. They are set in the repository ruleset **main: required checks** (Settings, Rules), not in the workflow:

| Check | Job |
|---|---|
| `Unit tests` | formatting, clippy, the unit tests, the [end-to-end test of the compose helper](ferrowarden-compose.md#tests), the [attack suite of the read helper](ferrowarden-read.md#tests), the licence check of the dependencies and the OpenAPI lint |
| `Workflow lint` | [actionlint and ShellCheck](#workflow-lint-actionlint) on the workflow files |
| `Integration tests` | the live suite on the current Vaultwarden, PBKDF2 |
| `Integration tests (Vaultwarden 1.36.0, Argon2id)` | the live suite on the previous minor Vaultwarden, Argon2id |
| `Integration tests (OpenBao)` | the live suite on the KV backend against OpenBao ([KV stack](#the-kv-stack-in-ci)) |
| `Integration tests (HashiCorp Vault)` | the live suite on the KV backend against HashiCorp Vault |
| `Deploy check` | the shipped `docker-compose.yml`, fresh and upgraded in place, and `examples/kv/` in front of a real OpenBao ([Deploy check](#deploy-check)) |
| `CodeQL` | code scanning (no new alerts) |

To see what the ruleset requires today, run `gh api repos/mallard1983/ferrowarden/rulesets` (and, for the one with the rules, `.../rulesets/<id>`); the eight names above are the ones it listed when this page was last checked. CodeQL is not a workflow of this repository: it runs from GitHub's code scanning default setup (Settings, Code security), which is why no workflow file defines it.

The ruleset matches checks **by name**. Renaming a job, or changing the Vaultwarden version in the second integration job's name, without changing the ruleset in the same step leaves every pull request waiting for a check that never runs. A pull request that renames a job never reports the old name, so to rename one: take the old name out of the ruleset, merge the pull request with the new name (its checks must pass), then add the new name to the ruleset. The repository admin role can also bypass the ruleset for a pull request; use that only to land such a rename, and update the ruleset straight after.

**`Unit tests (Windows)`** runs `cargo test --locked --bins` on `windows-latest` on every pull request and push to `main`. A release has a Windows build, and files behave differently there: a handle opened to append can't cut the file back, for one. It isn't in the table because the ruleset doesn't require it: adding it there is a decision of the repository's owner. A failure shows on the pull request and doesn't stop a merge by itself.

### Workflow lint (actionlint)

The **Workflow lint** job runs [actionlint](https://github.com/rhysd/actionlint) on every workflow file, on every pull request and push to `main`. GitHub refuses a workflow it cannot parse, but not a typo in an expression, a `needs:` that names no job, or a shell error in a `run:` step; actionlint finds those, and runs [ShellCheck](https://www.shellcheck.net/) over each `run:` script. The job downloads a pinned release (`ACTIONLINT_VERSION`) and checks its SHA-256 (`ACTIONLINT_SHA256`, from the release's `checksums.txt`) before running it; ShellCheck comes with the `ubuntu-latest` image, and the job fails if it is missing rather than skipping those checks. To upgrade, change both values together, taking the checksum from the new release.

Run it locally before pushing a workflow change. The official image bundles both tools:

```sh
docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:1.7.12 -color
```

In Git Bash on Windows, prefix it with `MSYS_NO_PATHCONV=1` and use `$(pwd -W)` for the mount. Or install the binary from the release page and ShellCheck from your package manager, and run `actionlint` in the repository root. A comment in a `run:` script that starts with `# shellcheck` is read as a ShellCheck directive, so start such comments with other words.

**Workflow lint** is a [required check](#required-checks).

---

## Deploy check

The integration jobs test the **test** stack (`docker-compose.test.yml`). The **Deploy check** job tests what users run: the shipped `docker-compose.yml`, unmodified, the same with `PKI_ALGORITHM=ml-dsa-87`, an in-place upgrade to it, and the KV example, `examples/kv/docker-compose.yml`, unmodified, in front of a throwaway OpenBao, fresh and upgraded in place. The logic is `scripts/ci-deploy-check.sh`; the job (`deploy-check`, on pull requests and the default branch, with `fetch-depth: 0` so the previous release's tag exists) only runs it. Releases publish binaries, not a container image, so "the previous release" means that tag's tree with its image built from it, as a user builds it.

It runs in copies of the checkout in a temporary directory, under Compose projects of their own (`ferrowarden-deploy-check`, `ferrowarden-deploy-check-ml-dsa`, `ferrowarden-deploy-check-upgrade`, `ferrowarden-deploy-check-kv` and `ferrowarden-deploy-check-kv-upgrade`), on host ports 3110/8453, 3116/8455, 3111/8454, 3112/3113 and 3114/3115, with the images tagged `ferrowarden-deploy-check:fresh` (also used by the `ml-dsa` stage), `:upgrade`, `:kv` and `:kv-upgrade` (not `ferrowarden:local`). It cannot touch the test stack or a real deployment. The projects are removed with `down -v` on success and on failure (a trap), and no other project name is ever passed to `down`. A stage fails if its project's containers, volumes, networks or mock API are still there before it starts or after it ends (a leftover store volume would break the next init), and says which are left. The names are fixed, so one deploy check runs at a time per Docker daemon: a run takes a lock, a container named `ferrowarden-deploy-check-lock` that is created and never started (the daemon reserves a container name atomically, so a second create fails; its image is an empty `FROM scratch` one built locally, with no pull), and removes it on exit (a run that cannot remove its lock fails, even if its checks passed, because the next run would be blocked). A second run refuses to start while the lock is held, rather than remove the first one's projects. The lock's labels say which process holds it: the run's random ID, the machine (Windows: the registry's `MachineGuid`; Linux: `/etc/machine-id`, else the host name), the PID of the script's top-level shell, that process's start time, and its process group. A run whose create succeeded but whose answer was lost recognises its own run ID. A run removes its lock by container ID, never by name, so it cannot remove another run's, and every Compose call, every removal of a project and every restart of the mock API first checks that the lock is still the run's, and does nothing if not (the exit trap then leaves the projects as they are).

**A killed run's lock clears itself.** A run that finds the lock checks its holder. The holder is dead when it is on the same machine, its shell is gone (no such process, or its PID now belongs to a process with another start time: a reused PID), **and** so are the processes it started: a shell killed with `kill -9` runs no exit trap, and its `docker compose` child can still be changing a project. While the shell is gone but such processes are left, the run waits for them (up to 15 minutes per lock, `LOCK_DRAIN_WAIT`, then it stops). Once the holder is dead, the run removes that lock by its container ID and takes the lock with a create of its own (atomic: of two runs that found the same dead lock, one gets it and the other finds the winner alive). Every run, once it holds the lock, removes any of the five `ferrowarden-deploy-check*` projects that exists and checks they are gone: no live run can be using them, so they are a dead run's leftovers (this holds whichever run ends up with the lock, even one that never saw the dead lock). If the holder is alive, is on another machine or in another PID namespace (a run in a container and one on its host see different PIDs, so the Linux machine identity includes `/proc/$$/ns/pid`), belongs to another user or another Git Bash installation (its processes cannot all be seen from here), or its state cannot be read, the run stops and says so. A lock's age is never taken as proof that its run stopped: a suspended run can be old. A lock without holder labels can only come from the deploy check as #94 merged it, before locks named their holder; a run that finds one stops too, and the lock may be removed by hand once no deploy check and none of its `docker` commands are running on the daemon (`docker rm ferrowarden-deploy-check-lock`).

How the process is checked. **The shell:** on Linux, `/proc/<pid>/stat`'s start time (clock ticks since boot) with the boot ID, so a PID reused after a reboot does not match (if the boot ID cannot be read, the start time is "unknown": nothing is recorded or compared, and such a holder is never judged dead); a process in state `Z` or `X` has exited (a killed shell whose parent has not reaped it keeps its `/proc` entry and start time, but is a zombie), while a stopped one (`T`) is alive; if `/proc/<pid>` is missing, `kill -0` decides, and only "No such process" counts as gone (with `hidepid`, another user's live process has no `/proc` entry, and `kill -0` answers "Operation not permitted"). In Git Bash on Windows, `$$` and `kill -0` use MSYS process IDs, which only the MSYS runtime that made them knows (`kill -0` refuses a Windows PID), so the lock records the Windows PID (`/proc/$$/winpid`) and its creation time from PowerShell's `Get-Process` (UTC ticks); a process that exists but whose start time cannot be read (another user's, elevated) counts as alive. **The processes it started:** the lock records the shell's process group, with the user ID and the process runtime (`linux`, or `msys:` and the Git Bash root). Every process a run starts inherits `FERROWARDEN_DEPLOY_CHECK_RUN`, the run's ID: the script re-execs itself once with it exported, before it starts any other process, because `/proc/<pid>/environ` shows the environment a process was exec'd with, and a subshell forked after a later `export` would not show it. The re-exec is keyed to the shell's PID, so an ID inherited from another environment is never reused. A process of the holder's group still running that carries the holder's run ID, or whose environment cannot be read (a `sudo` child, root's: counted, the safe side), other than the checking run's own (the processes that started it, since a rerun from the same shell shares the group, and those it started), means the holder is not dead yet. Another job of a wrapper that shares the group does not carry it, and is not waited for. Linux reads the groups from `/proc/*/stat`, and does not count a member that has exited (`Z`, `X`); Git Bash from its own process table (`ps -a`), which also lists the Windows programs it started, such as `docker.exe`, and serves their environment at `/proc/<pid>/environ` as Linux does. Windows' own parent process IDs are not used for the group: a Git Bash child's Windows parent is an intermediate process, not the shell. **Docker's own children on Windows:** `docker.exe` runs its CLI plugins (`docker-compose.exe`, `docker-buildx.exe`) as Windows child processes that Git Bash does not list, and a plugin outlives a `docker.exe` that is killed. So on Windows the holder is also not dead while `Win32_Process` (PowerShell CIM) shows a `docker*.exe` created after the holder's shell started that names a deploy-check project on its command line (every Compose call of the script passes `-p` with one), or whose parent is gone or is a later process that reused the parent's PID. An unrelated Docker command that matches only makes the run wait.

**Preparing**, as README.md and [setup.md](setup.md) say: the TLS certificate (step 0), the four secret files with the `chown 999:999` step on Linux (step 1), Vaultwarden started with signups on, an account and its API key (step 2), then `docker compose up -d` (step 3). The account, the API key and the seeded Login item use the test stack's Node scripts (`docker/bw-register.js`, `bw-apikey.js`, `bw-seed.js`, in the setup image) against that project's Vaultwarden. All secrets are generated per run and never printed.

**Fresh deploy**, from this checkout:

1. every long-running service (`restart` other than `no`, read from `docker compose config`) reports `healthy` through Docker, and `internal-certs` is `exited` with code 0;
2. `GET /v1/admin/status` says `vault_backend: "native"` and `locked: false`;
3. a seeded credential (URI `https://mock-api:7443`) is substituted by `POST /v1/forward`: `tests/mock-api/server.py` runs in a container named `mock-api` on the stack's `agent-facing` network, serving HTTPS with the internal CA's certificate, and the script compares what it received with the seeded value in Python, printing only ok or FAIL. The response to the agent must not hold the value either;
4. no container's environment (`docker inspect`) holds a generated secret value (`grep -F -f`), every variable whose name has KEY, SECRET, PASSWORD or TOKEN is a `*_FILE` path, and `ferrowarden` names the four secret files;
5. `read_only`, `cap_drop`, `security_opt`, `user`, `pids_limit`, `mem_limit` and `network_mode` of every container equal what `docker compose config --format json` declares. The file does not set a user for `ferrowarden`, so it must run as the image's `999:999`. Because the check follows the file, it also fails if `ferrowarden`, `internal-certs`, `traefik` or `vaultwarden` stop declaring `read_only`, `cap_drop: [ALL]` and `no-new-privileges`;
6. Vaultwarden is reachable only through `traefik`, with post-quantum TLS. From `docker compose config`: Vaultwarden is on `vaultwarden-backend` (`internal: true`, with `traefik` and Vaultwarden only) and its own `vaultwarden-egress`, publishes nothing, `traefik` is `vaultwarden` on `vault-internal` and does not mount `internal-pki`, and the vault URL is `https://`. Inside `traefik`, `/pki` holds `vaultwarden.pem` (the certificate and its key) and nothing else (no CA key). From a container on `vault-internal`, where Ferrowarden is (`tests/deploy-check/tls-probe.js` in the setup image, Node with OpenSSL 3.5): Vaultwarden's own port 8080 does not answer, neither as `vaultwarden` nor as `vaultwarden-app` (its name on `vaultwarden-backend`); `https://vaultwarden` offering only `X25519MLKEM768`, only `SecP384r1MLKEM1024`, and only `MLKEM1024`, completes TLS 1.3 with a certificate of the expected key (`secp384r1`, or `ml-dsa-87` in the `ml-dsa` stage) verified against the published CA, and `GET /alive` through it answers 200; a websocket upgrade of `/notifications/anonymous-hub` answers 101. In the `ml-dsa` stage Ferrowarden itself runs with `cnsa2` on the `vault` class (`tests/deploy-check/cnsa2-vault.yml`), so the unlock (check 2) and the forward (check 3) go through pure ML-KEM-1024 ([tls.md](tls.md#the-terminator-in-front-of-vaultwarden)). And the web vault answers `GET /alive` on its published port, verified (chain and address, with Python's `ssl`) against the published CA.

**ML-DSA-87 deploy** (`ml-dsa` stage): the fresh deploy again, with `.env` set as [tls.md](tls.md#the-web-vaults-certificate) says: `PKI_ALGORITHM=ml-dsa-87`, `VAULTWARDEN_WEB_CERT_DIR=./certs/web` with a P-384 certificate made for the run, and `VAULTWARDEN_CERT_SANS=mock-api` (the mock API serves the internal certificate). Checks 1 to 6, with the vault certificate `ml-dsa-87` in check 6, and the web vault verified against its own certificate. Signing in, unlocking and the forward all go through the ML-DSA-87 certificate.

**Upgrade.** A second copy at the tag in `UPGRADE_FROM_TAG` (default `v0.6.0`): prepared with its own compose file and the same documented steps, built, started, healthy and unlocked, with the credential seeded and an agent key created. Then the tree is replaced with this checkout's files (`secrets/`, `certs/`, `.env` and the volumes stay, as with `git pull`), and the documented upgrade is applied (the [changelog](../CHANGELOG.md)'s **Upgrading** notes: `docker compose up -d --build`). It checks: services healthy, `internal-certs` 0, unlocked and native, the **same agent key** lists the credential and the credential substitutes at the mock, the **internal CA was kept** (the published `ca.crt` still holds the old CA certificate) and the vault certificate verifies against it, checks 4 and 5 above, and check 6 (the upgraded stack has Vaultwarden behind `traefik`, which the release it started from did not). A break of a volume or a file's permissions (the API key files' owner, the key store) shows up here as an unhealthy or locked Ferrowarden.

**The KV example (`kv`).** [`examples/kv/docker-compose.yml`](../examples/kv/docker-compose.yml), the file [deploy-kv.md](deploy-kv.md) tells a person to use, in front of a throwaway **OpenBao** that is not in dev mode: raft storage on a volume, TLS from a CA the script makes with openssl (the same CA signs the mock API's certificate), initialised with one key share and unsealed by the script (the root token and the unseal key go to private files of the check and to the secrets registry; the root token reaches the CLI through its environment, the unseal key on standard input, never an argument). The store is a second service of the **same** Compose project (`tests/deploy-check/openbao.yml`, with its `openbao.hcl`), so one `down -v` removes everything; it is the image the test stack uses (`KV_SERVER_IMAGE` in `docker-compose.test.yml`, read from there), hardened like the test stack's `kv-server`.

The store is configured by **the guide's own commands**: the script extracts the shell blocks that `docs/deploy-kv.md` marks (`<!-- deploy-check: NAME -->`: `store`, `seed`, `ui`, `managed`) and runs them in the OpenBao container with `docker compose exec`, in the example's directory, as the invoking user, with `policies/` as it is in the repository. The only change to their text is the example API's address (`https://api.example.com` becomes the mock's). A guide command that stops working, or a policy file that does not do what the guide says, fails the check. The host steps (Ferrowarden's certificate, the admin key, the `.env`, the ownership step on Linux) are written in the script the way the guide has them. Then `docker compose up -d --build` with `examples/kv/docker-compose.yml` and two overrides (`tests/deploy-check/kv.yml`: the check's image tag, and `FERROWARDEN_FORWARD_CA_FILE` so the mock's certificate is trusted; `openbao.yml`: the store). It checks:

1. `ferrowarden` and the store are `healthy`;
2. `GET /v1/admin/status` says `vault_backend: "kv"` and `locked: false`;
3. the admin UI answers its sign-in page for the store (`/ui/login`);
4. the secret the guide seeds (`agents/apps/example-api`, bound to the mock) is substituted by `POST /v1/forward`: the mock API received the value (only ok or FAIL is printed), and the response does not hold it;
5. `ferrowarden`'s environment names its secret files (`*_FILE`: the admin key, the role ID, the secret ID) and no container's environment holds a generated secret value, the role ID and the secret ID included;
6. `read_only`, `cap_drop`, `security_opt`, `user`, `pids_limit` and `mem_limit` equal what `docker compose config` declares for `ferrowarden` and the store, and the file must still declare `read_only`, `cap_drop: [ALL]` and `no-new-privileges` for `ferrowarden`;
7. **create and rotate**: the guide's section 5 (the managed policy, the role's new policy), `KV_MANAGED_PREFIX=agents/managed/` in `.env`, `docker compose up -d`: Ferrowarden restarts, signs in again, the startup check passes (it needs the write capabilities and nothing more), and the status says the managed prefix is configured and usable.

**The KV example, upgraded (`kv-upgrade`).** The same shape as `upgrade`, for `examples/kv`: a copy at the tag in `UPGRADE_FROM_TAG`, in front of a throwaway OpenBao of its own (a store of its own project, prepared as above), configured by the commands of **that release's** `docs/deploy-kv.md` (`store`, `seed`, `ui`) and with its host steps; the overrides are this checkout's. It is built and started, and it checks that Ferrowarden and the store are `healthy`, the status says `kv` and unlocked, and an agent key it creates lists the seeded secret and forwards it to the mock. Then the tree is replaced with this checkout's files (`examples/kv`'s `secrets/`, `certs/`, `ca/` and `.env` and the volumes stay, as with `git pull`; so do the directories `examples/` and `examples/kv`, which the store's container has mounted), and the documented upgrade is applied (`docker compose up -d --build`). The store's service has not changed, so Compose leaves it running and unsealed, as a person's store, outside the file, is. It checks: Ferrowarden and the store `healthy`, `kv` and unlocked, the **same agent key** lists the secret and the secret substitutes at the mock, and checks 5 and 6 of `kv` (the environments hold `*_FILE` paths and no secret value; the hardening applied is what the files declare).

**Bump the upgrade base at each release.** `UPGRADE_FROM_TAG` is at the top of `scripts/ci-deploy-check.sh` (or set `DEPLOY_CHECK_UPGRADE_FROM`): after releasing `vX.Y.Z`, change it to `vX.Y.Z`. Both upgrade stages start from it. If the previous release's own steps change, change the preparation in the script too (for `kv-upgrade`, the guide's commands come from the release's own `docs/deploy-kv.md`; the host steps are the script's).

**The two overrides** (`tests/deploy-check/`; everything else is `.env` settings the docs describe: ports, `VAULTWARDEN_CERT_SANS` with `mock-api` added, `FERROWARDEN_ALLOWED_TARGETS=mock-api`): `images.yml` gives `internal-certs` and `ferrowarden` an image tag of the check's own, and `forward-ca.yml` (current release only) sets `FERROWARDEN_FORWARD_CA_FILE` so Ferrowarden trusts the internal CA when it forwards to the mock. The comments in both files say why.

**Running it locally** needs Docker with Compose v2, git, openssl, curl, tar and python3, and the `UPGRADE_FROM_TAG` tag in the repository (`git fetch --tags`). In Git Bash on Windows with Docker Desktop (no `chown` is needed there, as the setup guide says) or on Linux (which uses `sudo` for the `chown 999:999` step):

```sh
bash scripts/ci-deploy-check.sh            # fresh deploy, upgrade, then the KV example
bash scripts/ci-deploy-check.sh fresh      # only one of them (or: upgrade, kv, kv-upgrade)
```

It checks the working tree as it is on disk, committed or not. On failure it prints the containers' logs, unless one holds a generated secret value (then it says the logs are withheld). Running it uses about 3 GB of Docker disk for the images and Vaultwarden. The `kv` and `kv-upgrade` stages alone (`... kv`, `... kv-upgrade`) need no Node image and no Vaultwarden, only the Ferrowarden image, the mock API and OpenBao.

**Time.** Two image builds dominate (the Rust build, with no layer cache between CI runs, as in the integration jobs): a local run with warm Docker caches takes about 2.5 minutes for the fresh deploy, 3 for the upgrade, 1 for the KV example and 1 for the KV upgrade (about 7.5 minutes for all four). The KV example builds the same Ferrowarden sources as the fresh deploy, and the KV upgrade's two builds are those of the upgrade stage, so on a runner their image builds are layer-cache hits, and each adds about a minute (starting OpenBao, the guide's commands) to the job. On a CI runner with no cache each image build is a full Rust build, so expect the job to take longer (the first CI run's time is the number to watch; if it passes 20 minutes, add a layer cache).

---

## Release workflow

`.github/workflows/release.yml` builds the release binaries. It is separate from the test workflow and does not publish anything: a person publishes the draft.

- **Trigger.** A push of a tag `v*` (the tag must equal `v` plus the `Cargo.toml` version), or a manual run. A manual run is a dry run: it builds, packages, writes the SBOM and keeps them as workflow artifacts for 14 days, and cannot upload, because the upload jobs run only for a tag push.
- **The tag's signature.** On a tag push, `verify-tag` runs first: the tag must be an annotated tag signed with an SSH key that the repository owner has on GitHub as a signing key (read from `users/<owner>/ssh_signing_keys`, never from the repository). An unsigned or lightweight tag, or a signature by any other key, stops the release before anything is built. So does a tag that doesn't point at the commit the run was started for (`GITHUB_SHA`): that commit is what the other jobs build, so a tag that was moved after the push can't lend its signature to another commit. These checks are in a file of the tagged commit: somebody who can push a tag could push one without them, which is why a release is verified by the tag's signature too ([verifying-releases.md](verifying-releases.md)).
- **Build.** `cargo build --release --locked` for `ferrowarden` and `ferrowarden-mcp` on GitHub-hosted runners: `x86_64-unknown-linux-gnu` (ubuntu-latest), `aarch64-unknown-linux-gnu` (ubuntu-24.04-arm), `aarch64-apple-darwin` (macos-latest) and `x86_64-pc-windows-msvc` (windows-latest). Each binary is started once with `--version` as a smoke test. No build cache is used.
- **Host binaries.** The `build-host` job builds `ferrowarden-exec`, `ferrowarden-install`, `ferrowarden-compose` and `ferrowarden-read`, the four programs an SSH target runs ([ferrowarden-exec.md](ferrowarden-exec.md), [ferrowarden-compose.md](ferrowarden-compose.md), [ferrowarden-read.md](ferrowarden-read.md)), for `x86_64-unknown-linux-musl` (ubuntu-latest) and `aarch64-unknown-linux-musl` (ubuntu-24.04-arm), **statically linked** against musl (`musl-tools`, with `musl-gcc` as the C compiler for aws-lc-sys), so they need no shared library of the host's. The wrapper still needs Linux 6.12 or later with Landlock enabled ([ferrowarden-exec.md](ferrowarden-exec.md)); on an older kernel it refuses every run. They take no options, so there is no `--version`: the smoke test checks that each is a static executable and that each ends by itself, with an exit code, when no request comes on stdin (all four refuse at once there: the wrapper because it was not started execute-only, the installer because there is no ticket, the compose helper because it was given no action, the read helper because it is not root).
- **Packages.** `ferrowarden-<version>-<target>.tar.gz` (`.zip` on Windows) with both binaries, `LICENSE`, `THIRD-PARTY-LICENSES` and `README.md`; `ferrowarden-host-<version>-<target>.tar.gz` for the two Linux targets of the host binaries, with `ferrowarden-exec`, `ferrowarden-install`, `ferrowarden-compose`, `ferrowarden-read`, `LICENSE`, `THIRD-PARTY-LICENSES` and `README.md`; `ferrowarden-host_<version>_<arch>.deb` (`amd64`, `arm64`) with the same four programs; plus one `SHA256SUMS` over all six archives and the two packages.
- **The `.deb`.** `scripts/build-host-deb.sh` builds it with `dpkg-deb` (no other tool), after the archive. It holds the four programs at the paths and modes the programs require (`/usr/local/bin/ferrowarden-exec` `0711`, `/usr/local/sbin/ferrowarden-install`, `ferrowarden-compose` and `ferrowarden-read` `0755`), the directories `/etc/ferrowarden-exec` (with `compose` and `reads`), `/var/lib/ferrowarden-install` (with `spent`), `/var/lib/ferrowarden-compose` and `/var/lib/ferrowarden-read`, a `tmpfiles.d` entry for `/run/ferrowarden-exec` and its `locks`, and the licence. It makes no user and writes no sudoers entry, and removing it leaves `/var/lib` as it is. Every file's time is that of the commit (`SOURCE_DATE_EPOCH`), so the same inputs give the same package. The next step, `scripts/check-host-deb.sh`, installs it in a throwaway `debian:trixie-slim` container (pinned by digest), checks every path's owner and mode against the list, `dpkg -L`, and every field of the two `tmpfiles.d` lines (it does not run them: the container has no systemd), removes it, and installs it again; any mismatch fails the job, and so the release.
- **Licence check.** The `audit` job also runs `cargo deny check licenses` (cargo-deny at a pinned version, installed with `--locked` in that job only) before `build`, with the allow-list in [`deny.toml`](../deny.toml): MIT, MIT-0, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, CC0-1.0, BSL-1.0 and CDLA-Permissive-2.0. A dependency under any other licence fails the job and the release does not build. The same command runs as a step of the `Unit tests` job on every pull request, so a `cargo update` that brings in such a crate fails the pull request; it is a step of that required job, not a check of its own. Only licences are checked there: advisories are `cargo audit`'s, and bans and sources are not configured.
- **Dependency audit.** The `audit` job runs `cargo audit` on `Cargo.lock` (cargo-audit at a pinned version, installed with `--locked` in that job only: it is not a dependency of Ferrowarden) against the RustSec advisory database, before `build`. A known **vulnerability** in a crate the release is built from fails the job and the release does not build (a dry run runs it too). "Unmaintained" and "yanked" warnings are shown and do not stop it. A reviewed exception goes into `.cargo/audit.toml` with the reason for it; there are none, and that file also records why the two unmaintained-crate warnings (`chrono`, `basic-toml`) are accepted. [`.github/workflows/audit.yml`](../.github/workflows/audit.yml) runs the same audit every Monday on the default branch and, when it finds a vulnerability, opens one issue ("Dependency audit: known vulnerabilities") or updates it, and closes it when a later run is clean. It is not a required check and fails no pull request; only its `report` job has `issues: write`.
- **Third-party notices.** Each `build` and `build-host` job installs cargo-about (a pinned version, `--locked`, in that job only) and writes `THIRD-PARTY-LICENSES` for its own target from `Cargo.lock`, with [`about.toml`](../about.toml) (the same accepted licences as `deny.toml`) and [`packaging/third-party-licenses.hbs`](../packaging/third-party-licenses.hbs). `Cargo.lock` doesn't name what the compiler links in besides the crates, so `scripts/append-runtime-notices.sh` then adds the notices of Rust's standard library (from the toolchain in use) and, for the host programs, of musl (from the runner's `musl` package); a text that isn't there fails the job. The file goes next to `LICENSE` in the archive and into the `.deb`, which `scripts/check-host-deb.sh` checks. It is not committed.
- **SBOM.** The `sbom` job writes `ferrowarden-<version>.cdx.json`, a CycloneDX 1.5 list of the crates one or more of the six archives is built from, with cargo-cyclonedx (a pinned version, installed with `--locked` in that job only: it is not a dependency of Ferrowarden). One SBOM is attested on every archive, so it holds the crates of all six builds: a crate in it may be in one archive and not another. cargo-cyclonedx reads `cargo metadata` and lists, as `required`, crates no archive contains: optional dependencies that no enabled feature turns on, the dev-dependencies, and crates for targets no archive is built for (CycloneDX/cyclonedx-rust-cargo#766, #877). So each `build` and `build-host` job writes the crates its build uses (`cargo tree --locked --target <target> -e normal,build`, with the build's own features, on the runner that builds it, so build scripts and proc-macros are the ones that host compiles), and the `sbom` job waits for the six lists. [`scripts/sbom-prune.py`](../scripts/sbom-prune.py) keeps the crates in one list or more and removes every other component and every reference to one. It stops the job if a crate in a list is missing from the SBOM, and the job stops unless it has six lists. The v0.4.0 SBOM was made before this step: it also lists crates no archive contains, `ring` among them.
- **Upload.** On a tag push, the `release` job attaches the archives, `SHA256SUMS` and the SBOM to the GitHub release for the tag with `gh release upload`. If the release does not exist it is created as a **draft**; if it exists and is already published, the job fails. Publishing is a manual step after you have checked the draft and written the notes.
- **Attestations.** The `attest` job signs, for each archive, a build provenance attestation and an SBOM attestation. Anyone can check them: [verifying-releases.md](verifying-releases.md).
- **Permissions.** The workflow default is `contents: read`. Only `release` has `contents: write` (it checks out no code), and only `attest` has `id-token: write` and `attestations: write`; `verify-tag`, `audit` and `sbom` read only. Every action is pinned to a commit SHA, with the version in a comment; Dependabot keeps them current.
- **Docker.** The Docker image holds `ferrowarden` only and is built with `--bin ferrowarden`. `ferrowarden-mcp` runs on the agent's side ([docs/mcp.md](mcp.md)).

To cut a release, follow the maintainers' steps in [verifying-releases.md](verifying-releases.md#for-maintainers-cutting-a-release): version and changelog, a **signed** tag (`git tag -s`), the workflow, the draft, and afterwards the deploy check's `UPGRADE_FROM_TAG`.

## Release checklist

For the maintainer, in order. The signing and publishing steps are in [verifying-releases.md](verifying-releases.md#for-maintainers-cutting-a-release); this is the list to tick before them and after.

1. **`main` is green.** Every required check passes on the commit you will tag.
2. **The changelog.** Turn the `Unreleased` section of [CHANGELOG.md](../CHANGELOG.md) into `X.Y.Z` with the date, and start a new empty `Unreleased`.
3. **The release notes.** Write `docs/release-notes/vX.Y.Z.md`, with the upgrade notes. The [documentation index](README.md) links the folder, so the new file needs no entry there.
4. **The version.** Set it in `Cargo.toml` and let `Cargo.lock` follow.
5. **The documentation matches the code.** `cargo test --bin ferrowarden docs_tests` passes. That test fails when a page is missing from the documentation index, when a link is broken, when a write to the filesystem has no row in [data-inventory.md](data-inventory.md) (or a row has no write), and when the versions table of [cryptography.md](cryptography.md#versions) differs from `Cargo.lock`. **The data inventory matches the code** only as far as that test can see: read the new rows, and the files and settings added since the last release (reads are not tested). Check that [security.md](security.md) and [cryptography.md](cryptography.md) say what the code now does for anything that changed in cryptography, tokens or files.
6. **A signed tag** on the merge commit, made by the maintainer: `git tag -s vX.Y.Z -m "Ferrowarden X.Y.Z"`, checked as a user would check it, then pushed.
7. **Verify the draft release** the workflow makes: the files, one archive, the checksums, the provenance and the SBOM, with the commands in [verifying-releases.md](verifying-releases.md). Then set its text with `scripts/release-notes.py` and `gh release edit` (the commands are on the same page; do not paste the notes) and publish it.
8. **After publishing**, set `UPGRADE_FROM_TAG` in `scripts/ci-deploy-check.sh` to the new tag.

## The test stack in CI

The test stack runs one Ferrowarden against one Vaultwarden account (see [native-vault.md](native-vault.md)): `ferrowarden` with the native backend, on port 3000 (admin UI 3001, metrics 9095). Two more instances run beside it against the same account, each with one setting switched on so the default one keeps proving the default: `ferrowarden-cards` (`vault.allow_cards = true`; ports 3002, 3003, 9096; the card tests) and `ferrowarden-hidden` (`vault.allow_hidden_passwords = true`; ports 3004, 3005, 9097; the opt-in tests for the seeded item whose collection hides its password, see [native-vault.md](native-vault.md#hidden-passwords-collections-that-hide-them)). Each has its own keys volume and agent key (`dev-setup.*` writes `FERROWARDEN_TEST_CARDS_*` and `FERROWARDEN_TEST_HIDDEN_*` to `.env.test`). **Every instance also has a pool of test approvers** (`test-approver-1` to `test-approver-12`, `FERROWARDEN_TEST_APPROVERS` changes the number): approving through the admin API or a notification link needs an approver's one-time code ([read-write-credentials.md](read-write-credentials.md#approvers-and-their-codes)), so `dev-setup.*` enrol the pool through the CLI (`docker compose exec -T <service> /app/ferrowarden approver add NAME`) and write the `otpauth://` links, one per line, to `secrets-test/test_approvers`, `test_cards_approvers`, `test_hidden_approvers` and `test_kv_approvers` (mode 600; never printed). `.env.test` names the files (`FERROWARDEN_TEST_APPROVERS_FILE` and its `CARDS`, `HIDDEN` and `KV` variants). `ferrowarden-hidden` also runs with `ui.local_accounts` on, and `dev-setup.*` add the account `test-ui-admin` to it (`ferrowarden ui-account add`, a generated password on stdin) and write its name, password and link to `secrets-test/test_hidden_ui_accounts` (`FERROWARDEN_TEST_HIDDEN_UI_ACCOUNTS_FILE`; mode 600, never printed, searched for by the secret gate) for the `test_local_ui_*` tests, which skip on the KV backend. A code works once per approver and 30-second step, so a test takes an approver that has not been used in the current step, and waits for the next only when the whole pool has been; the tests make the codes with their own TOTP. The secret gate searches the logs, events and metrics for the approvers' secrets, and not for the six-digit codes: a code is short enough to match ordinary numbers (ports, durations, timestamps), is dead after 90 seconds and cannot be used twice. The tests that send wrong codes add to the lockout of the instance (5 per client address, 10 in all, in 15 minutes): a run adds a few, so do not run the suite more than three times in 15 minutes against one stack. The integration job runs, in this order:

1. the whole integration suite (`.env.test`). It includes the seed-data checks that replaced the old backend equivalence suite: the listing, and every offered placeholder, are compared with what `tests/seed/*.json` define ([native-vault.md](native-vault.md#how-formats-are-verified));
2. the MCP tests;
3. the SSH end-to-end suite (`tests/ssh.rs`, [below](#the-ssh-target-and-its-end-to-end-suite)), against the real SSH target of the stack;
4. the secret gate, which scans the logs, the event file and a metrics scrape of the instance, and two checks of the container itself (below).

The credential-create tests also run in this job: they create credentials through Ferrowarden against the real Vaultwarden, then read each item back with an **independent reader**, `docker/bw-read-item.js` (Node's `crypto` and `docker/bw-lib.js`, run as the `vault-reader` service of `docker-compose.test.yml`, no Rust), which decrypts it as the test account. The test gives it the password the mock API received on stdin, and the reader answers only whether the stored password is the same (never printing or hashing it), so the format Rust writes is checked against a second implementation on both Vaultwarden versions ([native-vault.md](native-vault.md#the-write-path-and-the-managed-collection)). The secret gate also searches for every password the mock received.

The Bitwarden CLI is no longer part of CI: nothing in the stack runs it, so there is no CLI version to pair with a Vaultwarden release. The images of the one-shot setup and seed containers (`docker/setup.Dockerfile`) are a Node runtime for scripts that use Node's built-in `crypto` and HTTP client.

### The SSH target and its end-to-end suite

Both stacks have one more service, `ssh-target` (#17, part b; `docker/ssh-target.Dockerfile`), for `tests/ssh.rs`: a real OpenSSH server whose run users have the real `ferrowarden-exec` as their login shell. The image has a build stage that compiles `ferrowarden-exec` from this repository (`cargo build --release --bin ferrowarden-exec`, the dependencies in a layer of their own, and only the wrapper's source files copied in, so a change elsewhere in `src/` does not rebuild it) and a `debian:bookworm-slim` stage with `openssh-server`, the wrapper at `/usr/local/bin/ferrowarden-exec` (root-owned, mode 0711) and the two run users `fwread` and `fwwrite`, with the wrapper as their login shell and the group `fwshare` in common. At every start `docker/ssh-target-entrypoint.sh` does the host setup of [ferrowarden-exec.md](ferrowarden-exec.md) (the same as `scripts/wrapper-ssh-test.sh`): root-owned `authorized_keys` files with `restrict,command="/usr/local/bin/ferrowarden-exec"`, the state directory `/run/ferrowarden-exec`, an `sshd_config` with `AuthorizedKeysFile /etc/ssh/authorized_keys/%u`, `UsePAM no` and `StrictModes yes`, no `/etc/ssh/sshrc`, an ed25519 host key (made at the first start of the container), and the files the tests use under `/srv`: `work` (files to read), `scratch` (world-writable, sticky: what only a write run may write), `plans` (set-group-ID, group `fwshare`, where a read run delivers a plan file and the write user reads it) and `protected/app` (a file owned by root with mode 0600, and a readable one next to it) and `protected/open` (a file the run users can open). `fw-mark`, `fw-plan`, `fw-apply` and `fw-signal` in `/usr/local/bin` are small scripts the commands run (`fw-signal` tries signal 0 on its wrapper and on the `sshd` process above it, for #145).

It is on `ssh-internal` only, a network of its own (`internal: true`: no route out) that the two Ferrowarden instances which run the suite (`ferrowarden` and `ferrowarden-kv`) are also on, and nothing else is: not `vault-internal`, where Vaultwarden and the KV server are, so a command run on the target cannot reach the vault, `mock-api` or the notifier, whatever it runs. Ferrowarden connects to `ssh-target`, port 22 (the target's host is not subject to `allowed_targets`: [api-reference.md](api-reference.md#ssh-targets)). It publishes no port, mounts no Docker socket and runs no container runtime, and has every capability dropped except the ones `sshd` needs (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `SETGID`, `SETUID`, `SYS_CHROOT`, `AUDIT_WRITE`); `init: true` gives it a PID 1 that reaps what the run users leave. The wrapper confines every run with Landlock (a read run's writes, and every run's signals: [#145](ferrowarden-exec.md#no-signal-outside-the-run)), which needs a kernel with ABI 6 (Linux 6.12, Landlock enabled) and Docker's default seccomp profile, which allows the three Landlock calls: a Docker host without them gets `confinement_unavailable` from every run, read or write, and the suite fails there rather than weakening anything. The CI runners (Ubuntu 26.04) and Docker Desktop's WSL 2 kernel have it.

**Keys.** `scripts/dev-setup.sh` and `.ps1` generate, once, two ed25519 key pairs with `ssh-keygen`, `secrets-test/test_ssh_read_key` and `test_ssh_write_key` (and their `.pub` files); nothing about them is a literal in the repository. On the native stack the seeder puts the private keys in the vault as the SSH key items `test_ssh_read_key` and `test_ssh_write_key` (`tests/seed/credentials.json`, with `${TEST_SSH_*}` values as the card has, passed to `vault-seeder` by Compose; the second item has the field `ferrowarden_approval`, which makes it a write key). On the KV stack they are the KV secrets of the same names (`tests/seed/kv.json`: `custom_metadata.ferrowarden_kind = ssh_key`, and `ferrowarden_approval` on the write key, as [kv-backend.md](kv-backend.md#ssh-keys) describes them): `kv-seed-prep` has no environment and reads no secret, so it passes on only the name of the key files (`ssh_key_files`), and `kv-setup`, which has `secrets-test/` mounted, builds `private_key` and `public_key` from those files in its scratch space and gives them to the server's CLI as a file; a secret that already holds the same data is not written again. The public keys reach `ssh-target` as the Compose secrets `ssh_target_read_pub` and `ssh_target_write_pub`; the entrypoint authorises the read key for `fwread` only and the write key for `fwwrite` only, so the read and write sides are separate accounts and keys. `dev-setup.*` recreate `ssh-target` after the seed (`up --force-recreate --wait`, so its health check, a connection to port 22, has passed before the Ferrowarden instance starts).

**The installer** (#18). The image also has `ferrowarden-install` at `/usr/local/sbin`, `sudo`, and a sudoers entry that lets `fwwrite` (and no one else) start it with no argument; `/etc/ferrowarden-exec/install.conf` serves the target `ssh-target` and allows `/srv/fw-write` (files `root:root` `0600`) and `/srv/fw-write-group` with the group `fwsvc`, which no run user is in (`root:fwsvc` `0640`). The ticket key is an ML-DSA-87 pair that `dev-setup.*` make once with the Compose service `install-key-gen` (the setup image, `docker/gen-install-key.js`: Node has ML-DSA-87 and a host's OpenSSL may not; no network, read-only, as the invoking user): `secrets-test/test_install_key` (the private key, PKCS#8, `0644` like every secret of the stack, mounted into the two Ferrowarden instances that run the SSH suite as the Compose secret `ssh_install_key` and set as their `ssh.install_key_file`), and `test_install_key.pub` (2592 raw bytes), which reaches `ssh-target` as the Compose secret `ssh_target_install_pub` and which the entrypoint installs as `/etc/ferrowarden-exec/install.pub`.

**The Compose helper** (#98). The image has `ferrowarden-compose` too, with its sudoers entry for `fwwrite`, its directories and one registration (`app`, for the target `e2e-compose`). The host has no Docker, so no project comes up here: the suite proves the way to the helper and back (the rule, the approval, the ticket, the wrapper, `sudo`, the protected paths that arrive by themselves), and [the helper's own end-to-end test](ferrowarden-compose.md#tests) has the projects. The Compose plugin is a script that only fails.

**The root read helper** (#106). The image has `ferrowarden-read`, a sudoers entry that lets both run users start it with no argument, and three reads for the target `e2e-root-read`. The suite reads a log that only root can open, with a choice root offers; checks that the event has the hash of the definition on the host; checks that a choice root does not offer, a protected file and a read that is not defined are each refused with their reason; and, while a call runs, looks from another process of the same run user for any process of the call whose descriptors or environment it can open, and finds none. The helper makes mounts and namespaces, so this container has `SYS_ADMIN`, `SETPCAP` and `SYS_PTRACE` and runs without Docker's seccomp and AppArmor profiles. [The helper's own attack suite](design/root-reads-v0.6.0.md#what-was-tried) has the attacks on the view.

**The host key.** Nothing is learned on first use. The container makes its host key at its first start, so a stored copy would go stale; each test run reads it with `docker compose -f docker-compose.test.yml exec -T ssh-target cat /etc/ssh/ssh_host_ed25519_key.pub` (`FERROWARDEN_TEST_SSH_HOST_KEY` gives the line instead) and pins it in the targets it makes.

**The suite.** `cargo test --test ssh -- --nocapture --test-threads=1`, with `.env.test` loaded (it needs `FERROWARDEN_INTEGRATION=1`, the URL, admin key and agent key of the instance, and its approvers file; with `FERROWARDEN_TEST_BACKEND=kv` the KV instance's: `FERROWARDEN_TEST_KV_URL`, `FERROWARDEN_TEST_KV_AGENT_KEY` and `FERROWARDEN_TEST_KV_APPROVERS_FILE`, as `tests/integration.rs` picks them). Each test makes the targets it needs through `/v1/admin/ssh/targets`, under names of its own, removing first any target that holds the same host and user (a host and user belong to one target), and calls `POST /v1/ssh/exec` with the test agent key. An approval is given with a code made from an approver of the approvers file. The scenarios are listed in [ferrowarden-exec.md](ferrowarden-exec.md#tests-and-fuzzing); they are the same on both backends.

**The approvers across the suites.** The integration suite runs just before this one, in the same job, with the same pool of approvers, and the server takes the codes of the previous, current and next 30-second steps while an approver's step only moves forward (a refused code counts towards a lockout). Neither suite can see which codes another process used, so each, when it starts, treats every approver as used up to the step after the current one (the most another process can have used) and waits, once, before any request is sent, until that step is over too (up to 60 seconds): then the current step's code and the next one's are both free for every approver, later than any the other process used, and even a pool of one approver gives two approvals at once. The wait is in the setup (`approver_floor` in `tests/integration.rs`, `setup_approvers` in `tests/ssh.rs`) and nowhere else, because a held request lives only `approval.pending_ttl_secs` (15 s in the test stack).

**The KV jobs run it too**, as the next step of each of `Integration tests (OpenBao)` and `Integration tests (HashiCorp Vault)`, after the MCP suite and before the secret gate, against `ferrowarden-kv` on `ssh-internal`. The listing check of `tests/integration.rs` expects the two keys as `ssh_key` items on the KV backend as on the native one, and the secret gate searches for their private keys on both.

### Vaultwarden versions in CI

The native backend implements the Bitwarden protocol itself, so the Vaultwarden release matters. The integration job runs twice, in parallel, each run with a stack of its own (`strategy.matrix.include` in `.github/workflows/test.yml`; the matrix sets `VAULTWARDEN_VERSION` and `TEST_KDF` for `docker-compose.test.yml` and `scripts/dev-setup.sh`):

| Check name | Vaultwarden | Test accounts' KDF |
|---|---|---|
| `Integration tests` | 1.37.5 (current) | PBKDF2-SHA256, 600 000 iterations |
| `Integration tests (Vaultwarden 1.36.0, Argon2id)` | 1.36.0 (previous minor) | Argon2id, 64 MiB, 3 iterations, parallelism 4 |

Both run every step: the integration suite, the MCP suite, the SSH end-to-end suite and the secret gate. Both are [required checks](#required-checks) on `main`, by their exact names (the matrix entries' `name`). They fail independently (`fail-fast: false`).

Run the second configuration locally the same way CI does:

```sh
docker compose -f docker-compose.test.yml down -v     # a fresh stack: the account's KDF is chosen at registration
VAULTWARDEN_VERSION=1.36.0 TEST_KDF=argon2id ./scripts/dev-setup.sh
```

Account setup, the seeders and the API key script (`docker/bw-register.js`, `bw-apikey.js`, `bw-seed.js`, `bw-seed-hidden.js`) read the account's KDF from the server's prelogin and use Node's built-in `crypto` for PBKDF2 and Argon2id (`crypto.argon2Sync`, Node 24.7 or later; the image is `node:26-slim`), so the Argon2id account is exercised end to end: registration, API-key login, the native backend's unlock and the admin UI sign-in.

When a Vaultwarden release comes out, move the pair forward: the new release becomes the first row, the old one the second, and recapture the [web-vault fixture](native-vault.md#how-formats-are-verified) from the new release.

## The KV stack in CI

The second way to run the same suites (#75, [kv-backend.md](kv-backend.md#how-it-is-tested)): the **KV backend against a real OpenBao or HashiCorp Vault server**, with no Vaultwarden. It is the same Compose project (`docker-compose.test.yml`, `ferrowarden-test`), and the services are:

| Service | What it is | Ports |
|---|---|---|
| `kv-server` | OpenBao `2.7.3` (the default) or HashiCorp Vault `2.2.1`, in server mode (not dev mode): integrated `raft` storage on a volume (OpenBao 2.7 no longer has the `file` backend), TLS from the internal CA (`kv-server` is one of its SANs), a real init and unseal. One service: `KV_SERVER_IMAGE` picks the image and `docker/kv-server-entrypoint.sh` starts the binary the image has (`bao` or `vault`) | 8200 |
| `kv-seed-prep`, `kv-setup` | two one-shots. `kv-seed-prep` (`docker/kv-seed-prep.js`, in the setup image, no network) turns the seed files and the policy block of `docs/kv-backend.md` into plain files. `kv-setup` (`docker/kv-setup.sh`, a shell script in a container of the server's own image) does every server operation with the server's CLI (`bao` or `vault`), with the token and the keys passed as environment and files, never on a command line: init and unseal, KV v2 at `secret/`, AppRole, `userpass`, the documented policies (read from `docs/kv-backend.md`: the read-only one, and that one with the write section added, `ferrowarden-managed`, which is the role's), the `ferrowarden` role, the seed credentials as secrets under `agents/`. Re-runnable. Writes `kv_root_token` and `kv_unseal_key` (mode 600, never printed), `kv_role_id`, `kv_secret_id` and the CA's public certificate `kv_ca.crt` to `secrets-test/` | |
| `ferrowarden-kv` | Ferrowarden with `vault.backend = "kv"`, AppRole sign-in and `vault.kv.managed_prefix = "agents/managed/"` (it creates and rotates there). Its own keys volume and event file; the same admin key, rate limits and approval timing as `ferrowarden` | 3006 (API), 3007 (UI), 9098 (metrics) |
| `kv-overpriv` | one-shot: the same instance signing in with the **root token**, which startup must refuse (`test_kv_an_over_privileged_token_refuses_startup`) | none |

### Running the KV stack locally

```sh
# OpenBao (HashiCorp Vault: FERROWARDEN_TEST_KV=vault). Needs no Vaultwarden.
FERROWARDEN_TEST_KV=openbao ./scripts/dev-setup.sh      # .\scripts\dev-setup.ps1 on Windows
set -a; . ./.env.test; set +a
export FERROWARDEN_TEST_BACKEND=kv                      # PowerShell: $env:FERROWARDEN_TEST_BACKEND = 'kv'
cargo test --test integration -- --nocapture --test-threads=1
cargo test --test mcp -- --test-threads=1
cargo test --test ssh -- --nocapture --test-threads=1   # the SSH end-to-end suite, above
bash scripts/check-no-secrets.sh
```

`FERROWARDEN_TEST_KV` (`openbao` or `vault`) is the one switch of the setup scripts; unset, they bring up the native stack exactly as before. `FERROWARDEN_TEST_BACKEND` (`native`, the default, or `kv`) is the one switch of the suites and the gate: it picks the instance (`FERROWARDEN_TEST_URL` and `FERROWARDEN_TEST_AGENT_KEY`, or `FERROWARDEN_TEST_KV_URL` and `FERROWARDEN_TEST_KV_AGENT_KEY`, which the setup writes to `.env.test` between two `# --- KV backend` marker lines; the native lines stay when the KV ones are added, and the other way round) and the metrics listener. Both stacks can be up at the same time (they share `mock-api`, so run one suite at a time).

The tests that are about Vaultwarden skip under `kv` and say so (`SKIP (native-only, backend kv): <reason>` with `--nocapture`); the `test_kv_*` tests skip on the native stack (`SKIP (kv-only, backend native)`). The tests call the KV server from the host with the root token, through its published port 8200: `secrets-test/kv_ca.crt` is the only certificate they trust for it (the client's built-in root certificates are switched off; TLS verification is never disabled), and the name `kv-server` is resolved to `127.0.0.1:8200` (`FERROWARDEN_TEST_KV_SERVER_ADDR`). They read `secrets-test/kv_root_token` themselves and never print it.

To start over, as for the native stack: `docker compose -f docker-compose.test.yml down -v`, then delete the files the setup scripts own (`secrets-test/kv_root_token`, `kv_unseal_key`, `kv_role_id`, `kv_secret_id`, `kv_ca.crt`, `test_kv_agent_key`, `test_kv_approvers`, `test_kv_ui_users` and `kv_ui_mfa_method`; the files must be deleted when the UID that runs the script differs from the one that wrote them). A server that is reset has new keys, and the setup refuses a server that is initialised without the files that go with it.

### The two KV jobs

In `.github/workflows/test.yml`, the job `integration-kv` has a matrix of two entries, each with a stack of its own (no Vaultwarden in either), and `FERROWARDEN_TEST_KV` and `FERROWARDEN_TEST_BACKEND=kv` in its environment:

| Check name | Server |
|---|---|
| `Integration tests (OpenBao)` | OpenBao 2.7.3 |
| `Integration tests (HashiCorp Vault)` | HashiCorp Vault 2.2.1 |

Each runs, in order: `scripts/dev-setup.sh`, the integration suite, the MCP suite, the SSH end-to-end suite ([above](#the-ssh-target-and-its-end-to-end-suite)) and the secret gate (with `FERROWARDEN_TEST_BACKEND=kv`: the KV instance's log, events and metrics, and the root token, the unseal key, the role ID and secret ID, the KV agent key, every seeded KV value and the private keys of the SSH target). Both are **required checks** (see the [table](#required-checks)): each is added to the ruleset once it has passed on GitHub. The images are pinned by tag, as every image in the test stack is.

## Secret gate

After the integration tests, the GitHub workflow runs `scripts/check-no-secrets.sh` while the stack is still up. It collects every secret the test stack knows about (passwords, notes, custom field values and TOTP seeds from `tests/seed/credentials.json`, the password, username and note of the hidden-password item in `tests/seed/hidden.json`, the agent and admin keys from `.env.test`, the vault master password, the metrics token, the private keys of the SSH target (`secrets-test/test_ssh_read_key` and `test_ssh_write_key`, line by line), and any agent token the integration tests created through the UI, which they write to `target/integration-secrets.txt`), and every session token the mock API's login services issued during the run, and every password Ferrowarden generated for a created credential and sent to the mock's setup API (the same `/__issued__` list, kind `created_password`), and every password a rotation generated and the agent set at the mock's rotating service (kind `rotated_password`; the password the service was set up with is kind `rotating_password`, and the gate requires at least one of each) (the gate reads them from the mock's `/__issued__` endpoint, raw and URL-encoded, for [captured sessions](sessions.md)), then greps the logs, the security event file and a scrape of the Prometheus `/metrics` (fetched with the metrics token from the published port) of each Ferrowarden instance (`ferrowarden` on 9095, `ferrowarden-cards` on 9096 and `ferrowarden-hidden` on 9097; `FERROWARDEN_GATE_SERVICES` selects others) for each of them (fixed-string) and fails if any appears. Each value is searched in every form the proxy's scrubber removes (`src/proxy/scrub.rs`): raw, JSON-escaped (how it is written in `events.jsonl`), URL-encoded in upper and lower case, and base64 (standard and URL-safe, padded and unpadded); values shorter than the scrubber's minimum length are skipped, as the scrubber skips them, and a hit names the item and the form, never the value. The test stack enables the file sink at `/data/events/events.jsonl` inside the container (on the `ferrowarden-keys` volume, because the root filesystem is read-only); the script copies it out with `docker compose cp`, so no host directory is mounted and host UIDs do not matter. Secret values are never printed, only the name of the leaked item. It needs `python3` (preinstalled on `ubuntu-latest`). To see it fail, pass an extra file containing a seeded password: `bash scripts/check-no-secrets.sh some-file`. With `FERROWARDEN_TEST_BACKEND=kv` it checks the KV stack instead ([above](#the-kv-stack-in-ci)): `ferrowarden-kv` on 9098, and the KV server's root token and unseal key, the role ID and secret ID, the KV agent key, every seeded KV value and the SSH target's private keys as the secrets. The checks for generated passwords (`created_password`), for the rotating service's passwords (`rotating_password`) and for the passwords a rotation generated (`rotated_password`) apply in both modes (the KV instance creates and rotates under `vault.kv.managed_prefix`, #75 part 3): each needs at least one value from the run, and a passing gate says none of them is in the logs, events or metrics of the instance. It also requires at least one issued session token (every kind except those three password kinds).

The integration job runs against the hardened `docker-compose.test.yml` (read-only root filesystem, no capabilities, `no-new-privileges`, the `scratch` image), so the suites prove the stack works that way. Two further steps check the container itself. The first finds the container's PID on the host (`docker inspect -f '{{.State.Pid}}'`), reads `/proc/<pid>/environ` with `sudo`, and fails if it contains the admin key, the Vaultwarden API key or the master password (compared with `grep -qF -f`, never printed) or a `FERROWARDEN_ADMIN_KEY=` variable; it also checks that the file path variables are present, so it cannot pass by reading the wrong process. The second fails if `/bin/sh` exists in the image, if the binary does not start (it is static, so no loader or libc is needed), or if the image holds anything beyond the binary, `/etc/passwd`, `/etc/group` and `/data`. `test_container_is_healthy_and_hardened` in the integration suite checks that Docker reports the container `healthy` through `ferrowarden healthcheck`, that the hardening flags are set, and that the admin key value is not in the container's configuration; it skips when docker is not available to the test. Reading another process's environment needs the host's `/proc`, so the first step runs on the Linux runner only.

---

## Separating unit and integration tests

The integration tests are gated behind the `FERROWARDEN_INTEGRATION` environment variable. Without it, `cargo test` skips them entirely and only runs unit tests.

```sh
# Unit tests only (no Docker required):
cargo test --locked --bins   # binary crate: --lib would fail with "no library targets"

# Unit + all non-integration tests:
cargo test

# Full suite including integration tests:
FERROWARDEN_INTEGRATION=1 cargo test --test integration -- --test-threads=1
```

A pipeline that wants fast feedback on every push can skip the integration tests and run them only on merge requests or on a schedule.

---

## Caching

Cargo compiles all dependencies before the application. Without caching, every pipeline run recompiles everything from scratch (~3–5 minutes on a small runner). Cache the Cargo registry and target directory:

**GitLab:**
```yaml
cache:
  key: "$CI_COMMIT_REF_SLUG"
  paths:
    - .cargo/registry/
    - .cargo/git/
    - target/
```

**GitHub Actions:**
```yaml
- uses: actions/cache@v4
  with:
    path: |
      ~/.cargo/registry
      ~/.cargo/git
      target/
    key: ${{ runner.os }}-cargo-${{ hashFiles('**/Cargo.lock') }}
```

---

## The test stack: its own project and secrets

`docker-compose.test.yml` sets `name: ferrowarden-test`, so the test stack is a Compose project of its own, whatever directory it runs from. Its containers, volumes (`ferrowarden-test_...`) and networks are separate from the production stack's (`docker-compose.yml`, project `ferrowarden` by default). Its secrets are in `secrets-test/` (git-ignored), not in `secrets/`: the setup run writes `bw_client_id` and `bw_client_secret` of the test account there, and would otherwise overwrite a production deployment's files. The setup scripts, the secret gate (`scripts/check-no-secrets.sh`), the CI workflows and the integration test (the master password, `secrets-test/bw_master_password`) all use that directory. Production (`docker-compose.yml`, `secrets/`) is unchanged. Always start the test stack with `-f docker-compose.test.yml` (the setup scripts do), which carries the project name.

### Cleaning up a test stack from an earlier version

Earlier versions ran the test stack in the same project as production (named after the checkout directory, `ferrowarden`) with its secrets in `secrets/`. The new stack starts empty and ignores that one, so the old one is only leftovers, and it may have left production in a mixed state. These commands are for you to run yourself, after reading them. **Anything with `down -v` or `volume rm` deletes volumes, and their data cannot be recovered.**

1. **Production on the same host?** Run `docker compose ps` in the checkout. The old test setup recreated the production `vaultwarden` and `ferrowarden` services with test settings, shared the `ferrowarden-keys`, `internal-pki` and `internal-ca-public` volumes and the `vault-internal` network with them, and overwrote `secrets/bw_client_id` and `secrets/bw_client_secret` with the test account's API key. If you run production there, restore those two files from your backup (or create your account's API key again, see [setup.md](setup.md)), then recreate production from `docker-compose.yml` alone: `docker compose up -d --force-recreate`. Do **not** run `down -v` against the old project: it deletes the shared volumes, including production's internal CA and agent keys.
2. **No production on this host**, and nothing in it you want to keep: remove the whole old test stack, volumes included (**deletes the volumes**):
   ```sh
   docker compose -f docker-compose.test.yml -p ferrowarden --profile setup down -v --remove-orphans
   ```
3. **Production on the same host:** remove only the test-only containers and volumes (**`volume rm` deletes them**):
   ```sh
   docker compose -f docker-compose.test.yml -p ferrowarden rm -sf mock-api ferrowarden-cards
   docker volume rm ferrowarden_vaultwarden-test-data ferrowarden_ferrowarden-cards-keys
   ```
4. Delete the old test files in `secrets/`: `test_agent_key`, `test_cards_agent_key`, `test_card_number`, `test_card_code` and `notify_webhook_token`. `bw_master_password`, `ferrowarden_admin_key` and `metrics_token` there are test values too unless you replaced them with your own for production.
5. Run `scripts/dev-setup.sh` (or `.ps1`) again: it creates `secrets-test/` and the `ferrowarden-test` project. **First make sure nothing else holds the test stack's host ports**: `3000` to `3005`, `7777`, `7778` and `9095` to `9097` (the KV stack also uses `3006`, `3007`, `9098` and `8200`; all on `127.0.0.1`). A production stack on the same host publishes `3000` by default, and the test stack's setup then fails to start. Either stop production while you test (`docker compose stop ferrowarden`), or move its published port with `FERROWARDEN_PORT` (and the address with `FERROWARDEN_PUBLISH`) in its `.env`, then `docker compose up -d`.

---

## Known issues

**`--test-threads=1` is required for integration tests.**
The integration tests share mock-api state (and the instance's rate limits and lockouts), so they must run serially. Without this flag, two tests that modify that state will race.

**Ferrowarden needs a moment to log in and sync at startup.**
The dev-setup script waits for `GET /v1/admin/status` before it creates the test agent key. In CI the Docker network round-trip may be slower. If tests fail with "vault locked" or connection refused on the first few runs, increase the wait time in `scripts/dev-setup.sh`.

**Cargo build toolchain on Windows runners.**
If running on a Windows GitHub Actions runner, use the MSVC toolchain:
```yaml
- run: rustup default stable-x86_64-pc-windows-msvc
```
MSVC is the supported Windows toolchain. The TLS backend (`aws-lc-sys`) compiles C and, on x86-64 Windows, assembly. NASM is not needed: when it is not on the `PATH`, the build uses the assembled objects `aws-lc-sys` ships, which the `prebuilt-nasm` feature allows (`rustls-webpki`'s `aws-lc-rs` feature turns it on; `cargo tree -e features -i aws-lc-sys` shows it). The GNU toolchain would also need MinGW and is not tested here.

**Docker volume ownership.**
The first run creates named volumes. If a previous run left behind a root-owned volume (from a failed setup), the next run's `ferrowarden` container fails to write to it. Add `docker compose down -v` at the start of the integration test job to start from a clean state.
