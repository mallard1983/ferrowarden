# Agent SSH: the operator's guide

This guide is for an operator who already runs Ferrowarden and wants an agent to work on their hosts over SSH: run commands, apply a Terraform plan, bring up a Compose project, write a configuration file that holds a secret, read a log only root can open. The agent never holds an SSH key, and Ferrowarden never hands it a credential. What is in a file or a log that you let it read, it does see. You write the policy; Ferrowarden enforces it, and each host enforces it again.

Part 1 to 4 are a walkthrough to follow from top to bottom, for one host. Parts 5 to 8 are the reference you come back to: rules, an allow-list for each tool, hardening, and day two. The reasons behind each requirement are in [the SSH security model](ssh-security.md); the exact behaviour of each piece is in [ferrowarden-exec.md](ferrowarden-exec.md), [ferrowarden-compose.md](ferrowarden-compose.md), [ferrowarden-read.md](ferrowarden-read.md) and [the API reference](api-reference.md#ssh-targets).

- [1. What you get and how it fits together](#1-what-you-get-and-how-it-fits-together)
- [2. What a host needs](#2-what-a-host-needs)
- [3. Set up a host](#3-set-up-a-host)
- [4. Set up Ferrowarden](#4-set-up-ferrowarden)
- [5. Rules, profiles and protected paths](#5-rules-profiles-and-protected-paths)
- [6. An allow-list for each tool](#6-an-allow-list-for-each-tool)
- [7. Host hardening](#7-host-hardening)
- [8. Day two](#8-day-two)
- [9. When something is refused](#9-when-something-is-refused)
- [What agent SSH does not do](#what-agent-ssh-does-not-do)

## 1. What you get and how it fits together

```text
agent ── POST /v1/ssh/exec ──────▶ Ferrowarden ── SSH, pinned host key ──▶ host
         POST /v1/ssh/write-file     rules, approval,                       sshd
         (a target name, argv)       the key from the vault                   │ login shell, no shell between
                                                                              ▼
                                                              ferrowarden-exec (run user)
                                                                │ execve, no shell
                                                                ├──▶ the program
                                                                └──▶ sudo ─▶ ferrowarden-install   (write-file)
                                                                          ├▶ ferrowarden-compose   (Docker Compose)
                                                                          └▶ ferrowarden-read      (a read root defined)
```

- **Ferrowarden holds the keys.** The SSH private key of a target is a vault item, on either backend ([native](native-vault.md#ssh-key-items), [KV](kv-backend.md#ssh-keys)). It is read for a run, after any approval, and is never an agent-visible value.
- **The agent names a target and sends argv.** [`POST /v1/ssh/exec`](api-reference.md#post-v1sshexec) takes the target's name and the program and its arguments; [`POST /v1/ssh/write-file`](api-reference.md#post-v1sshwrite-file) takes a path and a template. The MCP server and the agent skill do not offer tools for them yet: the agent calls the HTTP endpoints.
- **Ferrowarden decides.** A target allows nothing until one of its rules does. The rules, the commands no rule can allow, the protected paths and the approval decision are all checked before any connection is made ([part 5](#5-rules-profiles-and-protected-paths)).
- **The host decides again.** `ferrowarden-exec` is the login shell of the run user. It reads one framed request, checks the host (container runtimes, protected paths, the run user's own account), takes the user's lock, starts the program with an environment Ferrowarden built, ends everything the run started, and reports how it ended. A secret reaches a program through its environment or its stdin, never its argument list.
- **Three root helpers, all behind `sudo`, all needing a ticket.** `ferrowarden-install` writes the file for `write-file`; `ferrowarden-compose` runs a registered Compose project; `ferrowarden-read` (new in v0.6.0) runs a read that root defined. Each checks a ticket that Ferrowarden signed (ML-DSA-87) for that one call, after a person approved it if it needs approval, so a process of the run user that calls `sudo` itself has nothing to show.
- **Reads are free, writes wait for a person.** The split is the one of [read-write-credentials.md](read-write-credentials.md): a **read target** has an SSH key item without `ferrowarden_approval`, and its run user may change nothing on the host (Landlock confines every command of its runs). A **write target** has a key item with `ferrowarden_approval`, so every request on it is held for a person's approval, a read rule's included. A host normally has two run users, so two targets: `app1-ro` and `app1-rw` below.

## 2. What a host needs

Most lines are checked on every run: the wrapper refuses a host that fails one with `host_not_prepared` (or the reason in the last column), and the helpers and Ferrowarden refuse what is theirs to check. A few cannot be seen from the host and are yours to keep: the root-owned `authorized_keys`, one account and one key for each target, nothing printed at start-up, and the clock. Part 3 sets all of it up; [part 9](#9-when-something-is-refused) says how each refusal reads.

| Need | Why, and where it is explained |
|---|---|
| Linux 6.12 or later, with Landlock among the enabled security modules (`cat /sys/kernel/security/lsm`) | Every run is confined, and signals out of a run are blocked, with Landlock ABI 6. An older kernel runs nothing: `confinement_unavailable`. Debian 13, Ubuntu 24.04 with the HWE kernel and later, Proxmox VE 9 and RHEL 10 have it ([no signal outside the run](ferrowarden-exec.md#no-signal-outside-the-run)) |
| x86_64 or aarch64 | The release ships static builds for these two ([verifying-releases.md](verifying-releases.md)) |
| OpenSSH on the host with strict key exchange: 9.6 or later, or a distribution that backported it | The default crypto profile refuses a server without it, and with it a post-quantum hybrid exchange is used when the server has one ([crypto profiles](#the-crypto-profile)) |
| `ferrowarden-exec` owned by root, mode `0711`, and the run user's **login shell** | The wrapper must be non-dumpable from its first instruction, so that no other process of the run user can open its stdin or environment. Otherwise `host_not_prepared` ([one run](ferrowarden-exec.md#one-run), step 2) |
| `fs.suid_dumpable` 0 or 2 (the usual default is 0) | With 1, even an execute-only file starts dumpable (`sysctl fs.suid_dumpable`) |
| `sshd` starts the wrapper directly, and the `authorized_keys` line is `restrict,command="/usr/local/bin/ferrowarden-exec"`, one word | A shell between `sshd` and the wrapper is refused |
| **No `/etc/ssh/sshrc`**, not even a dangling link | `sshd` would run it as the run user, with the session's channel open, before the wrapper. It applies to every account on the host |
| Nothing in the SSH start-up writes to the session's stdout (a PAM module that prints, say) | Anything written there before the first frame breaks the response. `PrintMotd` and `PrintLastLog` need a pty, which `restrict` refuses |
| The run user's `authorized_keys` is root-owned, in a place only root can write (`AuthorizedKeysFile /etc/ssh/authorized_keys/%u`) | A run user that could write its own would add keys, and sessions the operator never allowed ([the sweep](ferrowarden-exec.md#the-sweep)) |
| **No systemd user manager for the run user**: `pam_systemd` skipped for it, linger off | Otherwise `host_not_prepared`, "the run user has a systemd user manager" ([the sweep](ferrowarden-exec.md#the-sweep)) |
| `/run/ferrowarden-exec`, `locks/`, `locks/<uid>` and `<uid>/` as [the state directory](ferrowarden-exec.md#the-state-directory) describes, made at every boot | `/run` is a tmpfs. Until they exist every run is `host_not_prepared` |
| One account for each target, used for nothing else, with one key | Each host and user belongs to one target. A second login of the run user can have its jobs killed by the sweep of a run ([limits](ferrowarden-exec.md#the-sweep)) |
| No container runtime on the host that serves its API beyond a local socket (no `tcp://` host, in `daemon.json`, on a command line or in a systemd socket) | Checked on every target, whether or not the run user could reach it ([host checks](ferrowarden-exec.md#the-host-checks), check 1). A host that must keep a TCP API cannot have targets |
| A read target's run user reaches **no** container runtime; no run user reaches a runtime that runs or holds a protected container or volume | Check 2. `protected_container` for the second |
| On a target with protected paths, or a host that has `ferrowarden-install` installed: the run user reaches no runtime that root or another user runs | Check 3. This is what `ferrowarden-compose` is for ([part 6](#docker-compose)) |
| Every protected path owned by someone who is not a run user, mode `0600` (or `0640` with a group no run user is in) | Check 3: "the run user can open a protected path". A run user may not own one either, whatever its mode: an owner can change it |
| Every directory above a protected path, and above the directories a pattern names before its first wildcard, root's and writable by root alone (or sticky, as `/tmp` is) | Check 3: "the run user owns or can write to a directory above a protected path". It could rename the file out of its protected name, and a root read would then show it. A protected file in the run user's home is refused for that reason |
| `/proc` not mounted with `hidepid` | A `/proc` that hides other users' processes cannot be checked, so every run is refused |
| `busctl` that accepts `--json=short`, on a host booted with systemd | Needed whenever a socket of the host listens beyond a local socket (an `ssh.socket` on a TCP port is enough). Check: `busctl --system --json=short get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager Version` |
| For `write-file`: `sudo`, and the files of [the installer](ferrowarden-exec.md#the-installer-ferrowarden-install) | `install.pub`, `install.conf`, `/var/lib/ferrowarden-install/spent/` |
| For Compose: Docker on `/run/docker.sock`, the Compose plugin 2.40 or later, and the files of [What the host needs](ferrowarden-compose.md#what-the-host-needs) | Podman is not supported |
| For root reads: `sudo`, the files of [What the host needs](ferrowarden-read.md#what-the-host-needs), and container runtimes the helper can ask | On a host with Docker, one more line in `install.conf`. A host with only containerd or CRI-O can't have root reads ([container runtimes](ferrowarden-read.md#container-runtimes)) |
| For a profile's `git_key`: `/usr/bin/ssh-agent` and `/usr/bin/ssh-add` (the OpenSSH client), and the git server's host key in `/etc/ssh/ssh_known_hosts` | The wrapper sets no known-hosts file, so OpenSSH's usual files apply; the system file is root's, where the run user cannot change it ([the git key](ferrowarden-exec.md#the-git-key)) |
| A clock kept in step (NTP) | A signed ticket is valid for at most 15 minutes, with 2 minutes of skew allowed on its start ([the installer](ferrowarden-exec.md#the-installer-ferrowarden-install), step 3) |
| Ferrowarden can reach the host's SSH port | The host of a target is not subject to `allowed_targets`; private and loopback addresses are fine ([targets](api-reference.md#ssh-targets)) |

**Never on the host that runs Ferrowarden or the vault:** `ferrowarden-install` and `ferrowarden-compose`. Such a host can still be a target for local tools, with the wrapper only ([local tools](#local-tools-over-ssh-loopback)), and for root reads, with the wrapper and `ferrowarden-read` ([its own section](ferrowarden-read.md#on-the-host-of-ferrowarden-or-the-vault)). Install these from the archive there: the package holds all four programs.

## 3. Set up a host

The example host is `app1.lab`, with two run users, `fwread` and `fwwrite`, for two targets, `app1-ro` and `app1-rw`. Everything on the host is done as root. `docker/ssh-target.Dockerfile` and `docker/ssh-target-entrypoint.sh` are a working reference of the same setup, as a container for the test suite; what a real host does differently is noted where it matters.

### 3.1 Make the keys

On your own machine, one key for each target, with no passphrase (Ferrowarden holds none; a key with one is refused):

```sh
ssh-keygen -t ed25519 -N '' -C 'ferrowarden app1-ro' -f app1_ssh_ro
ssh-keygen -t ed25519 -N '' -C 'ferrowarden app1-rw' -f app1_ssh_rw
```

The private halves go into the vault in [part 4](#41-put-the-keys-in-the-vault) and are then deleted from this machine. The public halves (`.pub`) go into the host's `authorized_keys` in [3.5](#35-authorized_keys-and-sshd). Another key type is fine if the [crypto profile](#the-crypto-profile) allows it.

### 3.2 Check the kernel and install the host programs

```sh
uname -r                         # 6.12 or later
cat /sys/kernel/security/lsm     # must list landlock
sysctl fs.suid_dumpable          # 0 or 2
ls -ld /etc/ssh/sshrc            # must say: No such file or directory
```

**With the package.** Download `ferrowarden-host_<version>_<arch>.deb` (`amd64` or `arm64`) and `SHA256SUMS` from the release, and check them as [verifying-releases.md](verifying-releases.md#2-the-archive-matches-the-release-and-was-built-by-the-workflow) says:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify ferrowarden-host_<version>_<arch>.deb \
  --repo mallard1983/ferrowarden \
  --signer-workflow mallard1983/ferrowarden/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
dpkg-deb -c ferrowarden-host_<version>_<arch>.deb    # what it puts where, with owners and modes
dpkg -i ferrowarden-host_<version>_<arch>.deb
```

The package puts `ferrowarden-exec` (`0711`) in `/usr/local/bin`, `ferrowarden-install`, `ferrowarden-compose` and `ferrowarden-read` (`0755`) in `/usr/local/sbin`, the directories under `/etc/ferrowarden-exec`, `/var/lib/ferrowarden-install`, `/var/lib/ferrowarden-compose` and `/var/lib/ferrowarden-read`, and a `tmpfiles.d` file for `/run/ferrowarden-exec`. It makes **no user and no sudoers entry** and ships nothing in `/etc` that is yours, so removing it deletes none of your setup ([the `.deb`](ferrowarden-exec.md#installing-the-host-programs-the-deb) has the full table).

**With the archive**, for a host that is not Debian-based (or where you want only the wrapper): check `ferrowarden-host-<version>-<target>.tar.gz` the same way, unpack it and put each program where the others expect it, with these owners and modes:

```sh
install -o root -g root -m 0711 ferrowarden-exec    /usr/local/bin/ferrowarden-exec
install -o root -g root -m 0755 ferrowarden-install /usr/local/sbin/ferrowarden-install
install -o root -g root -m 0755 ferrowarden-compose /usr/local/sbin/ferrowarden-compose
install -o root -g root -m 0755 ferrowarden-read    /usr/local/sbin/ferrowarden-read
install -d -o root -g root -m 0755 /etc/ferrowarden-exec /etc/ferrowarden-exec/compose /etc/ferrowarden-exec/reads /var/lib/ferrowarden-install
install -d -o root -g root -m 0700 /var/lib/ferrowarden-install/spent /var/lib/ferrowarden-compose /var/lib/ferrowarden-read
```

Leave out each helper a host doesn't need: `ferrowarden-install` is for `write-file`, `ferrowarden-compose` for Compose, `ferrowarden-read` for root reads. (The installer's mere presence matters: [a host that has the installer](ferrowarden-exec.md#the-host-checks) refuses any run user that can reach a runtime run by root.) The names must be exactly these paths: the wrapper starts the helpers by them, and the sudoers entries and login shells name them.

`/run/ferrowarden-exec` and `/run/ferrowarden-exec/locks` (root, `0755`) must exist at every boot. The package's `tmpfiles.d` file makes them. After an archive install, or on a host without systemd, make them yourself at every boot (`install -d -o root -g root -m 0755 /run/ferrowarden-exec /run/ferrowarden-exec/locks`), as the reference entrypoint does.

### 3.3 Make the run users

```sh
useradd --create-home --shell /usr/local/bin/ferrowarden-exec fwread
useradd --create-home --shell /usr/local/bin/ferrowarden-exec fwwrite
usermod -p '*' fwread
usermod -p '*' fwwrite
id fwread; id fwwrite
```

- The login shell is the wrapper. `sshd` checks only that it is an executable regular file; `/etc/shells` matters only with `pam_shells`.
- The password is `*`, not `!`: the account has no password to log in with either way, but with `UsePAM no` (as in the reference container) `sshd` treats a `!` account as locked and refuses even its key.
- **One user for each target, and a read user and a write user are always two users.** Each host and user belongs to one target, and a target has one key, whose item is a read key or a write key. Separate users also mean a long write never blocks reads: runs of one user never overlap, and each user has its own lock.
- Look at `id`. A run user should be in no group that matters: not `docker` (a read target's user reaches no runtime at all, and a write user on a host with protected paths or the installer may not reach a root runtime either), not `sudo`, `adm`, `systemd-journal` or a group that owns files you protect. The installer also refuses to give a file to a group that any run user holds.
- Two run users that must share a directory (the plan file of [Terraform](#terraform-plan-then-apply-with-plan-approval)) share a group made for that, and nothing else: `groupadd --system fwshare && usermod -aG fwshare fwread && usermod -aG fwshare fwwrite`.

### 3.4 The per-user state directories

Each run user needs a lock file and a private directory under `/run/ferrowarden-exec`, owned by the user, made at every boot. Put them in a `tmpfiles.d` file of your own, not in the package's (lines added there are lost at the next upgrade):

```sh
for u in fwread fwwrite; do
  uid="$(id -u "$u")"; gid="$(id -gn "$u")"
  echo "f /run/ferrowarden-exec/locks/$uid 0600 $u $gid -"
  echo "d /run/ferrowarden-exec/$uid 0700 $u $gid -"
done > /etc/tmpfiles.d/ferrowarden-exec-users.conf
systemd-tmpfiles --create /etc/tmpfiles.d/ferrowarden-exec-users.conf
ls -ln /run/ferrowarden-exec /run/ferrowarden-exec/locks
```

The lock file is the user's own (mode `0600`, an empty regular file, one link), in a directory only root can write, so the run user can neither remove nor replace it. The wrapper refuses `host_not_prepared` if any of these has the wrong owner or mode ([the state directory](ferrowarden-exec.md#the-state-directory)). Without `systemd-tmpfiles`, do what the reference entrypoint does at every boot: `install -o fwread -g fwread -m 0600 /dev/null /run/ferrowarden-exec/locks/<uid>` and `install -d -o fwread -g fwread -m 0700 /run/ferrowarden-exec/<uid>`.

### 3.5 `authorized_keys` and `sshd`

The login shell is the wrapper, and the key line forces it as the command too. The line is `restrict,command="/usr/local/bin/ferrowarden-exec"` and the key. `restrict` refuses a pty, forwarding, X11 and the user's `~/.ssh/rc`; the wrapper ignores the command string and every argument (`sshd` runs the login shell as `shell -c "<command>"`, and the wrapper is that shell), so the path is a label, not a program that is run, but a command is required so that the client cannot pick a command, a subsystem or a shell of its own, and it shows in `sshd`'s log. Use the full path, as the package and the examples below install it. It must stay **one word**: the wrapper accepts only the way `sshd` starts a login shell directly, so a forced command that itself contains `-c` and a third word would defeat its check.

```sh
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
printf 'restrict,command="/usr/local/bin/ferrowarden-exec" %s\n' "$(cat app1_ssh_ro.pub)" > /etc/ssh/authorized_keys/fwread
printf 'restrict,command="/usr/local/bin/ferrowarden-exec" %s\n' "$(cat app1_ssh_rw.pub)" > /etc/ssh/authorized_keys/fwwrite
chown root:root /etc/ssh/authorized_keys/fw*; chmod 0644 /etc/ssh/authorized_keys/fw*
```

One key for each user, the one that target holds, and nothing else. Do not give a run user a second key "for yourself": its jobs can be killed by the sweep of a run, and the account is the agent's.

Then the `sshd` settings. A drop-in keeps the rest of the host's configuration as it is (the `Include` of `sshd_config.d` is the default of current Debian and Ubuntu; check yours):

```text
# /etc/ssh/sshd_config.d/ferrowarden.conf
Match User fwread,fwwrite
    AuthorizedKeysFile /etc/ssh/authorized_keys/%u
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthenticationMethods publickey
```

```sh
sshd -t && sshd -T -C user=fwread,host=app1,addr=127.0.0.1 | grep -i authorizedkeysfile
systemctl reload ssh      # the unit is sshd on some distributions
```

Then the three things `sshd` must not do:

- **No `/etc/ssh/sshrc`** (checked above). Do not create one later.
- **No `pam_systemd` for the run users, and no linger.** Find the line (`grep -n pam_systemd /etc/pam.d/*`; on Debian it is in `common-session`, which `/etc/pam.d/sshd` includes) and put these directly before it, so that `pam_systemd` is skipped for these accounts and nothing else is:

  ```text
  session [success=2 default=ignore] pam_succeed_if.so quiet user = fwread
  session [success=1 default=ignore] pam_succeed_if.so quiet user = fwwrite
  ```

  With one run user, one line with `success=1` is enough. With two, the first skips the second line and `pam_systemd` for `fwread`, and the second skips `pam_systemd` for `fwwrite`; any other account is untouched.

  ```sh
  loginctl disable-linger fwread fwwrite
  ```

  A manager that is already running is not stopped by this: close the account's sessions and check that `systemctl status user@<uid>.service` is inactive (or `loginctl user-status <account>` finds no user) before the first run.
- **Nothing that prints** on the session's stdout in PAM, a shell profile of the account, or elsewhere. The wrapper's first frame must be the first byte.

### 3.6 `sudo` for the helpers

The write user gets an entry for each helper that changes something. The read user gets one only for root reads: it has no way to write.

A Debian that was installed with a root password has no `sudo`. Then run `apt install sudo` first.

```sh
printf '%s\n' 'fwwrite ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-install ""' > /etc/sudoers.d/ferrowarden-install
printf '%s\n' 'fwwrite ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-compose'     > /etc/sudoers.d/ferrowarden-compose
printf '%s\n' 'fwread ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-read ""'     > /etc/sudoers.d/ferrowarden-read
chown root:root /etc/sudoers.d/ferrowarden-install /etc/sudoers.d/ferrowarden-compose /etc/sudoers.d/ferrowarden-read
chmod 0440      /etc/sudoers.d/ferrowarden-install /etc/sudoers.d/ferrowarden-compose /etc/sudoers.d/ferrowarden-read
visudo -c
```

If root reads also go through the write target, put both users in the last entry: `fwread,fwwrite ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-read ""`.

The `""` in an entry allows the helper with no argument and nothing else. The compose helper takes `<project> <action>` or `--recheck`, so its entry names no arguments. These entries give a program of the run user nothing: every run is `no_new_privs`, so `sudo` cannot raise it, and each helper refuses a call without a ticket that Ferrowarden signed. A rule whose program is `sudo` is refused by Ferrowarden in any case ([what agent SSH does not do](#what-agent-ssh-does-not-do)). Skip the line of a helper you do not use.

### 3.7 The installer's key and configuration (for `write-file`)

All three helpers check their tickets with the public key below. A host that uses any of them needs `install.pub` and the `target` lines of `install.conf`; the `allow` lines and the directories they name are for `write-file` only, 3.8 is for Compose only and 3.9 for root reads only. Skip this section only on a host that uses none of them.

Ferrowarden makes an ML-DSA-87 key the first time it starts and signs install tickets with it. A host trusts only the public half, which it cannot use to make a ticket of its own. Get it from the Ferrowarden side and put it on the host as `install.pub`, root-owned and not writable by anyone else:

```sh
# on the Ferrowarden machine, from the Compose directory
docker compose exec -T ferrowarden /app/ferrowarden ssh-targets install-key | base64 -d > install.pub
# on the host
install -o root -g root -m 0644 install.pub /etc/ferrowarden-exec/install.pub
wc -c < /etc/ferrowarden-exec/install.pub     # 2592
sha256sum /etc/ferrowarden-exec/install.pub   # the same as "sha256" of GET /v1/admin/ssh/install-key
```

(`GET /v1/admin/ssh/install-key` gives the same key as base64, with its SHA-256, [with the admin key](api-reference.md#get-v1adminsshinstall-key). `ssh.install_key_file` names another key file if you make the key yourself; Ferrowarden makes none there.)

Then `/etc/ferrowarden-exec/install.conf`: the host name and SSH port the targets of this host use (their `host` and `port`, exactly as in Ferrowarden, not their name) and where a file may go. Root-owned, writable by nobody else.

```text
target app1.lab 22
allow /srv/app
allow /srv/app-secrets group appsvc
```

- `target` is the target's **`host`**, lower-cased, not its name, then its **`port`**. Targets of one host must write the host the same way. The port is required (1 to 65535, written as a plain number): two machines behind one name or address on different ports are two hosts, and each takes only the tickets made for its own port. A host reached on more than one port has a line for each. A ticket whose host and port are not one line's is refused `wrong_target`, by every helper.
- A path must lie strictly below an `allow` directory. A file gets `root:root` `0600`; one under an `allow` with a group gets `root:<group>` `0640`, and the ticket must name that group. That is how a service reads a file the run users cannot: the group must exist, must not be gid 0, and **no run user may be in it** (`groupadd --system appsvc`).
- An `allow` directory may not be `/`, nor be, lie under or hold `/bin`, `/boot`, `/dev`, `/etc`, `/home`, `/lib*`, `/opt`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr` or `/var`. Do not bind-mount a system directory into one.
- A comment is a line that starts with `#`; anything else the file does not understand refuses every write.

Ferrowarden has its own copy of the list, the target's `write_paths` ([4.3](#43-define-the-targets)). They must agree: the host's is what is enforced, Ferrowarden's is what the approver sees and what answers early.

The installer makes no directory. A file whose directory is missing is refused `no_parent`, and every directory from `/` down to it must be root's and writable by nobody else (`parent_unsafe`). Make the `allow` directories, root-owned `0755`. In this guide's examples `/srv/app` is also the read profile's `cwd` ([4.3](#43-define-the-targets)) and the Compose project's directory (3.8); a run whose `cwd` does not exist is refused `cwd_unavailable`, so make it even on a host without `write-file`:

```sh
install -d -o root -g root -m 0755 /srv/app /srv/app-secrets
```

### 3.8 Compose projects (for `ferrowarden-compose`)

Install Docker and the Compose plugin as [What the host needs](ferrowarden-compose.md#what-the-host-needs) lists, and register each project in `/etc/ferrowarden-exec/compose/<project>.conf`. Its `target` lines name Ferrowarden targets by their **name** (`install.conf` names their host). Every file Compose may read must be named:

```text
target app1-rw
write-user fwwrite
directory /srv/app
compose /srv/app/compose.yml
env /srv/app/.env
```

**Writable bind mounts need a `nosuid` mount.** A container that can write to a directory of the host can leave a set-user-ID root program there, which an operator's login or another service could run. So the helper refuses a project with a writable bind mount (`./data:/data`) unless the source is on a mount with `nosuid`, and every mount under it too (`bind_not_nosuid`); read-only binds (`:ro`) need nothing. Every other mount that shows the same files needs the flag as well: a `nosuid` bind of `/mnt/disk/data` at `/srv/app-data` is refused while `/mnt/disk` is mounted without it, since a program left in `/srv/app-data` would run set-user-ID from `/mnt/disk/data`. Put the data a project writes on a file system of its own mounted `nosuid,nodev`, or bind the directory onto itself with the flag, in `/etc/fstab`:

```text
/srv/app-data  /srv/app-data  none  bind,nosuid,nodev  0 0
```

```sh
install -d -o root -g root -m 0755 /srv/app-data
mount /srv/app-data
findmnt -no OPTIONS /srv/app-data      # must list nosuid
grep ' /srv/app-data ' /proc/self/mountinfo   # the sixth field holds nosuid
```

The helper reads the flag of the mount, the sixth field of `/proc/self/mountinfo`, so a bind made by `mount --bind` alone (without the remount that `bind,nosuid` in fstab does) is not enough, and neither is `nosuid` among the options of the file system after the `-`. Name the directory in the registration (`data /srv/app-data`, or `root`), and bind it in the compose file.

**Every directory above a bind mount's source must be root's**, and not the write user's (`mount_parent_not_root`): whoever can change one could put a link to `/` in the source's place. The write user may own the input files and the sources themselves. v0.5.0 allowed more; [Bind mounts](ferrowarden-compose.md#bind-mounts) says what to change on a host set up with it.

Read [what a project may contain](ferrowarden-compose.md#what-a-project-may-contain) before you write the compose file: images pinned by digest, no `build`, no host networking, no Docker socket, bind mounts only below the registration's roots, and a service that holds a secret may have no bind mount a run user can read. The helper checks all of it at every call. `.env` must be a file that `write-file` wrote, with the content it wrote, through a target with the same `host` as the target the Compose call comes through, or a call is refused `input_not_written_here`. A project's name may not contain `ferrowarden`, `vaultwarden`, `openbao`, `bao` or `vault`.

### 3.9 Root reads (for `ferrowarden-read`)

New in v0.6.0. Write one file for each read. This one, `/etc/ferrowarden-exec/reads/nginx-log.conf`, lets the read target show the end of nginx's error log:

```text
target app1-ro
run    /usr/bin/tail -n {lines} /var/log/nginx/error.log
choice lines 50 200 1000
allow  /var/log/nginx/error.log
```

```sh
# Use a log that exists on this host: a path that isn't there refuses the read.
chown root:root /etc/ferrowarden-exec/reads/nginx-log.conf
chmod 0644 /etc/ferrowarden-exec/reads/nginx-log.conf
readlink -f /usr/bin/tail        # must print the same path, or use the one it prints
```

Its `target` line is the target's **name**, as in a Compose registration. The host also needs the `sudo` entry of 3.6 and the key and `target` line of 3.7.

**With Docker on the host**, also name the containerd it uses in `install.conf`, or every read is refused `containers_unknown`. While Docker runs, this shows its path:

```sh
grep -o '/[^ ]*/containerd\.sock$' /proc/net/unix | sort -u
```

```text
runtime-via-docker /run/containerd/containerd.sock
```

**On the host that runs Ferrowarden or the vault**, read [its section](ferrowarden-read.md#on-the-host-of-ferrowarden-or-the-vault) first. A vault outside a container needs a line in `/etc/ferrowarden-exec/reads.conf` before you define a read.

**Try each read before you rely on it.** Root reads have not been tried yet on a host with AppArmor or SELinux in force, which is the default on Debian, Ubuntu and RHEL.

The output is cut at the limits of any run and scrubbed of [what Ferrowarden knows](ferrowarden-read.md#what-it-is-for). Any other secret in a file you allow is shown. [ferrowarden-read.md](ferrowarden-read.md) has the whole grammar, the powers for `ss`, `dmesg` and `nft`, and what can't be allowed.

### 3.10 Look at the host once

```sh
stat -c '%U:%G %a %n' /usr/local/bin/ferrowarden-exec   # root:root 711
getent passwd fwread fwwrite                            # shell is /usr/local/bin/ferrowarden-exec
ls -ld /run/ferrowarden-exec/locks/$(id -u fwread) /run/ferrowarden-exec/$(id -u fwread)
visudo -c
```

The real test is a run through Ferrowarden ([4.6](#46-the-first-run)); the wrapper checks everything above on every run and says which part is wrong.

## 4. Set up Ferrowarden

### 4.1 Put the keys in the vault

The private key is an **SSH key item**, never a login. Ferrowarden reads it only for the SSH client; no placeholder, field or HTTP request can reach it.

- **Native backend.** Make an SSH key item (type SSH key, OpenSSH format, no passphrase) named `app1_ssh_ro` with the key from `app1_ssh_ro`, and another named `app1_ssh_rw`. Details and what is refused: [SSH key items](native-vault.md#ssh-key-items). On the **write** key's item add the custom fields `ferrowarden_approval` = `required` and `ferrowarden_approval_max_minutes` = `15`. The field is what makes a target a write target: an item with `ferrowarden_approval` is a write key, one without is a read key.
- **KV backend.** An SSH key is a secret whose `custom_metadata` has `ferrowarden_kind = ssh_key` and whose data holds `private_key`. **The order matters** (marker first, create-only write to a new path, a prefix no one else writes): follow [SSH keys](kv-backend.md#ssh-keys) exactly. For the write key put `ferrowarden_approval=required` and `ferrowarden_approval_max_minutes=15` in `custom_metadata` beside the marker.

Then delete the private files from your machine. Once the targets of 4.3 exist, `GET /v1/admin/ssh/targets` shows what the vault has under each key name.

### 4.2 The agent's key

An agent key must be allowed to use the target's key item, and every credential a rule's profile or the request's `stdin` uses, as it is for any credential ([key policy](api-reference.md#key-policy)):

```sh
curl -X POST https://<ferrowarden-host>:3000/v1/admin/keys \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name": "app1-agent", "credentials": ["app1_ssh_ro", "app1_ssh_rw"], "methods": []}'
```

`methods` is required by the API and is for HTTP forwards: the SSH endpoints do not look at it. Keep `credentials` narrow: the vault items a profile puts in a run's environment must be in it too. An item the agent key does not list is refused `403` ("Credential ... is not available to this agent key"; the event's reason is `credential_out_of_scope`). For the target's key and a profile's items the message names the target or the profile, not the item, which the agent never sent.

An item the agent puts in a request's `stdin` must also be **bound to the target**: its URIs hold `ssh://<target name>` (the item's URIs or `ferrowarden_uris` on the native backend, `ferrowarden_uris` on KV), as for [`write-file`](#write-file-a-configuration-file-with-a-secret). For a `docker login --password-stdin` rule on `app1-rw`, the registry token's item holds `ssh://app1-rw` next to its `https://` URI. The key's policy says which items the agent may use; the binding says to which targets each may go, so a token bound only to an HTTP API cannot be piped into a command on a host and read back. An unbound item is refused `403` ("Credential ... may not be sent to ..."; the event's reason is `credential_host_not_allowed`) before anybody is asked. The items of a profile's `env`, the target's key and the git key are yours, named in the target, and need no binding.

### 4.3 Define the targets

There are two places, in one namespace. **The admin API** (`POST /v1/admin/ssh/targets`) keeps targets in a file in the data volume and can change them at run time; a target of **`[[ssh.targets]]` in `ferrowarden.toml`** is read at start, listed with `"source": "config"` and changed only in the file. Use the file when you deploy from code; use the API to work interactively. The full field list and every limit are in [SSH targets](api-reference.md#ssh-targets).

Pin the host's key first. A key is never learned on first use, and nothing fetches it for you. Take it from the host and compare:

```sh
# on the host
cat /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
# from anywhere else, and compare the two fingerprints
ssh-keyscan -t ed25519 app1.lab | ssh-keygen -lf -
```

A target for each user. The read target:

```sh
curl -X POST https://<ferrowarden-host>:3000/v1/admin/ssh/targets \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{
    "name": "app1-ro", "host": "app1.lab", "user": "fwread", "key": "app1_ssh_ro",
    "host_keys": ["ssh-ed25519 AAAAC3Nza... app1"],
    "protected_paths": ["/srv/app/**/.env"],
    "profiles": { "inspect": { "cwd": "/srv/app" } },
    "rules": [
      { "allow": "ls **", "kind": "read", "profile": "inspect" }
    ]
  }'
```

The write target, which also says where `write-file` may write (the host's `install.conf` must agree):

```toml
[[ssh.targets]]
name      = "app1-rw"
host      = "app1.lab"
user      = "fwwrite"
key       = "app1_ssh_rw"
host_keys = ["ssh-ed25519 AAAAC3Nza... app1"]
protected_paths = ["/srv/app/**/.env"]
write_paths = [
  { path = "/srv/app" },
  { path = "/srv/app-secrets", group = "appsvc" },
]

[[ssh.targets.rules]]
allow = "ferrowarden-compose app status"
kind  = "read"

[[ssh.targets.rules]]
allow = "ferrowarden-compose app up"
```

Notes:

- **A `host` and `user` belong to one target.** A name, or a host and user, that another target has is refused `ssh_target_conflict`.
- **Targets of one host use the same `host` string.** Ferrowarden joins them by it: the list of paths `write-file` has written, and the protected paths it sends to `ferrowarden-compose` and `ferrowarden-read`, are per host, and two names for one machine are two hosts to it. Those joins ignore the port, so two machines behind one host name on different ports share them in Ferrowarden (each is protected with the other's paths too); the hosts' own checks do tell them apart, by the port in every ticket and in `install.conf`.
- **The class comes from the key.** `GET /v1/admin/ssh/targets` shows `key_state` (`ssh_key`, `not_found`, `not_ssh_key`, `ambiguous`, `reprompt`, `unusable`, `unknown` while the vault is locked) and `class` (`read` or `write`). Check both. A **write** rule on a **read** key is refused `409` `ssh_rule_needs_write_key` (and `write-file` `ssh_write_needs_write_key`) before anybody is asked.
- **Pins and the profile.** A target may pin up to 16 keys. Every pin's algorithm must be allowed by the effective crypto profile, or the target is refused when saved.
- A target the file defines and a target the API defines cannot share a name, or a host and user.
- Check what the server will read at start, with the server stopped or running: `docker compose run --rm --no-deps ferrowarden ssh-targets check`.

### The crypto profile

SSH uses the `ssh` class of `[crypto]` (`FERROWARDEN_CRYPTO__SSH`), which follows `profile` when unset, as TLS does ([crypto profiles](tls.md#crypto-profiles)). A target may ask for a stricter profile (`"profile": "cnsa1"`), never a lower one. `compatible` offers a post-quantum hybrid key exchange first and refuses a server without strict key exchange (OpenSSH before 9.6, unless backported). `cnsa1` takes ECDSA P-384 or RSA of 3072 or 4096 bits and AES-256-GCM, so an Ed25519 key or pin is refused under it: make the key of the right type first. `cnsa2` reaches only a server built on a library that has its two hybrid algorithms; stock OpenSSH is not one ([the design](design/ssh-v0.5.0.md#cryptography-algorithms-and-the-crypto-profile) lists the algorithms). After you raise `[crypto] ssh`, run `ssh-targets check` before the restart ([operations.md](operations.md#ferrowarden-exits-at-startup-with-ssh-targets-)).

### 4.4 The key for `write-file` and the list of written paths

With a place for it (`ssh.install_key_file`, `ssh.targets_file` and `ssh.written_file` default to files next to the agent key file), the key is made at the first start and the written paths are kept in `ssh.written_file`. Without a file for the paths, `write-file` is refused `503` `ssh_write_unavailable`: a restart would forget which files protect secrets. See [the configuration reference](setup.md#configuration-reference) and [data-inventory.md](data-inventory.md).

### 4.5 Notifications

Every write waits for a person. Set up [notifications](notifications.md), `ui.public_url` and an [approver](read-write-credentials.md#approvers-and-their-codes) before the first write, or the request waits and then answers `approval_pending` with nobody to answer it.

### 4.6 The first run

```sh
curl -s https://<ferrowarden-host>:3000/v1/ssh/exec \
  -H "X-Agent-Key: $AGENT_KEY" -H "Content-Type: application/json" \
  -d '{"target": "app1-ro", "argv": ["ls", "/srv/app"], "timeout_secs": 30}'
```

A good answer is `200` with `"exit_code": 0` and `"ended_cleanly": true`. A refusal says which check said no:

- `403` `ssh_no_rule`, `ssh_command_forbidden`, `ssh_path_protected` or `protected_container`: Ferrowarden refused it, before any connection ([part 5](#5-rules-profiles-and-protected-paths)).
- `502` `ssh_failed`: no connection, a host key that is not a pin, a key the server declined, or a key the vault cannot give.
- `ssh_refused` with a `reason`: the host's wrapper ran nothing. Its `reason` and message say what part of [part 2](#2-what-a-host-needs) is wrong. A body looks like `{"error": "The target refused to run the command (host_not_prepared): ...", "code": "ssh_refused", "reason": "host_not_prepared"}`.

[Part 9](#9-when-something-is-refused) lists every answer with its cause and fix. A run is also an `ssh_exec` [event](events.md).

## 5. Rules, profiles and protected paths

**A target allows nothing until a rule allows it.** A request that no rule matches is `403` `ssh_no_rule`. It is not held for approval, because an unknown command is a gap in the policy, and you close it by writing a rule. Only you write rules: an agent names a target and sends argv. The first rule that matches decides.

### The checks, in order

For `POST /v1/ssh/exec` nothing is fetched and no connection is made until the approval gate has been passed. Before any rule is looked at:

1. **The container gate.** A command that would get inside Ferrowarden, the vault or a container of their deployment (`docker exec ferrowarden`, `docker run --volumes-from vaultwarden`, `nsenter -t`) is `403` `protected_container`, whatever the rules, never held for approval.
2. **The commands no rule can allow.** A fixed list, checked when a rule is saved and on the concrete argv of every request, so a `*` cannot fill one in: `sudo`, `su` and their kind; programs that run another program (`env`, `xargs`, `timeout`, `nohup`, `ssh`, `prlimit`, `tmux`, ...), or do with an option (`sort --compress-program`, `rg --pre`, `fd -x`, `ip netns exec`, ...); `awk` and `sed`; editors and pagers; shells and interpreters except as `interpreter /absolute/script`; `find -exec`; `exec`, `attach`, `debug` and `cp` of a container runtime; and the forms of `git`, `tar`, `rsync`, `scp`, `sftp` and `zip` that run a program ([the full list](ssh-security.md#the-fixed-list-of-commands-no-rule-can-allow)). `403` `ssh_command_forbidden`.
3. **The protected paths.** An argument that names one is `403` `ssh_path_protected`, whichever rule would match.
4. **The rules.** `403` `ssh_no_rule` for none.

### What a rule is

A rule is `{ "allow", "kind", "stdin", "profile", "reads", "prepare", "bind_file", "makes_bind_file", "windows" }`; only `allow` is required. The reference is [Rules and protected paths](api-reference.md#rules-and-protected-paths); the points that catch operators:

- **`allow` is argv, not shell.** It is split like a plain shell line and compared with the request's argv one element at a time. `;`, `|`, `&`, `<`, `>`, `$`, backticks, parentheses and braces outside quotes are refused when the rule is saved. An unquoted `*` alone is exactly one argument; `**` alone, as the last word, is any number of arguments, none included. `*` inside a word (`/a/*/b`) and a quoted `"*"` are literals. The program is written out and compared as typed: `ls` does not match `/bin/ls`. At most 64 words.
- **No `{{` in a rule.** A rule is policy, recorded in full in change events. A secret goes in `stdin` or a profile's `env` as a `{{vault:NAME}}` placeholder; **a placeholder in `argv` is refused** (`422` `ssh_placeholder_in_argv`), because arguments are visible to `ps`, to process auditing and to logs.
- **Every rule is a write unless you mark it `kind = "read"`.** A write rule is held for a one-shot approval of exactly that request. A read rule runs freely, but only when its target is a read target and nothing it uses is held; a read rule on a write target is held too, as is one that uses a payment card.
- **A read rule must say what it reads.** `reads` is 1 to 256 absolute paths the wrapper checks the run user cannot change (the paths, every directory above, and the programs the run starts: [the reads check](ferrowarden-exec.md#the-reads-check)). Left out, the profile's `cwd` stands for it, and a read rule with neither is refused when the target is saved. Only a read rule may have `reads`. Nothing it names may be owned or writable by the run user, directly, through a group, an ACL or its `subuid` range.
- **`stdin = true` only when the command takes stdin from the agent.** A request with `stdin` matches only a rule that says so, and a shell or interpreter never takes it. The agent chooses the text, so give a `stdin` rule a fixed command that sends it only where you mean (`docker login --password-stdin registry.lab`), never a general client. A vault item in `stdin` must be bound to the target (`ssh://<target name>` among its URIs, [4.2](#42-the-agents-key)).
- **`windows`**, such as `["Mon-Fri 02:00-05:00"]`: when the rule may run, in `approval.time_zone` ([time conditions](approvals.md#time-conditions)). Outside them the request is `409` `outside_window`, and nobody is asked. An approver may also say "not before" a time.

### Profiles: what a rule runs with

A rule names a profile of its target; the agent never picks one. A rule with none runs with an empty environment and no working directory.

```toml
[ssh.targets.profiles.tf-read]
cwd = "/srv/iac/sgc"
env = { VAULT_TOKEN = "{{vault:vault_terraform_ro}}" }
git_key = "gitlab_deploy_ro"
windows = ["Mon-Fri 02:00-05:00"]

[ssh.targets.profiles.tf-read.pin_env]
set   = { TF_LOG = "" }
unset = ["TF_LOG_PATH"]

[ssh.targets.profiles.tf-read.redact]
json_fields = ["apiKey"]
patterns    = ["ghp_[A-Za-z0-9]{36}"]
```

- `env`: variables, each a literal or holding `{{vault:NAME}}` / `{{vault:NAME:field:FIELD}}` placeholders, filled when a run is made. The items must be in the agent key's `credentials`, and count for the approval decision.
- `cwd`: absolute, not a protected path.
- `git_key`: the name of an SSH key item that the wrapper loads into a private `ssh-agent` for the main command only ([the git key](ferrowarden-exec.md#the-git-key)).
- `pin_env`: `set` is always literal text (a placeholder is refused: a secret goes in `env`); `unset` removes names.
- `redact`: extra JSON members and patterns removed from the output, for secrets Ferrowarden never knew. A vault item can carry the same in `ferrowarden_redact`.
- **Refused names**, in `env` and `pin_env.set`: any variable that makes a program run other code or change what it loads (`LD_*`, `PATH`, `HOME`, `BASH_ENV`, `GIT_CONFIG*`, `GIT_SSH_COMMAND`, `SSH_AUTH_SOCK`, `TF_CLI_ARGS*`, `DOCKER_HOST` and the rest of [the list](api-reference.md#profiles)).
- A profile is policy, recorded as written in the target's change events: **never a literal secret in a profile**.

### Protected paths, in two layers

`protected_paths` are absolute patterns (`*` is one component, `**` zero or more). A pattern protects the path and everything under it. The first layer is Ferrowarden's: no command may name one as an argument, and the check over-refuses on purpose (relative arguments that could be the tail of a protected path, `~`). It cannot see a symlink, or `grep -r . /srv` that reads a protected file without naming it. **The second layer is the host's, and is the one that holds:** the file is owned by someone who is not a run user, mode `0600`, every directory above it is root's and writable by root alone, and the wrapper checks before every run, as the run user, that it cannot open any path a pattern matches and cannot rename one away. A path `write-file` wrote joins the list of its host automatically, for every target of that host.

### What no rule can allow

Whatever you write: `sudo` and every privilege tool; a command that gets inside Ferrowarden, the vault or their containers; the list in [check 2](#the-checks-in-order); a profile variable on the refused list; a run as root (the target's user may never be `root`, and the wrapper refuses uid 0). A target saved before a release added an entry to one of these lists is loaded **disabled** rather than stopping the start: every request to it is `409` `ssh_target_disabled`, and [operations.md](operations.md#ssh-targets-this-version-refuses-to-use) says how to fix it. The reasons for the lists are in [the SSH security model](ssh-security.md).

## 6. An allow-list for each tool

Each example is a rule set you can paste into a target (TOML `[[ssh.targets.rules]]` shown; the API takes the same objects in `rules`). Rules are exact: prefer a rule that spells out the command to one with `**`. Where a rule says `reads`, it names what the command reads, and the run user must not be able to change any of it.

Whether a command works under a read run's confinement (it may write only in its private directory, `HOME` and `TMPDIR` are there, and its `prepare` commands have no outgoing TCP) is a property of the command: **try each rule with a run** before you rely on it.

### Read-only inspection

On the read target `app1-ro`, with the profile `inspect` (`cwd = "/srv/app"`) from 4.3:

```toml
[[ssh.targets.rules]]
allow   = "ls **"
kind    = "read"
profile = "inspect"

[[ssh.targets.rules]]
allow   = "uptime"
kind    = "read"
profile = "inspect"

[[ssh.targets.rules]]
allow   = "systemctl status --no-pager -- *"
kind    = "read"
reads   = ["/etc/systemd/system"]

[[ssh.targets.rules]]
allow   = "journalctl --no-pager -n 200 -u *"
kind    = "read"
reads   = ["/etc/systemd/system"]
```

**Put `--` before a wildcard that stands for a name.** A `*` takes an option as readily as a name: `systemctl status *` also takes every option of `systemctl`. Ferrowarden refuses the ones it knows to start a program, such as `--host`, but it can't know them all. After `--` the program reads every word as a name. The `*` of the `journalctl` rule needs none, because it is the value of `-u`. Not every program knows `--`, so try the rule.

`journalctl` shows only what the run user may read: giving it the `systemd-journal` group is your decision, and a group that owns files is exactly what to keep a run user out of. `ls **` over a directory that holds a protected file lists its name and nothing of its content. Avoid `cat **`, `grep **` and their kind on a host where secrets are on disk under paths you did not list as protected; the host layer holds only for paths it is told about.

A read target's run user reaches **no** container runtime, so `docker ps` is not a read rule. `docker ps` and `docker logs` are rules on the **write** target (held for approval), or `ferrowarden-compose <project> status`.

### What only root can read

New in v0.6.0. On the read target, for the read defined in [3.9](#39-root-reads-for-ferrowarden-read):

```toml
[[ssh.targets.rules]]
allow = "ferrowarden-read nginx-log *"
kind  = "read"
```

The `*` is one word, and root's `choice` line says which ones it may be. The rule has no `reads` and no profile: the host's definition says what is read. On a read target nobody is asked. To have a person approve it, use an `approval` pattern on the agent key, or put the rule on a write target. The approval is a grant: it covers every root read the target's rules allow until it ends. With `ferrowarden_approval_max_minutes` = `0` on the key's item, each call is asked. A write target also needs its own `target` line in the definition (`target app1-rw`) and a `sudo` entry for its run user ([3.6](#36-sudo-for-the-helpers)). A command that runs longer than 60 seconds is cut off.

A target made through the admin API gets the rule with a `PATCH`. It replaces the whole list, so read the target first (`GET /v1/admin/ssh/targets` lists them), send the rules it already has too, and give its `version` as `base`. If someone changed the target since, the answer is `409` `ssh_target_changed` and nothing is lost:

```sh
curl -X PATCH https://<ferrowarden-host>:3000/v1/admin/ssh/targets/app1-ro \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"base": "<version>", "rules": [
        { "allow": "ls **", "kind": "read", "profile": "inspect" },
        { "allow": "ferrowarden-read nginx-log *", "kind": "read" }
      ]}'
```

Then make the first read. It shows at once whether the host is set up:

```sh
curl -s https://<ferrowarden-host>:3000/v1/ssh/exec \
  -H "X-Agent-Key: $AGENT_KEY" -H "Content-Type: application/json" \
  -d '{"target": "app1-ro", "argv": ["ferrowarden-read", "nginx-log", "50"]}'
```

A refusal has its reason in the message: [the list](ferrowarden-read.md#reasons).

### Terraform: plan, then apply with plan approval

A plan is made on the read target and applied on the write target of the same host, after a person has read **that plan**. The two users share a group and a directory for the plan file, set-group-ID so the file gets the group the write user reads it through:

```sh
install -d -o root -g fwshare -m 2770 /srv/plans/sgc
```

The tree and the providers are root's (`/srv/iac/sgc`, `/usr/local/share/terraform/plugins`): a read run may not run code its user can change. Providers come from an unpacked `-plugin-dir`, not a download.

```toml
# the read target
[ssh.targets.profiles.tf-read]
cwd = "/srv/iac/sgc"
env = { VAULT_TOKEN = "{{vault:vault_terraform_ro}}" }

[ssh.targets.profiles.tf-read.pin_env]
set   = { TF_LOG = "" }
unset = ["TF_LOG_PATH"]

[[ssh.targets.rules]]
allow           = "terraform -chdir=/srv/iac/sgc plan -out=/srv/plans/sgc/plan.tfplan"
kind            = "read"
profile         = "tf-read"
reads           = ["/srv/iac/sgc", "/usr/local/share/terraform/plugins"]
makes_bind_file = "/srv/plans/sgc/plan.tfplan"
prepare = [
  "terraform -chdir=/srv/iac/sgc init -input=false -backend=false -plugin-dir=/usr/local/share/terraform/plugins",
  "terraform -chdir=/srv/iac/sgc init -input=false -get=false -plugin-dir=/usr/local/share/terraform/plugins",
]
```

```toml
# the write target of the same host
[ssh.targets.profiles.tf-write]
cwd = "/srv/iac/sgc"
env = { VAULT_TOKEN = "{{vault:vault_terraform_rw}}" }

[[ssh.targets.rules]]
allow     = "terraform -chdir=/srv/iac/sgc apply /srv/plans/sgc/plan.tfplan"
profile   = "tf-write"
bind_file = "/srv/plans/sgc/plan.tfplan"
prepare   = ["terraform -chdir=/srv/iac/sgc init -input=false -plugin-dir=/usr/local/share/terraform/plugins"]
windows   = ["Mon-Fri 02:00-05:00"]
```

What happens: the agent runs the plan rule with `argv` `["terraform", "-chdir=/srv/iac/sgc", "plan", "-out=/srv/plans/sgc/plan.tfplan"]`. The wrapper has terraform write the plan in its private directory and, when it exits 0, copies it next to the destination while hashing it, and the response carries `bind_file_sha384`. Ferrowarden keeps that hash and the scrubbed output, in memory. The agent then sends the apply request; Ferrowarden binds it to the **latest recorded plan**, holds it for a one-shot approval, and shows the approver the plan's output next to the command. A request is bound once, before it is held, and keeps that plan while it waits. If a newer plan is recorded meanwhile and the person approves, the file at the destination is the newer plan, so the host refuses to run (`bind_file_changed`, nothing runs) and the agent sends the apply again, which is bound to the newer plan and asks again. A retry after `approval_pending` is bound afresh, so it too asks again when a newer plan was recorded in between. The host refuses to run whenever the file is not the one that was approved.

- With no recorded plan the apply is `409` `ssh_no_plan`, and nobody is asked: run the plan rule first. Ferrowarden restarting forgets plans.
- The path must be written out in `allow` after the program, or after the first `=` of a word (`-out=PATH`). A wildcard does not count.
- A `bind_file` rule is always a write rule. A path under a protected path is refused.
- Do not allow `terraform show`, `state pull` or `output` with `-json`: state holds secrets, and no code rule stops them for you. Write the exact commands; do not write `terraform **`.
- The first `prepare` command runs with no outgoing connection, so it installs only modules already in the tree and providers from the checked directory. The second form (`init -get=false -plugin-dir=...`) is the one form allowed to connect, so a remote state backend works. A remote module source fails: vendor it through an approved write.

### Ansible: check, then apply

```toml
[ssh.targets.profiles.ansible-read]
cwd = "/srv/ansible"

[ssh.targets.profiles.ansible-read.pin_env]
set   = { ANSIBLE_NOCOLOR = "1" }
unset = ["ANSIBLE_DEBUG"]

[[ssh.targets.rules]]
allow   = "ansible-playbook --check --diff -i /srv/ansible/inventory.ini /srv/ansible/site.yml"
kind    = "read"
profile = "ansible-read"
reads   = ["/srv/ansible"]
```

```toml
# on the write target
[ssh.targets.profiles.ansible-write]
cwd = "/srv/ansible"

[[ssh.targets.rules]]
allow   = "ansible-playbook -i /srv/ansible/inventory.ini /srv/ansible/site.yml"
profile = "ansible-write"
```

No `-e`: an extra variable can change what a playbook does, so do not give the rule a `**`. The playbook tree is root's, changed only by an approved write (a `git pull` rule, or `write-file`). How Ansible reaches its own targets and holds its vault password is yours to arrange on the tools host: any file the run reads must pass the reads check. Test an Ansible run on your own hosts before you rely on the rule.

### Git: pull a repository

A write rule on the write target, with a key of its own for the git server (a deploy key held as a vault SSH key item, `gitlab_deploy_rw`), loaded into a private `ssh-agent` for this command only:

```toml
[ssh.targets.profiles.git-deploy]
cwd     = "/srv/site"
git_key = "gitlab_deploy_rw"

[[ssh.targets.rules]]
allow   = "git pull --ff-only"
profile = "git-deploy"
```

Put the git server's host key in `/etc/ssh/ssh_known_hosts` on the host, after checking its fingerprint (`ssh-keyscan -t ed25519 git.lab`), or the command fails to verify the host. The repository must be the write user's, with a `.git/config` and hooks only it and root can change, and in a directory of its own: not under an `install.conf` `allow` directory such as `/srv/app`, which must be root's. The agent key must be allowed to use `gitlab_deploy_rw`. Ferrowarden refuses the forms of `git` that run a program named in the arguments (`-c`, `--exec`, `--upload-pack`, `grep -O`, `init --template`, `rebase -x`, `bisect run`, `submodule foreach`, `send-email`, `git config` whole and [the rest of the list](ssh-security.md#the-fixed-list-of-commands-no-rule-can-allow)), wherever they stand in argv, and refuses them in a rule when it is saved. To name the repository in the rule instead of the profile's `cwd`, write it out: `git -C /srv/site pull --ff-only`. A `git **` doesn't take `-C` or `--git-dir` from the agent. `rsync -e` and `--rsh`, `tar --to-command`, `scp -S -o -F`, and `zip -TT` are refused the same way.

### Docker Compose

`docker compose ...` itself is a program a run user must reach a root-run runtime to use, which a host with protected paths or the installer refuses for any run user. Compose work there goes through the helper, with a rule for each exact call:

```toml
[[ssh.targets.rules]]
allow = "ferrowarden-compose app status"
kind  = "read"

[[ssh.targets.rules]]
allow = "ferrowarden-compose app pull"

[[ssh.targets.rules]]
allow = "ferrowarden-compose app up"

[[ssh.targets.rules]]
allow = "ferrowarden-compose app down"
```

The program has no path and nothing in the rule may be a wildcard; the rule takes no profile, `stdin`, `reads`, `prepare` or plan file; every action but `status` is a write, approved on its own. `status` has `kind = "read"` and is held anyway on a write target, as any rule is on a write key. The agent sends the same three words as `argv`. The answer's `stdout` is the helper's own summary (`ok`, then `service db running healthy -` lines) and `exit_code` is 0 for `ok`, 1 for `refused REASON`. Pull first, then `up`: `pull` lets go of the lock that `write-file` waits on before it pulls, and `up` holds it while it pulls.

A change to the protected paths reaches running projects: Ferrowarden sends a recheck by itself, to every target with a rule that changes a project, after every target change that changes the host's list, and once after each start. The target's `compose_recheck` says `pending`, `done` or `failed`. A file of a running project that becomes protected takes the project down at the next call: bring it up again, with a file `write-file` wrote ([the recheck](ferrowarden-compose.md#when-the-protected-paths-change)).

On a **plain Docker host** (no protected paths, no installer, not the vault's host), a write target's user may use Docker directly, with a rule for each exact command, held for approval: `docker ps`, `docker logs --tail 200 app`. Remember that a user who reaches Docker is root on that host in effect: the control is the approval, and the user may not reach a protected container. Install only the wrapper from the archive there: the host package also installs `ferrowarden-install`, and a host that has the installer refuses a run user that reaches a root runtime.

### Local tools over SSH loopback

Tools that need credentials in their environment (`terraform`, `ansible`) run on a host you control **as a separate user over SSH, and that host may be the Ferrowarden host**. The target is like any other: a `host` that Ferrowarden can reach (an address of the machine on which its `sshd` listens, reachable from the Ferrowarden container), a user such as `fwtools`, and the wrapper. What must hold:

- **Install only `ferrowarden-exec`** from the archive, not the package. `ferrowarden-install` and `ferrowarden-compose` are never installed on the host that runs Ferrowarden or the vault. `ferrowarden-read` may be, if you want [root reads](ferrowarden-read.md#on-the-host-of-ferrowarden-or-the-vault) there.
- **The tool user is a different user from the agent's**, and the agent's user cannot `sudo` or `su` to it. Only that user and root can read `/proc/PID/environ` of its processes.
- **The tool user reaches no container runtime.** Ferrowarden and the vault are containers here: a run user that reaches the runtime is refused `protected_container`.
- **The tools' state stays with the tool user**: Terraform state, plan files and an Ansible vault password. Keep `/srv/plans` and the like owned by the tool users, not the agent's.
- Write exact rules for each tool, as above. An HTTP API with a credential does not belong here: use [`POST /v1/forward`](api-reference.md#post-v1forward), which binds each credential to its host.

A health check from the tools host is a rule with the URL written out (never `curl **`, which is a network client the agent steers, with `-d @file` and `-T` to send local files):

```toml
[[ssh.targets.rules]]
allow = "curl -sS --max-time 20 https://grafana.lab/api/health"
kind  = "read"
reads = ["/etc/ssl/certs"]
```

### `write-file`: a configuration file with a secret

`POST /v1/ssh/write-file` needs no rule. It needs the write target's `write_paths`, a matching `allow` in the host's `install.conf`, and a vault item **bound to the target**: every item used in the template must hold `ssh://app1-rw` among its URIs (the item's URIs on the native backend, `ferrowarden_uris` on KV), and the agent key must be allowed to use it: add `app_db_password` to the key's `credentials` ([4.2](#42-the-agents-key)), or the request is refused before anybody is asked. An item not so bound is refused `403` ("Credential ... may not be sent to ..."; the event's reason is `credential_host_not_allowed`).

```sh
curl -s https://<ferrowarden-host>:3000/v1/ssh/write-file \
  -H "X-Agent-Key: $AGENT_KEY" -H "Content-Type: application/json" \
  -d '{"target": "app1-rw", "path": "/srv/app-secrets/app.env",
       "content": "DB_PASSWORD={{vault:app_db_password}}\n"}'
```

Every write is held for a one-shot approval, whatever the rules say; the approver sees the path, the mode, the group and the whole template, never a value. The file is `root:appsvc` `0640` (the longest covering `write_paths` entry names the group), an existing file is replaced, and there is no `mode` to ask for. The path is **recorded as written before anything is sent** and stays so: every later command on any target of that host that names it is `ssh_path_protected`, and the output of every later run is scrubbed of the values written, as the vault holds them now. That has limits ([what is not protected](ssh-security.md#what-is-not-protected)): after the item changes in the vault (a rotation) the old value, still in the file, is not scrubbed until the file is written again; an item deleted from the vault, or renamed, is skipped; and the values no output is scrubbed of by value are not scrubbed here either (a username, a TOTP code, a boolean field, anything under 4 characters). The service that reads the file is in `appsvc`; no run user is.

## 7. Host hardening

Beyond [the requirements](#2-what-a-host-needs), in order of what each buys:

- **One account for each target, and nothing else on it.** No second key, no shell profile, no cron, no home directory content you rely on. A read user's account has no files from before.
- **Keep every run user out of `docker`, `sudo`, `adm`, `systemd-journal` and any group that owns data.** A `docker` member is root. The installer refuses a group a run user holds, and the wrapper refuses a runtime the user reaches (read target: any; write target: any root runtime on a host with protected paths or the installer).
- **Protect secrets on disk with the file system.** Every file a command must not read is owned by root (or a service account that is not a run user), `0600`, or `0640` with a group no run user is in, and listed in `protected_paths`. Every directory above it is root's and writable by root alone (or sticky, as `/tmp` is): a run user that owns or can write one could rename the file out of its protected name, so the wrapper refuses runs until it is so. Let `write-file` make them where you can: it makes them so, and records them.
- **Keep `/etc/ferrowarden-exec`, `/var/lib/ferrowarden-install`, `/var/lib/ferrowarden-compose`, `/var/lib/ferrowarden-read` and every directory above them root-owned and not writable by others.** The helpers walk from `/` and refuse a host that is not as they require.
- **No `sudo` entry for a run user but those of [3.6](#36-sudo-for-the-helpers),** and for the read user only the one for `ferrowarden-read`. No `polkit` rule that gives a run user an action over D-Bus: the wrapper cannot see it.
- **No container runtime that serves beyond a local socket**, and check the live daemon, not only its configuration (`ss -ltnp`): the checks read `daemon.json` and the daemon's arguments, not a listener opened by an edit the daemon has not reloaded.
- **Label the vault's volumes.** A volume of Ferrowarden or the vault whose project and volume names match none of the patterns must carry `ferrowarden.protected=true` (`docker volume inspect --format '{{json .Labels}}' NAME`), as the shipped Compose files do ([what is not checked yet](ferrowarden-exec.md#what-is-not-checked-yet)).
- **Give a service that holds a secret a user id that is not a run user's** (`user: 10001` in the compose file), since a run user's id could read its environment through `/proc`.
- **Limit what reaches `sshd`.** Optional but cheap: only Ferrowarden needs to reach the run users, so a firewall rule, or `sshd`'s own `Match` on the client's address, can keep every other machine from trying their keys.
- **Bound a run's resources on the host** (`ulimit`, cgroups): the wrapper does not set limits on processes, memory or CPU, and a run can slow its wrapper down by using them up.
- **Keep the clock right, and update the package with Ferrowarden** ([part 8](#upgrade-the-host-programs)).
- **Never put a literal secret in a rule or a profile**; both are written, in full, into the change events.

## 8. Day two

### Approvals

A write request is held. The approver is told through your [notifications](notifications.md) (a link to `<ui.public_url>/approvals/<id>`), or sees it on the **Approvals** page of the [admin UI](admin-ui.md), or with `GET /v1/admin/approvals`. They see the target, the rule, the program and, for a one-shot, the whole argv and the input (stdin) as sent, with placeholders (a longer one than 16 KiB is cut, and the page says so), and for a `bind_file` rule the plan and its output; none of it is in an event, a notification or a log. They approve with the admin UI sign-in, or with the admin key **and** an approver's one-time code ([approvers and their codes](read-write-credentials.md#approvers-and-their-codes)); the approval is recorded as who approved. The agent sees `403` `approval_pending` after `approval.wait_secs` (60 s by default) and **retries the same request** when told; `approval_denied` and `429` `approval_limit_reached` are final for now. A one-shot is used up by the request that passes the gate, whatever the run then does. Details: [approvals.md](approvals.md#ssh-commands).

### Read what happened

Every request that got past authentication and had a readable body is an `ssh_exec` event ([events.md](events.md)): the target, the rule's place and program and kind, the profile's name, the credential names, the approval and who gave it, how the run ended and which key exchange was used. It never holds `argv`, `stdin`, environment values or output. Also: `ssh_write_file` (path, mode, size, never content), `ssh_compose_recheck`, and `ssh_target_create`, `ssh_target_change`, `ssh_target_delete` and `ssh_target_loaded` for policy changes, which record the rules before and after. On the host, `sshd`'s log shows only `ferrowarden-exec`; the wrapper writes nothing of the request.

### Change a rule

`PATCH /v1/admin/ssh/targets/app1-ro` with the whole `rules` list (it replaces the old one). Send the target's `version` as `base` so a concurrent change is refused instead of overwritten. **A change that makes another version of a target clears its open approvals and grants**: the next request asks again. A target defined in the file changes only in the file, and then a restart.

### Rotate an SSH key

The key and the host's `authorized_keys` must change together:

1. Make the new key pair (3.1).
2. On the host, add the new public key as a **second line** of `/etc/ssh/authorized_keys/<user>`.
3. Replace the private key in the vault item (same name, so the target needs no change). Check that `GET /v1/admin/ssh/targets` still shows `key_state` `ssh_key` and the `class` you expect.
4. Run a command on the target.
5. Remove the old line from `authorized_keys`.

Keep the item's `ferrowarden_approval` field: dropping it makes a write target a read target, and every write rule on it is refused (`ssh_rule_needs_write_key`).

### Rotate a host key

Pin the new key before the host changes: `PATCH` the target's `host_keys` with the old and the new (the list is replaced whole), change the host's key, run a command, then remove the old pin.

### Rotate the install key

Delete the default key file (`install_key.pk8`, in the directory of `keys_file`), or for a configured `ssh.install_key_file` replace it with a new key you made (Ferrowarden makes none there), restart Ferrowarden, and put the new public key on **every host** (`/etc/ferrowarden-exec/install.pub`, [3.7](#37-the-installers-key-and-configuration-for-write-file)). `ferrowarden-compose` and `ferrowarden-read` share that key, so Compose changes and root reads need it too. Until a host has the new key it refuses the new tickets (`bad_signature`) and nothing else changes: ordinary runs carry on.

### Upgrade the host programs

`dpkg -i` the new `.deb` (or reinstall the archive's files at the same paths and modes). The package replaces its four programs and leaves your users, sudoers, `install.pub`, `install.conf`, registrations, reads and your `tmpfiles.d` file alone. Upgrade the hosts **with** Ferrowarden: a newer Ferrowarden can send a field an older wrapper does not know, and the wrapper then refuses the whole request rather than run it without the check. After a reboot, the state directory is made again by `tmpfiles.d`; if it is not, every run is `host_not_prepared`.

### A run that did not end cleanly

`failed_prepare` in an answer means that the rule's `prepare` command with that number (from 0) ended the run. The exit code is that command's, the output holds everything the `prepare` commands printed up to it, and the command of the request was never started. Without `failed_prepare` the answer doesn't say which command ran: a run cut off by the time limit during a `prepare` command has none either.

`ended_cleanly: false` means processes of the run user were still alive after the sweep. The next run is refused `unsettled` (`409`) for as long as the sweep before it finds a leftover. The cause is almost always a second login of the run user, or a process that ignores `SIGKILL` (stuck in the kernel). `target_busy` (`409`) is another run holding the user's lock for longer than yours was willing to wait.

## 9. When something is refused

The answers, by who said no. `reason` is in the body of an `ssh_refused`; the full list of wrapper reasons is [Refusal reasons](ferrowarden-exec.md#refusal-reasons).

### Ferrowarden, before anything is sent

| Answer | Cause | Fix |
|---|---|---|
| `403` `ssh_no_rule` | No rule of the target allows the command | Add a rule. It is not held for approval on purpose |
| `403` `ssh_command_forbidden` | A command on the fixed list, whatever the rules say | Use a more specific command, or do the work another way. No setting turns it off |
| `403` `ssh_path_protected` | An argument names a protected path, or one `write-file` wrote | Do not name it. Over-refusal of relative arguments is deliberate |
| `403` `protected_container` | The command would get inside Ferrowarden, the vault or their containers | Work there directly; it is never held |
| `403` "Credential ... is not available to this agent key" (no `code`; the event's reason is `credential_out_of_scope`) | The agent key's `credentials` does not allow the target's key item, a profile's item or a `stdin` item | Add it to the key's policy |
| `403` "Credential ... may not be sent to ..." (no `code`; the event's reason is `credential_host_not_allowed`) | An item in `stdin` is not bound to `ssh://<target name>` | Add that URI to the item, if it may go to that host |
| `403` `approval_pending`, `approval_denied`; `429` `approval_limit_reached` | A write waits, was denied, or the key has too many open approvals | [Approvals](#approvals) |
| `404` `ssh_target_not_found`; `409` `ssh_target_disabled` | No such target; or a fixed list gained an entry that a saved rule or profile breaks | [operations.md](operations.md#ssh-targets-this-version-refuses-to-use) |
| `409` `ssh_target_changed`, `key_changed`, `credential_changed` | Target, agent key or item changed while the request was held | Send it again |
| `409` `ssh_rule_needs_write_key` | A write rule on a read key | Give the target a write key, or mark the rule `kind = "read"` |
| `409` `ssh_no_plan` | A `bind_file` rule and no recorded plan | Run the `makes_bind_file` rule first (a restart forgets plans) |
| `409` `outside_window` | A window of the rule, profile or item is closed | Wait; the answer says when |
| `422` `ssh_placeholder_in_argv` | A `{{vault:...}}` in `argv` | Move it to `stdin` or a profile's `env` |
| `503` `Vault is locked` | The vault is locked | Unlock it |
| `503` `ssh_targets_busy` | Too many lookups waiting | Retry shortly |

### The connection

| Answer | Cause | Fix |
|---|---|---|
| `502` `ssh_failed` | No connection; a host key that is not a pin (the message names each key the server presented); the server declined the key (not in `authorized_keys`, wrong user, `sshd` refuses the account); a key type the profile does not allow; a server without strict key exchange; an answer that is not the protocol; a key the vault cannot give; an item behind a path `write-file` wrote on that host that cannot be read (every run on the host then fails closed) | Check from the Ferrowarden machine: the address and port, the pin's fingerprint against the host's, the line in `authorized_keys`, `sshd`'s log, and `GET /v1/admin/ssh/targets` (`key_state`) |

### The host's wrapper (`ssh_refused`)

| `reason` | Status | Cause and fix |
|---|---|---|
| `host_not_prepared` | 502 | The message says which. "The wrapper was started readable by its user": it is not root `0711`, or `fs.suid_dumpable` is 1. "Not the user's login shell": `usermod -s` it, and no shell between `sshd` and it. "The host has /etc/ssh/sshrc": remove it. "A systemd user manager": [3.5](#35-authorized_keys-and-sshd), close the account's sessions and check `user@<uid>.service`. The state directory not as [3.4](#34-the-per-user-state-directories) makes it: after a reboot, `tmpfiles.d` did not run. "A container runtime ... on more than a local unix socket": remove its `tcp://` host. "The run user of a read target can reach a container runtime": take it out of `docker`, or put the Docker work on the write target. "The run user can open a protected path": make it root `0600`. "The run user owns a protected path, or a directory above one": `chown` it to root; mode `0000` isn't enough, because its owner can change that. "The run user owns or can write to a directory above a protected path": `chown root:` that directory and make it writable by root alone (`chmod go-w`); a protected file in the run user's own home is refused for that reason, so move it out. "Could not complete its checks of the host's container runtimes and protected paths": a check failed closed, for example `busctl` without `--json=short` or a `/proc` with `hidepid` |
| `confinement_unavailable` | 502 | A kernel without Landlock ABI 6 (6.12), or a ruleset that could not be built. Check `cat /sys/kernel/security/lsm` and `uname -r` |
| `reads_changeable` | 502 | A read run's `reads`, or a program it starts, can be changed by the run user (an owner, a writable directory, a group, an ACL), or could not be checked. Fix the ownership. Ferrowarden passes the refusal on as `502`; it does not turn the run into a request held for approval |
| `target_busy` | 409 | The user's lock was not free within the run's `timeout_secs` |
| `unsettled` | 409 | A leftover of an earlier run is alive: [a run that did not end cleanly](#a-run-that-did-not-end-cleanly) |
| `protected_container` | 403 | The run user can reach a runtime that runs or holds a protected container or volume. Remove the access |
| `uid0` | 403 | The wrapper runs as root: the target's user is a uid 0 account |
| `program_not_found` | 502 | Not on the wrapper's fixed `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`) |
| `exec_failed`; `cwd_unavailable` | 502 | Found but not executable, or could not be confined; the run user cannot enter the `cwd` |
| `bind_file_changed` | 502 | The file is not the one that was approved (hash, missing, not a regular file, too large). Nothing ran: make the plan again |
| `git_key_unusable` | 502 | The private `ssh-agent` could not start, or the key could not be loaded (a passphrase, missing `ssh-agent` or `ssh-add`) |
| `bad_request` | 502 | A request the wrapper could not read or refuses: most likely an older wrapper that does not know a field a newer Ferrowarden sends, or a variable name or `cwd` it refuses |

### `write-file`, Compose and root reads

| Answer | Cause | Fix |
|---|---|---|
| `503` `ssh_write_unavailable` | No install key, no place to keep the written paths, or a save that could not be synced (nothing was sent) | [4.4](#44-the-key-for-write-file-and-the-list-of-written-paths); send again |
| `403` `ssh_write_not_allowed` | The path is not covered by the target's `write_paths` | Add it, and the host's `allow` |
| `403` "Credential ... may not be sent to ..." (no `code`; the event's reason is `credential_host_not_allowed`) | An item in the template is not bound to `ssh://<target name>` | Add that URI to the item |
| `409` `ssh_write_needs_write_key` | The target's key is a read key | Use a write target |
| `409` `ssh_write_limit` | 512 paths a host, 65,536 in all, 64 credential names for one path | Reuse a path |
| `409` `ssh_write_refused` | The installer refused; the message carries its reason: `host_not_prepared` (`install.pub`, `install.conf` or its state directory missing or not root's), `path_not_allowed`, `group_refused`, `path_in_container_mount`, `ticket_expired`, `mounts_unknown`, ... a ticket's own `bad_ticket`, `bad_signature` and `ticket_not_yet_valid`, and `internal`. A reason this build does not list is passed on as `unknown` | The reason says it: [the installer](ferrowarden-exec.md#the-installer-ferrowarden-install). `bad_signature` for every write: the host has an old `install.pub`. `ticket_expired` or `ticket_not_yet_valid`: a clock is off |
| `502` `ssh_write_unknown` | The file may or may not be in place: the connection was lost, a timeout, `write_unsynced`, the installer missing, `sudo` refusing it | Check the file on the host. The path stays protected either way |
| `503` `ssh_compose_unavailable` | A Compose call (a change, or `status`), and Ferrowarden cannot make the ticket: no install key, or the host's targets have over 1,024 protected paths together | Fix the key; fewer patterns |
| `502` `ssh_compose_unknown` | No valid answer from the helper: it timed out, the connection was lost, the helper is missing: the project may have changed | Ask for `status` |
| `stdout` `refused REASON` (`exit_code` 1) | The helper said no: `render_failed`, `input_not_written_here`, `foreign_container` and the rest | [ferrowarden-compose.md](ferrowarden-compose.md#reasons) |
| `409` `ssh_read_refused` | `ferrowarden-read` said no, and nothing ran. The message has its reason: `not_defined`, `choice_not_offered`, `file_protected`, `containers_unknown`, `vault_not_named` and the rest | [ferrowarden-read.md](ferrowarden-read.md#reasons) |
| `503` `ssh_read_unavailable` | Ferrowarden cannot make the ticket, for the same reasons as a Compose change | Fix the key; fewer patterns |
| `502` `ssh_refused`, `read_unavailable` | No usable answer from `ferrowarden-read` | Is it installed, and does [3.6](#36-sudo-for-the-helpers) let this run user start it? Or it took longer than the request's `timeout_secs`: ask for more, up to 190 |

## What agent SSH does not do

- **Run any command as root.** No rule can name `sudo`, and the only `sudo` entries a run user has are for the three helpers. What only root can read goes through [a read root defined](#39-root-reads-for-ferrowarden-read). Work that needs root, such as Proxmox, goes through the service's API over HTTP.
- Interactive shells and PTYs, port forwarding, agent forwarding, password authentication to hosts, Windows targets, and output streamed while a run is in progress.
- Ferrowarden running an approved job later by itself: with "not before", the agent retries.
- Secrets that live on the host (a `Preferences.xml`, an `acme.json`): such a file is a protected path.
- A container runtime reached over the network, or through a socket of another name: the wrapper cannot see it, so a runtime API that must stay open to other hosts rules out running Ferrowarden or the vault, or keeping a protected path, on that host ([what these checks do not cover](ferrowarden-exec.md#the-host-checks)).
