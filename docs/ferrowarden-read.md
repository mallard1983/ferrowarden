# ferrowarden-read

`ferrowarden-read` (`src/bin/ferrowarden-read.rs`, `src/read/`, #106) is a root helper for an SSH target. It lets an agent read what only root can read on a host, such as a root-only log or the firewall rules, without giving it anything else that root can see.

**Status: new in v0.6.0.** v0.5.0 doesn't have it. Nothing is set up for you: a host has no reads until root defines one. [What was not tried](#what-was-not-tried) lists the kinds of host it has not run on yet.

This page is the reference. [The SSH guide](ssh-guide.md#39-root-reads-for-ferrowarden-read) sets it up step by step, [the security model](ssh-security.md#ferrowarden-read) says what it guarantees, and [the design](design/root-reads-v0.6.0.md) has the reasons and the experiments.

## What it is for

A run user can't open `/var/log/nginx/error.log` or run `dmesg` on most hosts, and giving it `sudo` or a group such as `adm` opens far more than that one thing. With this helper, root writes down one command and the paths it may open, and gives it a name. The agent asks for the name. The command runs as root, in a view of the host that holds those paths, the program, the system's shared libraries and [a few things every program needs](#what-the-command-sees), and nothing else.

What is in an allowed file is shown. If a program wrote a password to a log, allowing that log shows the password. Two things can still take it out of the answer: a `ferrowarden_redact` rule on the item of the target's SSH key, and the scrubbing of values that `write-file` put on this host. A rule for a root read can't have a profile, so a profile's `redact` doesn't apply.

## What the host needs

- Everything [a target needs](ssh-guide.md#2-what-a-host-needs), Linux 6.12 with Landlock among it.
- `/usr/local/sbin/ferrowarden-read` (root, `0755`), and a sudoers entry that lets the run user start it with no argument:

  ```text
  fwread ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-read ""
  ```

- `/etc/ferrowarden-exec/install.pub` and `/etc/ferrowarden-exec/install.conf`, the same two files [the installer](ferrowarden-exec.md#the-installer-ferrowarden-install) uses. Of `install.conf` the helper uses the `target <host> <port>` and `runtime-via-docker` lines. It doesn't need `ferrowarden-install` itself.
- `/var/lib/ferrowarden-read` (root, `0700`): its state.
- `/etc/ferrowarden-exec/reads/` (root, `0755`), with one file for each read.
- `/etc/ferrowarden-exec/reads.conf`, on a host where Ferrowarden or a vault runs outside a container ([below](#on-the-host-of-ferrowarden-or-the-vault)).
- **On a host with containers, a runtime the helper can ask.** See [the next section](#container-runtimes).

All of these, and every directory above them, must be root's, and writable by nobody else. For its configuration and state the helper checks it, and answers `host_not_prepared` if it isn't so. It can't check that for itself: if someone else can replace `/usr/local/sbin/ferrowarden-read`, they can become root. Debian and Ubuntu make `/usr/local/sbin` writable by the group `staff`, so keep that group empty or run `chmod g-w /usr/local/sbin`.

### Container runtimes

Before every call the helper asks each container runtime what its containers have mounted, so that it never shows the data of a vault. **If it can't ask one of them, it refuses every read on that host** (`containers_unknown`), whether or not a vault runs there.

| Host | What to do |
|---|---|
| No containers | Nothing |
| Docker | Add a `runtime-via-docker` line to `install.conf` for the containerd Docker uses. Its path depends on how Docker was installed, such as `/run/containerd/containerd.sock` or `/var/run/docker/containerd/containerd.sock`. Write it as the command below shows it |
| Podman | Its API service must run (`podman.socket`). Not tried yet |
| Only containerd or CRI-O, such as a Kubernetes node | Root reads are not possible there |

While Docker runs, this shows the path:

```sh
grep -o '/[^ ]*/containerd\.sock$' /proc/net/unix | sort -u
```

A `runtime-via-docker` line is your word that nothing but Docker uses that containerd. Nothing checks it: a container started there with `ctr` or `nerdctl` isn't seen.

**The run users' own runtimes and programs don't count.** A rootless Docker or Podman that a run user (or one of its containers' ids) runs isn't asked, and its `dockerd` isn't looked at. What its containers can reach, the run user can reach without the helper. The same goes for a program of a run user that is called `vault`, `bao`, `vaultwarden` or `ferrowarden`: every one of its uids must be a run user's.

**Every other account's do, whoever it is.** A `dockerd` of any other user that serves on `tcp://` makes every read `containers_unknown`, and a program of any other user called `vault` (by its file or the name the kernel shows) makes every read `vault_not_named` until it has a `service` line. A vault can run under a service account or a person's own login, and the helper can't tell that from a program that only has the name, so it doesn't try. If a user on the host runs such a program, give it a `service` line with a directory of its own, or rename it.

## A definition

A read is a file, `/etc/ferrowarden-exec/reads/<name>.conf`. The name is 1 to 63 lower-case letters, digits and `-`, with no `-` at either end.

```text
# /etc/ferrowarden-exec/reads/nginx-log.conf
target web1-ro
run    /usr/bin/tail -n {lines} /var/log/nginx/{log}
choice lines 50 200 1000
choice log access.log error.log
allow  /var/log/nginx
```

| Line | How many | Meaning |
|---|---|---|
| `target <name>` | 1 or more | A Ferrowarden target, by its **name** (not its `host`, which is what `install.conf` names), that may call this read |
| `run <program> [argument]...` | 1 | The command: the program's absolute path and its arguments, split on spaces. No shell reads it, and there are no quotes. At most 64 words and 4096 bytes |
| `choice <name> <value>...` | 0 to 16 | The only values `{name}` may take, at most 64. A name is a lower-case letter, then lower-case letters, digits and `_`, at most 32 characters. A value is at most 128 characters of printable ASCII, without spaces, `{`, `}`, `#` or `*`. Every choice must be used in `run` |
| `allow <path>` | 0 to 64 | A file or directory the command may read |
| `power <name>` | 0 or 1 | One of [the powers](#powers) |

A comment is a line that starts with `#`. Anything else the helper doesn't understand is `definition_invalid`, a `#` later in a line included.

The caller gives one value for each `choice`, in the order of the `choice` lines. It can't give anything else: no argument, path or option of its own.

**A definition is as powerful as a line in `sudoers`.** Root decides what the command is, and the helper only limits what it can open. Prefer one narrow file to a whole directory.

### What `allow` takes

- **A directory** stands for every plain file in it, and below it. Links, devices, sockets and whatever is mounted below it are left out.
- **A name may not go through a link.** `allow_unusable` says that a part of the path is one, or that nothing is there.
- **One protected file in a directory refuses the whole read** (`file_protected`), and so does one file with a second name, a hard link (`file_linked`). Name the files you need instead.
- **Someone else's file where the run user can put one refuses the whole read** (`file_movable`): a file that isn't the run user's (or one of its containers' ids), when the run user can change a directory it is in, from `/` down. A directory the run user (or one of its containers' ids) owns counts as one it can change whatever its mode, as the owner can `chmod` it back; so does one whose group is one of theirs and has the group's write bit. The run user could have moved a protected file there under a new name, and once it is away from its protected name nothing else tells. Logs that root writes in root's directories pass, and so do the run user's own files, which it can read without the helper.
- **A protected path that goes through a link counts where it leads too**, with everything below it. So do the directories below that can't be allowed: with `/var/lib/docker` a link to `/data/docker`, nothing in `/data/docker` is shown. A pattern with a wildcard (`*` or `**`) is only matched against names, so write it for the real path.
- At most 20,000 files in all, looked at within 30 seconds (`tree_too_big`).

These can't be allowed (`allow_forbidden`):

- **A top directory as a whole**: `/`, `/bin`, `/etc`, `/home`, `/lib*`, `/opt`, `/run`, `/sbin`, `/usr`, `/var`, `/var/lib`. What is in them can be, except for the next two.
- **Anything in** `/boot`, `/dev`, `/proc`, `/root` or `/sys`, or in `/run` outside `/run/log`.
- **Logins, keys and state**: `/etc/shadow`, `/etc/gshadow` and their backups, `/etc/ssh`, the default state directories of the container runtimes, and those of Ferrowarden's own programs.

Nothing else is refused for being a secret. Other keys, such as those in `/etc/ssl/private` or a user's `.ssh`, are yours to leave out.

### What the command sees

- **The program, and only that one.** It must be a plain file, not a link, and only root may be able to change it or a directory above it (`program_unsafe`). Debian and Ubuntu let the group `staff` write to `/usr/local/bin`, so a program there is refused until you run `chmod g-w /usr/local/bin`. Check with `readlink -f`: on many systems `/bin` is a link to `/usr/bin`, so write `/usr/bin/tail`. A command that starts another program doesn't find it.
- **The shared libraries** in the system's library directories, the loader's cache and the time zone, as far as the run user could read them without the helper. A program that needs other files, such as a script's modules, needs an `allow` line for them.
- **`/dev/null`, and a `/proc` with only its own processes.**
- **No stdin, no home, the directory `/`**, and an environment of `LANG=C.UTF-8` and `PATH=/usr/bin:/bin`.
- **Everything read-only.** It runs as root, with the right to read other users' files (`CAP_DAC_OVERRIDE`) and no other capability unless a power adds one.
- **No network, no other process, no daemon.** So `systemctl`, `docker` and `apt` don't work here, and neither does anything else that asks a service to do the work.

A command has 60 seconds, or less if the request's `timeout_secs` ends sooner. One that takes longer is ended, and the answer has `timed_out`. Its output has the limits of [any run](api-reference.md#post-v1sshexec).

### Powers

| `power` | Adds | For |
|---|---|---|
| `sockets` | The host's network, to look at and not to use or change | `ss -lnt`, `ip addr`, `ip route` |
| `kernel-log` | The kernel's messages, to read and not to clear | `dmesg -S` |
| `firewall` | A copy of the host's nftables rules in a network of its own | `nft list ruleset` |

```text
# /etc/ferrowarden-exec/reads/firewall.conf
target web1-ro
run    /usr/sbin/nft list ruleset
allow  /etc/protocols
power  firewall
```

- **`sockets`:** `ss -p` shows no process names. That would need a look into every process.
- **`kernel-log`:** shows every kernel message. Look at what your kernel logs first: firewall logging and some drivers put addresses and more there. `dmesg` needs `-S`, which makes it ask the kernel and not open `/dev/kmsg`.
- **`firewall`:** shows all the rules or none (`firewall_not_copied`). Among the rules it can't copy are those that use an `ipset`, on newer kernels those that write into packets (`ip ttl set`), and on some kernels a chain that is bound to an interface. Rules made with the old `iptables-legacy` aren't shown, and then the first line of stderr says so. An interface that a rule names by its number (`iif`) is shown as a number. Without `allow /etc/protocols`, protocols are numbers too. [The design](design/root-reads-v0.6.0.md#firewall-rules-a-copy-not-the-hosts) has the details.

## On the host of Ferrowarden or the vault

`ferrowarden-read` may be installed there. [The other two helpers may not](ssh-guide.md#2-what-a-host-needs), so use the archive on that host and not the package, which holds all of them.

**In a container**, there is nothing to name. The helper finds Ferrowarden and the vault by the container's image, by its label `ferrowarden.protected=true`, by the name of its Compose project, or because the program `ferrowarden`, `vaultwarden`, `vault` or `bao` runs in it. It shows nothing of their volumes and bind mounts, nor of those of the other containers in the same project, running or stopped.

**Outside a container**, the helper sees that such a program runs, but not where its data is. Root says so in `/etc/ferrowarden-exec/reads.conf`:

```text
service vault /var/lib/vault
never   /srv/backups/vault
```

- **`service <program> <data directory>`**: one line for each such program that runs outside a container. While more of them run than there are lines, every read is refused (`vault_not_named`). A client counts too, such as `vault agent`: give it a line with a directory of its own.
- **`never <path>`**: nothing at or under it is ever shown, under any name.

Give the directory's own path, not one that goes through a link, or the line doesn't count. Two services need two directories, neither inside the other. A container that root's own runtimes don't list, such as one in LXC or in a user's rootless Docker or Podman, counts as outside.

**What the helper can't know, so you have to:**

- whether the directory in a `service` line is the right one;
- that a program with another name is a vault;
- **a vault outside a container that isn't running at the moment.** Without its `service` line nothing is refused, and its data isn't protected. So write the line before you define a read;
- a vault's container that was removed (`docker compose down`) while its data stays in a directory of the host, or a stopped one whose image, label and project say nothing: name the data with `never`;
- a stopped container of rootless Podman without its API service: name its data with `never`;
- a copy of the vault's data somewhere else, such as a backup, or a network share that is mounted twice: name it with `never`.

**Don't allow the logs of Ferrowarden, the vault or the proxy in front of them, nor the whole system journal.** Whatever they write there, the agent can read.

## From Ferrowarden

An operator allows a read on a target with a rule. The words after the name are the choices, and `*` stands for any one that root offers:

```toml
[[ssh.targets.rules]]
allow = "ferrowarden-read nginx-log * error.log"
kind  = "read"
```

So this rule lets the agent choose the number of lines but not the log. A rule can allow less than the definition does, never more. [The API reference](api-reference.md#rules-and-protected-paths) has its grammar.

The agent sends the same words:

```json
{ "target": "web1-ro", "argv": ["ferrowarden-read", "nginx-log", "200", "error.log"] }
```

- **Approval** is decided as for any read rule: free on a read target, held for a person on a write target, or when the agent key's `approval` patterns match the target's key item. **An approval is a grant, not for one call:** until it ends, the agent may make any root read the target's rules allow. To be asked every time, set the key item's `ferrowarden_approval_max_minutes` to `0`.
- **Every call has a signed ticket**, held or not. Ferrowarden signs it for that target, that read and those choices, and the helper takes it once. A program in an ordinary run can't use `sudo` at all; the ticket also stops one that found a way around that.
- **The answer** has the `stdout`, `stderr` and `exit_code` of the command.
- **The `ssh_exec` event** has the name (`read_name`), the result (`read_result`) and the SHA-384 of the definition (`read_definition_sha384`, when the answer came back whole). Ferrowarden doesn't know what a name stands for, so compare that hash with `sha384sum` of the file on the host to know what ran.

## A call

The helper takes no argument. Stdin is `ticket_len: u32`, the ticket, `list_len: u32`, the list of protected paths (big-endian lengths). It answers with one line, `ok <SHA-384 of the definition>` or `refused <reason>`, and after `ok` come the command's own output and exit code. `refused` means that no command ran.

In order:

1. No argument, root, called by a run user, and the host's files as they should be.
2. The ticket and the list arrive within 30 seconds. The ticket's signature, its window, its list, its host and port, the read's definition, its target and its choices are checked.
3. The locks, within 30 seconds. `/run/ferrowarden-exec/protected.lock` is shared until the command has ended, so `write-file` puts no file on the host meanwhile. A `write-file` waits up to 30 seconds and is then refused as busy. While it waits, no new read starts (it waits at the turnstile `protected.lock.wait`), so reads that overlap can't keep a write out for good.
4. The ticket is spent, and its list of protected paths is kept for that target. The list has the paths of every target with the same `host` in Ferrowarden. The helper goes by it, by the lists that other targets' calls have left on this host, and by what `write-file` has recorded.
5. The container runtimes and `reads.conf`, within 10 seconds.
6. For `firewall`, the copy of the rules, within 10 seconds each to read and to make it.
7. The view is built, each file checked by its open descriptor, and the command runs.

The whole call ends after 190 seconds at the latest, or at the request's `timeout_secs` (120 unless it says otherwise).

## Reasons

A refusal is `409` `ssh_read_refused`, and its message has the reason.

| Reason | Cause and fix |
|---|---|
| `not_defined` | There is no `/etc/ferrowarden-exec/reads/<name>.conf` |
| `definition_invalid` | A line of the definition isn't understood ([the grammar](#a-definition)), or the file is over 64 KiB |
| `wrong_target` | No `target` line of the definition names this target, or none of `install.conf` has its host and port |
| `choice_not_offered` | A value is not on its `choice` line, or there are too few or too many |
| `program_unsafe` | The program is missing or a link: give the path `readlink -f` shows. Or someone other than root can change it or a directory above it, as with `/usr/local/bin` on Debian |
| `allow_forbidden` | An `allow` line names [a place no read may have](#what-allow-takes) |
| `allow_unusable` | An `allow` path is missing, goes through a link, or is neither a file nor a directory |
| `file_protected` | A file or directory the read would show is protected: by a target's `protected_paths`, by `write-file`, by `reads.conf`, or as the data of a vault's container. Name only the files you need. A path you no longer protect in Ferrowarden counts until each target that made root reads here makes one again. For a target you deleted, remove its file in `/var/lib/ferrowarden-read/lists/` |
| `file_linked` | A file the read would show has a second name (a hard link), which could be a secret's. Name only the files you need |
| `file_movable` | A file the read would show isn't the run user's, and the run user can change a directory it is in, so it could have moved a protected file there under another name. Make the directories root's, or name only files the run user owns |
| `tree_too_big` | Over 20,000 files, 2,000,000 directory entries, directories over 64 deep, or over 30 seconds to look at them. Allow less |
| `containers_unknown` | A container runtime can't be asked, or its answer isn't understood ([container runtimes](#container-runtimes)); a run user's own doesn't count. Or a vault's volume is somewhere the helper can't find, such as on a file system that isn't mounted. Or a `dockerd` that isn't the host's own, such as a rootless one, was started with `--config-file`: the helper doesn't open a file that such a process names |
| `vault_not_named` | Ferrowarden or a vault runs outside a container and `reads.conf` has too few `service` lines, or one whose directory isn't there or goes through a link |
| `firewall_not_copied`, `firewall_changing` | A rule can't be copied, so none is shown; the rules kept changing for 10 seconds |
| `view_failed` | A protection could not be set up, so nothing ran. For `firewall`: `user.max_user_namespaces` may be 0 |
| `command_not_started` | The program could not be started in the view. A library it needs may have been left out, because the run user can't read it or someone other than root can change it |
| `host_unreadable` | Something on the host, such as a file or the mount table, could not be read or understood |
| `host_not_prepared` | A file or directory of [what the host needs](#what-the-host-needs) is missing, not valid, or not root's alone to change |
| `not_run_user` | The caller's login shell is not `/usr/local/bin/ferrowarden-exec` |
| `bad_signature` | `install.pub` is not Ferrowarden's current key |
| `ticket_expired`, `ticket_not_yet_valid` | The call waited too long for its turn, or a clock is off |
| `lock_busy` | A `write-file` or another call held a lock for 30 seconds. Try again |
| `list_not_adopted` | The host holds a newer list of protected paths. Try again |
| `ticket_spent`, `bad_ticket`, `bad_input`, `list_mismatch`, `usage`, `not_root` | The helper was not called by Ferrowarden, or by one of another version |
| `unknown` | A reason this Ferrowarden doesn't know: the helper is newer |
| `state_failed`, `internal` | The helper's state directory can't be written, or a fault of its own |

Two more answers come from before the helper. `503` `ssh_read_unavailable`: Ferrowarden can't sign a ticket (no install key, or too many protected paths on the host). `502` `ssh_refused` with the reason `read_unavailable`: the helper gave no answer. It isn't installed, `sudo` doesn't let the run user start it, or it took longer than the request's `timeout_secs`.

## What it does not protect against

- **A definition that allows too much.** The helper shows what `allow` names.
- **A secret in an allowed file**, as said above.
- **Root, and the kernel.** The boundary is the kernel's: mounts, namespaces, Landlock and seccomp. A bug in one of them may be covered by another, but not every one is.
- **A policy of SELinux or AppArmor.** The helper runs in the domain `sudo` gives it. If only such a policy keeps the run user from a library, the command can see that library. A protected path or a `never` line covers it.
- **An update of the system while a call runs.** The command sees the files that were there when they were checked. A file put in the place of one later isn't seen, but what is written into the same file meanwhile is.

## What was not tried

The attack tests run in CI on x86_64. These are still open:

- **aarch64.** The release has a build for it, and the tests have not run there.
- **Hosts with SELinux or AppArmor** in force, which is the default on Debian, Ubuntu and RHEL.
- **Podman**, and a container host inside another, such as Docker in an LXC container on Proxmox.
- **`journalctl --directory`** on a real journal.

Try each read on your own host before you rely on it.

## Tests

`scripts/read-helper-test.sh` runs the real helper as root in a throwaway container with its own Docker daemon, in CI too. The attacks on the view are run with the protections against them switched off, where they must work, and with them on, where they must fail. `tests/ssh.rs` makes real calls through Ferrowarden, `sshd`, the wrapper and `sudo`. [The design](design/root-reads-v0.6.0.md#what-was-tried) lists the attacks.
