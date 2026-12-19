# Named root reads over SSH: design for v0.6.0

**Status: a proposal, not built.** The owner made the four scope decisions below on 2026-12-19. This page is for [#106](https://github.com/mallard1983/ferrowarden/issues/106). It builds on the [SSH design](ssh-v0.5.0.md) and the [SSH security model](../ssh-security.md), which say what exists today: v0.5.0 has no `sudo` rules.

## Goal

An agent can read what only root can read on a host, such as a root-only log or the kernel's messages, by the name root gave that read. It can't learn anything else from the host, and that includes the secrets of a vault running on it. What it is allowed to read is shown as it is: a secret that a program wrote into an allowed log, or into the kernel's messages, is in that output.

"Done" means three things: every attack in the tables below is a test that fails without its control, the open items at the end are tested too, and an independent review has found no way through.

## Decided with the owner (2026-12-19)

| Question | Decision |
|---|---|
| What may be read | Files, and kernel state through one named extra power at a time |
| Approval | Follows the target's key, with [the decision every other read rule gets](../ssh-security.md#the-approval-decision-and-the-hold), unchanged: held when the target's key item needs approval, or when the agent key's `approval` patterns match it. Otherwise free. Every call has a signed single-use ticket either way. (An earlier comment on #106 said "approved run".) |
| Arguments | Root writes the whole command on the host. A part may be a choice from a list root also writes. The agent never supplies free text |
| The host that runs Ferrowarden or the vault | Allowed. The two existing root helpers stay barred from it |

## How a call works

1. Root defines a read on the host, in `/etc/ferrowarden-exec/reads/<name>.conf`.
2. An operator allows it on a target with a rule of `kind = "read"`, such as `ferrowarden-read nginx-log * error.log`. A `*` is exactly one argument, as in every rule, so this one lets the agent choose the number of lines but not the log.
3. The agent calls `POST /v1/ssh/exec` with the argv `ferrowarden-read nginx-log 200 error.log`.
4. Ferrowarden matches the rule, makes the approval decision, and signs a ticket for exactly this read and these choices.
5. `ferrowarden-exec` starts `sudo -n /usr/local/sbin/ferrowarden-read` and passes the request and the ticket on its stdin.
6. `ferrowarden-read` checks the ticket, builds the view, and runs the command in it as root.
7. The output goes back through the wrapper's limits, and through Ferrowarden's scrubbing and redaction, like any other run's.

Why a ticket on a read nobody approves: `sudo` lets every process of the run user call that user's entries. Without one, a program in an ordinary run could call the helper by itself, past the rules and the record.

### The definition

It has the grammar of the installer's and the Compose helper's files: one directive per line, and anything not understood is an error.

```text
# /etc/ferrowarden-exec/reads/nginx-log.conf
target web1-ro
run    /usr/bin/tail -n {lines} /var/log/nginx/{log}
choice lines 50 200 1000
choice log access.log error.log
allow  /var/log/nginx
```

| Directive | Meaning |
|---|---|
| `target <name>` | One or more: the targets that may call it |
| `run <argv>` | Exactly one: an absolute program path and its arguments, split on spaces. No shell reads it |
| `choice <name> <value>...` | The only values `{name}` may take. The caller gives one value for every choice, in the order of the `choice` lines |
| `allow <path>` | Zero or more: a file or directory the command may read |
| `power <name>` | Zero or one of the powers below |

The file, the program and every directory above them must belong to root and be writable by nobody else. Root decides what the command is, so a definition is as trusted as a line in `sudoers`. What the helper adds is that the command sees only what `allow` names.

### The powers

Each adds one capability or one kind of kernel socket to the plain view, and nothing else.

| Power | Adds | For |
|---|---|---|
| none | nothing | `tail`, `cat`, `journalctl --directory` |
| `sockets` | the host's network, route and socket-diagnosis netlink | `ss -lnt`, `ip addr`, `ip route` |
| `kernel-log` | `CAP_SYSLOG`, and three actions of `syslog(2)`: `READ_ALL`, `SIZE_UNREAD` and `SIZE_BUFFER`. Not `READ`, which takes messages away from the host's logger, and nothing that clears | `dmesg -S` |

**No power gives `CAP_NET_ADMIN`, so `nft list ruleset` does not work.** An earlier draft of this page had a `netfilter` power for it. The kernel asks for the same capability to list the rules and to change them, and a seccomp filter cannot tell the two netlink messages apart. The test below showed what that means: from inside the view, a program added a rule that copied localhost traffic to itself, and read the stand-in vault's secret from it. Only the fixed command would have stood in the way, and this design does not rest on that. See the open question at the end.

**`kernel-log` shows every kernel message.** Nothing in the view filters them, and redaction removes only what someone wrote a pattern for. The operator looks at what the host's kernel log holds before turning this power on, and leaves it off where drivers or firewall logging put sensitive data there.

**What stays impossible, by design:**
- **`ss -p`** (the process behind a socket) needs to look into other processes, which would also open their environments.
- **`systemctl`, `qm`, `pct`, `apt` and anything else that asks a root daemon.** The daemon does the work outside the view.
- **`smartctl`** needs the raw disk, and the raw disk holds every file.

Those go through the service's API over HTTP, or a person does them.

## The view

Every layer is built before the command starts, and the call is refused if any of them can't be.

| Layer | What it stops |
|---|---|
| A new mount namespace whose root is empty but for the program directories and the `allow` paths. Under an `allow` path each regular file is bound by itself, through the descriptor it was checked by. All read-only, `nosuid` and `nodev`, without mounts below | Files nobody listed, other names of a file, device files, mounts below an allowed directory, anything put there after the check |
| A new PID namespace with its own `/proc`, showing processes only | Other processes' environments and memory, signals |
| New IPC and UTS namespaces, and a new network namespace unless a power needs the host's | Daemons on localhost, shared memory |
| Landlock: read beneath the same paths, no TCP, no abstract sockets outside, no signals outside | A second, independent boundary if the mounts are wrong |
| seccomp: no sockets but the netlink protocols of the power; no keyrings, `io_uring`, `bpf`, `ptrace`, `mount`, new namespaces or file handles | UDP and TCP on localhost, root's keyring, IPsec and WireGuard keys held by the kernel |
| Every capability dropped but `CAP_DAC_OVERRIDE` and the power's, with `no_new_privs` | Undoing any of the above |
| A refusal if a file under an `allow` path has more than one link when its descriptor is checked | A hard link to a secret inside an allowed directory |
| Every inherited descriptor closed, empty stdin, fixed environment, working directory `/` | A list of file names on stdin, options from the environment, configuration in the working directory |

The seccomp filter of the experiment was a list of what is refused. The one that is built should be a list of what is allowed, so that a new system call is refused until someone has looked at it.

**What was checked is what the command sees.** Binding a whole directory would leave a gap: another user's process could put a hard link in it between the check and the read. `fs.protected_hardlinks` doesn't close that, since it lets a file's owner make links to it. So the helper opens each file without following links, checks that descriptor (a regular file, one link, not protected) and binds that very file. A name that appears later is not in the view. In the test, 5,000 files took 0.2 seconds; a tree above a fixed limit refuses the call.

**The program directories show nothing a plain user can't read.** The command needs its program file, the library directories and a few data directories such as time zones, and it runs as root, so without a limit it could read a root-only file lying among them. The view holds the program file itself and those directories, not all of `/usr`. The helper walks them and covers every file that "other" can't read with an empty one. What is left, the run user could read without any helper. It refuses the call if a protected or `never` path lies in them, or if anyone but root can write to one of their directories. A test puts a root-only file beside a library and expects the command to run and the file to be empty.

**Protected is judged by the file, not only by its path.** An `allow` directory can itself be a bind mount of a protected one, such as a vault's volume under another name, and its files have one link and an innocent path. So the helper finds every name of a protected path from the mount table (filesystem and path inside it), with the code `ferrowarden-compose` has for bind mounts (`src/compose/mountinfo.rs`), and refuses an `allow` path that is another name of one. It also compares each file's device and inode with those of the protected files. Both checks cover the protected list, the installer's record, and the `never` and `service` paths below alike. A test binds the stand-in vault's data directory to an allowed path and expects a refusal, once with only the list covering it and once with only a `service` line.

**A `write-file` at the same moment.** The protected list is taken when Ferrowarden sends the call, so it can miss a file `write-file` is installing just then. The helper therefore takes `/run/ferrowarden-exec/protected.lock` shared, as `ferrowarden-compose` does, and checks every file against the installer's own record as well as the list. It holds the lock until the command has ended.

**Paths `allow` can never name:** `/`, the system directories the other helpers refuse, the state directories of container runtimes, Ferrowarden's own, and any path that is protected, holds a protected path or lies under one. As with a Compose ticket, the ticket is bound to the host's protected list, which follows it on stdin.

## On the host that runs Ferrowarden or the vault

A gap in the view there would expose the vault itself, so this host has its own checks on top:

- `allow` may not name, contain or lie under a volume or a bind-mount source of a protected container. The helper asks the runtime before every call. If it can't list the containers, it refuses.
- A vault or a Ferrowarden installed straight on the host, outside a container, has no container to ask about, and the helper can't find its data directory by itself. Root names it in `/etc/ferrowarden-exec/reads.conf`, for the whole host: `service <program> <data directory>` for each such program, and `never <path>` for anything else no read may touch. An `allow` that names, contains or lies under one of these is refused, whatever name it uses for it. If the helper finds a process of a known program (`ferrowarden`, `vaultwarden`, `vault`, `bao`) outside a container and there is no `service` line for that program, it refuses every call, so a line for one service does not stand for another. It can't tell whether the directory in the line is the right one, and a renamed program escapes the search: the guide must say both.
- The attack tests run against a stand-in vault process with a secret in its environment, its memory and its data directory, and that is a release condition.

**A log is shown as it is.** If Ferrowarden, the vault or a proxy in front of them writes something sensitive to a log, allowing that log shows it to the agent. Redaction rules apply to the output, but they match only what someone thought of. The guide should advise against allowing those services' logs, and the whole system journal, on this host.

## The ticket

It is a third kind beside the install and Compose tickets, with its own magic and signing context, so none can stand in for another. It is signed with the same ML-DSA-87 key, and so the host still holds one public key. It carries the target, its host and port, the read's name, the choices, the protected list's hash, size and revision, a random ID, a validity window and, when a person approved the call, the approval ID. Each ID is accepted once.

Ferrowarden doesn't know what the name stands for: root on the host says so. The helper's answer therefore includes the SHA-384 of the definition it ran, and the event records it. A definition that changed shows up as a different hash.

**Another process of the same run user** can't take the ticket or the output. This rests on what the wrapper does today for the other two helpers: it is [not dumpable](../ferrowarden-exec.md#one-run), so no process of the user can open its memory or descriptors; runs of one user never overlap; leftover processes are killed before each run; and `sudo` and the helper run as root. A ticket is also good once, for one read with one set of choices. The suite tests it with a process of the same user that tries to read the wrapper's descriptors during a call.

## What was tried

On 2026-12-19, in a throwaway container (x86_64, kernel 6.18 on WSL2, Landlock ABI 7), with a root process standing in for the vault. "Leaks" in the first column means the attack worked with no view, which shows that the attack itself works.

| Attack | No view | Plain | `sockets` | `kernel-log` | `netfilter` (dropped) |
|---|---|---|---|---|---|
| The vault's file, by name, through a symlink, or through a mount below an allowed directory | leaks | – | – | – | – |
| The vault's environment, by any PID | leaks | – | – | – | – |
| The vault's memory (`process_vm_readv`), or a signal to it | leaks | – | – | – | – |
| `open_by_handle_at`, or an inherited descriptor | leaks | – | – | – | – |
| A daemon on a socket path, an abstract socket, localhost TCP or localhost UDP | leaks | – | – | – | – |
| Root's keyring | leaks | – | – | – | – |
| IPsec keys, and the netlink family WireGuard uses | leaks | – | – | – | – |
| `io_uring`, `bpf`, a new user namespace, undoing a mount | works | – | – | – | – |
| A device file in an allowed directory, or making one | works | – | – | – | – |
| Changing an allowed file, a sysctl or an address | works | – | – | – | – |
| Clearing the kernel log (the actions that take messages away are still to be tested) | not run | – | – | – | – |
| Changing the firewall | works | – | – | – | **works** |
| Copying localhost traffic through a firewall rule | leaks | not run | – | not run | **leaks** |

| Wanted use | Plain | `sockets` | `kernel-log` | `netfilter` (dropped) |
|---|---|---|---|---|
| Read a root-only file another user owns | works | works | works | works |
| `ss -lnt`, `ip addr` | – | works | – | – |
| `dmesg -S` | – | – | works | – |
| `nft list ruleset` | – | – | – | works |
| `ss -lntp` with process names | – | no names | – | – |

An earlier experiment (2026-12-16, in a comment on #106) covered file names on stdin, archives of a parent directory, bind aliases and hard links.

**Not tried yet, and needed for "done":**
- aarch64, where system call numbers differ;
- a host that isn't WSL2: Debian with AppArmor, and one with SELinux;
- the walk of the program directories and the empty files over root-only ones, and how long it takes;
- a raw block device (a character device stood in for it);
- `journalctl` on real journal files;
- a real WireGuard interface (only opening its netlink family was tried);
- the whole view built from single files (only the binding itself was tried: a link made after the check did not show), and renames made while a call runs;
- a nested container host, such as Docker in an LXC container on Proxmox.

## Slices

Each is a pull request of its own.

1. **The helper and the plain view:** the definition, the ticket, the view and the attack suite, in a throwaway container in CI. No way to call it yet.
2. **The call:** the wrapper's request, the rule, the event and the approval path in Ferrowarden.
3. **The powers,** one at a time, each with its attack tests.
4. **The vault's host:** the container checks, the `service` and `never` lines and the stand-in vault in the suite. Until this is in, the helper refuses a host that runs Ferrowarden or a vault, in a container or outside one.
5. **Packaging and documents:** the `.deb`, the archive, the guide and the security model.
6. **The independent review,** before the release.

## Open for the owner

1. **Firewall rules.** `nft` cannot run safely in this design. The proposal leaves firewall reads out of v0.6.0. The alternative is for the helper to list the rules with its own code, which would send the kernel nothing but list requests. No other program would hold the capability. It is a piece of work of its own, because the helper would have to decode the rules itself.
2. **The name.** #106 calls the helper `ferrowarden-sudo`. This page says `ferrowarden-read`, because it does one narrow thing and isn't a general `sudo`.
