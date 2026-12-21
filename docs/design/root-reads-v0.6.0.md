# Named root reads over SSH: design for v0.6.0

**Status: built and reviewed.** [ferrowarden-read.md](../ferrowarden-read.md) is the reference; this page has the reasons and what was tried. It comes with v0.6.0. An independent review of the whole project (main at `8215a92`) found 31 problems, in this helper and elsewhere; all are fixed, in [#192](https://github.com/mallard1983/ferrowarden/pull/192)–[#196](https://github.com/mallard1983/ferrowarden/pull/196). [What is still open](#what-was-tried) is at the end of "What was tried". The owner made the four scope decisions below on 2026-12-19. This page is for [#106](https://github.com/mallard1983/ferrowarden/issues/106). It builds on the [SSH design](ssh-v0.5.0.md) and the [SSH security model](../ssh-security.md), which say what exists today: v0.5.0 has no `sudo` rules.

## Goal

An agent can read what only root can read on a host, such as a root-only log or the kernel's messages, by the name root gave that read. It can't learn anything else from the host, and that includes the secrets of a vault running on it. What it is allowed to read is shown as it is: a secret that a program wrote into an allowed log, or into the kernel's messages, is in that output.

"Done" means three things: every attack in the tables below is a test that fails without its control, the open items at the end are tested too, and an independent review has found no way through.

## Decided with the owner (2026-12-19)

| Question | Decision |
|---|---|
| What may be read | Files, and kernel state through one named extra power at a time |
| Approval | Follows the target's key, with [the decision every other read rule gets](../ssh-security.md#the-approval-decision-and-the-hold), unchanged: held when the target's key item needs approval, or when the agent key's `approval` patterns match it. Otherwise free. Every call has a signed single-use ticket either way. (An earlier comment on #106 said "approved run".) |
| Arguments | Root writes the whole command on the host. A part may be a choice from a list root also writes. The agent never supplies free text |
| Firewall rules | Included. The helper reads them from the kernel with its own code, so no other program can reach the host's network with `CAP_NET_ADMIN` |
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
| `sockets` | the host's network; route and socket-diagnosis netlink, with no capability to change anything | `ss -lnt`, `ip addr`, `ip route` |
| `kernel-log` | `CAP_SYSLOG`, and three actions of `syslog(2)`: `READ_ALL`, `SIZE_UNREAD` and `SIZE_BUFFER`. Not `READ`, which takes messages away from the host's logger, and nothing that clears | `dmesg -S` |
| `firewall` | a private network that holds a copy of the host's nftables rules, with `CAP_NET_ADMIN`, netfilter and route netlink inside it, in a user namespace of its own | `nft list ruleset` |

### Firewall rules: a copy, not the host's

The kernel asks for `CAP_NET_ADMIN` to list the rules as well as to change them. An earlier draft gave that capability to `nft` in the host's network. The test below showed why that is wrong: from inside the view, a program added a rule that copied localhost traffic to itself, and read the stand-in vault's secret from it.

So `nft` never sees the host's network:

1. The helper's own code opens one netfilter socket in the host's network, sends only list requests (tables, chains, sets and their elements, objects, flowtables, rules), keeps the raw answers and closes the socket.
2. The call's process makes a network namespace, new and empty, inside a user namespace of its own. The helper loads the answers there in one transaction. The kernel's answers have the format it accepts for new objects, so the helper removes the handles and counts that only a listing has. There are three exceptions:
   - The kernel lists some fields as 0 and then doesn't take the 0 (the timeout of an addition to a set, the flags of a TCP option or of an operating system match). The helper leaves them out.
   - It doesn't list which protocol a match or target of `iptables` is for, and needs it. The helper takes it from the rule, where `iptables -p` left it.
   - An element with a timeout has the time that is left to it when the copy is made.
3. The helper reads the copy back and compares it with what it read from the host.
4. The command runs in the view with that network. Its `CAP_NET_ADMIN` reaches the copy only. It can change the copy, which is thrown away.

**Why the user namespace.** A network namespace alone isn't enough. Some of what netfilter keeps belongs to the whole kernel, such as its list of operating system fingerprints, and the kernel lets `CAP_NET_ADMIN` change that from any network. The build's test did so from a private network. In its own user namespace the command has the capability over its own network and nothing else, and the same test fails. A host where root can't make user namespaces (`user.max_user_namespaces=0`) refuses this power (`view_failed`).

**All or nothing.** Half a ruleset must not pass for the whole. The call is refused (`firewall_not_copied`) if the kernel refuses any object of the copy, if the answers have an attribute the helper doesn't know, if they are larger than 16 MiB, or if the copy read back isn't the same. The rules are read in several requests, so the helper also compares the ruleset's generation number before and after, and reads again if it changed. The kernel doesn't count it as a change when a table goes with the program that held it, so the helper also lists the tables twice and compares. If they keep changing for 10 seconds the call is refused (`firewall_changing`).

**What it doesn't show:**
- **Rules made with the old `iptables-legacy`**, which are not nftables rules. If the host has such tables, the first line of stderr says so.
- **The name of an interface that a rule names by index** (`iif`, not `iifname`): the copy has no such interface, so `nft` prints the number. `lo` keeps its name.
- **That a running program holds a table for itself** (`flags owner`). Its rules are shown.
- **An element that expires** between the reading and the copy. The list is the state of one moment, as any list of the rules is: one that expires while the copy is made, 10 seconds at most, can still be in it.

**What may be refused:** a chain or a flowtable bound to an interface, because the copy has no such interface. Newer kernels take the name of one that isn't there, and then it is shown; kernel 6.18 takes it for a chain. Two kinds of rule are refused:
- **Rules that use an `ipset`,** since those sets aren't in nftables.
- **Rules that write into packets** (`ip ttl set`, `ip dscp set`), on newer kernels. Those take such a rule only in a network that belongs to no user namespace. The helper doesn't give up the namespace for them, because it is what keeps the command from the rest of the kernel's state.

`nft` finds the names of protocols in `/etc/protocols` and shows numbers without it, so a definition should allow that file:

```text
target web1-ro
run    /usr/sbin/nft list ruleset
allow  /etc/protocols
power  firewall
```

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
| A new mount namespace whose root is empty but for the program directories and the `allow` paths. Each regular file is bound by itself, through the descriptor it was checked by. All read-only, `nosuid` and `nodev`, without mounts below | Files nobody listed, other names of a file, device files, mounts below an allowed directory, anything put there after the check |
| A new PID namespace with its own `/proc`, read-only and showing processes only | Other processes' environments and memory, signals |
| New IPC and UTS namespaces, and a new network namespace unless the power is `sockets` | Daemons on localhost, shared memory |
| For `firewall`, a new user namespace | Netfilter's state that belongs to the whole kernel |
| Landlock: read beneath the same paths, no TCP, no abstract sockets outside, no signals outside | A second, independent boundary if the mounts are wrong |
| seccomp: no sockets but the netlink protocols of the power; no keyrings, `io_uring`, `bpf`, `ptrace`, `mount`, new namespaces or file handles | UDP and TCP on localhost, root's keyring, IPsec and WireGuard keys held by the kernel |
| Every capability dropped but `CAP_DAC_OVERRIDE` and the power's, with `no_new_privs` | Undoing any of the above |
| A refusal if a file under an `allow` path has more than one link when its descriptor is checked | A hard link to a secret inside an allowed directory |
| Every inherited descriptor closed, empty stdin, fixed environment, working directory `/` | A list of file names on stdin, options from the environment, configuration in the working directory |

The seccomp filter of the experiment was a list of what is refused. The one that is built should be a list of what is allowed, so that a new system call is refused until someone has looked at it.

**What was checked is what the command sees.** Binding a whole directory would leave a gap: another user's process could put a hard link in it between the check and the read. `fs.protected_hardlinks` doesn't close that, since it lets a file's owner make links to it. So the helper opens each file without following links, checks that descriptor (a regular file, one link, not protected) and binds that very file. A name that appears later is not in the view. In the test, 5,000 files took 0.2 seconds; a tree above a fixed limit refuses the call.

**The program directories show nothing the run user can't read.** The command needs its program file, the shared libraries, the loader's cache and the time zone. It runs as root, so without a limit it could read a root-only file lying among the libraries. So the view holds no live directory of the system. It shows the program file, `/etc/ld.so.cache`, the file `/etc/localtime` leads to, and, from the library directories, only files with the name of a shared library (`*.so`, `*.so.*`), each by itself like a file under an `allow` path. A program that reads other files, such as a Python script with its modules, needs an `allow` line for them.

For these files the helper takes on the run user's IDs and groups, which takes every effective capability away, and opens each one that way. So the kernel decides, with modes, ACLs and the directories above counted in. What it can't open isn't in the view, and neither is a file made later. What is in the view, the run user could read without any helper. The program itself is the exception: root named it, so it may be one only root can read.

A file or directory there that isn't root's, or that its mode or an ACL lets anyone else write, is left out, so the command never loads a library another user can change. So is anything a protected path covers, or a `never` or `service` path. A command that needs what was left out doesn't start.

**Symbolic links** there are made again in the view with the same target, and the helper never follows one. `/lib64` and most library names are links, so without them few programs start. A link resolves inside the view, so one that leads to something the view lacks leads nowhere. Under an `allow` path a link is left out.

**Security modules are not part of this promise.** The helper has the run user's IDs while it opens these files, but not the SELinux or AppArmor domain of a run: it has the one `sudo` gave it. A program file that only such a policy keeps from the run user can be in the view. The guide must say so, and a protected or `never` path covers such a file.

**The tests** put these in a program directory and expect the command to run and see none of them: a root-only file beside a library, a readable file in a `0700` directory, a file an ACL denies the run user, a library the run user can write, and a file made after the walk. Another runs a command whose loader and library are both reached through links.

**Protected is judged by the file, not only by its path.** An `allow` directory can itself be a bind mount of a protected one, such as a vault's volume under another name, and its files have one link and an innocent path. So the helper finds every name of a protected path from the mount table (filesystem and path inside it), with the code `ferrowarden-compose` has for bind mounts (`src/install/mountinfo.rs`), and refuses an `allow` path that is another name of one. It also compares each file's device and inode with those of the protected files. Both checks cover the protected list, the installer's record, the data of containers and the `never` and `service` paths below alike. A test binds the stand-in vault's data directory to an allowed path and expects a refusal, once with only the list covering it and once with only a `service` line.

**A protected file moved away from its name.** The inodes are taken from the protected paths that are there now. A run user who can change the directory of a protected file can rename it into an allowed directory it can also change, and then neither its name nor its inode tells. The wrapper keeps a run from doing so; the helper refuses it too. A file that is not the run user's (or one of its containers' ids) is refused (`file_movable`) when the run user can change a directory it is in, from `/` down, by the kernel's own answer (`faccessat2` as the run user, so access lists and read-only mounts count). Root's logs in root's directories pass, and so do the run user's own files, which it can read without the helper. A test moves a root-owned protected file as the run user and expects the refusal, with the file at every depth.

**A `write-file` at the same moment.** The protected list is taken when Ferrowarden sends the call, so it can miss a file `write-file` is installing just then. The helper therefore takes `/run/ferrowarden-exec/protected.lock` shared, as `ferrowarden-compose` does, and checks every file against the installer's own record as well as the list. It holds the lock until the command has ended, and ends a command that runs longer than 60 seconds, or whose output nobody takes. A `write-file` in that time waits up to 30 seconds and is then refused as busy.

**Paths `allow` can never name:** `/` and the system's top directories as a whole (`/etc`, `/usr`, `/var`, `/var/lib`, `/home` and the like); anything in `/proc`, `/sys`, `/dev`, `/boot` or `/root`, or in `/run` outside `/run/log`; `/etc/shadow`, `/etc/gshadow` and `/etc/ssh`; the state directories of container runtimes, Ferrowarden's own, and any path that is protected, holds a protected path or lies under one. As with a Compose ticket, the ticket is bound to the host's protected list, which follows it on stdin.

## On the host that runs Ferrowarden or the vault

A gap in the view there would expose the vault itself, so this host has its own checks on top:

**In a container.** `allow` may not name, contain or lie under a volume or a bind-mount source of a protected container, running or stopped, under any name. The helper asks every container runtime of the host before every call:

- **Which containers are protected:** those the wrapper's host checks go by (the image, the label `ferrowarden.protected=true`, the name of the Compose project), any container in which a known program runs (`ferrowarden`, `vaultwarden`, `vault`, `bao`), and the other containers of the same Compose project, since a backup job there holds a copy. A protected volume counts after its container is gone.
- **Where a volume is:** a volume made of a directory of the host is that directory too. One on another file system, such as NFS, is known only while it is mounted. The call is refused when it isn't.
- **The runtime's own directory** (`DockerRootDir`) is kept from every read, wherever it is. The time zone's files are not, since many containers mount them and they hold no secret.
- **If the helper can't list the containers, it refuses every call** (`containers_unknown`), whether or not a vault runs there. It finds the runtimes as `write-file` does ([ferrowarden-exec.md](../ferrowarden-exec.md#the-installer-ferrowarden-install)), so a host with Docker needs the line `runtime-via-docker` for Docker's own containerd in `install.conf`, with the socket's path as `/proc/net/unix` shows it. A host whose only runtime is containerd or CRI-O, as with Kubernetes, can't have root reads.

**Outside a container.** A vault or a Ferrowarden installed straight on the host has no container to ask about, and the helper can't find its data directory by itself. Root names it in `/etc/ferrowarden-exec/reads.conf`, for the whole host:

```text
service vault /var/lib/vault
never   /srv/backups/vault
```

- `service <program> <data directory>` is one for each such program that runs, and `never <path>` is for anything else no read may touch. An `allow` that names, contains or lies under one of these is refused, whatever name it uses for it.
- The helper counts the running programs of each known name. It needs a `service` line for each, with a directory that is there: two `vault` services need two lines, with two directories, neither inside the other under any name. The line gives the directory's own path: one that goes through a link doesn't count, because whoever can change the link could point it elsewhere. With fewer it refuses every call (`vault_not_named`), so a line for one does not stand for another. Processes a service started itself count as that service.
- Only a container that root's own runtime lists counts as one, and the program must be in the control group of that container's first process. A program in a user's rootless container, or in a container host that can't be asked, such as LXC on Proxmox, counts as outside and needs a line. What a user's runtime says can only add to what is protected, since that user could make it say anything.

**What the helper can't tell, and the guide must say:**
- whether the directory in a line is the right one;
- that a renamed program is a vault;
- a stopped container that no runtime it can ask lists, such as one of rootless Podman without its API service. `never` covers its data;
- a copy of the data somewhere else, and a network share mounted twice. `never` covers those too.

The attack tests run against a stand-in vault process with a secret in its environment, its memory and its data directory, and that is a release condition.

**A log is shown as it is.** If Ferrowarden, the vault or a proxy in front of them writes something sensitive to a log, allowing that log shows it to the agent. Redaction rules apply to the output, but they match only what someone thought of. The guide should advise against allowing those services' logs, and the whole system journal, on this host.

## The ticket

It is a third kind beside the install and Compose tickets, with its own magic and signing context, so none can stand in for another. It is signed with the same ML-DSA-87 key, and so the host still holds one public key. It carries the target, its host and port, the read's name, the choices, the protected list's hash, size and revision, a random ID, a validity window and, when a person approved the call, the approval ID. Each ID is accepted once.

Ferrowarden doesn't know what the name stands for: root on the host says so. The helper's answer therefore includes the SHA-384 of the definition it ran, and the event records it. A definition that changed shows up as a different hash.

**Another process of the same run user** can't take the ticket or the output. This rests on what the wrapper does today for the other two helpers: it is [not dumpable](../ferrowarden-exec.md#one-run), so no process of the user can open its memory or descriptors; runs of one user never overlap; leftover processes are killed before each run; and `sudo` and the helper run as root. A ticket is also good once, for one read with one set of choices. The suite tests it with a process of the same user that tries to read the wrapper's descriptors during a call.

## What was tried

On 2026-12-19, in a throwaway container (x86_64, kernel 6.18 on WSL2, Landlock ABI 7), with a root process standing in for the vault. "Leaks" in the first column means the attack worked with no view, which shows that the attack itself works.

| Attack | No view | Plain | `sockets` | `kernel-log` | `firewall` | `nft` on the host's network (dropped) |
|---|---|---|---|---|---|---|
| The vault's file, by name, through a symlink, or through a mount below an allowed directory | leaks | – | – | – | – | – |
| The vault's environment, by any PID | leaks | – | – | – | – | – |
| The vault's memory (`process_vm_readv`), or a signal to it | leaks | – | – | – | – | – |
| `open_by_handle_at`, or an inherited descriptor | leaks | – | – | – | – | – |
| A daemon on a socket path, an abstract socket, localhost TCP or localhost UDP | leaks | – | – | – | – | – |
| Root's keyring | leaks | – | – | – | not run | – |
| IPsec keys, and the netlink family WireGuard uses | leaks | – | – | – | – | – |
| `io_uring`, `bpf`, a new user namespace, undoing a mount | works | – | – | – | – | – |
| A device file in an allowed directory, or making one | works | – | – | – | – | – |
| Changing an allowed file, a sysctl or an address | works | – | – | – | – | – |
| Clearing the kernel log (slice 3 tests the actions that take messages away) | not run | – | – | – | not run | – |
| Changing the firewall | works | – | – | – | its copy only | **works** |
| Copying localhost traffic through a firewall rule | leaks | not run | – | not run | – | **leaks** |

| Wanted use | Plain | `sockets` | `kernel-log` | `firewall` |
|---|---|---|---|---|
| Read a root-only file another user owns | works | works | works | works |
| `ss -lnt`, `ip addr` | – | works | – | – |
| `dmesg -S` | – | – | works | – |
| `nft list ruleset` | – | – | – | works, on the copy |
| `ss -lntp` with process names | – | no names | – | – |

**The copy of the firewall rules** was tried with three rulesets: a hand-written one (sets, maps, a named counter, limits, NAT, 34 objects), one like Docker's made with `iptables-nft`, and a set of 20,000 addresses. In each, `nft list ruleset` gave the same text for the copy as for the original, and the original was unchanged. The copy was made and listed in one step there; slice 3 does it inside the whole view.

**What slice 2 tests.** `tests/ssh.rs` makes real calls through Ferrowarden, `sshd`, the wrapper, `sudo` and the helper ([cicd.md](../cicd.md#the-ssh-target-and-its-end-to-end-suite)). During one, a process of the same run user tries to open the descriptors and the environment of every process of the call, and gets none. The wrapper's own tests cover a helper that says something else, says nothing, never reads, never stops, or runs past its time.

**What slice 1 tests.** `scripts/read-helper-test.sh` runs the real helper in a throwaway container, in CI too. Each attack there is run with every layer that should stop it switched off, where it must work, then with all layers on, and then with each of those layers alone. That showed one thing the table above doesn't: Landlock doesn't stop a process with `CAP_PERFMON` from reading another's environment, so there it is the empty root and the dropped capabilities that each do. On a Debian system with 836 libraries, finding them took 0.16 seconds and showing them 0.03.

**What slice 3 tests.** The same suite runs every attack with each power as well. With `sockets` the host's network is no layer, so Landlock and seccomp stop the daemons on localhost there, and seccomp alone stops UDP. It also checks that:
- each power adds one capability at most, and only its netlink protocols or its three log actions;
- `ss`, `ip` and `dmesg` work with their own power and not with another, and `ss -p` names no process;
- a command with `sockets` can't add an address, and one with `firewall` can't change the host's rules or the kernel's fingerprints;
- the copy of the rules is the same text as the host's, for a ruleset of many kinds, Docker's, one with 23,000 set elements and 3,000 rules, and about 60 kinds of nftables rule and 45 of `iptables` rule one by one;
- rules that change while they are read are never shown as a mix of two states.

The suite says which kinds of rule the kernel it runs on doesn't have (`NOT TESTED`).

**What slice 4 tests.** The stand-in of the whole suite now runs as `vault`, on a host that names it. Further tests cover the lines of `reads.conf`, and the answers of a runtime: whatever can't be read or understood is refused, and a user's own runtime that claims the vault's process changes nothing. The suite then starts a real Docker daemon and checks a vault's data in a running and a stopped container, in one whose image has another name, beside it in its Compose project, and in a volume that is a directory of the host. Each of these protections was taken out once, and a test failed each time.

An earlier experiment (2026-12-16, in a comment on #106) covered file names on stdin, archives of a parent directory, bind aliases and hard links.

**Not tried yet, and needed for "done":**
- aarch64, where system call numbers differ;
- a host that isn't WSL2: Debian with AppArmor, and one with SELinux;
- a raw block device (a character device stood in for it);
- `journalctl` on real journal files;
- Podman's answers (its API is asked the same questions as Docker's);
- a real WireGuard interface (only opening its netlink family was tried);
- renames made while a call runs;
- a nested container host, such as Docker in an LXC container on Proxmox.

## Slices

Each is a pull request of its own.

1. **The helper and the plain view** (built)**:** the definition, the ticket, the view and the attack suite, in a throwaway container in CI. No way to call it yet.
2. **The call** (built)**:** the wrapper's request, the rule, the event and the approval path in Ferrowarden.
3. **The powers** (built), each with its attack tests.
4. **The vault's host** (built)**:** the container checks, the `service` and `never` lines and the stand-in vault in the suite.
5. **Packaging and documents** (built)**:** the `.deb`, the archive, the guide and the security model.
6. **The independent review** (done; its findings fixed in [#192](https://github.com/mallard1983/ferrowarden/pull/192)–[#196](https://github.com/mallard1983/ferrowarden/pull/196))**,** before the release.

## Open for the owner

1. **The name.** #106 calls the helper `ferrowarden-sudo`. This page says `ferrowarden-read`, because it does one narrow thing and isn't a general `sudo`.
2. **A protected file the run user owns.** `file_movable` lets the run user's own files through, since it can read them without the helper. One of them that is on the protected list and that a run moved away from its name is the wrapper's to stop: the helper can't tell it from any other file of the run user's.
