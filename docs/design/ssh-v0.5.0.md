# Agent SSH: design for v0.5.0

**Status: agreed by the owner on 2026-12-02** (the decisions are at the end). It replaces the sketch in #20, which was written before 0.2.0. #20 tracks it, and #17, #18 and #19 are updated to match.

## Goal

An agent can run a lab from top to bottom over SSH, as it does over HTTP today, and still never holds a credential:
- it runs commands on hosts, and local tools such as `terraform`, `ansible` and `curl`;
- reading is free;
- every write waits for a person's yes, and the record shows who said yes.

The acceptance scenario is the owner's homelab: Proxmox nodes, GitLab CI, Ansible, Terraform, Vault, Wazuh and Traefik. These are the flows a homelab agent used on 2026-12-02 with keys on disk and tokens in its shell:
- `terraform plan` and then `terraform apply` with `VAULT_TOKEN` and the GitLab state token;
- `ansible-playbook --check`, and then the apply;
- `docker compose` on a host;
- SSH as `root` to a Proxmox node.

## What changed since #20

- **Keys can come from both backends.** The native Vaultwarden backend and the KV backend (OpenBao, HashiCorp Vault) both serve keys. Bitwarden's SSH key items (type 5) are **not offered today** (`src/vault/model.rs`), so reading them is new work. On KV, the key is a field of a secret.
- **Approval is far stronger than #20 assumed:**
  - approver one-time codes;
  - grants with a cap;
  - one-shot approvals;
  - card approvals, which bind to the exact request;
  - sessions that inherit approval;
  - nothing that can bypass approval;
  - and events that name who approved: the approval, the grant and the approver.

  SSH reuses all of it rather than adding its own.
- **The read/write split is how operators already work** ([read-write-credentials.md](../read-write-credentials.md)). It becomes the approval line for SSH too (below).
- **The scrubber is stronger than #20 assumed.** Every value is removed raw, JSON-escaped, URL-encoded and in four base64 forms, and so is a value spread across JSON tokens. `echo $X | base64` is caught. A shifted prefix, hex, reversed or cut-up value is not. Over SSH the agent picks the command, so transforming a value is easy. That keeps the allow-list as the boundary and scrubbing as a second layer.

## The model

### Targets

**A target never logs in as root.** Root can read every file and reach every runtime, so the checks below would mean nothing. `ferrowarden-exec` refuses to run as uid 0. Work that needs root, such as `qm` on a Proxmox node, isn't done over SSH in v0.5.0 (see "No `sudo` rules"); it goes through the service's API over HTTP. A sudo rule that allows a shell, an interpreter, a runtime or `ALL` makes the wrapper refuse every run (see the hard gate). The acceptance scenario's "SSH as root to a Proxmox node" goes through the Proxmox API over HTTP until #106.

**Each run user belongs to exactly one target, and logs in only through `ferrowarden-exec`.** Ferrowarden refuses a second target with the same host and user. The run user has no password, and its only key is the one the target holds, with the forced command. The operator guide gives the `authorized_keys` and `sshd_config` (`Match User`, `ForceCommand`) lines.

A target is operator-defined: a name, the host, port and user, the vault item that holds the SSH key, and one or more pinned host keys. A host key that doesn't match fails closed, and keys are never trusted on first use. An agent only ever names a target.

**The SSH key is a credential like any other, so the read/write split applies to it.** One host can have two targets:

| Target | Remote user | Key item | In Ferrowarden |
|---|---|---|---|
| `docker1-ro` | `agent-ro`: no sudo | `docker1_ssh_ro` | Used freely |
| `docker1-rw` | `agent-rw`: no sudo but the two Ferrowarden helpers | `docker1_ssh_rw`, with `ferrowarden_approval: required` and `ferrowarden_approval_max_minutes` | Held for approval, like `proxmox_write` today |

Git works the same way, with its own keys: two deploy keys for the git server, kept as vault items. The read key can fetch and is used freely. The write key can push, and its item needs approval. A git rule's profile names its key. `ferrowarden-exec` starts a private `ssh-agent` for that run, with its socket in the run's private directory, loads the key into it from the request frame (never to disk), and sets `SSH_AUTH_SOCK` for `git`. It kills the agent when the program exits. The key never appears in argv, a file or the output. A `git push` rule is a write (below), and so is held for approval. This gives the agent its own identity on the git server, separate from the owner's, and branch protection there stays a second gate.

### Rules and profiles

A target allows nothing until a rule allows it. Each rule is written the way Claude Code's permission rules are, and is compiled to a match on argv, element by element. No regex runs over a joined string, so quoting cannot slip past a rule:

```toml
[[ssh.targets.hammond-tools-ro.rules]]
allow   = "terraform -chdir=/srv/iac/sgc plan -out=/var/lib/ferrowarden-exec/plans/sgc/plan.tfplan"
kind    = "read"
profile = "tf-sgc-read"
prepare = ["terraform -chdir=/srv/iac/sgc init -input=false -backend=false -plugin-dir=/usr/local/share/terraform/plugins",
           "terraform -chdir=/srv/iac/sgc init -input=false -get=false -plugin-dir=/usr/local/share/terraform/plugins"]
makes_bind_file = true                        # see "Approving a plan"

[[ssh.targets.hammond-tools-rw.rules]]
allow   = "terraform -chdir=/srv/iac/sgc apply /var/lib/ferrowarden-exec/plans/sgc/plan.tfplan"
profile = "tf-sgc-write"
prepare = ["terraform -chdir=/srv/iac/sgc init -input=false -plugin-dir=/usr/local/share/terraform/plugins"]
bind_file = "/var/lib/ferrowarden-exec/plans/sgc/plan.tfplan"
```

A **profile** belongs to a target (`[ssh.targets.profiles.NAME]`; in the admin API, the target's `profiles`), a rule names it with `profile = "NAME"`, and it is what a matched rule runs with. A rule without one runs with an empty environment and no `cwd`. As built (#19, part 2):

```toml
[ssh.targets.profiles.tf-sgc-read]
cwd = "/srv/iac/sgc"
env = { VAULT_TOKEN = "{{vault:vault_terraform_ro}}" }

[ssh.targets.profiles.tf-sgc-read.pin_env]
set   = { TF_LOG = "", CURL_HOME = "/nonexistent" }
unset = ["ANSIBLE_DEBUG", "TF_LOG_PATH"]
```

- `env`: the variables to set. A value is literal text that may hold `{{vault:NAME}}` or `{{vault:NAME:field:FIELD}}` placeholders, filled from the vault when a run is made (never when the profile is saved). `{{session:...}}` and malformed placeholders are refused. The items are credentials of the request: the agent key's `credentials` policy must allow them (after the rule matched; the refusal names the profile, not the item), and they count for the approval decision below.
- `cwd`: an absolute path with no `.`, `..` or empty component, at most 4096 bytes, that is not a protected path of the target or under one.
- `pin_env`: `set`, variables that are always set to a literal (no placeholder: a secret goes in `env`), such as `TF_LOG`, `ANSIBLE_DEBUG` or `CURL_HOME`; and `unset`, names that are always removed. A name appears in only one of `env`, `pin_env.set` and `pin_env.unset`.
- `redact`: extra patterns or JSON field names to remove from the output (see "Output"). Not built yet (#101).

**Some variable names are refused in `env` and `pin_env.set`, whatever the operator writes**, because each lets a variable make a program run other code or change what it loads, which would undo the forbidden-command list: `LD_*`, `DYLD_*`, `BASH_FUNC_*`, `GIT_CONFIG*`, `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `PROMPT_COMMAND`, `IFS`, `PATH`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONINSPECT`, `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `PERL5DB`, `RUBYOPT`, `RUBYLIB`, `NODE_OPTIONS`, `NODE_PATH`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_EXTERNAL_DIFF`, `GIT_PAGER`, `GIT_EDITOR`, `PAGER`, `EDITOR`, `VISUAL`, `LESSOPEN`, `LESSCLOSE`, `SSH_AUTH_SOCK` (the wrapper sets it, see above), `HOME`, `TMPDIR`, `USER`, `LOGNAME`, and the addresses of a container runtime (`DOCKER_HOST`, `DOCKER_CONTEXT`, `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `CONTAINERD_ADDRESS`), which would point a run past the runtimes the wrapper checks. `pin_env.unset` may name them. Profiles are policy, recorded as written in the change events (a secret goes in `env` as a placeholder).

**Every rule is a write unless the operator marks it `kind = "read"`.** A rule without a `kind`, or with `kind = "write"`, is held for approval, whatever credentials it uses. A read rule runs without approval, but only when everything it uses is a read credential and its target is a read target. A read rule that uses a write credential, or runs on a write target, is held too, as for HTTP. (Built in #19, part 2 as a decision that `POST /v1/ssh/exec` records and nothing acts on yet: the credentials are the target's key item, the items of stdin and the items of the profile's `env`; a request is held when its rule is a write, or when any of them has `ferrowarden_approval` or matches the key's `approval` patterns. The hold itself is the next part.) So `docker compose up -d` on a read target is held for approval unless someone has deliberately marked it a read. If a rule is marked wrongly, the mistake is the operator's, visible in the rule and in its change event. It is never a default.

The agent sends argv. Ferrowarden finds the first rule that matches and runs it with that rule's profile, so the agent never picks a profile. A request that matches no rule is refused. It is not held for approval: an unknown command is a policy gap, and the operator closes it by adding a rule.

**A read rule can't run code its own user can change.** `terraform plan` runs `data "external"` programs and providers from its source tree, `ansible-playbook --check` runs modules, and a script reads its own source. If the run user could write any of that, a read run, which needs no approval, could run anything. So a read rule declares what it reads (`reads = ["/srv/iac/sgc"]`, by default its `cwd`). Before every read run, `ferrowarden-exec` checks that the run user can't change anything under those paths. Being unable to write a file now isn't enough: a file's owner can make it writable, change it and set its mode back between runs, and a user who can write a directory can swap the files in it. So the check is that nothing under `reads`, and no directory above it, is owned by the run user or writable by them, through mode bits, a group they are in, or an ACL. Here, and in every other check that something is impossible for the run user to change, the run user includes every ID in its ranges in `/etc/subuid` and `/etc/subgid`, because its rootless containers act as those IDs. The program the rule runs, resolved to an absolute path, and every directory above it are checked the same way, wherever they are, so the run user can't change the program itself either. A symlink under `reads` is followed, and its target, with every directory above that, is checked the same way, so a link can't point the tree at code the run user can edit. Files that must be written during a read, such as Terraform's `.terraform` directory, go to the run's private directory (`TF_DATA_DIR`), never into the source tree. That directory starts empty, so a rule can name `prepare` commands, such as `terraform init -input=false -plugin-dir=…`, which run first in the same run, under the same confinement and profile. They are part of that rule, not separately allowed, and a failure ends the run. A read rule's `prepare` commands run with no outgoing TCP connection, denied by Landlock's network rights (kernel 6.7 or later). That covers every way a module or provider is fetched (HTTPS, git, SSH); it doesn't claim to block UDP. So `terraform init -backend=false` can install only modules already in the source tree, which the `reads` check covers, and providers from the checked plugin directory. A remote module source, which could change between runs with no approval, fails there; such modules are vendored into the tree through an approved write. A project with remote state then needs one more step to reach its backend: `terraform init -get=false -plugin-dir=…`, which fetches no module and no provider. That one command form, and only with both flags, may connect out. On an older kernel, a read rule with `prepare` is held for approval as a write. `prepare` works the same for a write rule: the `apply` above initializes its own private `TF_DATA_DIR` from the same lock file (`.terraform.lock.hcl` in the source tree) and the same provider mirror, so its providers match the plan's. A plan file, which must outlive the run until its `apply` is approved, goes to the target's plans directory (`/var/lib/ferrowarden-exec/plans/`), made at install, owned by the read target's user and readable by the write target's user. If the run user can change anything under `reads`, the read rule is held for approval as a write, and the response says why. The source tree is changed through a write: a `git pull` rule run by the write target's user, which owns the tree and is held for approval.

A program can also run or read code outside `reads`: a `data "external"` program at `/tmp/external`, a script an interpreter opens, or a Git hook that `.git/config` names. No list of such paths is complete, so the design doesn't try to check them. Instead, **a read target's run user can't change any file on the host.** Every login of that user runs `ferrowarden-exec`, and `ferrowarden-exec` confines every run of it with Landlock, which needs no root:
- it may write only its run's private directory, which is deleted when the run ends, so no run leaves a file behind for a later one. The one exception is the file a `makes_bind_file` rule names in the plans directory, which nothing executes and which an `apply` reads only through the hash check in "Approving a plan";
- it may execute nothing in that private directory or the plans directory. Terraform providers come from an unpacked provider directory on a checked path (`-plugin-dir`), not from a download or a packed mirror, whose ZIP files Terraform would extract into the private directory. From an unpacked directory, Terraform links to the checked provider files and runs them in place.

Landlock sets `no_new_privs`, so nothing in a read run can gain privileges through a setuid program either. So whatever a program, an interpreter or root later runs or reads, wherever a configuration names it, it isn't something the agent wrote. The run user is created for this target at install and used for nothing else, so it has no files from before. A host whose kernel lacks Landlock, or the access rights this needs, gets every read rule held for approval as a write, and the response says why.

**One run at a time per run user.** Runs of one user never overlap. Every run of that user takes the user's lock exclusively and holds it until the program, and the sweep after it, have ended and the end frame is out: `flock` on `/run/ferrowarden-exec/locks/<uid>`, a file install made (`install -o <user> -m 0600`: the run user's, so no other local user can lock it and keep the run user out), in a root-owned directory the run user cannot write to, so it cannot unlink or replace it (a lock in a directory the run user owns could be removed while a run holds it, and the next wrapper would lock a new file). `/run/ferrowarden-exec/` is root's, made at install, and so is `<uid>/`, but owned by the run user (mode 0700): the wrapper runs as the run user, so that is the only place it can make the `unsettled` marker below, and the root-owned parent is what stops the run user swapping its directory for another. The wrapper refuses `host_not_prepared` if the lock, `locks/`, `<uid>/` or the top directory has the wrong owner, mode or link count ([ferrowarden-exec.md](../ferrowarden-exec.md)). Ferrowarden also sends one run at a time to a target. So no run can read another run's environment through `/proc/PID/environ`, change another's files, or be mistaken for another's leftover. A second request waits for the lock up to its own timeout, then gets `target_busy`. Read and write targets have different users, so a long write never blocks reads.

**Protected paths** (#19) still apply on top of the rules. They are every path a file write put a secret in, and every path the operator lists. They are protected at two layers:
1. **As arguments:** a protected path is refused as an argument to any rule, with `--file=/x/.env`, `..` and symlinks resolved.
2. **By the file system, on the host.** The argument check can't stop a command that reads a protected file without naming it, such as `grep -r . /srv/app` or `tar c /srv/app`. So:
   - a protected file is owned by a user that no target's run user is, and can't be read by them (`0600`, or `0640` with a group they aren't in);
   - `write-file` (#18) creates it that way, through **`ferrowarden-install`**, a root-owned helper installed with `ferrowarden-exec`, and its own sudoers entry. It isn't a general `sudo` rule: like `ferrowarden-compose`, it requires a signed single-use ticket on stdin, made by Ferrowarden when the write is approved, which names the target, the path and the SHA-384 of the content. It installs only that content, at that path, under the paths the target allows `write-file` to use, atomically, with the fixed protected owner and mode, and refuses anything else. It also refuses a path that any container's mount covers, running or stopped, at that path or any directory above it: a running container could read the file before a recheck stopped it, and a stopped one with a restart policy starts again when the daemon restarts. The caller removes or reconfigures those containers first; the installer doesn't remove containers itself. A child process that calls it directly has no ticket. It is never installed on the host that runs Ferrowarden or the vault, which takes no `write-file`;
   - before every run, `ferrowarden-exec` checks, as the run user, that it can't open any protected path, and refuses the run if it can. A file that has been made readable is caught on the next run, not trusted from the time it was written.

   The test: a permitted recursive search over a directory that holds a protected file returns no part of that file, and the run is refused once the file is made readable.

**No `sudo` rules in v0.5.0.** A command under `sudo` runs as root, and a root program can be pointed at a file in ways no check on argv sees: stdin, a list file, its own configuration, or a hook that configuration names, such as Git's `core.fsmonitor`. Making that safe is its own design, #106. So a rule whose argv starts with `sudo` is refused, when it is saved and before every run. A rule calls a helper by name instead, such as `allow = "ferrowarden-compose app up"`: `ferrowarden-exec` runs it as `sudo ferrowarden-compose app up` and passes the approval's ticket on its stdin. `write-file` calls `ferrowarden-install` the same way, and no rule names it. The only sudo entries a run user has are the two helpers that check a signed ticket themselves, `ferrowarden-install` (above) and `ferrowarden-compose` (below), and neither on the host that runs Ferrowarden or the vault. The wrapper reads `sudo -n -l` before every run and refuses every run if it allows anything else, if `env_reset` is off, or if any of the entries carries `SETENV`, `env_keep` or `env_check`. (As built, #98 part 2a: not checked. Every run is `no_new_privs`, so `sudo` cannot raise any process of a run whatever the entries say; the check comes back with the helpers, which the wrapper itself calls through `sudo`.) Work that needs root, such as Proxmox, goes through the service's API over HTTP, which Ferrowarden already handles, or a person does it directly.

**Interpreters and wrappers can't be allowed with code in their arguments.** A rule may not allow any of the following, and this is hard-coded:
- a shell with `-c`;
- `python -c`, `perl -e` and the like;
- a shell or interpreter with no script file, or with `-`, which reads its program from stdin (`python`, `bash -s`, `node -`). Agent input reaches a program's stdin only when its rule declares `stdin = true`, and such a rule can't name a shell or interpreter at all;
- `env` or `xargs` running another program;
- `find -exec`;
- `sudo` without a fixed command;
- `nsenter`;
- a runtime's `exec`.

Such a rule would let a single allowed command run any other. The list is not the boundary, though. A program that is allowed can still start others (Ansible runs modules, and Terraform runs providers), so the hard gate below doesn't rely on argv alone.

### The hard gate: never inside Ferrowarden or the vault

**As built (#97, layer 1: the argv check in Ferrowarden).** `src/ssh/rules/containers.rs`, checked first in `match_rule`, so that no rule or approval passes it; the refusal is `403` `protected_container` and never opens an approval. It differs from the text below in these ways: the protected names are matched by name only (a substring of `ferrowarden`, `vaultwarden`, `openbao`, `bao` or `vault`, whole-word matches of the shipped compose files' services and volumes, and the host of the vault endpoint), since Ferrowarden cannot see labels or IDs; IDs, PIDs and links are layer 2's (the wrapper's); `nsenter` with any target is refused outright; an option the gate does not know before a verb refuses the request; and the hard-coded list still refuses `exec`, `attach`, `debug` and `cp` of every container runtime for every container, so no rule can run a command inside a container; the gate answers first for a protected one. The `ferrowarden.protected` label is on the Ferrowarden, Vaultwarden and KV services and their named volumes in the three shipped compose files. The wrapper's resolution of a named container (layer 2) is not built.

**As built (#98, part 2a: the access check and protected paths on the host).** `host_checks` in `src/exec_wrapper/mod.rs` ([ferrowarden-exec.md](../ferrowarden-exec.md#the-host-checks)), before every run. The request carries the target's `kind` and protected patterns (frame tags 0x06, 0x07): Ferrowarden is the one source of that policy, and a request forged by a process of the run user loosens only the checks of a process that already has the run user's powers. It differs from the text below in these ways: the daemon `hosts` check applies on every target, not only on the vault's host and hosts with protected paths, since the wrapper cannot tell the vault's host; a runtime whose containers cannot be listed (containerd, CRI-O, BuildKit) refuses every run; a protected path that is a directory must be neither readable nor searchable by the run user; the daemon check also asks systemd (`systemctl show`, `busctl`) for every socket it holds for a runtime, since `fd://` may hand the daemon a TCP socket; the subordinate-ID check also covers the directories the run user cannot enter, which may hide matches; the protected Compose projects are not recorded yet, so a project's volume without the label is protected only through a live container of the project; and there is no `sudo -n -l` check: every run is `no_new_privs`, so no `sudo` entry can raise a process of a run (see "No `sudo` rules").

Some commands are refused in code, whatever the rules, profiles, approvals or configuration say. No setting turns this off. Not even an approver's yes or an `allow = "**"` rule gets past it. A person who needs to work inside Ferrowarden or the vault does it directly, or with an agent that doesn't go through Ferrowarden.

**What is refused:** any command that gets inside a protected container or its data:
- `exec`, `attach`, `cp` (either way), `export`, `commit` and `debug`;
- `run` or `create` with `--volumes-from` one of them, with one of their volumes mounted, or sharing their PID, IPC or network namespace (`--pid container:…`);
- `nsenter` into their processes.

This applies to every runtime: the `docker`, `docker compose`, `docker container`, `podman`, `podman-compose` and `nerdctl` forms, whatever the order of their global options (`docker -H … --context … exec`).

**Protected containers:**
- Ferrowarden itself;
- the vault it reads: Vaultwarden, OpenBao or HashiCorp Vault;
- the containers of its own deployment.

**Volumes are protected for their own sake, not only through a live container.** A volume is protected when:
- it has the label `ferrowarden.protected=true`;
- it belongs to a protected Compose project (the `com.docker.compose.project` label of a project a protected container is or was in, which the wrapper records when it sees one);
- its name matches the fixed name patterns.

This stays true after the container is removed. `run` or `create` with such a volume mounted is refused, and a runtime that holds a protected volume counts like one that runs a protected container in the access check below.

**The boundary is the run user's access, not the command line.** A program that is allowed can start any child process: a shell, an Ansible module, a Terraform provider. No check on argv sees those. Anyone who can reach a container runtime's socket controls every container on it, Ferrowarden and the vault included. So `ferrowarden-exec` refuses to run anything when **its run user can reach a runtime that runs a protected container**. Before every run it checks:
- every runtime socket the user can open: the system Docker and Podman sockets, the user's rootless sockets, and a `DOCKER_HOST` or `CONTAINER_HOST`, which it clears from the program's environment anyway. Over each one, it lists the containers by image and label (below);
- the user's `sudo -n -l`: a rule that allows a runtime, `nsenter`, a shell or `ALL` counts as access to the runtime. There is one exception, and never on the host that runs Ferrowarden or the vault: an entry for `ferrowarden-compose` (below), which is not a runtime but a helper that decides for itself what reaches the runtime. An entry for `ferrowarden-install` isn't a runtime either.

The result: on the host that runs Ferrowarden or the vault, a target's user must have no runtime access. On every other host, Docker work runs as usual. This is checked on every run, so adding the user to the `docker` group later is caught too. If a check can't be completed, the run is refused.

**Runtime access is root on its host, so it also defeats protected paths.** A user who can reach a runtime run by root can start a container that bind-mounts `/srv/app`, or `/`, and read `/srv/app/.env` as root inside it. That works through an allowed `docker run`, a compose file, or any program talking to the socket, so no check on argv can stop it. The file-system layer that protects those files (above) holds only against a user without that access. So on a host that holds a protected path, the access check is the same as on the vault's host, with one difference: the run user may reach a rootless runtime that runs as the run user itself. Its containers can open only what the run user and its subordinate IDs can, so a bind mount gains nothing, provided no ID in the run user's ranges in `/etc/subuid` or `/etc/subgid` can read a protected file. The wrapper checks the file and every directory above it: owner, group, ACL entries and the "other" bits, as for a read rule's `reads`. Operator-listed protected files are held to the same mode as the ones `write-file` makes (`0600`, or `0640` with a group outside the run user's), so the "other" bits never grant anything. The wrapper checks this and counts the rootless runtime as access when one does. Any runtime run by root or by another user counts as access, and every run is refused while the user has it.

Docker work on such a host goes through **`ferrowarden-compose`**, a root-owned helper installed with `ferrowarden-exec`, and nothing else. Its sudoers entry is `sudo ferrowarden-compose {name} up|down|pull|start|stop|restart|status`, plus `sudo ferrowarden-compose --recheck` (below). The usual case is the deploy in the roadmap: `write-file` installs the compose `.env` owned by root, and `sudo ferrowarden-compose app up` starts the stack, so the run user never reads the file.

The entry can be called by any process of the run user, not only through the wrapper, and by more than one at a time. So the helper is the boundary, and it gives the same answer however it is reached:
- **The project is a name, not a path.** The operator registers it in a root-owned file under `/etc/ferrowarden-exec/compose/`, which names the compose file and the project directory. The caller can't point the helper at other files, and the working directory it starts in changes nothing. The registration file, the compose file, its included files and `.env` may be changed only by root or by the project's write user, whose every change is a held write: the owner of each, and of every directory above it, is one of those two, and no other user can write it through mode bits, a group or an ACL. This is checked at every call, as for a read rule's `reads`. A project changes only through a write held for approval, made by another user, so whatever a service runs and wherever it sends what it was given is something a person approved. An approval of `up` covers the project as those approved writes left it; it doesn't show the rendered configuration, which holds secret values.
- **It checks what it runs, at every call.** It has Compose render the project once, with the registered project name (`-p`) and directory (`--project-directory`), into a single file in a root-only directory: `docker compose config` merges every included file, resolves each relative path against the directory of the file that names it, and fills in `.env`, every `env_file` and every interpolated value. Rendering doesn't embed a file that Compose mounts by reference, a file-backed secret or config (`secrets: … file:`, `configs: … file:`), so the helper copies each one and points the rendered file at the copy. Any other top-level element that names a host file this way is refused until the helper handles it. The helper checks that rendered file and runs Compose from it, and from nothing else. So a change to any of those files after the render, by any user, reaches no run, and the checks below apply to exactly what runs. A directory a service bind-mounts is not copied: it stays a live path, often a service's data. Its contents can change after the render, but only through root or a held write, because the run user can't change it and a mount of a registered input is read-only (below).
- **It holds the host's protected-file lock.** `ferrowarden-install` takes `/run/ferrowarden-exec/protected.lock` exclusively while it writes a protected file, and so does the recheck after a change to the protected list. Every helper call holds it shared from reading the protected list to the end of the call. So no file Ferrowarden writes changes during a render, a recheck waits for an `up` in flight and the next `up` reads the new list.
- **It reads the protected files once per call, around the render.** Before rendering, it reads every protected path on the host into memory and records its inode, its change time (`ctime`) and its hash. After rendering, it records them again. If any differ, the call is refused with `inputs_changed`, and the caller can simply retry. This catches a change the lock doesn't cover, an edit by root by hand, unless it lands within the file system's timestamp granularity and restores the old content. Root is trusted, and the operator guide says to stop a project before editing its files by hand. So the values it scans for below are the values Compose rendered.
- **Each `up` makes a generation.** The rendered file and the copied secrets and configs go in a root-only directory for that `up`, under `/var/lib/ferrowarden-compose/`, and the containers it creates carry its label. `start`, `stop`, `restart` and `status` don't render again: they act only on containers from a generation, which keep the mounts that generation was checked with. `start` and `restart` first check that generation's rendered file against the current protected list and refuse if it no longer passes. A generation is deleted once no container of it is left, after the next `up` replaces them or `down` removes them.
- **It runs Compose with a clean environment:** a fixed `PATH` of root-owned directories only, `HOME` and `DOCKER_CONFIG` of its own, and nothing from the caller. No variable can override `.env`, point Compose at other files, or load a plugin from the caller's home.
- **A call that changes state needs a ticket from Ferrowarden.** `up`, `down`, `pull`, `start`, `stop` and `restart` are writes, held for approval like any other. Because the helper can be called directly, it doesn't trust that a call came through the wrapper: it requires a ticket on stdin, made by Ferrowarden when the run is approved and passed through `ferrowarden-exec`. The ticket names the target, project, subcommand and run, expires with the run, and is signed with a key installed root-only for the helper. The helper accepts each ticket once. A child process that calls the helper itself has no ticket, or only the one its own run was approved for, already spent. `status` changes nothing and needs none, and `--recheck` only stops containers that no longer pass, so it needs none either.
- **It prints only its own summary:** each service's name, state, health and exit code. Compose's own output goes to a root-only log on the host. So no subcommand can show a value Compose put into a command line, a label or an error message. There is no `logs`, `config`, `run`, `exec` or `cp`.

What it checks in the rendered configuration, refusing the call on any failure:
- every image is pinned by digest (`image: …@sha256:…`), nothing is built (`build:` is refused), and no service sets `provider:`, which would run a host program as root. So no service runs code that a push or an edit could change;
- every bind-mount source is checked against the protected paths, except a file handed to the service it belongs to (`secrets:`, `env_file:`). Only a file that `write-file` wrote, through this same target, can be handed over that way, because Ferrowarden knows its values. A file the operator listed as protected holds values Ferrowarden doesn't know, so it is refused there;
- a named volume whose driver options bind a host path (`type: none`, `o: bind`, `device: …`) is checked like a bind mount. A volume with another driver, or an `external` one whose backing path the helper can't establish, is refused. So is a volume with an explicit `name:`: without one, Compose names every volume after its project (`app_data`), and a registered project name can't contain `_`, so no project can name, and so mount, another project's volume. The helper also refuses a call while any container outside the project's generations mounts one of its volumes. Only a volume that the runtime manages itself counts as one "only root reads" below;
- every bind-mount source lies under the roots the registration names, by default the project directory. `/` can't be a root itself. `/bin`, `/boot`, `/dev`, `/etc`, `/home`, `/lib` and its variants, `/opt`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var` and the runtime socket can't be roots, lie under a root, or have a root under them. The helper also refuses a root that holds a program or script that a systemd unit, a cron entry or a sudoers entry on the host runs or sources. So no service, handed a secret or not, can write a cron job, a systemd unit, a sudoers file, or a program one of them runs;
- no service in the project bind-mounts a path the run user can change, so nothing the agent edits reaches any container, nor a volume that a container holding a secret shares;
- a mount, bind or bind-backed volume, that covers a registered input (the registration file, a compose or included file, an env file, a secret or config source, or a directory that holds one) is read-only. A service writing there could change the project without a held write, for example through a read rule that reaches the service's API;
- a service **holds a secret** when it is handed a protected file or any value interpolated from one (`${PASSWORD}` from the protected `.env` in its `environment`, `command` or anywhere else). The helper finds these at every call by value, not by tracing where a value came from: it reads the protected files the project uses as environment sources (`.env`, an `env_file`, an include's `env_file`), from what it captured around the render (above), as `KEY=value` lines parsed by Compose's own rules (the same dotenv parser Compose uses: double quotes removed and escapes resolved, single quotes kept literal, `export` and comments handled), and looks for each value anywhere in each service's rendered configuration, as a whole or inside a longer string such as a URL. A service whose secret file source is a protected path, or whose configuration contains one of those values, holds a secret. A value from a file the operator listed, or from a file written through another target, is refused wherever it appears, as for a handoff above. Only those files can be interpolated, so only they are parsed; another protected file, such as `acme.json`, is matched by path, by the mount and handoff checks, and never parsed as dotenv. An environment source the helper can't read, or a line in one it can't interpret under those rules, refuses the call. A value shorter than the scrubber's 4 characters can be neither found reliably nor scrubbed, so it refuses the call; `write-file` refuses to write one in the first place. The list of protected paths is read at every call. A change to it also takes effect on containers already running: Ferrowarden runs `sudo ferrowarden-compose --recheck` on every target the change covers before the change counts as made, and every call of the helper does the same first. A target on the host that runs Ferrowarden or the vault has no `ferrowarden-compose` and no registered projects, since its run user may have no runtime access at all, so there is nothing to recheck there and it is skipped. A recheck checks every generation of every registered project against the current list and removes the containers of each one that no longer passes, running or stopped, so none can be started again with the mount. A container that mounts a newly protected file therefore doesn't keep it until someone runs `up`, and a replacement that fails the check doesn't leave the old one running. Such a service also has no bind mount the run user can read, and no writable bind mount at all, so it can't write what it was given somewhere the agent can read. A root process in it could make a writable directory readable later, so the mode at check time isn't enough. Its data goes in named volumes, which only root reads;
- no service shares the PID, IPC or network namespace of a service that holds a secret (`pid: service:…`, `pid: host` and the like), and none is `privileged`, adds capabilities, or mounts a device or the runtime socket. A sidecar could otherwise read that service's environment through `/proc`.

Scrubbing is a second layer on top of that. Every value Ferrowarden wrote into a protected file on a target is scrubbed from the output of every run on that target, whether or not the run used it. As for HTTP, scrubbing catches whole values and the encoded forms listed in "Output", not a value printed in pieces or transformed some other way. The tests: a call with a changed compose file, included file or `env_file` between check and run uses the checked render; an included project's `./data` resolves against its own directory; a tag instead of a digest, a sidecar in a protected service's PID namespace, a volume `name:` that matches another project's volume, a bind mount of `/srv/app`, and a file written through another target are each refused; a service that gets `${PASSWORD}` from the protected `.env` inside a URL, or from a double-quoted `PASSWORD="…"`, counts as holding a secret; a file listed as protected after registration applies on the next call; and a service that prints its `.env` puts none of it in the helper's output.

On a host without protected paths or protected containers, Docker works as usual for a write target. **A read target's run user has no runtime access on any host,** rootless included, checked before every run like the access check above. A runtime's containers write files as the user that runs it, outside the Landlock confinement, so a reachable runtime would let a read run leave a file for a later one. Docker reads such as `docker ps` are rules on the write target, held for approval, or `ferrowarden-compose … status`.

**A runtime reached over the network is outside what the wrapper can check.** That covers a Docker API on TCP, a Podman service socket forwarded elsewhere, or an SSH-tunnelled `docker` context on another host. An allowed `curl` rule could talk to one, and no check on argv or on local sockets would see it. So the gate also needs this from the deployment, and the docs say so plainly:
- the runtime that runs Ferrowarden or the vault, and the runtime on any host that holds a protected path, exposes **no API beyond its root-owned local socket**: no `-H tcp://`, and no socket forwarded to another host. On such a host the wrapper also reads the daemon's own `hosts` setting (`/etc/docker/daemon.json` and the daemon's command line) and refuses every run when it names anything but a unix socket;
- no target's run user has a key or certificate for a remote context.

What Ferrowarden itself refuses:
- a rule whose argv names a known runtime API port (`2375`, `2376`) or a `docker`/`podman` context or `--host`;
- for HTTP forwards, the vault's endpoint, which is already an internal target that can never be forwarded to.

The operator guide includes a check to run on the host. There is no firewall alternative on those hosts. A firewall can't stop a process on the same host from reaching a TCP port there, and the daemon check above refuses every run anyway. So a runtime API that must stay open to other hosts rules out running Ferrowarden or the vault, or keeping a protected path, on that host. Elsewhere, the guide shows the firewall rule that keeps such an API away from targets' run users.

On top of that, commands are refused **by their argv**, so an agent gets a clear refusal before anything runs. These are recognised at two layers, and each refuses independently:
1. **In Ferrowarden, on argv, before anything is sent.** The container argument is checked against:
   - fixed name patterns (`ferrowarden*`, `vaultwarden*`, `openbao*`, `vault`, `vault-*`, `*-vault`, `*_vault`);
   - the host name in the configured vault endpoint;
   - Ferrowarden's own container name and host name.

   A volume argument is checked against the same names.
2. **In `ferrowarden-exec`, on the host, just before the program runs.** The wrapper resolves the named container with the runtime itself and refuses it when any of the following hold:
   - its image is one of `ferrowarden`, `vaultwarden/server`, `openbao/openbao` or `hashicorp/vault` (any registry, tag or digest);
   - it has the label `ferrowarden.protected=true`, which the shipped compose files set on both services and on their volumes;
   - it belongs to the Compose project of a container that matches either of the above.

   The same is checked for the containers that own a volume or namespace being requested. A container whose name doesn't look like either still can't be entered this way.

**Every target runs `ferrowarden-exec`,** because only the wrapper can check the run user's access and resolve what a container name points to. If the runtime can't answer (the daemon is unreachable, or the name is ambiguous), the command is refused too: the gate fails closed.

The lists live in source code, with no configuration key, and a test fails if either layer loses an entry. A refusal is a `forward`-style failure event with reason `protected_container`, which names the command and the container and is notified in the security category. The prompt for an approval never offers to override it.

### Getting secrets to the far side: `ferrowarden-exec`

A secret never goes in argv, because `ps`, process auditing and Wazuh's command monitoring all see argv. Secrets reach the program by one of two routes:

1. **stdin**: the agent's own stdin, with `{{vault:…}}` placeholders substituted inside Ferrowarden, as #17 planned.
2. **The profile's environment**, through **`ferrowarden-exec`** (which every target runs), a small static Rust binary from this repository that is installed on the target. It is installed execute-only (owner root, mode 0711) and is the run user's login shell, and it runs as the forced command in `authorized_keys` (`restrict,command="/usr/local/bin/ferrowarden-exec"`): `sshd` starts it directly, with no shell between, so it is non-dumpable from `execve` and no other process of the run user can open its stdin, environment or executable through `/proc` (see docs/ferrowarden-exec.md). It works like this:
   - Ferrowarden sends one framed message over the channel's stdin: the argv, the cwd, the environment and the agent's stdin.
   - `SSH_ORIGINAL_COMMAND` is ignored, so sshd's logs and the process list show only `ferrowarden-exec`.
   - The wrapper clears its environment, sets the profile's variables, applies `pin_env`, and runs the program with `execve`. There is no shell and no history.
   - It checks a `bind_file` hash before it runs (see "Approving a plan").
   - It reports the exit code and output in frames.

A target without the wrapper is not accepted: without it, nothing can show that the run user can't reach a protected container or a protected file (see the hard gate). SSH `SetEnv` is not used either: it needs `AcceptEnv` for each name, and it puts the values in the session's environment before the forced command runs.

### Local tools: SSH back into the same machine

The owner's idea: tools that need credentials in their environment run through SSH back into the agent's own machine, as a separate user. That user is a target like any other (`hammond-tools`, user `agent-exec`, with `ferrowarden-exec` as its forced command). What has to hold:
- **`agent-exec` is a different user from the agent's,** and the agent's user cannot `sudo` or `su` to it. Only that user (and root) can read `/proc/PID/environ` of its processes.
- **The tools' state stays with `agent-exec`.** That includes Terraform state, plan files and the Ansible vault password. Terraform state holds secrets, so rules must not allow `terraform show -json`, `state pull` or `output -json`. The docs give an allow-list for each tool.
- **The agent sees output only after it is scrubbed:** stdout and stderr, every value the profile put in, plus the profile's `redact` patterns.

### Output

**Scrubbing comes before the cap.** `ferrowarden-exec` sends all of stdout and stderr, up to a hard ceiling (16 MiB by default). Ferrowarden scrubs the whole of what it received, and only then cuts it to the cap the agent asked for. A cut can therefore never leave part of a secret that the full-value match would have caught. If a run passes the hard ceiling, its output is withheld whole, with `[WITHHELD: …]`, as a compressed HTTP body is, because a cut there could split a secret. Stdout and stderr are both scrubbed with:
- every value the run substituted, in every form the HTTP scrubber knows;
- the general credential patterns;
- the profile's `redact` rules. For example, `json_fields = ["apiKey", "token"]` for `/initialize.json`, or a regex for a known token shape.

Output that isn't UTF-8 can't be edited in place safely, so when a credential pattern matches it, that stream is withheld whole. On a timeout, a stream's last bytes that could be the start of a substituted value are held back, since the rest of the value never arrived to be matched.

**When a run ends, every process it started ends too.** The program runs in a new session and process group. On a timeout, or when the channel closes, `ferrowarden-exec` sends `SIGTERM` to the group, waits a grace period (10 s by default), then sends `SIGKILL`. It then sweeps the run user, still holding the user's lock, which it keeps until its end frame is out (below), and sweeps again before the next run starts, whatever was or was not recorded. Runs of one user never overlap, so every other process of that uid is a leftover, because a run user belongs to one target and logs in only through the wrapper (apart from the wrapper's own process, the `sshd` session processes above it, and the machinery of runs queued for the lock in another SSH channel: the session root, the channel process, what lies between it and a queued `ferrowarden-exec`, and that wrapper, recognised by its name; everything *below* such a wrapper is swept, because the sweeping run holds the lock and so no other wrapper has a running program). It is killed, including one that daemonised. A leftover that renames itself like the wrapper is exempt only if it sits directly in another channel, which a forced command does not allow a run to do; a login the operator allowed is the limit of that exclusion. The response says how the run ended: `exit_code`, `timed_out` and `ended_cleanly`. `ended_cleanly` is false when processes of the run user were still alive after the sweep (passes of kill and look, a few tenths of a second). While that is so, the target is marked `unsettled` (a file in the run user's state directory, informational), and every new run on it is refused with that reason for as long as the sweep before it finds a leftover, or cannot finish its scan. A retried `terraform apply` can't overlap the first one.

This also covers gap 3, secrets that a service hands out and Ferrowarden never knew, for output that goes through a profile. The same `redact` rules can then be offered per credential for HTTP forwards.

## Cryptography: algorithms and the crypto profile

The SSH client is [russh](https://github.com/Eugeny/russh) (Apache-2.0), checked at 0.66.0, the release of 2026-12-04. The algorithms below are the names its source defines. It is a client only: Ferrowarden never runs an SSH server.

**The profile setting is the one TLS uses.** A new class, `ssh`, joins `[crypto]` (`FERROWARDEN_CRYPTO__SSH`) and follows `profile` when it is unset, like the other classes ([tls.md](../tls.md#crypto-profiles)). A target can't lower it; it can raise it to a stricter profile. The client offers only what the profile allows, so a server that offers nothing in the list fails the key exchange, and the target refuses every run with that reason. Nothing falls back to a weaker setting quietly.

| Profile | Key exchange, in order | Host-key and user-key algorithms | Ciphers |
|---|---|---|---|
| `compatible` (default) | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `curve25519-sha256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp256` | `ssh-mldsa87-p384`, `ssh-mldsa44-ed25519`, `ssh-ed25519`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`, `rsa-sha2-256` | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` |
| `cnsa1` | `ecdh-sha2-nistp384` | `ecdsa-sha2-nistp384`, `rsa-sha2-512` (3072 or 4096 bits) | `aes256-gcm@openssh.com` |
| `cnsa2` | `mlkem1024nistp384-sha384` | `ssh-mldsa87-p384` | `aes256-gcm@openssh.com` |

- **What a lab gets under `compatible`.** OpenSSH 10.0 and later, and 9.9 when configured for it, agree on `mlkem768x25519-sha256`, the post-quantum hybrid. OpenSSH 9.6 to 9.8 agree on `sntrup761x25519-sha512@openssh.com`, the hybrid those releases had by default under that name (the name without the suffix came with 9.9, and both are offered). NTRU Prime isn't a NIST algorithm, but it's paired with X25519, so the exchange is never weaker than X25519 alone. OpenSSH before 9.6 has no strict key exchange, so `compatible` refuses it whatever it offers, unless a distribution backported the fix (below). A server that has strict key exchange but no hybrid gets a classical exchange. Then the log warns once per target and group, as the TLS classes do under #112, and the exchange is counted.
- **What isn't offered at all:** SHA-1 (`ssh-rsa` signatures, `diffie-hellman-group14-sha1` and the other SHA-1 exchanges, `hmac-sha1`), finite-field Diffie-Hellman, DSA, and the CBC and CTR ciphers. Only AEAD ciphers are offered, so no MAC is negotiated. Most of these are russh build features that Ferrowarden doesn't compile (`kex-dh`, `hash-sha1`, `key-dsa`, `cipher-aes-cbc`, `cipher-aes-ctr`), so no setting can turn them back on. **`ssh-rsa` is the exception:** russh's `key-rsa` feature, which `rsa-sha2-256` and `rsa-sha2-512` need, also compiles `ssh-rsa` signatures. It is kept out by the lists instead. The host-key algorithm is chosen from the list the client offers, which never has `ssh-rsa`, so a server can't sign with it. For user authentication the client signs an RSA key with `rsa-sha2-512` or `rsa-sha2-256` only, and never falls back to `ssh-rsa`. It uses only the RSA algorithms its profile lists: both under `compatible`, `rsa-sha2-512` alone under `cnsa1`. `server-sig-algs` (RFC 8308) only orders them: a server's list can be missing or incomplete (OpenSSH 7.4 accepts RSA with SHA-2 without listing it), so the client tries first the allowed algorithms the server listed, `rsa-sha2-512` before `rsa-sha2-256`, and then any allowed one the list left out, as RFC 8308 section 3.1 allows. A server with `MaxAuthTries` of 1 that lists what it accepts is reached on the first try. If the server rejects them all, authentication fails with that reason. A test checks both against a server that offers only `ssh-rsa`.
- **Every list ends with the two markers russh adds to its own defaults,** `ext-info-c` (so the server can send `server-sig-algs`, RFC 8308) and `kex-strict-c-v00@openssh.com` (OpenSSH's strict key exchange, the fix for the Terrapin prefix-truncation attack, CVE-2023-48795). russh asks for strict key exchange only when its own list has the marker, so a list that left it out would turn it off silently; a test checks it is negotiated. Under `compatible`, which offers ChaCha20-Poly1305, a server that doesn't offer strict key exchange (OpenSSH before 9.6) is refused, with that reason. `cnsa1` and `cnsa2` offer only AES-GCM, which the attack doesn't apply to, so there it is asked for but not required.
- **`cnsa1`** follows RFC 9212, the CNSA 1.0 profile for SSH: ECDH on P-384, ECDSA on P-384 or RSA of 3072 or 4096 bits (§7: no other modulus, for host keys or user keys), and AES-256-GCM (`aes256-gcm@openssh.com` is the name russh and OpenSSH use for it).
- **`cnsa2` uses the hybrids, not the pure methods.** The CNSA 2.0 profile for SSH is still an individual draft ([draft-becker-cnsa2-ssh-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/)). It asks for the pure `mlkem1024-sha384` key exchange and pure ML-DSA-87 host keys. russh implements neither, and OpenSSH implements neither (OpenSSH's [post-quantum page](https://www.openssh.org/pq.html) lists only `mlkem768x25519-sha256` and `sntrup761x25519-sha512`, and no post-quantum signatures). What russh has is `mlkem1024nistp384-sha384` (RFC 10042) and `ssh-mldsa87-p384`: ML-KEM-1024 and ML-DSA-87, each joined with P-384. They carry the CNSA 2.0 algorithms at the CNSA 2.0 level, and the classical half is CNSA 1.0's. The [cryptography page](../cryptography.md#the-ssh-client) records this as CNSA 2.0 algorithms in a hybrid, not the draft profile. In practice `cnsa2` reaches only servers built on a library that has these two methods; stock OpenSSH isn't one. That is the same limit `cnsa2` has against Vaultwarden over TLS.
- **The key exchange is post-quantum first; the host key follows.** These are two different risks. A recording of a session can be decrypted later if its key exchange falls to a quantum computer: that is "harvest now, decrypt later", and nothing done afterwards protects a recording already made. A host key is a risk only to connections made after a quantum computer exists: a pin stops a different key being swapped in, but it doesn't stop an attacker who can break the pinned key's classical algorithm, recover its private key and impersonate the host. So classical host keys have to be replaced with ML-DSA ones before then ([OpenSSH says the same](https://www.openssh.org/pq.html)), and a target can pin `ssh-mldsa87-p384` or `ssh-mldsa44-ed25519` keys today. A target pins one or more keys, and the profile has to allow each pinned key's algorithm: a target under `cnsa1` with only an Ed25519 pin is refused at start. **The host-key algorithms a connection offers are the pinned keys' algorithms**, in the profile's order, not the profile's whole list. The server picks from what the client offers, so a server that holds an Ed25519 key and a pinned RSA key presents the RSA one, and a key that no pin names is still refused. A server can hold another key of a pinned key's type: a target pins Ed25519 key A and RSA key R, and the server has Ed25519 key B and R. It then presents B, which fails the pin. The client closes that connection before authenticating (nothing has been sent but the key exchange) and connects again offering only the pinned algorithms not yet tried, in the same order. The target is refused only when every pinned algorithm has been tried and no key matched, and the error names each key the server presented.
- **The user key is the vault item's key.** Its type, whatever the item or KV secret holds, must be one the profile allows: any type in the `compatible` row under `compatible`, ECDSA P-384 or RSA of 3072 or 4096 bits under `cnsa1`, and `ssh-mldsa87-p384` under `cnsa2`. Bitwarden's SSH key items can hold an ML-DSA key as far as Ferrowarden is concerned: Vaultwarden stores the key as an encrypted string without checking its type, and Ferrowarden reads `ssh-mldsa87-p384` and `ssh-mldsa44-ed25519` private keys in OpenSSH format (checked in #17). Whether the Bitwarden clients can create or import one is not checked. A key whose type the profile doesn't allow is refused before any connection, and the error names the item and the profile.
- **The backend is not aws-lc-rs, except for the ciphers.** russh asks for one backend, and Ferrowarden builds it with `aws-lc-rs`. That backend supplies the AEAD ciphers only. ML-KEM, ECDH and ML-DSA come from RustCrypto crates (`ml-kem`, `p256` and `p384`, `ml-dsa`), and X25519 and Ed25519 from `curve25519-dalek` and `ed25519-dalek`. The key formats, ML-DSA included, are `ssh-key`, which russh 0.66.0 pins at a release candidate (`0.7.0-rc.13`). So the SSH client shares the profile setting with TLS, but not the backend. aws-lc-rs has ML-KEM, so routing the key exchange through it is the change to make if russh supports it later; the [versions table](../cryptography.md#versions) will list these crates when the client lands.
- **What is recorded.** Every run's event carries the key exchange and host-key algorithm that were negotiated, and the cipher of each direction (SSH negotiates client-to-server and server-to-client separately, and under `compatible` they can differ), and a `ferrowarden_ssh_key_exchanges_total{target_class, kex}` counter mirrors the TLS one. Its labels come from the fixed lists above, never a host or a target name.
- **Tests, as for TLS.** Each profile is tested against an in-process russh server built to offer only what a given peer would: OpenSSH 10's defaults, an older OpenSSH with only `sntrup761x25519-sha512@openssh.com`, a classical-only server, and a server with the two CNSA 2.0 hybrids. The tests check what was negotiated against what russh reports, that `cnsa1` and `cnsa2` refuse a server without their algorithms, and that a pinned key or a user key of the wrong type is refused. The test stack's `openssh-server` checks `compatible` against a real OpenSSH.

## Approvals

**As built (#19, part 3).** The kind is `ssh_exec`, in two shapes. A write rule, or any credential that needs approval and has a cap of 0 minutes, gives a **one-shot** approval bound to the exact request (the SHA-384 fingerprint covers key, target and its version, rule, profile, argv, stdin, the effective timeout and the credentials with their vault item ids) and used up by it. Otherwise it is a **grant** scoped to key, credentials, target, the target's version and profile (not to the rule: it covers any read rule of the target that runs with that profile and needs only those credentials, and a write rule always needs a one-shot), so a grant made for a target that has since changed never covers it. A change or a delete **retires the version** the target had: the store removes that version's approvals, grants and unused one-shots under its own lock and keeps the target's live version (one entry for each target, set at start and by every change in commit order, never expiring): a request that was checked against any other version, however long it was delayed, gets `409 ssh_target_changed` instead of opening an approval; a held request woken by the removal gets the same, and so does one woken by an approval the change removed before it could use it. A request that authenticated before its key was revoked or changed, or before the vault was locked, is refused by the same lock (`409 key_changed`, `503`). The removal runs inside the task that saves the change. The argv is shown only for a one-shot and only on the admin API, the admin UI and the link page; events, the notifier, metrics and logs never hold it. A grant and any pending or unused one-shot of the retired version is cleared when the target's version changes or the target is deleted. The gate runs after every other check and before any fetch. Nothing runs yet: a request that passes the gate is answered `ssh_not_available` until #97 and #98; a one-shot approval is used up by it, a grant is not. The `ssh_exec` event carries `approval_result`, `approval_shape` and the approver's attribution. The run path (#97, #98) must still check the target again after the wait, as a forward does, before it connects.

The existing flow is reused: the agent's request is held, the notifier sends the link, an approver answers with a code or signs in, and the request runs. Three kinds:
- **A grant**, for a target, a profile and a credential, for a set number of minutes. It is capped as today.
- **One-shot**: approved for one run.
- **Approving a plan**, which is new and binds the approval to exact content. A rule with `bind_file` means the approval covers:
  - that target, profile and argv;
  - **the SHA-384 of the file named.** The program is never given the path the agent can write to. Instead, `ferrowarden-exec`:
    - copies the file into a new directory that only it can reach (made with `mkdtemp`, mode `0700`, owned by the run user, below a root-owned directory the user can't list);
    - hashes the copy;
    - passes the copy's path in place of the original;
    - removes the copy when the program exits.

    While the copy is in use, no other process of the run user may run:
    - each run user belongs to one target and logs in only through the wrapper (see Targets);
    - runs of one user never overlap (see "One run at a time per run user").

    **After** it holds the user's lock, and before it copies the file, a `bind_file` run checks that **no process of the run user is alive** apart from its own session. A check made before the lock could be outrun by a run that started in between. Holding the lock, it sweeps any leftover itself (as above: no other run can be live now), checks again, and copies the file only if none is left. If a leftover survives the sweep, the run is refused with `unsettled`. So no other run of that user can start or still be running, a daemonised leftover included, while the copy is hashed and read. So the bytes that were approved are the bytes the program reads.

  If the hash of the copy doesn't match the approved hash, the run is refused. The prompt can show what will change, but only if that output is bound to the same bytes:
  - a rule that makes the file (`terraform plan -out=…`, marked `makes_bind_file`) runs, like every run, holding the user's lock;
  - when it ends, `ferrowarden-exec` hashes the file it made and returns that hash with the output;
  - Ferrowarden keeps the scrubbed output under that hash;
  - the prompt for the `apply` shows only the output kept under the hash in the approval's fingerprint. When there is none, it says so and shows no output.

  So an approver never sees one plan's output while another plan is approved. The fingerprint is built the way card approvals are today: exact, consumed by its run, and never a grant.

**Time conditions**, for exec and forwards alike:
- **The approver can choose "not before".** For example, "approve, but only after 02:30". Until that time the agent's retries get `approval_pending` with `runs_after`.
- **A rule, profile or item can name the windows it may run in.** For example, `windows = ["02:00-05:00"]` in a configured zone. Outside a window, the request is refused with a reason and the time it may run.

## Audit

One `ssh_exec` event is written for each request that got past authentication and had a body that could be parsed (an unparseable body is a `request_rejected` event, as for a forward). It holds:
- the target, the rule and the profile;
- the number of arguments after the program, and **no text of argv**: not the arguments, and not the program either. A literal secret in argv (a bare password, a program name that is one, or a token split across two arguments) can't be recognised, so no scrubbing could keep it out of the log. That is why none of argv is recorded: if it were, even a refused request would put such a secret in the log. Once a rule matches, the event records the rule's name and the program as the operator's rule names it, which says what kind of command ran. The exact arguments can go in the encrypted recordings of #35;
- the names of the credentials used;
- the exit code, the duration and the number of bytes;
- the approval attribution (`approval_id`, `grant_id`, `approver`, `via`);
- the hash of the bound file.

It never holds stdin, environment values or output. `ssh_write_file` records the path, mode and size, and the SHA-384 of the template (not of the content). Recordings go to #35, which stays its own milestone item.

## Out of scope for v0.5.0

- interactive shells and PTYs, port forwarding, agent forwarding;
- password authentication to hosts;
- Windows targets;
- output streamed while a run is in progress;
- Ferrowarden running an approved job later by itself (a scheduler). With "not before", the agent retries after the time instead.
- **`sudo` rules** of any kind, read or write, on any host (#106), apart from rules that name `ferrowarden-compose`, which `ferrowarden-exec` runs through sudo itself. Root work, such as Proxmox, goes through the service's HTTP API.
- **Secrets that live on the host,** such as Plex's `Preferences.xml` or `acme.json`. A later design could have `ferrowarden-exec` read a host file into the environment and scrub it from the output before the output leaves the host. For v0.5.0 such a file is a protected path.

## Decisions (agreed 2026-12-02)

1. **Rule syntax:** strings in Claude Code's style, compiled to argv.
2. **Where targets, rules and profiles live:** in the store behind the admin API and UI, with an event for each change, like keys and approvers. A TOML file read at start serves whoever deploys from code, such as Ansible.
3. **`ferrowarden-exec`:** required on every target. The decision of 2026-12-02 allowed plain sshd for rules that use only stdin. The review of this design showed that only the wrapper can check, before each run, that the run user can't reach a protected container's runtime or read a protected file, so plain sshd would leave the hard gate unenforced on those targets.
4. **Time conditions:** "not before" chosen by the approver, plus configured windows. There is no scheduler.
5. **Plan approval with `bind_file`:** in v0.5.0.
6. **Host-side secrets:** later. In v0.5.0 such a file is a protected path.
7. **The hard gate:** no command gets inside Ferrowarden or the vault. It is hard-coded and not configurable.

## Work items

| Issue | What |
|---|---|
| #17, updated | `POST /v1/ssh/exec`: targets, host key pinning, the `ssh` crypto profile class and its algorithm lists, SSH key items from both backends, argv quoting, stdin placeholders, output cap, scrubbing |
| #19, updated | Rules, profiles, protected paths, approval from credentials, `redact` |
| #97 | The hard gate on protected containers: the argv check in Ferrowarden, the check on the host in `ferrowarden-exec`, the `ferrowarden.protected` label in the shipped compose files, and tests that pin both lists |
| #98 | `ferrowarden-exec`: the framed protocol, the forced command, environment from a profile, `pin_env`, the `bind_file` check, `ferrowarden-compose`, `ferrowarden-install`, and their release builds and attestations |
| #18, updated | `POST /v1/ssh/write-file`, with the paths it put secrets in recorded |
| #99 | Plan approval (`bind_file`), and the plan output in the prompt |
| #100 | Time conditions on approvals: "not before" and windows, for forwards too |
| #101 | `redact` rules, for HTTP credentials as well |
| — | The test stack: an `openssh-server` container with `ferrowarden-exec`, two users (ro and rw), and a deploy check |
| — | Docs: an SSH security model section, an operator guide (targets, rules, profiles, host hardening, allow-lists per tool), and the agent skill |
