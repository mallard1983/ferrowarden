# ferrowarden-compose

`ferrowarden-compose` (`src/bin/ferrowarden-compose.rs`, `src/compose/`, #98) is a root helper for an SSH target. It runs registered Docker Compose projects on a host that holds protected files, for a run user that has no Docker access of its own.

**Status: in the releases from v0.5.0.** Ferrowarden makes the tickets it needs (a rule `ferrowarden-compose <project> <action>`, approved on its own for each change) and `ferrowarden-exec` starts it; the host archive and the `ferrowarden-host` `.deb` of each release from v0.5.0 on contain it ([ferrowarden-exec.md](ferrowarden-exec.md#installing-the-host-programs-the-deb)). Nothing here is installed or registered for you: the host needs what "What the host needs", below, lists. The reasons behind the rules are in [the design](design/ssh-v0.5.0.md), "Runtime access is root on its host".

## What it is for

A user who can reach Docker is root on that host: they can start a container that mounts `/srv/app` and read `/srv/app/.env` in it. So on a host with protected files, `ferrowarden-exec` refuses every run while its run user has such access. This helper is the way to run Docker work there all the same. The operator registers a project, a person approves `up`, and the helper renders the project, checks what came out, and runs exactly that. The caller gives it a name and nothing else, and gets back the state of each service and nothing else.

It is a boundary of its own. Any process of the run user can call it, through the wrapper or not, and gets the same answer.

## What the host needs

- Linux with Landlock ABI 6 (6.12 or later), as for the wrapper. Without it, `no_landlock`.
- Docker, served by root on `/run/docker.sock`. Podman is not supported.
- The Docker Compose plugin, 2.40 or later, at one of `/usr/local/lib/docker/cli-plugins/docker-compose`, `/usr/local/libexec/docker/cli-plugins/docker-compose`, `/usr/lib/docker/cli-plugins/docker-compose` or `/usr/libexec/docker/cli-plugins/docker-compose`. The helper uses the first of them that exists, and refuses (`compose_unusable`) unless the file is owned by root and not group- or world-writable, and every directory from `/` down to it is owned by root, not group- or world-writable and without an ACL entry that grants others write. On Debian and Ubuntu `/usr/local` and the directories under it are `root:staff` `2775`, so the two `/usr/local` paths fail that check there: use the distribution package's path, `/usr/libexec/docker/cli-plugins`. The helper starts that file itself, not `docker`.
- `ferrowarden-install` set up as [its page says](ferrowarden-exec.md#the-installer-ferrowarden-install): the two share `/etc/ferrowarden-exec/install.pub`, the lock directory `/run/ferrowarden-exec` and the record of written files. The helper also reads the `target <host> <port>` lines of `/etc/ferrowarden-exec/install.conf`: a ticket is taken only when its host and port are those of one of them (`wrong_target`; no file, or one that is not valid, is `host_not_prepared`).
- Every directory a project may bind **writable** on a mount with `nosuid`, and every mount under it too (see [Bind mounts](#bind-mounts)). The [SSH guide](ssh-guide.md#38-compose-projects-for-ferrowarden-compose) shows how.
- `/var/lib/ferrowarden-compose` (root, `0700`).
- `/etc/ferrowarden-exec/compose/`, with one registration per project.
- Optionally `/etc/ferrowarden-exec/compose-docker/config.json`, a Docker client configuration with the registry logins. The directory and the file must be root's.

Every one of these must be owned by root, as must every directory above it, and writable by nobody else; otherwise the answer is `host_not_prepared` (`compose_unusable` for the Compose plugin, above).

Never install it on the host that runs Ferrowarden or the vault.

## The registration

`/etc/ferrowarden-exec/compose/<project>.conf`. The project's name is 1 to 63 lower-case letters, digits and `-`, starting and ending with a letter or digit, and may not contain `ferrowarden`, `vaultwarden`, `openbao`, `bao` or `vault`.

```text
target app-write
write-user fwwrite
directory /srv/app
compose /srv/app/compose.yml
include /srv/app/monitoring.yml
env /srv/app/.env
file /srv/app/tls.key
root /srv/app/conf
data /srv/app-data
```

| Line | How many | Meaning |
|---|---|---|
| `target <name>` | 1 or more | A Ferrowarden target, by its **name** (not its `host`, which is what `install.conf` names), whose tickets may act on the project |
| `write-user <user>` | 0 or 1 | The one account besides root that may be able to change the project's files: a write target's run user, whose every change a person approved. It may not own a directory above a bind source ([Bind mounts](#bind-mounts)) |
| `directory <path>` | 1 | The project directory |
| `compose <path>` | 1 | The compose file |
| `include <path>` | any | Another compose file that it includes or extends |
| `env <path>` | any | `.env`, or an `env_file` |
| `file <path>` | any | The source of a `secrets:` or `configs:` entry |
| `root <path>` | any | Where a bind mount's source may lie. None means the project directory |
| `data <path>` | any | A directory of service data. Also a root; what is in it is not looked at (see [Bind mounts](#bind-mounts)) |

**Every file Compose reads must be listed.** Compose renders the project inside a Landlock domain in which only the listed files, the compose plugin itself and `/dev/null` can be read. Docker ships the plugin as a static program, and then that is all. A plugin that the loader starts (one that names an interpreter, `PT_INTERP`) also gets `/etc/ld.so.cache` and the library directories that exist of `/lib`, `/lib32`, `/lib64`, `/libx32`, `/usr/lib`, `/usr/lib32`, `/usr/lib64`, `/usr/libx32` and `/usr/local/lib`, read and execute, because the loader needs an unknown part of them. A plugin that isn't an ELF program, such as a script, is `compose_unusable`. An `include` or `extends` of a file that isn't listed ends the call with `render_failed`, and so does an `env_file` or `label_file` that the domain doesn't let Compose read. One in a library directory of a plugin that the loader starts can be read, but an `env_file` or `label_file` of any service that isn't a registered `env` input is refused as `file_not_registered`. So what Compose reads into the project is a listed input, but for an `include` or `extends` of a file in a library directory by such a plugin: nothing a host keeps secret is there. A `.env` in the project directory that is not listed is `dotenv_not_registered`, because leaving it out in silence would change what the project means.

The inputs (`compose`, `include`, `env`, `file`) must lie under `directory`, and not in a `data` directory. `directory`, a `root` or a `data` directory may not be `/`, nor be, lie under or hold any of the system directories the installer refuses. A comment is a line that starts with `#`; anything else not understood is `registration_invalid`. An `up` or `pull` also needs every other registration on the host to be valid (`other_registration_invalid`), since the project may not be able to write to any file that one names.

## A call

```text
ferrowarden-compose <project> up|down|pull|start|stop|restart|status
ferrowarden-compose --recheck
```

Every call, `status` included, reads a ticket and the operator's list of protected paths from stdin: `ticket_len: u32`, the ticket, `list_len: u32`, the list (big-endian lengths; at most 16 KiB and 4 MiB).

The ticket names the target, its host and its SSH port (the host name of the target, at most 253 bytes like every host check, and the port, exactly as `write-file` puts them in an install ticket, which is what the installer records a written file under), the action, the project (none for a recheck), the SHA-384, size and revision of the list, a random ID, a validity window of at most 15 minutes and the approval it came from (none for a recheck or a status). It is signed with ML-DSA-87, with the key of the install tickets and a context string of its own, so neither kind can pass for the other. The format is the module comment of `src/ssh/compose_ticket.rs`. The list is `{"protected": ["/srv/app/.env", …]}`, at most 1024 patterns in the grammar of a target's protected paths.

In order, each failure answering `refused <reason>`:

1. The arguments (`usage`), root (`not_root`), the host's files, `install.conf` among them (`host_not_prepared`, `compose_unusable`).
2. Stdin within 30 seconds (`bad_input`); the ticket's structure, signature and window (`bad_ticket`, `bad_signature`, `ticket_expired`, `ticket_not_yet_valid`); the list is the one the ticket names (`list_mismatch`); the ticket is for this project and action (`ticket_mismatch`), for a host and port that `install.conf` has a `target` line for (`wrong_target`), and for a target the registration names (`not_registered`, `registration_invalid`, `wrong_target`; a recheck asks this of every registration). **A `status` ends here**, with the state of the project's services: it takes no lock, its ticket is not spent, and its list is not taken. It changes nothing, so using its ticket again within its few minutes shows only what that ticket already lets one see.
3. Two locks within 30 seconds together (`lock_busy`): the helper's own, exclusively, so calls run one at a time; then `/run/ferrowarden-exec/protected.lock`, shared, so `write-file` writes nothing while the helper works.
4. The clock floor, as in the installer, and the ticket is spent (`ticket_expired`, `ticket_spent`). It stays spent whatever happens after.
5. The list is kept if it is newer than the one held for that target. The helper works from the newest list of every target together. The same revision with another content, and an older revision with another content than the one held, are `list_not_adopted`: the sender hears that the host did not take its list. An older revision with the same content goes on.
6. A [recheck](#the-recheck) of everything the helper has started.
7. The action itself.

The whole call ends after 30 minutes at the latest, and Compose ends with it. `up` may have to pull images, and holds the shared lock meanwhile, so a `write-file` in that time can be refused with `lock_busy`; `pull` first avoids that, since it lets go of the shared lock before it pulls.

**The answer** is `ok` or `refused <reason>`, followed by a line `removed <project> <service>` for each container a recheck removed (a refused call can have removed some) and, after `ok`, a line for each service:

```text
ok
service db running healthy -
service web exited none 1
```

that is, the service, its state, its health and its exit code. A name with any character other than letters, digits, `.`, `_` and `-` is shown as `?`. Nothing Compose or Docker prints is passed on, since it can hold values. It goes to `/var/lib/ferrowarden-compose/compose.log` (root, `0600`), which each call but a `status` empties first (after its ticket is checked).

## What `up` does

1. It reads every registered input. Each must be a regular file with one name, of at most 1 MiB, that only root and the write user can change, as must every directory above it (`input_unusable`, `input_unsafe`).
2. An input that is a **protected file** (one on an operator's list, or one `write-file` wrote) must be a file that `write-file` wrote on this host (the record's target and port are the ticket's host and port, compared exactly; a recheck compares them with the host and port recorded in the generation, see below), and be unchanged since. The [installer's record](ferrowarden-exec.md#the-installer-ferrowarden-install) says so. Otherwise it is `input_not_written_here`: Ferrowarden does not know the values in it, so it could not scrub them.
3. Compose renders the project to JSON, with every profile on, an empty environment, no remote includes, and in the Landlock domain described above (`render_failed`).
4. The values of the protected env files are read the same way: Compose renders a one-service project whose only `env_file` is the file, so there is no second parser that could disagree with Compose's.
5. The rendered project is [checked](#what-a-project-may-contain).
6. The inputs are read again, and must be the same files with the same content (`inputs_changed`; try again).
7. The checked project is stored as a **generation**: a root-only directory under `/var/lib/ferrowarden-compose/generations/<project>/` with the rendered file and copies of the files handed to services as secrets and configs. Every service gets the label `dev.ferrowarden.compose.generation` and loses the `MKNOD` capability (a disk's device file made in a bind mount would hand the disk to a user of the host).
8. `docker compose up --detach --remove-orphans` runs from that file, with a fixed environment (`compose_failed`).

The names of the volumes that services holding a secret mount are kept in `/var/lib/ferrowarden-compose/volumes/<project>` before anything starts.

`start`, `stop`, `restart` and `down` use the stored generation that the project's containers are from, and render nothing (`not_up` when there is none). An `up` that is refused leaves the containers as the recheck before it left them. One that fails once Compose has started (`compose_failed`) is not undone. A generation is deleted when no container of it is left. `down` keeps the named volumes. It removes the networks that the helper made for the project, those of earlier versions too (they carry the label `dev.ferrowarden.compose.network`); one that a container from elsewhere is attached to stays until a later `down`. No action shows logs, the configuration or a shell.

`up`, `start`, `stop`, `restart` and `down` are refused while a container that the helper did not start carries the project's name (`foreign_container`) or mounts one of its volumes (`volume_in_use`).

## What a project may contain

The check is an allow-list at every level: a key, a type or a value that it does not know refuses the call, so a new Compose feature is refused until someone has looked at it.

- **Images** are pinned by digest, `name@sha256:…` (`image_not_pinned`); `build` is refused.
- **No way into another container or the host**: no `privileged`, added capabilities, devices, shared PID, IPC, network, UTS, user or cgroup namespace, host networking, `volumes_from`, other runtime, provider, lifecycle hook, Docker socket, added group, or security option besides `no-new-privileges`. A `sysctls` key must start with `net.`.
- **Volumes** are the project's own, with Docker's `local` driver and no options. An external one, or one with a `name`, is refused.
- **Networks** use the `bridge` driver and no driver options. An external network is allowed, but not one called `host` or `container:…`, and not by its ID: a name of 12 or more hexadecimal digits is refused, because it can be the ID of the host's network (`network_name`).
- **Secrets and configs** come from a registered `file`, or, for a config, from `content`.
- **Logging** drivers are `json-file`, `local` and `none`, which keep the output on the host (`logging_driver`). A service that names none gets the default of the Docker daemon, so where that is another driver every service must name one of these.
- `container_name` may not look like Ferrowarden or a vault, and a project may not set a label that starts with `com.docker.compose.` or `dev.ferrowarden.` (`label_reserved`): not on a service, in its `deploy`, on a network (an external one too) or on a volume.
- **Profiles** are allowed. A service with one is checked like the others, but `up` does not start it, as `docker compose up` does not without `--profile`; the helper has no way to choose one.
- **`oom_score_adj`** is 0 to 1000 (`bad_oom_score_adj`): a negative score would make a container less likely to be killed than the host's own processes.
- At most 200 services and 1000 mounts.

### Services that hold a secret

A service **holds a secret** when

- it is given a protected file as a secret or config, or names a protected env file as its `env_file`;
- a value from a protected env file occurs anywhere in its rendered configuration, whole or inside a longer text such as a URL;
- it shares a named volume with a service that holds one, directly or through others;
- it mounts a named volume that a service holding a secret has had at any time since the volume was made, or it held a secret itself when the project was last brought up (a new container takes over the anonymous volumes of the old one);
- or the helper cannot tell. Every service of the project then counts: when a protected env file has a value shorter than 4 characters, or one with a space, a quote or a backslash in it (Compose may take such a value apart), when such a file is valid only in the `raw` format, and when a compose file is itself protected.

Such a service may have no writable bind mount (`mount_writable_by_secret_holder`) and none that a run user can read (`mount_readable_by_run_user`). Its data goes in named volumes, which no user of the host but root reads, and which the helper remembers: to give such a volume to a service with a writable bind mount, remove the volume first (as root, with `docker volume rm`). A service that only used to hold a secret is free of it after a `down`.

It also may not run as a run user of the host (`user_is_run_user`), because that user could read its environment and its files through `/proc`. The helper sees a number in `user:`. **It does not see a user's name, the user an image sets, or one a program in the container changes to** (`PUID=1000`, say). Give the run users of the host ids that no image uses. A run through `ferrowarden-exec` cannot read such a process in any case: its Landlock domain keeps it from every process outside the run.

A value from a protected env file may not be in a name that others see: a service, container, host, network, volume or image name, a label's key, a port (`secret_in_name`), or a top-level `x-` section (`secret_in_top_level`).

The search finds a value as it is. One that the project's author encodes, or writes out in pieces, is not found. That file is changed only by a person or through an approved write.

### Bind mounts

A source must exist (`mount_source_missing`), lie under one of the registration's roots (`mount_outside_roots`), and be reached with no link on the way (`mount_source_unsafe`).

**Every directory above a source must be root's, and nobody else may be able to change it: not by its owner, its mode or an ACL** (`mount_parent_not_root`). That goes for the write user too. Docker opens the source by its name and follows a link, at every start, so whoever can change a directory above it could put a link to `/` there. The source itself may belong to the write user, and what is in it: only its name must be out of reach. With `root /srv/app/conf` and a bind of `/srv/app/conf/html`, `/srv`, `/srv/app` and `/srv/app/conf` must be root's.

**v0.5.0 let the write user own those directories.** If it does on your host, change the layout before you install a later version, because the first call or recheck after that removes the containers of such a project:

1. Find who owns what is above each source: `namei -l /srv/app/conf/html`.
2. Give those directories to root, writable by nobody else: `chown root:root /srv/app /srv/app/conf && chmod 0755 /srv/app /srv/app/conf`. Look for links there that you didn't make.
3. The write user can keep its files, such as `compose.yml`, and the sources themselves. In a directory that is root's it can change a file, but can't make one or rename another over it. A tool that replaces files that way needs a directory of its own for the inputs, with no bind source below it.

If the containers are gone already, do the same and run `up`.

A source may not

- be, hold or lie in a protected path, under any name that the host's mounts give it (`mount_protected`), nor a system directory or one of the helper's own (`mount_system`). A path that goes through a link counts where it leads too: with `/home` a link to `/srv/home`, no source may be in `/srv/home`. A pattern with a wildcard is only matched against names, so write it for the real path;
- be named by a systemd unit, a cron entry or a sudoers entry (`mount_run_by_system`). This is a search for the path in those files, so a comment counts;
- lie inside a directory that another mount lets a container write to (`mount_in_writable_mount`): a process there could put a link in its place. Every container that is there counts, running or stopped: those of other projects, and those of this project's earlier versions, which run on until Compose has replaced them (an `up` that was cut short can leave some too). So a version that binds a directory inside one the running version can write to, or that can write to one that holds a directory the running version binds, is refused until a `down`. A version that keeps the directories of the last one isn't;
- hold a registered input, of this project or another, unless it is read-only (`mount_covers_input`). `up` is refused with the same reason while a container of another project or of an earlier version of this one, running or stopped, can write to one of this project's inputs;
- hold anything that a run user other than the write user can change (`mount_changeable_by_run_user`), or a socket, pipe or device (`mount_special_file`). To see that, the helper looks at every file in it, up to 200,000 in all (`mount_tree_too_big`);
- be writable when it is not on a `nosuid` mount, or when any mount under it that the path reaches is not `nosuid` (`bind_not_nosuid`; a mount hidden under another, which a bind cannot show, does not count). A container that can write to a directory of the host can leave a program there that is set-user-ID root, or has a file capability. A run of `ferrowarden-exec` could not use it (every run is `no_new_privs`), but an operator's login or another service of the host could. On a `nosuid` mount the kernel ignores both. The helper reads the flag of the mount itself in `/proc/self/mountinfo` (an option of the file system does not count), for the mount the source is on, for every mount below it, and for every other name the host has for the same files: another mount of the same file system that shows them, such as the disk a `nosuid` bind was made from (a program left in `/srv/app/data` would run set-user-ID from `/mnt/disk/data` if `/mnt/disk` were mounted without the flag), where a walk reaches it. A read-only bind needs none. The flags are read at every call and every recheck; a remount without `nosuid` made between the check and the start of the containers, or between two rechecks, is found by the next recheck.

The look at every file (`mount_changeable_by_run_user`, `mount_special_file`, `mount_tree_too_big`) is skipped for what lies in a `data` directory, which services change as they run; the `nosuid` check is not. **By a `data` line the operator states that no run user can change or plant files in there in a way that matters to the services.** Everything else on this list still applies to it.

## The recheck

Before every action, and as a call of its own with `--recheck`, the helper looks at every generation that has containers, of every project. It removes the containers, running or stopped, of each one that would now be refused because

- a protected path, or what a link in one leads to, is now in, above or under one of its bind sources (so don't protect a path in a directory where someone you don't trust can make a link), or
- the source of one of its writable binds, a mount under it, or another name of its files, is no longer `nosuid`, or
- a bind source, or a directory above it, is a link now (`mount_source_unsafe`), or someone other than root can change a directory above it (`mount_parent_not_root`). Each source is walked to again without following a link. One that is gone is left alone, since only root could put something in its place, or
- a file it was made from has become protected since, or is protected and no longer one that Ferrowarden wrote. This is judged by the host and port that the generation's own `up` or `pull` ticket named, which the generation records, and not by those of the ticket of the call that rechecks: one machine listed under two host names would otherwise lose a generation to a recheck made through the other name. A generation record without a host (made by a build from before this field) cannot be read, and is treated as any unreadable record is: nothing is removed by it, the call ends with the fault once the others are checked.

So a change to the protected list reaches containers that already run. The generation stays until the next `up` or `down` (or, when its project is no longer registered, until the next recheck). A project that cannot be checked (`recheck_incomplete`, or another reason that says what is wrong) keeps its containers, and the call is refused once the other projects are checked. Their containers may have been removed by then; a refused call lists what it removed. A recheck does not look again at who can change the files in a mount: that was settled when the project came up. A `start` or `restart` whose containers the recheck of the same call removed is refused with the reason it removed them for.

**A file of a running project that becomes protected therefore takes the project down at the next call**, whether the operator lists it or `write-file` writes it for the first time. The containers were started with what was in the file before, which Ferrowarden may not know, and their services were not checked as ones that hold a secret. Its volumes stay. Bring it up again with `up`, which needs the file to be one that `write-file` wrote. Writing a new version of a file that was protected already removes nothing.

## From Ferrowarden

A target runs a project through a rule with exactly these three words, and the agent sends them as the command of [`POST /v1/ssh/exec`](api-reference.md#post-v1sshexec):

```json
{ "allow": "ferrowarden-compose app up" }
```

The program is written without a path, and nothing in the rule may be a wildcard. The rule takes no profile, stdin, `reads`, `prepare` or plan file. Every action but `status` needs a write rule, and every call of one is approved on its own. The key that signs the tickets is the one of `write-file` (the install key); without it, a change is refused (`ssh_compose_unavailable`) before anybody is asked, and a `status` is refused with the same reason.

A `status` gets a ticket too, which nobody approves. It names the target, so the run of one target cannot read a project registered only for another, as a call by the bare project name could. The helper does not spend it, since it changes nothing.

`ferrowarden-exec` does not start the helper as a program of the run. After its usual checks of the host it runs `sudo -n /usr/local/sbin/ferrowarden-compose`, gives it the ticket and the list, and passes on the answer only if every line of it has the form above. So the host needs one sudoers entry for the run user:

```
agent-w ALL=(root) NOPASSWD: /usr/local/sbin/ferrowarden-compose
```

The entry gives a program of the run user nothing: every run is `no_new_privs`, so `sudo` cannot raise it, and without a signed ticket the helper does nothing at all, `status` included.

A `status` goes through the wrapper's checks for its target like any run. On a read target these refuse a run user that can reach any container runtime, its own rootless one included.

**The list** that goes with a ticket holds the `protected_paths` of **every** target with the same host name, whatever its user. Give the targets of one host the same `host`: two names for one machine are two hosts to Ferrowarden. Paths that `write-file` wrote are not in it, since the host's installer keeps its own record of them.

The answer is scrubbed of the values `write-file` wrote on the host, as all output is, and is never redacted by the rules of the items or the profile. An answer whose first line a scrub changed cannot be read, and is taken as no answer.

**When there is no answer** (`ssh_compose_unknown`), the project may have changed. A client that hangs up does not stop the helper. A timeout does, so give a `timeout_secs` only if the action surely fits in it.

### When the protected paths change

Ferrowarden sends a `--recheck` with the new list by itself, to every target that has a rule that changes a project. It does so after every change to an SSH target that changes the list of the host, and once after each start. `ferrowarden-exec` hands a recheck to the helper right after it takes the run user's lock, before the checks of the host that are about what a run could reach: a path that has just become protected and that the run user can still open must not keep its containers running. Nobody approves it, and the time windows of the target's key do not apply: it follows from the operator's own change and can only take containers away.

**The change is saved at once and does not wait for the recheck.** Until the host has answered, containers that were started before can still have a newly protected path mounted. The target's [`compose_recheck`](api-reference.md#get-v1adminsshtargets) says `pending`, `done` or `failed` with the reason. A recheck that fails is tried again after a minute, then after twice as long each time, up to an hour. It needs the vault unlocked and the target's key to be a write key. Each one is an [`ssh_compose_recheck` event](events.md).

A target that loses its last such rule gets one more recheck when that change also changed the list of its host, and then no more. A deleted target gets none. The host keeps the last list each target was sent, and works from all of them together, so a path stays protected on the host after the target that protected it is gone.

## What it does not protect against

- **Root**, and a person who approves a write that changes the project. The helper shows that a project follows the rules above, not that its images are harmless: a service that holds a secret can send it anywhere it can connect to.
- **An edit by hand during a call.** Root's own edits are noticed by the file's inode, change time and hash, not prevented. Stop the project first.
- **A container that root starts** while the helper works.
- **Docker's own state.** Whoever can read `/var/lib/docker` or talk to the Docker socket sees every value.

## Reasons

Besides the reasons above, a wrong shape under a service key is `bad_<key>` (`bad_ports`, `bad_environment`), and most refused keys have a code of their own (`privileged`, `namespace_shared`, `volume_external`). The lists are `reason` in `src/compose/mod.rs`, `docker.rs`, `hostfs.rs` and `policy.rs`, and `BAD` in `src/compose/policy/shape.rs`. A reason never holds anything of the project or the host.

## Tests

`cargo test --bin ferrowarden-compose` (Linux) runs the unit tests: the rules on a rendered project against a fake host, the file checks in temporary trees, the registration, the list, the ticket and the generations.

`bash scripts/compose-helper-test.sh` runs the whole helper as root with the real Docker Compose and a real Docker daemon, in a throwaway container with a daemon of its own (`docker/compose-helper-test.Dockerfile`, `src/compose/run/e2e.rs`). It brings a project with a secret up and down, replays a ticket, tries the ways out that the rules close, changes the protected list under a running project, and puts a foreign container in its way. The container is privileged, since a daemon inside a container needs that. CI runs it in the unit test job.
