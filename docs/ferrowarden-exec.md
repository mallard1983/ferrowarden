# ferrowarden-exec

`ferrowarden-exec` is the program that every SSH target runs as its forced command. Ferrowarden connects over SSH, sends it one framed request, and reads the answer; the program is started by `ferrowarden-exec`, never by a shell, with an environment that Ferrowarden built. It is a small Linux program from this repository (`src/bin/ferrowarden-exec.rs`) that does not contain the Ferrowarden server.

**Status.** This page describes the core of the wrapper (#98, part 1). **Ferrowarden does not run commands yet**: `POST /v1/ssh/exec` still answers `501` `ssh_not_available`, and the host checks listed under [What is not checked yet](#what-is-not-checked-yet) are not built. Nothing here is installed by a release yet. The design is in [design/ssh-v0.5.0.md](design/ssh-v0.5.0.md).

## What it is for

- The argument list of a command is visible to `ps`, to process accounting and to audit logs; a secret in it is leaked. The wrapper takes the environment and stdin from the request, so a secret reaches the program without appearing on any command line, and `sshd` shows only `ferrowarden-exec`.
- A run user belongs to one target, and `ferrowarden-exec` is the only thing it can run. The wrapper makes runs of that user one at a time, ends every process a run started, and reports how the run ended.

## The protocol

One request in on stdin, frames out on stdout. The format is `src/ssh/frame.rs`, which both Ferrowarden and the wrapper compile, so they cannot drift apart. Its module comment is the specification: the fields (`argv`, `cwd`, `env`, `stdin` and the required `timeout_ms`), the response frames (`stdout`, `stderr`, `end`, `refused`), the limits, and how the format grows. Ferrowarden sends the run's time limit as `timeout_ms` (1 to 3,600,000, an hour); the wrapper refuses a request without it.

## One run

Every step that fails before the program starts ends with ONE `refused` frame whose reason and message are fixed texts: nothing of the request (argument, variable, path) is ever in a refusal, a log or a panic. The wrapper exits 0 when it sent an `end` frame and non-zero otherwise.

1. **Nothing from the caller's side steers it.** Arguments and `SSH_ORIGINAL_COMMAND` are ignored; no environment variable changes any path. The state directory, the search path and the limits are constants of the binary. (A run user's own processes can execute the binary directly, so nothing the caller controls may move a path.) `SIGPIPE` is ignored, so a closed channel is an error the wrapper handles.
2. **Not dumpable, then not root.** Before a byte of the request is read, the wrapper makes itself non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`); if the host will not let it, the request is refused `host_not_prepared` (the closest reason: the host cannot give the wrapper the protection it needs). A real or effective uid of 0 is refused: `uid0`.
3. **Read the request** from stdin with the default limits (8 MiB, 1,024 arguments, 1,024 variables). A request that is malformed, incomplete, over a limit or without `timeout_ms` is refused `bad_request`.
4. **Check what the request sets.** A variable the wrapper sets itself (`PATH`, `HOME`, `USER`, `LOGNAME`), one of the names Ferrowarden refuses in a profile (`LD_*`, `BASH_ENV`, `GIT_CONFIG*`, `SSH_AUTH_SOCK` and the rest of `ssh::profiles::REFUSED_NAMES`, compared without regard to case), a name set twice, or a `cwd` that is not absolute: `bad_request`. The list is a copy in `src/exec_wrapper/names.rs`, and a test in the server crate fails if it differs from the profiles' list.
5. **Take the run user's lock** (below), waiting up to `timeout_ms`; `target_busy` when it is not free by then. While waiting, a channel that Ferrowarden has closed ends the wait. The lock is held until the end frame (or the refusal) has been written, and is released as the wrapper exits: a run that has marked the user `unsettled` is still the lock's holder while it says so.
6. **Settle any earlier leftover.** Sweep, always, holding the lock (below). A run never starts while a leftover of the user can be alive, whether or not an earlier run recorded anything: the wrapper does not trust the absence of the `unsettled` marker, since the earlier wrapper may have died before it wrote one, or been unable to. Processes of the user left, or a scan that could not be completed: the marker is written (best effort) and the request is refused `unsettled`. None: the marker is removed if it is there, and the run goes on.
7. **Find the program.** An `argv[0]` with a `/` is used as it is. Otherwise it is looked up in the fixed `PATH` only (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), first executable regular file; none is `program_not_found`. The program's `argv[0]` stays as sent.
8. **Start it** with `fork` and `execve`. No shell. The run's time (`timeout_ms`) counts from here, so the wait for the child's report of a failed `chdir` or `execve` has the same deadline, and ends early if the channel closes. At the deadline the report is looked at once more, without waiting: a child that has already exec'd is a started program and goes to the relay, which times it out at once (`SIGTERM` and the grace), and one that has failed gets the refusal its report names. A child with nothing to report by then (stuck in the kernel on a dead mount, say) is sent `SIGKILL`, to its group and to itself, and waited for at most the grace; the run is then reported as timed out (or, if the channel closed, ended without a frame), and the sweep and the marker deal with a child that is still there. In the child: `setsid` (a new session and process group, so the whole run can be signalled), every signal back to its default (Rust ignores `SIGPIPE`, and an ignored signal survives `exec`), the signal mask cleared, stdin, stdout and stderr on pipes, every other descriptor closed, `chdir` to `cwd` (absolute) or the user's home. A `chdir` that fails is `cwd_unavailable`; an `execve` that fails with "no such file" is `program_not_found`, any other failure `exec_failed`. In these cases nothing ran.
9. **The environment** is cleared, then set to: `PATH` (the fixed one), `HOME`, `USER` and `LOGNAME` (from the account database for the uid), `LANG=C.UTF-8` unless the request sets `LANG`, then the request's variables. Values are kept in a buffer that is wiped when the wrapper drops it.
10. **Relay.** The request's stdin is written to the program as it takes it, in the same loop that reads its stdout and stderr (`poll`), so a large input cannot deadlock against a program that writes before it reads. Output goes out as frames of at most 64 KiB, in order within each stream.
11. **End it when it must end.** The program is sent `SIGTERM` to its group, then `SIGKILL` after 10 seconds, and reaped, when:
    - `timeout_ms` has passed since it started (the end frame says `timed_out`); the wrapper does not rely on Ferrowarden closing the channel;
    - the channel closed (a write fails, or `poll` on stdout reports an error or hangup): Ferrowarden is gone, and the wrapper stops relaying output (and stops watching the closed channel, so it sleeps in `poll` while the grace runs out);
    - stdout and stderr together passed the ceiling of 16 MiB. The wrapper sends exactly one byte past it and no more, so the reader sees the ceiling passed and withholds the output whole, as the design says, and the run is ended.

    When the output stops going out (the channel is gone, or the ceiling is passed), the program's stdout and stderr pipes **stay open and are still read; what comes out is discarded**, until the group is gone or `SIGKILL`. Closing them would make the program's writes during its `SIGTERM` cleanup fail with `SIGPIPE` and kill it mid-cleanup.

    Ending a run means the **whole group**, and the wrapper stays in it until the group is gone or the grace is over: a worker that was sent `SIGTERM` after its leader exited has the grace too (the sweep after the run would otherwise `SIGKILL` it mid-cleanup). The leader is observed with `waitid(WNOWAIT)` and not reaped until the last signal is sent, so the group id cannot be reused meanwhile; "the group is gone" is a scan of `/proc/*/stat` for a member of the group that is not a zombie (a zombie leader still counts as a member for `kill(-pgid, 0)`, which therefore cannot say). A channel that breaks after the leader has already exited starts the same `SIGTERM`, grace, `SIGKILL` if members remain. A run that ends by itself, with nothing wrong with the channel, goes straight on: the leader is reaped and the sweep deals with what it left.
12. **Sweep**, still holding the lock (below).
13. **End frame**: the exit code or signal, `timed_out`, `ended_cleanly`. When a run ends the output the program wrote before it ended is still sent.

**A broken stream gets nothing more.** If a write to the channel fails or stalls partway (the deadline passes inside a frame, the reader has gone), the stream may hold half a frame, and anything appended would read as its continuation. The wrapper then writes nothing else, not even the end frame. It ends the run the way it does for a closed channel (a failed write, a stalled write and a hangup that `poll` sees all take the same path): `SIGTERM` to the group, the grace (a program like `terraform` needs it to release its state lock), then `SIGKILL`; it sweeps, writes the marker if the sweep is not clean, and exits non-zero. The reader sees a truncated stream, which is an error, never a valid end.

**The request is not readable by the program ahead of it.** A queued wrapper holds its decoded request (the environment values, stdin) in memory while the previous run's program, which has the same uid, may be running. The wrapper is therefore non-dumpable from its first instruction: another process of the run user can neither `ptrace` it nor open its `/proc/PID/mem`, `environ`, `fd` or `exe` (an open is refused with `EACCES`; root, with `CAP_SYS_PTRACE`, is not stopped, and the wrapper never runs as root). The program the wrapper starts is not affected: `execve` of an ordinary (not set-id) file makes a process dumpable again, so the program can read its own `/proc/self`. Tests check both, in process and over a real `sshd`, including that a program cannot open a queued wrapper's `environ`.

## The state directory

Runs of one user never overlap: every run takes an exclusive `flock` and holds it until the program and the sweep have ended and the end frame (or the refusal) has been written; the descriptor closes as the wrapper exits. The lock is a file the run user cannot unlink or replace: a lock file in a directory that user owns could be removed while a run holds it, and the next wrapper would create and lock a new file, overlapping the first run. So install makes the lock file in a directory of root's (the run user has no write access to it), and the wrapper only opens it. The file belongs to the run user and is mode 0600: with mode 0644 any local user could `flock` it read-only and keep the run user out (`target_busy`), and `flock` needs no write access, so only its owner may open it. The marker is the one thing the wrapper creates as the run user, so it lives in the user's own directory. Install creates:

```text
/run/ferrowarden-exec/               owner root, mode 0755 (no group or other write)
/run/ferrowarden-exec/locks/         owner root, mode 0755
/run/ferrowarden-exec/locks/<uid>    owner <uid>, mode 0600, an empty regular file, one for each run user (install -o <user> -m 0600)
/run/ferrowarden-exec/<uid>/         owner <uid>, mode 0700, one for each run user
/run/ferrowarden-exec/<uid>/unsettled   made and removed by the wrapper
```

`/run` is a tmpfs, so install (or a `tmpfiles.d` entry) makes these at every boot. The wrapper checks, with no link followed, that the top directory and `locks/` are directories owned by root and not writable by group or other, that `<uid>/` is a directory owned by the run user with no group or other access, and that `locks/<uid>` is a regular file owned by the run user, with no group or other access, and a link count of 1; otherwise `host_not_prepared`. The lock file is opened read-only (`flock` needs no write access), never created by the wrapper, without following links and close-on-exec, and the program never inherits it.

A run user can hold its own lock, which only stops its own runs, and can change the mode of its own lock file, which only gets its own next run refused `host_not_prepared`. It cannot unlink or replace the lock (no write access to `locks/`). It can delete its own `unsettled` marker, or put a FIFO or a link in its place, which changes nothing: the wrapper opens the marker without waiting and without following links, and ignores any failure, so a marker that cannot be written never holds the lock or the response. The marker is informational: the marker is informational, a record of what the last sweep found (`ended_cleanly: false`, or a run refused `unsettled`). No decision reads it, because every run sweeps before it starts.

## The sweep

Before every run and after it, while the lock is held, the wrapper looks for processes of the run user (the real uid in `/proc/*/status`) and sends them `SIGKILL`, scanning and killing up to six times (30 ms apart), because a process can fork between the scan and the kill. A process is signalled through a `pidfd` (`pidfd_open`), after its start time (field 22 of `/proc/PID/stat`) and uid have been read again and found as the scan saw them: a pid that was reused since the scan belongs to a new process and is skipped. On a kernel without `pidfd_open` (before Linux 5.3) the same check is made right before a plain `kill`, and the microseconds between the check and the call remain as a race (the new process would also have to be of the same user). Left alone:

- the wrapper's own process, and its ancestors up to and including its **session root** (the forced command can run under the user's shell: wrapper, shell, session root);
- in **another channel** than the wrapper's own (another live SSH session of this user, or another channel on the same connection: OpenSSH forks one child of the session process per session channel, and several channels can share one session process: `MaxSessions`, `ControlMaster`), only the machinery of a run that is **queued for the lock**: the session root, the channel process (the child of the session root), the processes between the channel process and a **wrapper**, and the wrapper itself. **Everything below a wrapper is swept**: the sweeping wrapper holds the lock, so no other wrapper has a running program, and a wrapper with children is one that is past its lock (a run that has ended and is on its way out: its program's leftovers are leftovers). So is anything else in another channel that is neither a wrapper nor an ancestor of one. A queued wrapper is recognised by **name**, not by executable (the binary can be replaced while one waits, and a wrapper's `/proc/PID/exe` is unreadable to the run user because it is non-dumpable): its `Name:` in `status` equals the first 15 bytes (the kernel's `comm` limit) of the sweeping wrapper's own. A leftover can rename itself `ferrowarden-exe`, but then it is exempt only when it sits *directly* in another channel, not below a wrapper; a forced command puts nothing of a run's there, so a program of a run cannot reach that place (a login of the user that an operator allowed can: see the limits below). The wrapper's own descendants reach the wrapper first, so they are never exempt, one that called `setsid` included; a process whose chain reaches the wrapper's own channel process without passing through the wrapper is a leftover of this run's channel and is swept; a session root is exempt itself;
- the user's systemd user manager, if there is one: a process whose parent is pid 1 and whose executable is the root-owned `systemd` (`/usr/lib/systemd/systemd` or `/lib/systemd/systemd`, compared by device and inode), and its direct child `(sd-pam)`. Nothing else under the manager is exempt: **a run user should have no lingering user services; anything started under the manager is swept.**
- zombies, which hold nothing and which only their parent can remove. A thread group whose leader is a zombie is skipped only if every one of its threads is dead too; a live thread makes it a leftover.

A **session root** is a process of the run user whose parent has real uid 0 and a `comm` starting with `sshd` (`sshd`, `sshd-session`, `sshd-auth`), read from `/proc/*/status`. It is membership of a session that decides, not the executable: the post-auth `sshd` session process is not dumpable, so the run user cannot read its `/proc/PID/exe`, and a rule built on the executable would sweep the very session that carries the response. A process of the run user cannot make its parent a root `sshd`, and a daemonised leftover's parent is pid 1 or a subreaper, never a root `sshd*`: a wrapper started by a leftover, and the leftover, are both swept, and so is a process of the user whose parent is root but is `cron`, say.

**Requirement: `authorized_keys` of the run user must be root-owned** (`AuthorizedKeysFile /etc/ssh/authorized_keys/%u`, in a directory and a file that only root can write). If the run user could write its own `authorized_keys`, it could add a key and open SSH sessions of its own, and every process in them would be exempt from the sweep. With root-owned keys, a session of the run user is one that an operator allowed.

A scan that cannot be completed is not a clean one: if `/proc` cannot be opened, or the status of a process cannot be read for a reason other than the process having ended, the sweep reports leftovers remaining. Before a run that refuses it `unsettled`; after a run it makes `ended_cleanly` false. An incomplete scan never removes the marker.

`ended_cleanly` is false when a process remained after the last pass (or the program could not be reaped); the wrapper then creates the `unsettled` marker (best effort: a failed write is no gap, since the next run sweeps before it starts anyway), and each following run is refused `unsettled` for as long as a sweep still finds a leftover. A run user belongs to one target and logs in only through the wrapper, so any other process of it is a leftover, one that daemonised (`setsid`, a double fork) included.

**The limits of the exclusion:** a login of the run user that the operator allowed (a second key for the same user) is exempt for as long as it lasts, and so is whatever it starts: the wrapper cannot tell a leftover started from such a session from the session's own work. Give a run user one key, the forced command, and nothing else.

## Refusal reasons

| Reason | Meaning | Ferrowarden answers |
|---|---|---|
| `uid0` | the wrapper runs as root | 403 `ssh_refused` |
| `bad_request` | unreadable request, over a limit, no `timeout_ms`, a refused or doubled variable name, a relative `cwd` | 502 |
| `host_not_prepared` | the state directory (or the run user's account) is not as install leaves it | 502 |
| `target_busy` | the lock was not free within `timeout_ms` | 409 |
| `unsettled` | a leftover of an earlier run is still alive | 409 |
| `program_not_found` | the program is not on the fixed `PATH`, or not at the absolute path | 502 |
| `exec_failed` | the program was found but could not be executed | 502 |
| `cwd_unavailable` | the run user cannot enter `cwd` | 502 |
| `unsupported_os` | built for an operating system other than Linux (the program only writes this and exits non-zero) | 502 |

`protected_container` is also a reason in the protocol; the wrapper does not give it yet.

## Limits

The request is 8 MiB at most, with 1,024 arguments and 1,024 variables; every length is checked before anything is allocated. Output is 16 MiB (stdout and stderr together) and 64 KiB to a frame. The grace between `SIGTERM` and `SIGKILL` is 10 seconds, and so is the time allowed to write the last frames of a run. `timeout_ms` is at most an hour. A process that the kernel will not let go (it stays in an uninterruptible state after `SIGKILL`) is waited for 5 seconds, then reported as not cleanly ended.

## What is not checked yet

Part 2 of #98 adds, and this part does **not** have:

- the runtime-access check (that the run user cannot reach a container runtime's socket);
- protected paths on the host (that the run user cannot open them) and the protected-container resolution of the hard gate;
- Landlock confinement of the run (a private directory, no write elsewhere) and `no_new_privs`;
- the `sudo -n -l` check, the read rules' `reads` check, bind files and `SSH_AUTH_SOCK`.

Until then the wrapper is the process machinery only. Do not point a target at it.

## Tests and fuzzing

`cargo test` runs the wrapper's tests on Linux (in CI's Ubuntu job; they are `cfg(target_os = "linux")`): real runs through the same entry point the binary uses, in this process, as the user running the tests, with a state directory of their own. A test that runs as root fails, because the wrapper refuses uid 0. The sweep in a test is limited to processes that carry the test's own environment entry, so running the tests never kills another process of your user; the installed binary has no such limit. The sweep's exemptions (what a session root is, our own chain, other sessions' queue machinery and what is swept below a wrapper or beside it, the user manager, a pid that was reused since the scan, and what a leftover wrapper or a zombie leader is) are tested against made-up `/proc` trees, so they do not depend on what runs on the test host.

`scripts/wrapper-ssh-test.sh` is the proof against a real `sshd`, which a made-up `/proc` cannot give (the session process of a real `sshd` is not dumpable, for one). In a Debian container it builds the wrapper, installs it as the forced command of a run user with a root-owned `authorized_keys` and the state directory as install makes it, starts `sshd`, and runs the `#[ignore]`d `ssh_session` tests over `ssh -T`: a normal run, the wrapper non-dumpable while its program is not (and a queued wrapper's `environ` not openable by the program ahead of it), a daemonised leftover swept after the run and a stray swept before it, and sessions queued for the lock behind a run that is held (by barriers, not timing): on separate connections, and as channels of one multiplexed connection (`ControlMaster`), where the queued session shares its `sshd` session process with the run ahead of it. The one queued survives the sweep of the run ahead of it and gets a proper response. Run it with `docker run --rm --init -v "$PWD":/src -w /src rust:1-bookworm bash scripts/wrapper-ssh-test.sh`.

The reader of requests is tested with 100,000 mutated requests (bit flips, truncations, huge length fields, swapped tags) in `cargo test`, and has a `cargo-fuzz` target in `fuzz/` ([fuzz/README.md](../fuzz/README.md)).
