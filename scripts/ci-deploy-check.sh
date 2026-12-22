#!/usr/bin/env bash
# scripts/ci-deploy-check.sh
#
# The deploy check (docs/cicd.md): brings up the USER-FACING docker-compose.yml
# the way a person does, checks it, checks an in-place upgrade from the
# previous release, brings up examples/kv/docker-compose.yml (Ferrowarden in
# front of an external OpenBao) the way docs/deploy-kv.md says, and checks an
# in-place upgrade of that example from the previous release.
#
#   scripts/ci-deploy-check.sh [all|fresh|ml-dsa|upgrade|kv|kv-upgrade]   (default: all)
#
# fresh    A copy of this checkout, prepared as README.md and docs/setup.md say:
#          TLS certificate, secret files, a Vaultwarden account with signups on,
#          its API key, then `docker compose up -d`. Checks:
#            1. every long-running service is healthy; internal-certs exited 0
#            2. GET /v1/admin/status: vault_backend "native", locked false
#            3. a seeded credential is substituted by /v1/forward (the mock API
#               received the value; nothing is printed but ok or FAIL)
#            4. the containers' environments hold *_FILE paths, never a secret
#            5. read_only, cap_drop, no-new-privileges, user (and the limits)
#               are applied as `docker compose config` says the file declares
#            6. Vaultwarden is reachable only through traefik: from
#               vault-internal its own port is not, https://vaultwarden
#               negotiates X25519MLKEM768, SecP384r1MLKEM1024 and
#               MLKEM1024 and passes
#               GET /alive through, and the web vault answers on its port
# ml-dsa   The same fresh deploy with PKI_ALGORITHM=ml-dsa-87 and the web vault
#          on a certificate of its own (VAULTWARDEN_WEB_CERT_DIR), as docs/tls.md
#          says: the same checks, the vault connection with the ML-DSA-87
#          certificate, the web vault with its own. Ferrowarden runs with the
#          cnsa2 profile on the vault class (tests/deploy-check/cnsa2-vault.yml),
#          so the unlock and the forward go through pure ML-KEM-1024.
# upgrade  The previous release (UPGRADE_FROM_TAG below) in a second copy:
#          prepared per ITS README, built, started, a credential seeded and an
#          agent key made. Then the directory gets this checkout's files (the
#          volumes, secrets/, certs/ and .env stay), the documented Upgrading
#          steps are applied (CHANGELOG.md: pull, `docker compose up -d
#          --build`), and it checks: healthy, unlocked, the same agent key
#          works, the credential still substitutes, the internal CA was kept
#          and the vault certificate verifies against it.
# kv       examples/kv/docker-compose.yml, unmodified, in front of a throwaway
#          OpenBao (the image the test stack uses) that is NOT in dev mode: raft
#          storage, TLS from a CA generated here, initialised and unsealed here.
#          The store is configured by the commands of docs/deploy-kv.md
#          themselves: the script extracts the shell blocks the guide marks
#          (`<!-- deploy-check: NAME -->`) and runs them in the OpenBao
#          container, with the policy files of examples/kv/policies/ as they
#          are. The only change to the text is the API's address (the guide's
#          example API becomes the check's mock). Checks:
#            1. ferrowarden and the store are healthy
#            2. GET /v1/admin/status: vault_backend "kv", locked false
#            3. the admin UI answers its sign-in page, for the store
#            4. a secret seeded by the guide is substituted by /v1/forward (the
#               mock API received the value; only ok or FAIL is printed)
#            5. the container's environment holds *_FILE paths, never a secret
#               (the role ID, the secret ID, the admin key)
#            6. read_only, cap_drop, no-new-privileges, user and the limits are
#               applied as `docker compose config` says the file declares
#            7. "Turning on create and rotate": the guide's steps, .env set to a
#               managed prefix, `docker compose up -d`: the startup check
#               passes and the status says the managed prefix is usable
# kv-upgrade
#          The previous release's examples/kv (UPGRADE_FROM_TAG), in front of a
#          throwaway OpenBao of its own, prepared as the kv stage does, with
#          the commands of THAT release's docs/deploy-kv.md. Built, started,
#          an agent key made, and its listing and a forward checked. Then the
#          directory gets this checkout's files (the volumes and examples/kv's
#          secrets/, certs/, ca/ and .env stay), the documented upgrade is
#          applied (`docker compose up -d --build`), and it checks: healthy,
#          status kv and unlocked, the same agent key lists and forwards the
#          secret, and checks 5 and 6 of kv (*_FILE environments, hardening).
#
# Everything runs in copies in a temporary directory, under Compose projects of
# their own (ferrowarden-deploy-check, ferrowarden-deploy-check-upgrade,
# ferrowarden-deploy-check-kv and ferrowarden-deploy-check-kv-upgrade), so it
# cannot touch the test stack
# (ferrowarden-test) or a real deployment. The projects are removed with
# `down -v` on success and on failure; no other project is ever named. A stage
# fails if its project is not gone before it starts or after it ends. The
# names are fixed, so one deploy check runs at a time per Docker daemon: a run
# takes a lock (the container ferrowarden-deploy-check-lock, never started,
# labelled with the run's machine, PID, the PID's start time and its process
# group). A second run refuses to start while the holder is alive, rather
# than remove the first one's projects; a lock whose holder is gone with the
# processes it started (a killed run, on this machine) is cleared, with the
# dead run's projects, by the next run, which waits for such processes first.
# See take_lock.
# Secrets are generated here, kept in shell variables and
# files in the temporary directory, and never printed. On failure the logs of
# the containers are printed, unless one holds a generated secret value.
#
# Needs: docker with Compose v2, git, openssl, curl, tar and python3 (or
# python). On Linux, sudo for the chown 999:999 step the docs prescribe. Works
# in Git Bash with Docker Desktop (no chown there, as the docs say; the lock's
# process check uses Windows' own powershell.exe and reg).
#
# Environment:
#   DEPLOY_CHECK_UPGRADE_FROM   the tag the upgrade starts from (default below)
#   DEPLOY_CHECK_FRESH_PORTS    "<ferrowarden>:<web vault>" host ports (default 3110:8453)
#   DEPLOY_CHECK_UPGRADE_PORTS  the same for the upgrade project (default 3111:8454)
#   DEPLOY_CHECK_KV_PORTS       "<ferrowarden>:<admin UI>" host ports of the kv project (default 3112:3113)
#   DEPLOY_CHECK_KV_UPGRADE_PORTS  the same for the kv-upgrade project (default 3114:3115)
#   DEPLOY_CHECK_OPENBAO_IMAGE  the store's image (default: the test stack's KV_SERVER_IMAGE default)

set -Eeuo pipefail
# With pipefail, never end a pipeline in `grep -q`: grep exits at the first
# match, the writer can then die of SIGPIPE, and the pipeline fails although
# the line was there. Read all of the input instead: `grep ... > /dev/null`.

# The run's ID, in the environment from the first exec on. A dead run's
# processes are told apart from other processes of its group (a wrapper's
# other jobs) by FERROWARDEN_DEPLOY_CHECK_RUN in /proc/PID/environ, which
# shows the environment a process was exec'd with: a subshell forked after an
# `export` would not show it. So the script re-execs itself once, with the ID
# exported, before it starts any other process. The re-exec is keyed to this
# shell's PID (exec keeps it): an ID inherited from another environment (a
# shell that ran the script, a nested run) is never reused, so two runs never
# share an ID.
if [ "${FERROWARDEN_DEPLOY_CHECK_EXEC:-}" != "$$" ] || [ -z "${FERROWARDEN_DEPLOY_CHECK_RUN:-}" ]; then
    FERROWARDEN_DEPLOY_CHECK_RUN="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    export FERROWARDEN_DEPLOY_CHECK_RUN
    export FERROWARDEN_DEPLOY_CHECK_EXEC="$$"
    exec "$BASH" "$0" "$@"
fi
case "$FERROWARDEN_DEPLOY_CHECK_RUN" in
    ???????????????? ) case "$FERROWARDEN_DEPLOY_CHECK_RUN" in *[!0-9a-f]*) echo "bad run ID" >&2; exit 1 ;; esac ;;
    *) echo "bad run ID" >&2; exit 1 ;;
esac

# Names the command that failed (as written, never with its expanded values).
trap 'printf "[deploy-check] error at line %s: %s
" "$LINENO" "$BASH_COMMAND" >&2' ERR

# ── Settings ──────────────────────────────────────────────────────────────────

# The release the upgrade starts from: the PREVIOUS release. Bump it at every
# release (to the version just released), and say so in the release notes'
# checklist; docs/cicd.md ("Deploy check") says the same.
UPGRADE_FROM_TAG="${DEPLOY_CHECK_UPGRADE_FROM:-v0.6.0}"

FRESH_PROJECT="ferrowarden-deploy-check"
MLDSA_PROJECT="ferrowarden-deploy-check-ml-dsa"
UPGRADE_PROJECT="ferrowarden-deploy-check-upgrade"
KV_PROJECT="ferrowarden-deploy-check-kv"
KV_UPGRADE_PROJECT="ferrowarden-deploy-check-kv-upgrade"
FRESH_PORTS="${DEPLOY_CHECK_FRESH_PORTS:-3110:8453}"
MLDSA_PORTS="${DEPLOY_CHECK_MLDSA_PORTS:-3116:8455}"
UPGRADE_PORTS="${DEPLOY_CHECK_UPGRADE_PORTS:-3111:8454}"
KV_PORTS="${DEPLOY_CHECK_KV_PORTS:-3112:3113}"
KV_UPGRADE_PORTS="${DEPLOY_CHECK_KV_UPGRADE_PORTS:-3114:3115}"

SETUP_IMAGE="ferrowarden-deploy-check-setup:local"
MOCK_IMAGE="ferrowarden-deploy-check-mock-api:local"

# The vault account of the check (a throwaway; the .test domain never resolves).
export SETUP_EMAIL="deploy-check@ferrowarden.test"
# The seeded credential: the item's name, and the URL it may be sent to.
CRED_NAME="deploy_check_token"
CRED_URI="https://mock-api:7443"
# What the agent writes in a placeholder, and the name the listing has. The
# same for the native stack; the kv stage's secret is in a folder, and a name
# with a slash is quoted (docs/kv-backend.md).
CRED_REF="$CRED_NAME"
CRED_LISTED="$CRED_NAME"

# Git Bash would rewrite /paths in the arguments of the docker command.
export MSYS_NO_PATHCONV=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OVERRIDES="$ROOT/tests/deploy-check"

# ── Output and failure ────────────────────────────────────────────────────────

say()  { printf '[deploy-check] %s\n' "$*"; }
ok()   { printf '[deploy-check]   ok: %s\n' "$*"; }
fail() { printf '[deploy-check]   FAIL: %s\n' "$*" >&2; exit 1; }

# ── Tools ─────────────────────────────────────────────────────────────────────

for tool in docker git openssl curl tar grep; do
    command -v "$tool" > /dev/null 2>&1 || { echo "$tool is required" >&2; exit 1; }
done
PYTHON=""
for candidate in python3 python; do
    if command -v "$candidate" > /dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(0)' > /dev/null 2>&1; then
        PYTHON="$candidate"
        break
    fi
done
[ -n "$PYTHON" ] || { echo "python3 is required" >&2; exit 1; }
docker compose version > /dev/null 2>&1 || { echo "docker compose (v2) is required" >&2; exit 1; }

# Python for JSON. Windows Python writes \r\n; the caller must not see the \r.
py() { "$PYTHON" "$@" | tr -d '\r'; }

# The path as the native docker, curl, openssl and python executables take it.
hostpath() {
    if command -v cygpath > /dev/null 2>&1; then
        cygpath -m "$1"
    else
        printf '%s' "$1"
    fi
}

is_linux() { [ "$(uname -s)" = "Linux" ]; }

# Run as root, when the docs' sudo steps need it (Linux; not as root already).
as_root() {
    if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

# ── Temporary directory, secrets registry, cleanup ───────────────────────────

WORK="$(mktemp -d)"
chmod 700 "$WORK"
# Every generated secret value, one per line, for the "never printed" and
# "never in an environment" checks (grep -F -f). Never printed.
SECRET_VALUES="$WORK/secret-values"
: > "$SECRET_VALUES"
chmod 600 "$SECRET_VALUES"

ACTIVE_PROJECTS=()

# One deploy check at a time per Docker daemon: the project names are fixed,
# and a stage removes a project of its name before it starts, so a second run
# would tear down the first one's. The lock is a container of this name, made
# and never started (the daemon reserves a container name atomically: a second
# create with it fails). Its image is an empty one built here (FROM scratch, no
# pull). The container's labels say which run holds it: the run's random ID,
# the machine, the PID of the script's top-level shell, that process's start
# time, and its process group (with the user and the process runtime).
#  - A run whose create succeeded but whose answer was lost finds its own run
#    ID on the lock and keeps it.
#  - The holder of a lock is dead when it is on this machine, its process is
#    gone (no such process, or the PID now belongs to a process with another
#    start time: a reused PID; a zombie, killed but not reaped, has exited),
#    and so are the processes it started (a killed
#    shell's `docker compose` child can still be changing a project): no
#    process is left in its process group that carries its run ID in
#    FERROWARDEN_DEPLOY_CHECK_RUN (every process a run starts inherits it), or
#    whose environment cannot be read, other than the checking run's own
#    (Linux: /proc; Git Bash: its own process table, `ps -a`, which also lists
#    the Windows programs it started, such as docker.exe, and their
#    /proc/PID/environ; exited (zombie) members are not counted), and, on
#    Windows, no Docker program is left that docker.exe started and that Git
#    Bash does not list (native_orphans). While the shell is gone but such processes are left,
#    the next run waits for them (up to LOCK_DRAIN_WAIT seconds per lock,
#    then stops). The machine includes, on Linux, the PID namespace. A dead
#    holder's lock is removed by its container ID (never by name, so a lock
#    another run took meanwhile is never removed) and the run takes the lock
#    with a create of its own (atomic, as above).
#  - A lock whose holder is alive, cannot be checked (on another machine, or a
#    process whose state cannot be read), or carries no holder (an older
#    script): the run stops and says so. A lock's age is never taken as proof
#    that its run stopped: a suspended run can be old.
#  - Every run, once it holds the lock, removes any of the five deploy-check
#    projects that exists: no live run can be using them, so they are a dead
#    run's leftovers (whichever run gets the lock, even one that never saw the
#    dead lock).
#  - The lock is released by container ID. Everything that removes a
#    project's containers or volumes, and every Compose call, first checks the
#    lock is still this run's, and does nothing if it is not.
LOCK_CONTAINER="ferrowarden-deploy-check-lock"
LOCK_IMAGE="ferrowarden-deploy-check-lock:local"
LOCK_DRAIN_WAIT=900
# This run's ID: in the environment since the re-exec at the top, so every
# process the run starts, forked subshells included, carries it.
RUN_ID="$FERROWARDEN_DEPLOY_CHECK_RUN"
LOCK_ID=""

is_windows() { case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) return 0 ;; *) return 1 ;; esac; }

# The machine the script runs on, as far as its process IDs go. Windows (Git
# Bash): the MachineGuid of the registry. Linux: /etc/machine-id (or D-Bus's
# copy), else the host name, and the PID namespace (a container and its host
# see different PIDs: a run in one cannot check a run in the other). A PID
# namespace that cannot be read makes the identity this run's own, so no
# other run's holder is ever judged from here.
machine_id() {
    local id="" ns=""
    if is_windows; then
        id="$(reg query 'HKLM\SOFTWARE\Microsoft\Cryptography' /v MachineGuid 2> /dev/null \
            | tr -d '\r' | awk '$1 == "MachineGuid" { print $3 }')"
        printf 'windows:%s' "${id:-$(hostname)}"
    else
        id="$(cat /etc/machine-id 2> /dev/null || cat /var/lib/dbus/machine-id 2> /dev/null || true)"
        ns="$(readlink "/proc/$$/ns/pid" 2> /dev/null || true)"
        printf '%s:%s:%s' "$(uname -s | tr 'A-Z' 'a-z')" "${id:-$(hostname)}" "${ns:-unreadable-$RUN_ID}"
    fi
}

# The operating system's PID of a shell PID. In Git Bash, $$ and $! are MSYS
# PIDs, which only that MSYS runtime knows (and `kill -0` only takes those):
# the Windows PID is in /proc/PID/winpid.
native_pid() {
    if [ -r "/proc/$1/winpid" ]; then tr -d '\r\n' < "/proc/$1/winpid"; else printf '%s' "$1"; fi
}

# Whether a Linux process (or, with a leading "-", process group) exists, by
# kill -0: "yes", "no" (ESRCH only) or "unknown" (any other error, such as
# EPERM for another user's process). Not /proc alone: with hidepid, another
# user's live process has no /proc entry.
linux_exists() {
    local out
    if out="$(export LC_ALL=C; kill -0 -- "$1" 2>&1)"; then
        echo yes
    else
        case "$out" in *"No such process"*) echo no ;; *) echo unknown ;; esac
    fi
}

# The start time of the process with that native PID: a token that differs for
# a different process with the same PID. Prints "none" if there is no such
# process, "unknown" if it cannot be told (the holder then counts as alive).
# Linux: the boot ID and the starttime field of /proc/PID/stat (clock ticks
# since boot; the fields after the command name, which may hold spaces, are
# taken from the last ")"). Windows: the process's creation time from
# Get-Process (UTC ticks); a process that exists but whose start time cannot
# be read (another user's, elevated) is "unknown".
proc_start() {
    local pid="$1" out boot
    case "$pid" in '' | *[!0-9]*) echo unknown; return ;; esac
    if is_windows; then
        out="$(powershell.exe -NoProfile -NonInteractive -Command \
            "\$p = Get-Process -Id $pid -ErrorAction SilentlyContinue; if (-not \$p) { 'none' } else { try { \$p.StartTime.ToUniversalTime().Ticks } catch { 'unknown' } }" \
            2> /dev/null | tr -d '\r' | tail -n 1)" || out=""
        case "$out" in none | unknown) echo "$out" ;; '' | *[!0-9]*) echo unknown ;; *) echo "win:$out" ;; esac
    elif [ -r /proc/self/stat ]; then
        # Without the boot ID a start time cannot be told from one of another
        # boot: nothing is recorded or compared then.
        boot="$(cat /proc/sys/kernel/random/boot_id 2> /dev/null || true)"
        if [ -z "$boot" ]; then echo unknown; return; fi
        local line rest
        if read -r line < "/proc/$pid/stat" 2> /dev/null && [ -n "$line" ]; then
            rest="${line##*) }"
            set -- $rest
            # $1 is the state: a zombie (Z) or dead (X) process has exited,
            # though an unreaped one keeps its /proc entry and start time.
            # Stopped (T, t) is alive.
            case "$1" in Z | X) echo none; return ;; esac
            case "${20:-}" in '' | *[!0-9]*) echo unknown ;; *) echo "$boot:${20}" ;; esac
        else
            case "$(linux_exists "$pid")" in no) echo none ;; *) echo unknown ;; esac
        fi
    else
        echo unknown
    fi
}

# The process table as "PID PPID PGID STATE" lines, for the process group
# check. Linux: /proc/PID/stat (the fields after the command name, which may
# hold spaces, are taken from the last ")"); STATE Z or X is a process that
# has exited (an unreaped zombie keeps its entry). Git Bash: its own `ps -a`
# (MSYS PIDs and groups; it lists the Windows programs it started too, but
# not the programs those start: see native_orphans); no STATE there.
proc_table() {
    local f line rest
    if is_windows; then
        # A row may start with a status letter (S stopped, I waiting for input,
        # O owning the console) before the PID.
        ps -a 2> /dev/null | awk 'NR > 1 { f = ($1 ~ /^[SIO]$/) ? 2 : 1; if ($f ~ /^[0-9]+$/) print $f, $(f + 1), $(f + 2) }'
    else
        for f in /proc/[0-9]*/stat; do
            read -r line < "$f" 2> /dev/null || continue
            rest="${line##*) }"
            set -- $rest
            printf '%s %s %s %s\n' "${f//[!0-9]/}" "$2" "$3" "$1"
        done
    fi
}

# This run's process group, as the lock records it: "<runtime>:<uid>:<pgid>".
# The runtime is "linux", or "msys:<the Git Bash root>" (another MSYS runtime
# has another process table); a different user's processes may be hidden
# (Linux hidepid), so a holder of another user cannot be checked.
my_group() {
    local pgid
    pgid="$(proc_table | awk -v p="$$" '$1 == p { print $3 }')"
    [ -n "$pgid" ] || return 0
    if is_windows; then
        printf 'msys:%s:%s:%s' "$(cygpath -m / 2> /dev/null)" "$(id -u)" "$pgid"
    else
        printf 'linux:%s:%s' "$(id -u)" "$pgid"
    fi
}

# Whether the processes of a holder whose shell is gone are gone too: "alive"
# if a process of its group is left that is the dead run's: one that is not
# this run's own (not one of the processes that started this run, since a
# rerun from the same shell shares the group, and not one this run started,
# whose parent chain reaches it; a dead run's orphans were given another
# parent, init or a subreaper, so theirs does not), and whose environment
# holds the dead run's FERROWARDEN_DEPLOY_CHECK_RUN, or cannot be read (a
# sudo child, root's: counted, the safe side). Another job of a wrapper that
# shares the group does not hold it, and is not waited for. "none"; "unknown"
# if it cannot be checked from here.
holder_children() { # recorded group, run ID, start token
    local want="$1" run="$2" mine pgid table q
    mine="$(my_group)"
    pgid="${want##*:}"
    case "$pgid" in '' | *[!0-9]*) echo unknown; return ;; esac
    case "$run" in '' | *[!0-9a-f]*) echo unknown; return ;; esac
    # The same runtime and user as this run, or it cannot be checked here.
    [ -n "$mine" ] && [ "${want%:*}" = "${mine%:*}" ] || { echo unknown; return; }
    table="$(proc_table)"
    [ -n "$table" ] || { echo unknown; return; }
    for q in $(printf '%s\n' "$table" | awk -v g="$pgid" -v me="$$" '
        $4 == "Z" || $4 == "X" { ppid[$1] = $2; next }   # exited: not waited for
        { ppid[$1] = $2; grp[$1] = $3 }
        END {
            p = me; n = 0
            while (p != "" && p != 0 && !(p in anc) && n < 1000) { anc[p] = 1; p = ppid[p]; n++ }
            for (q in grp) {
                if (grp[q] != g || (q in anc)) continue
                r = q; n = 0; own = 0
                while (r != "" && r != 0 && n < 1000) { if (r == me) { own = 1; break }; r = ppid[r]; n++ }
                if (!own) print q
            }
        }'); do
        if [ ! -e "/proc/$q" ]; then continue; fi   # ended meanwhile
        if ! tr '\0' '\n' < "/proc/$q/environ" > /dev/null 2>&1; then echo alive; return; fi
        if tr '\0' '\n' < "/proc/$q/environ" 2> /dev/null | grep -x "FERROWARDEN_DEPLOY_CHECK_RUN=$run" > /dev/null; then
            echo alive
            return
        fi
    done
    if is_windows; then native_orphans "$3"; else echo none; fi
}

# Windows only: Docker programs the dead run's docker.exe started, which Git
# Bash's process table does not list (docker.exe runs its CLI plugins,
# docker-compose.exe and docker-buildx.exe, as Windows child processes), and
# which can outlive a docker.exe that was killed. From Win32_Process: a
# docker*.exe created after the holder's shell started (UTC ticks), other
# than this check's own processes, that either names a deploy-check project on
# its command line (every Compose call of the script passes -p with one), or
# whose parent is gone or is a later process that reused its parent's PID (an
# orphan). "alive", "none", or "unknown" if Win32_Process cannot be read. An
# unrelated Docker command that matches makes the run wait (the safe side).
native_orphans() { # holder start token (win:TICKS)
    local ticks="${1#win:}" out
    case "$ticks" in '' | *[!0-9]*) echo unknown; return ;; esac
    out="$(powershell.exe -NoProfile -NonInteractive -Command "
        \$all = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        \$byId = @{}; foreach (\$p in \$all) { \$byId[[uint32]\$p.ProcessId] = \$p }
        foreach (\$p in \$all) {
            if (\$p.ProcessId -eq \$PID -or -not \$p.CreationDate) { continue }
            if ([string]\$p.Name -notmatch '^docker(-[A-Za-z0-9]+)?\.exe\$') { continue }
            \$c = \$p.CreationDate.ToUniversalTime().Ticks
            if (\$c -lt $ticks) { continue }
            if ([string]\$p.CommandLine -match 'ferrowarden-deploy-check') { 'alive'; exit }
            \$parent = \$byId[[uint32]\$p.ParentProcessId]
            if (-not \$parent -or -not \$parent.CreationDate -or \$parent.CreationDate.ToUniversalTime().Ticks -gt \$c) { 'alive'; exit }
        }
        'none'" 2> /dev/null | tr -d '\r' | tail -n 1)" || out=""
    case "$out" in alive | none) echo "$out" ;; *) echo unknown ;; esac
}

# This run's holder identity, set by take_lock.
MY_MACHINE="" MY_PID="" MY_START="" MY_GROUP=""

# The state of a lock's holder: "alive", "draining" (its shell is gone, the
# processes it started are not), "dead", or "unknown" (it cannot be checked
# from here).
holder_state() { # machine pid start group run
    local now
    [ -n "$1" ] && [ "$1" = "$MY_MACHINE" ] || { echo unknown; return; }
    case "$2" in '' | *[!0-9]*) echo unknown; return ;; esac
    case "$3" in '' | unknown | none) echo unknown; return ;; esac
    now="$(proc_start "$2")"
    if [ "$now" = unknown ]; then echo unknown; return; fi
    if [ "$now" = "$3" ]; then echo alive; return; fi
    case "$(holder_children "$4" "$5" "$3")" in
        none) echo dead ;;
        alive) echo draining ;;
        *) echo unknown ;;
    esac
}

take_lock() {
    local attempts=0 id run machine pid start group started age="" took_over=0 project state drain_end=0 drain_id=""
    MY_MACHINE="$(machine_id)"
    MY_PID="$(native_pid "$$")"
    MY_START="$(proc_start "$MY_PID")"
    MY_GROUP="$(my_group)"
    printf 'FROM scratch\nLABEL ferrowarden.deploy-check=lock\n' | docker build -q -t "$LOCK_IMAGE" - > /dev/null \
        || fail "could not build the lock image"
    while :; do
        attempts=$((attempts + 1))
        [ "$attempts" -le 10 ] || fail "could not take the lock $LOCK_CONTAINER"
        if id="$(docker container create --name "$LOCK_CONTAINER" \
            --label "ferrowarden.deploy-check.run=$RUN_ID" \
            --label "ferrowarden.deploy-check.machine=$MY_MACHINE" \
            --label "ferrowarden.deploy-check.pid=$MY_PID" \
            --label "ferrowarden.deploy-check.pid-start=$MY_START" \
            --label "ferrowarden.deploy-check.group=$MY_GROUP" \
            --label "ferrowarden.deploy-check.started=$(date -u +%s)" "$LOCK_IMAGE" lock 2> /dev/null)" && [ -n "$id" ]; then
            LOCK_ID="$id"
            break
        fi
        # Held: by this run (a lost answer), by another run, alive or dead.
        # Fields separated by "|"; a missing label is an empty field.
        IFS='|' read -r id run machine pid start group started < <(docker container inspect -f \
            '{{.Id}}|{{with index .Config.Labels "ferrowarden.deploy-check.run"}}{{.}}{{end}}|{{with index .Config.Labels "ferrowarden.deploy-check.machine"}}{{.}}{{end}}|{{with index .Config.Labels "ferrowarden.deploy-check.pid"}}{{.}}{{end}}|{{with index .Config.Labels "ferrowarden.deploy-check.pid-start"}}{{.}}{{end}}|{{with index .Config.Labels "ferrowarden.deploy-check.group"}}{{.}}{{end}}|{{with index .Config.Labels "ferrowarden.deploy-check.started"}}{{.}}{{end}}' \
            "$LOCK_CONTAINER" 2> /dev/null | tr -d '\r') || continue   # gone meanwhile: try again
        if [ "$run" = "$RUN_ID" ]; then
            LOCK_ID="$id"
            break
        fi
        state="$(holder_state "$machine" "$pid" "$start" "$group" "$run")"
        if [ "$state" = dead ]; then
            say "the lock's run (PID $pid on this machine) is gone, with its processes: removing its lock"
            docker rm "$id" > /dev/null 2>&1 || true   # by ID: if another run got there first, nothing is removed
            took_over=1
            continue
        fi
        if [ "$state" = draining ]; then
            # The wait is per lock: another lock (another dead run) starts its own.
            if [ "$id" != "$drain_id" ]; then
                drain_id="$id"
                drain_end=$((SECONDS + LOCK_DRAIN_WAIT))
                say "the lock's run (PID $pid on this machine) is gone, but processes it started are still running: waiting for them"
            fi
            [ "$SECONDS" -lt "$drain_end" ] \
                || fail "processes of a killed deploy check (PID $pid) were still running after $LOCK_DRAIN_WAIT s; not starting"
            attempts=0
            sleep 5
            continue
        fi
        case "$started" in '' | *[!0-9]*) ;; *) age="$(( ($(date -u +%s) - started) / 60 )) min ago" ;; esac
        if [ -z "$machine" ]; then
            echo "[deploy-check] another deploy check holds this Docker daemon (its lock does not say which process holds it; started ${age:-at an unknown time}); not starting." >&2
        elif [ "$machine" != "$MY_MACHINE" ]; then
            echo "[deploy-check] another deploy check holds this Docker daemon (on another machine, $machine, started ${age:-at an unknown time}); its process cannot be checked from here; not starting." >&2
        elif [ "$state" = alive ]; then
            echo "[deploy-check] another deploy check (PID $pid on this machine, started ${age:-at an unknown time}) holds this Docker daemon and is running; not starting." >&2
        else
            echo "[deploy-check] another deploy check (PID $pid on this machine, started ${age:-at an unknown time}) holds this Docker daemon, and whether it is running cannot be told from here (another user's process?); not starting." >&2
        fi
        exit 1
    done
    # Whoever holds the lock owns the five project names, so any of them that
    # exists now is a leftover of a run that is gone: removed here, by every
    # run, whether or not this run was the one that cleared a dead lock (a
    # third run can take the lock between another's removal of a dead lock
    # and its create).
    for project in "$FRESH_PROJECT" "$MLDSA_PROJECT" "$UPGRADE_PROJECT" "$KV_PROJECT" "$KV_UPGRADE_PROJECT"; do
        down_project "$project" || fail "could not remove the leftover project $project"
        check_project_removed "$project"
    done
    if [ "$took_over" -eq 1 ]; then ok "the dead run's lock and projects are removed"; fi
}

# Whether the lock is still this run's (its container, by ID, under the name).
lock_is_held() {
    local id
    id="$(docker container inspect -f '{{.Id}}' "$LOCK_CONTAINER" 2> /dev/null || true)"
    [ -n "$LOCK_ID" ] && [ "$id" = "$LOCK_ID" ]
}

check_lock_held() {
    lock_is_held || fail "this run no longer holds the lock $LOCK_CONTAINER: stopping before it removes anything"
}

# Fails if this run's lock could not be removed: a run that leaves its lock
# blocks the next one, so it must not pass.
release_lock() {
    local id="$LOCK_ID"
    [ -n "$id" ] || return 0
    LOCK_ID=""
    if ! docker rm "$id" > /dev/null 2>&1; then
        if docker container inspect "$id" > /dev/null 2>&1; then
            echo "[deploy-check] could not remove this run's lock container $LOCK_CONTAINER: the next run will refuse to start until it is removed (docker rm $LOCK_CONTAINER)" >&2
        else
            echo "[deploy-check] this run's lock container was already gone (removed while the run held it)" >&2
        fi
        return 1
    fi
}

register_secret() {
    [ -n "$1" ] || fail "an empty secret was generated"
    printf '%s\n' "$1" >> "$SECRET_VALUES"
}

# Removes one of the five deploy-check projects with its volumes. The only
# place `down -v` is run, and it refuses every other project name.
down_project() {
    local project="$1"
    case "$project" in
        "$FRESH_PROJECT" | "$MLDSA_PROJECT" | "$UPGRADE_PROJECT" | "$KV_PROJECT" | "$KV_UPGRADE_PROJECT") ;;
        *) echo "refusing to remove project '$project'" >&2; return 1 ;;
    esac
    if ! lock_is_held; then
        echo "[deploy-check] not removing $project: this run no longer holds the lock $LOCK_CONTAINER" >&2
        return 1
    fi
    docker rm -f "${project}-mock-api" > /dev/null 2>&1 || true
    ( cd "$WORK" && docker compose -p "$project" down -v --remove-orphans --timeout 10 ) > /dev/null 2>&1 || true
}

# Prints the containers' logs of a project, unless one holds a generated
# secret value (fail closed: nothing is printed then).
dump_logs() {
    local project="$1" ids id name file="$WORK/logs-$1.txt"
    : > "$file"
    ids="$(docker ps -aq --filter "label=com.docker.compose.project=$project" 2> /dev/null || true)"
    docker ps -aq --filter "name=${project}-mock-api" > "$WORK/mock-ids" 2> /dev/null || true
    ids="$ids $(cat "$WORK/mock-ids")"
    for id in $ids; do
        name="$(docker inspect -f '{{.Name}} ({{.State.Status}}, exit {{.State.ExitCode}})' "$id" 2> /dev/null || true)"
        { printf '===== %s =====\n' "$name"; docker logs --tail 300 "$id" 2>&1 || true; } >> "$file"
    done
    if [ ! -s "$file" ]; then
        echo "[deploy-check] no container logs for $project" >&2
    elif grep -qF -f "$SECRET_VALUES" "$file"; then
        echo "[deploy-check] logs of $project WITHHELD: they hold a generated secret value" >&2
    else
        echo "[deploy-check] ---- logs of $project ----" >&2
        cat "$file" >&2
        echo "[deploy-check] ---- end of logs ----" >&2
    fi
}

on_exit() {
    local status=$? project
    trap - EXIT
    if [ "$status" -ne 0 ]; then
        for project in "${ACTIVE_PROJECTS[@]}"; do dump_logs "$project"; done
    fi
    for project in "${ACTIVE_PROJECTS[@]}"; do down_project "$project" || true; done
    if ! release_lock && [ "$status" -eq 0 ]; then status=1; fi
    # Files the docs' chown handed to UID 999 may need root to remove.
    rm -rf "$WORK" 2> /dev/null || as_root rm -rf "$WORK" 2> /dev/null || true
    if [ "$status" -eq 0 ]; then
        say "done"
    else
        say "FAILED (exit $status)"
    fi
    exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── Compose of the stage being worked on ──────────────────────────────────────

# Set by each stage: the project, its directory, image, ports and files.
PROJECT=""
STACK_DIR=""
IMAGE=""
FW_PORT=""
VW_PORT=""
UI_PORT=""
TAG=""
# The directory of the compose file (the project directory): the copy's root
# for the native stages, examples/kv in it for the kv stage.
COMPOSE_DIR=""
COMPOSE_FILES=()
LONG_RUNNING=()
# The environment variables the checks look for in ferrowarden's container.
WANT_ENV=()
ADMIN_KEY="" MASTER_PW="" CLIENT_ID="" CLIENT_SECRET="" SEED_VALUE="" AGENT_TOKEN=""
# The kv stages' store: the directory its container mounts (as docker takes
# it), the same directory as this shell names it, the throwaway CA's
# directory, and the store's image.
STORE_DIR="" KV_STORE="" KV_PKI="" OPENBAO_IMAGE=""

dc() {
    # Every Compose call acts on a fixed-name project: only while this run
    # holds the lock.
    check_lock_held
    ( cd "$COMPOSE_DIR" && DEPLOY_CHECK_IMAGE="$IMAGE" DEPLOY_CHECK_STORE_DIR="$STORE_DIR"         DEPLOY_CHECK_OPENBAO_IMAGE="$OPENBAO_IMAGE" docker compose -p "$PROJECT" "${COMPOSE_FILES[@]}" "$@" )
}

# ── Copies of the checkout ────────────────────────────────────────────────────

# This checkout as it is on disk: tracked and untracked-not-ignored files (so an
# uncommitted change is checked too), without the ignored secrets, certs and
# .env of the working directory.
copy_working_tree() {
    local dest="$1" f
    mkdir -p "$dest"
    (
        cd "$ROOT"
        git ls-files -z --cached --others --exclude-standard | while IFS= read -r -d '' f; do
            if [ -e "$f" ]; then printf '%s\0' "$f"; fi
        done
    ) | tar -C "$ROOT" --null -T - -cf - | tar -C "$dest" -xf -
}

copy_release_tree() {
    local dest="$1"
    git -C "$(hostpath "$ROOT")" rev-parse -q --verify "refs/tags/${UPGRADE_FROM_TAG}^{commit}" > /dev/null \
        || fail "tag $UPGRADE_FROM_TAG not found: fetch the tags (CI: actions/checkout with fetch-depth: 0)"
    mkdir -p "$dest"
    git -C "$(hostpath "$ROOT")" archive --format=tar "$UPGRADE_FROM_TAG" | tar -C "$dest" -xf -
}

# `git pull` as the files see it: everything the repository tracks is replaced;
# secrets/, certs/ and .env (not in git) stay, as do the Docker volumes.
switch_tree() {
    find "$STACK_DIR" -mindepth 1 -maxdepth 1 ! -name secrets ! -name certs ! -name .env -exec rm -rf {} +
    copy_working_tree "$STACK_DIR"
}

# The same for the KV example, whose deployment files are in examples/kv
# (secrets/, certs/, ca/ and .env, ignored by its .gitignore): they stay, and
# so do the directories examples/ and examples/kv themselves (the store's
# container has examples/kv mounted; a new directory would not be the one it
# sees).
switch_tree_kv() {
    find "$STACK_DIR" -mindepth 1 -maxdepth 1 ! -name examples -exec rm -rf {} +
    find "$STACK_DIR/examples" -mindepth 1 -maxdepth 1 ! -name kv -exec rm -rf {} +
    find "$COMPOSE_DIR" -mindepth 1 -maxdepth 1 ! -name secrets ! -name certs ! -name ca ! -name .env -exec rm -rf {} +
    copy_working_tree "$STACK_DIR"
}

# ── Preparing a deployment as the README and docs/setup.md say ───────────────

build_helper_images() {
    # The setup/seed image (Node) is Vaultwarden's; the kv stages do not use it.
    if [ "$mode" != "kv" ] && [ "$mode" != "kv-upgrade" ]; then
        say "building the setup/seed image"
        docker build -q -t "$SETUP_IMAGE" -f "$(hostpath "$ROOT/docker/setup.Dockerfile")" "$(hostpath "$ROOT/docker")" > /dev/null
    fi
    say "building the mock API image"
    docker build -q -t "$MOCK_IMAGE" "$(hostpath "$ROOT/tests/mock-api")" > /dev/null
}

write_secret_file() { # path value: the file may belong to UID 999 (Linux)
    if [ ! -e "$1" ] || [ -w "$1" ]; then
        printf '%s' "$2" > "$1"
    else
        printf '%s' "$2" | as_root tee "$1" > /dev/null
    fi
}

# The README's step 0 and 1 (and the .env of "publish it elsewhere"). The values
# are generated here; the master password is the one the account gets in step 2.
prepare_files() {
    local d="$STACK_DIR"
    say "preparing the TLS certificate and the secret files ($PROJECT)"
    mkdir -p "$d/certs" "$d/secrets"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -keyout "$(hostpath "$d/certs/server.key")" -out "$(hostpath "$d/certs/server.crt")" \
        -subj "/CN=ferrowarden" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        > /dev/null 2>&1 || fail "generating the TLS certificate failed"

    MASTER_PW="deploycheck-$(openssl rand -hex 12)"
    ADMIN_KEY="$(openssl rand -hex 24)"   # 48 alphanumeric characters
    register_secret "$MASTER_PW"
    register_secret "$ADMIN_KEY"
    : > "$d/secrets/bw_client_id"
    : > "$d/secrets/bw_client_secret"
    printf '%s' "$MASTER_PW" > "$d/secrets/bw_master_password"
    printf '%s' "$ADMIN_KEY" > "$d/secrets/ferrowarden_admin_key"
    if is_linux; then
        # "Linux hosts only: the container runs as UID 999".
        as_root chown 999:999 "$d/certs/server.key" "$d/secrets/bw_master_password" \
            "$d/secrets/ferrowarden_admin_key" "$d/secrets/bw_client_id" "$d/secrets/bw_client_secret"
        as_root chmod 600 "$d/secrets/bw_client_id" "$d/secrets/bw_client_secret" \
            "$d/secrets/bw_master_password" "$d/secrets/ferrowarden_admin_key"
        as_root chmod 400 "$d/certs/server.key"
    fi

    # .env: only settings .env.example documents. The ports keep clear of the
    # test stack (3000, 8443 by default); mock-api is the one private target
    # the check's agent may reach and a name on the web vault's certificate
    # (the mock serves HTTPS with it).
    cat > "$d/.env" <<EOF
VAULTWARDEN_PUBLISH=127.0.0.1
VAULTWARDEN_PORT=$VW_PORT
VAULTWARDEN_DOMAIN=https://127.0.0.1:$VW_PORT
VAULTWARDEN_CERT_SANS=localhost,127.0.0.1,mock-api
FERROWARDEN_PUBLISH=127.0.0.1
FERROWARDEN_PORT=$FW_PORT
FERROWARDEN_ALLOWED_TARGETS=mock-api
EOF
}

# One run of a script of docker/ in the setup image, on the stack's internal
# network, as the invoking user (it writes into a directory of ours).
setup_run() { # script [docker run args...]
    local script="$1"
    shift
    SETUP_MASTER_PASSWORD="$MASTER_PW" docker run --rm --user "$(id -u):$(id -g)" \
        --network "${PROJECT}_vault-internal" \
        -v "${PROJECT}_internal-ca-public:/pki:ro" \
        -e BW_SERVER_URL=https://vaultwarden -e SETUP_EMAIL -e SETUP_MASTER_PASSWORD \
        "$@" --entrypoint node "$SETUP_IMAGE" "/usr/local/share/ferrowarden/$script"
}

container_health() { # container id
    docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2> /dev/null || echo missing
}

wait_service_healthy() { # service seconds
    local svc="$1" end=$((SECONDS + $2)) cid=""
    until [ "$(container_health "$cid")" = "healthy" ]; do
        [ "$SECONDS" -lt "$end" ] || fail "$svc did not become healthy within $2 s (state: $(container_health "$cid"))"
        sleep 3
        cid="$(dc ps -q "$svc" 2> /dev/null | head -n 1)"
    done
}

# README step 2: Vaultwarden with signups on, the account, its API key, and
# the items (here: one seeded Login item).
setup_account() {
    say "starting Vaultwarden with signups enabled, creating the account and its API key ($PROJECT)"
    # The setup guide's `up -d vaultwarden` on a new machine builds the image,
    # as none is there. Here the stage's tag is kept between runs, so build it
    # first: otherwise internal-certs would run a binary from an older checkout.
    dc build internal-certs
    ( export VAULTWARDEN_SIGNUPS_ALLOWED=true; dc up -d vaultwarden )
    wait_service_healthy vaultwarden 180
    setup_run bw-register.js > /dev/null || fail "creating the Vaultwarden account failed"
    local keydir="$WORK/apikey-$TAG"
    mkdir -p "$keydir"
    setup_run bw-apikey.js -v "$(hostpath "$keydir"):/secrets" -e SECRETS_DIR=/secrets > /dev/null \
        || fail "creating the API key failed"
    CLIENT_ID="$(cat "$keydir/bw_client_id")"
    CLIENT_SECRET="$(cat "$keydir/bw_client_secret")"
    register_secret "$CLIENT_ID"
    register_secret "$CLIENT_SECRET"
    write_secret_file "$STACK_DIR/secrets/bw_client_id" "$CLIENT_ID"
    write_secret_file "$STACK_DIR/secrets/bw_client_secret" "$CLIENT_SECRET"
    rm -rf "$keydir"

    SEED_VALUE="deploy-check-$(openssl rand -hex 16)"
    register_secret "$SEED_VALUE"
    printf '%s' "$SEED_VALUE" > "$WORK/seed-value-$TAG"
    cat > "$WORK/seed-$TAG.json" <<EOF
[ { "name": "$CRED_NAME", "value": "$SEED_VALUE", "note": "deploy check", "uris": ["$CRED_URI"] } ]
EOF
    setup_run bw-seed.js -v "$(hostpath "$WORK/seed-$TAG.json"):/seed/credentials.json:ro" \
        -e CREDENTIALS_FILE=/seed/credentials.json > /dev/null || fail "seeding the credential failed"
    ok "account, API key and the credential $CRED_NAME exist"
}

# ── Talking to Ferrowarden ────────────────────────────────────────────────────

fw_curl() {
    curl -sS --connect-timeout 5 --max-time 60 \
        --cacert "$(hostpath "$COMPOSE_DIR/certs/server.crt")" "$@"
}

# Header files keep the keys out of curl's argument list.
write_headers() {
    printf 'X-Admin-Key: %s\n' "$ADMIN_KEY" > "$WORK/h-admin-$TAG"
    if [ -n "$AGENT_TOKEN" ]; then printf 'X-Agent-Key: %s\n' "$AGENT_TOKEN" > "$WORK/h-agent-$TAG"; fi
}

admin_curl() { fw_curl -H "@$(hostpath "$WORK/h-admin-$TAG")" "$@"; }
agent_curl() { fw_curl -H "@$(hostpath "$WORK/h-agent-$TAG")" "$@"; }

# README step 4: an agent key; the token is shown once.
create_agent_key() {
    local resp="$WORK/key-resp-$TAG"
    admin_curl -X POST -H 'Content-Type: application/json' \
        -d '{"name": "deploy-check", "credentials": ["*"], "methods": ["*"]}' \
        -o "$(hostpath "$resp")" "https://localhost:$FW_PORT/v1/admin/keys" || fail "creating the agent key failed"
    AGENT_TOKEN="$(py -c 'import json,sys; sys.stdout.write(json.load(open(sys.argv[1]))["token"])' "$(hostpath "$resp")")" \
        || fail "the agent key response held no token"
    rm -f "$resp"
    register_secret "$AGENT_TOKEN"
    write_headers
    ok "agent key created"
}

# ── The mock API ──────────────────────────────────────────────────────────────

# tests/mock-api/server.py on the stack's agent-facing network, as "mock-api",
# serving HTTPS on 7443 with the internal CA's certificate (whose names include
# mock-api, see .env above). By default it mounts the server pair the TLS
# terminator gets (vaultwarden-tls), never the volume with the CA keys.
start_mock() { # [pki-dir cert-name key-name]: where the certificate is, default the stack's volume
    local name="${PROJECT}-mock-api" pki="${PROJECT}_vaultwarden-tls" cert="vaultwarden.pem" key="vaultwarden.pem"
    if [ "$#" -gt 0 ]; then pki="$(hostpath "$1")" cert="$2" key="$3"; fi
    check_lock_held
    docker rm -f "$name" > /dev/null 2>&1 || true
    docker run -d --name "$name" --network "${PROJECT}_agent-facing" --network-alias mock-api \
        -v "$pki:/pki:ro" \
        -e MOCK_API_PORT=7777 -e MOCK_API_TLS_PORT=7443 \
        -e MOCK_API_TLS_CERT="/pki/$cert" -e MOCK_API_TLS_KEY="/pki/$key" \
        "$MOCK_IMAGE" > /dev/null
    local end=$((SECONDS + 60))
    until docker exec "$name" python3 -c "import urllib.request as u; u.urlopen('http://127.0.0.1:7777/__health__')" > /dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || fail "the mock API did not start"
        sleep 2
    done
}

mock_last_request() {
    docker exec "${PROJECT}-mock-api" python3 -c \
        "import urllib.request as u, sys; sys.stdout.write(u.urlopen('http://127.0.0.1:7777/__requests__/last').read().decode())"
}

# ── Checks ────────────────────────────────────────────────────────────────────

load_long_running() {
    local json="$WORK/config-$TAG.json" name
    dc config --format json > "$json" || fail "docker compose config failed"
    LONG_RUNNING=()
    while IFS= read -r name; do
        [ -n "$name" ] && LONG_RUNNING+=("$name")
    done < <(py -c 'import json,sys
c = json.load(open(sys.argv[1]))
print("\n".join(n for n, s in c["services"].items() if s.get("restart", "no") != "no"))' "$(hostpath "$json")")
    [ "${#LONG_RUNNING[@]}" -gt 0 ] || fail "no long-running service found in the compose file"
}

# 1. every long-running service healthy.
check_services() {
    local svc
    for svc in "${LONG_RUNNING[@]}"; do
        wait_service_healthy "$svc" 240
    done
    ok "healthy: ${LONG_RUNNING[*]}"
}

# ... and the one-shot of the native stack finished with 0.
check_internal_certs() {
    local cid state code
    cid="$(dc ps -aq internal-certs | head -n 1)"
    [ -n "$cid" ] || fail "internal-certs has no container"
    state="$(docker inspect -f '{{.State.Status}}' "$cid")"
    code="$(docker inspect -f '{{.State.ExitCode}}' "$cid")"
    [ "$state" = "exited" ] && [ "$code" = "0" ] || fail "internal-certs is $state with exit code $code"
    ok "internal-certs exited 0"
}

# 2. the vault is the expected backend (native or kv) and unlocked.
check_status() { # backend
    local want="$1" resp="$WORK/status-$TAG.json" end=$((SECONDS + 90)) result=""
    until result="$(admin_curl -f -o "$(hostpath "$resp")" "https://localhost:$FW_PORT/v1/admin/status" 2> /dev/null \
        && py -c 'import json,sys
s = json.load(open(sys.argv[1]))
sys.stdout.write("vault_backend=%s locked=%s" % (s.get("vault_backend"), str(s.get("locked")).lower()))' "$(hostpath "$resp")")" \
        && [ "$result" = "vault_backend=$want locked=false" ]; do
        [ "$SECONDS" -lt "$end" ] || fail "GET /v1/admin/status: expected vault_backend=$want locked=false, got '${result:-no answer}'"
        sleep 3
    done
    ok "GET /v1/admin/status: $result"
}

# 3. the seeded credential is substituted: the mock API received its value.
check_forward() {
    local path body="$WORK/forward-body-$TAG.json" resp="$WORK/forward-resp-$TAG.json" code verdict
    path="/api/deploy-check-$(openssl rand -hex 6)"
    cat > "$body" <<EOF
{"request": {"method": "GET", "url": "$CRED_URI$path",
 "headers": {"Authorization": "Bearer {{vault:$CRED_REF}}"}}}
EOF
    code="$(agent_curl -o "$(hostpath "$resp")" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
        --data-binary "@$(hostpath "$body")" "https://localhost:$FW_PORT/v1/forward")" \
        || fail "POST /v1/forward failed"
    [ "$code" = "200" ] || fail "POST /v1/forward answered HTTP $code"
    if grep -qF -f "$SECRET_VALUES" "$resp"; then
        fail "the /v1/forward response holds a generated secret value"
    fi
    verdict="$(mock_last_request | py -c 'import json, sys
secret = open(sys.argv[1]).read()
e = json.load(sys.stdin)
h = {k.lower(): v for k, v in e.get("headers", {}).items()}
good = e.get("path", "").startswith(sys.argv[2]) and h.get("authorization") == "Bearer " + secret
sys.stdout.write("ok" if good else "fail")' "$(hostpath "$WORK/seed-value-$TAG")" "$path")" || verdict="fail"
    [ "$verdict" = "ok" ] || fail "the mock API did not receive the credential value in the Authorization header"
    rm -f "$body" "$resp"
    ok "/v1/forward substituted {{vault:$CRED_REF}}: the mock API received the value"
}

# The agent key works: the credential is in its listing.
check_agent_key() {
    local resp="$WORK/list-$TAG.json" code
    code="$(agent_curl -o "$(hostpath "$resp")" -w '%{http_code}' "https://localhost:$FW_PORT/v1/credentials")" \
        || fail "GET /v1/credentials failed"
    [ "$code" = "200" ] || fail "GET /v1/credentials with the agent key answered HTTP $code"
    grep -q "\"$CRED_LISTED\"" "$resp" || fail "the agent key's listing does not hold $CRED_LISTED"
    rm -f "$resp"
    ok "the agent key works and lists $CRED_LISTED"
}

# 4. the environments name secret files, they hold no secret.
check_environments() {
    local ids id svc envfile="$WORK/env-$TAG.txt" names
    ids="$(dc ps -aq)"
    [ -n "$ids" ] || fail "no containers"
    for id in $ids; do
        svc="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$id")"
        docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$id" > "$envfile"
        if grep -qF -f "$SECRET_VALUES" "$envfile"; then
            fail "the environment of $svc holds a generated secret value"
        fi
        # Any variable that names a key, secret, password or token must be a
        # *_FILE path.
        names="$(grep -E '^[^=]*(KEY|SECRET|PASSWORD|TOKEN)[^=]*=' "$envfile" | cut -d= -f1 | grep -v -E '_FILE$' || true)"
        [ -z "$names" ] || fail "$svc has secret-looking variables that are not *_FILE paths: $(echo "$names" | tr '\n' ' ')"
        if [ "$svc" = "ferrowarden" ]; then
            # Control: this is the right container, and it names the files.
            for want in "${WANT_ENV[@]}"; do
                grep -qx "$want" "$envfile" || fail "ferrowarden's environment lacks $want"
            done
        fi
    done
    rm -f "$envfile"
    ok "no environment holds a secret value; ferrowarden names its secret files (*_FILE)"
}

# 5. the hardening docker-compose.yml declares is what docker applies.
check_hardening() { # the services that must have a container, comma-separated
    local json="$WORK/config-$TAG.json" pairs=() id svc
    dc config --format json > "$json" || fail "docker compose config failed"
    for id in $(dc ps -aq); do
        svc="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$id")"
        pairs+=("$svc=$id")
    done
    py -c 'import json, subprocess, sys
cfg = json.load(open(sys.argv[1]))["services"]
required = set(sys.argv[2].split(","))
# What the file must keep declaring (the check follows the file, but a file
# that dropped its hardening must not pass): service -> (read_only, cap_drop).
floor = {"ferrowarden": (True, ["ALL"]), "internal-certs": (True, ["ALL"]),
         "traefik": (True, ["ALL"]), "vaultwarden": (True, ["ALL"])}
# The user of a container the file leaves to the image (the image says USER 999:999).
image_user = {"ferrowarden": "999:999"}
bad = []
seen = set()
for pair in sys.argv[3:]:
    name, cid = pair.split("=", 1)
    seen.add(name)
    s = cfg[name]
    hc_all = json.loads(subprocess.check_output(["docker", "inspect", cid]))[0]
    hc, conf = hc_all["HostConfig"], hc_all["Config"]
    want_ro = bool(s.get("read_only", False))
    want_caps = sorted(c.upper() for c in s.get("cap_drop", []))
    want_opt = sorted(s.get("security_opt", []))
    if name in floor and (want_ro, want_caps) != (floor[name][0], floor[name][1]):
        bad.append("%s: the compose file no longer declares read_only/cap_drop ALL" % name)
    if name in ("ferrowarden", "internal-certs", "traefik", "vaultwarden", "openbao") and "no-new-privileges:true" not in want_opt:
        bad.append("%s: the compose file no longer declares no-new-privileges" % name)
    checks = [
        ("read_only", want_ro, bool(hc.get("ReadonlyRootfs"))),
        ("cap_drop", want_caps, sorted(c.upper() for c in (hc.get("CapDrop") or []))),
        ("security_opt", want_opt, sorted(hc.get("SecurityOpt") or [])),
    ]
    want_user = s.get("user", image_user.get(name))
    if want_user is not None:
        checks.append(("user", str(want_user), conf.get("User") or ""))
    if "pids_limit" in s:
        checks.append(("pids_limit", int(s["pids_limit"]), hc.get("PidsLimit")))
    if "mem_limit" in s:
        checks.append(("mem_limit", int(s["mem_limit"]), hc.get("Memory")))
    if "network_mode" in s:
        checks.append(("network_mode", s["network_mode"], hc.get("NetworkMode")))
    for key, want, got in checks:
        if want != got:
            bad.append("%s: %s is %r, the compose file declares %r" % (name, key, got, want))
    print("  %s: read_only=%s cap_drop=%s security_opt=%s user=%s" % (
        name, want_ro, want_caps, want_opt, want_user if want_user is not None else "(image default)"))
if not required <= seen:
    bad.append("a service of the stack has no container")
if bad:
    sys.stderr.write("\n".join(bad) + "\n")
    sys.exit(1)' "$(hostpath "$json")" "$1" "${pairs[@]}" || fail "the hardening applied differs from what the compose files declare"
    ok "read_only, cap_drop, security_opt, user and limits are applied as the compose files declare"
}

# The service that serves the vault certificate, and so mounts /pki: traefik,
# or Vaultwarden itself in a release from before it (the upgrade's start).
pki_service() {
    if dc config --services | grep -x traefik > /dev/null; then echo traefik; else echo vaultwarden; fi
}

# The published CA bundle and the vault certificate (docs/tls.md).
fetch_ca_and_cert() { # ca-file cert-file
    local svc
    svc="$(pki_service)"
    docker cp "$(dc ps -q ferrowarden | head -n 1):/ca-public/ca.crt" "$(hostpath "$1")" > /dev/null \
        || fail "could not read /ca-public/ca.crt from ferrowarden"
    if [ "$svc" = traefik ]; then
        # traefik holds vaultwarden.pem, the certificate then its key: keep
        # the certificate only, and remove the copy of the key at once.
        local pem="$WORK/served-$TAG.pem"
        docker cp "$(dc ps -q traefik | head -n 1):/pki/vaultwarden.pem" "$(hostpath "$pem")" > /dev/null \
            || fail "could not read /pki/vaultwarden.pem from traefik"
        if ! openssl x509 -in "$(hostpath "$pem")" -out "$(hostpath "$2")" 2> /dev/null; then
            rm -f "$pem"
            fail "/pki/vaultwarden.pem in traefik does not start with a certificate"
        fi
        rm -f "$pem"
    else
        docker cp "$(dc ps -q "$svc" | head -n 1):/pki/vaultwarden.crt" "$(hostpath "$2")" > /dev/null \
            || fail "could not read /pki/vaultwarden.crt from $svc"
    fi
}

check_vault_certificate() {
    local ca="$WORK/ca-$TAG.crt" crt="$WORK/vaultwarden-$TAG.crt"
    fetch_ca_and_cert "$ca" "$crt"
    openssl verify -CAfile "$(hostpath "$ca")" -purpose sslserver -verify_hostname vaultwarden \
        "$(hostpath "$crt")" > /dev/null 2>&1 || fail "the vault certificate does not verify against the published ca.crt for vaultwarden"
    ok "the vault certificate verifies against the published ca.crt"
}

# The default algorithm is ECDSA P-384 (docs/tls.md, "Changing the algorithm").
# A fresh stack has a P-384 CA and certificate. An upgraded one keeps its old
# CA (check_ca_kept) and has a P-384 certificate. From 0.3.0 the old CA is
# P-256, and the first run adds a P-384 next CA to the published bundle; from
# 0.4.0 the old CA is already P-384.
# `fresh`: a new install has one CA, P-384, and it signs the certificate.
# `upgrade`: the old CA stays current for any overlap, so a P-384 CA anywhere
# in the bundle is enough.
check_p384() { # fresh | upgrade
    local ca="$WORK/ca-p384-$TAG.crt" crt="$WORK/vaultwarden-p384-$TAG.crt" n
    local current="$WORK/ca-current-$TAG.crt"
    fetch_ca_and_cert "$ca" "$crt"
    openssl x509 -in "$(hostpath "$crt")" -noout -text 2>/dev/null | grep "ASN1 OID: secp384r1" > /dev/null \
        || fail "the vault certificate is not ECDSA P-384"
    if [ "$1" = fresh ]; then
        # The bundle's first certificate is the current CA.
        sed -n '1,/-----END CERTIFICATE-----/p' "$ca" > "$current"
        openssl x509 -in "$(hostpath "$current")" -noout -text 2>/dev/null | grep "ASN1 OID: secp384r1" > /dev/null \
            || fail "the current CA (the first certificate in the published ca.crt) is not ECDSA P-384"
        openssl verify -CAfile "$(hostpath "$current")" -purpose sslserver -verify_hostname vaultwarden \
            "$(hostpath "$crt")" > /dev/null 2>&1 \
            || fail "the vault certificate does not verify against the current CA alone"
        ok "the current CA and the vault certificate it signs are ECDSA P-384"
        return
    fi
    n="$(openssl crl2pkcs7 -nocrl -certfile "$(hostpath "$ca")" 2>/dev/null \
        | openssl pkcs7 -print_certs -text -noout 2>/dev/null | grep -c "ASN1 OID: secp384r1")"
    [ "${n:-0}" -ge 1 ] || fail "the published ca.crt holds no ECDSA P-384 CA"
    ok "the vault certificate and a CA in the published ca.crt are ECDSA P-384"
}

# The certificate served for Vaultwarden, not the file: the server (traefik,
# or Vaultwarden itself in a release before it) loads its certificate at
# start, so a new file is only served after a restart.
check_served_p384() {
    openssl s_client -connect "127.0.0.1:$VW_PORT" -servername vaultwarden < /dev/null 2>/dev/null \
        | openssl x509 -noout -text 2>/dev/null | grep "ASN1 OID: secp384r1" > /dev/null \
        || fail "no ECDSA P-384 certificate is served for Vaultwarden on 127.0.0.1:$VW_PORT"
    ok "the ECDSA P-384 certificate is served for Vaultwarden"
}

# The rollover keeps the old CA current for 30 days (docs/tls.md, "Changing
# the algorithm"): right after the upgrade it still signs the certificate,
# which verifies against the old CA alone.
check_old_ca_signs() { # file holding the ca.crt from before the upgrade
    local crt="$WORK/vaultwarden-signed-$TAG.crt"
    fetch_ca_and_cert "$WORK/ca-signed-$TAG.crt" "$crt"
    openssl verify -CAfile "$(hostpath "$1")" -purpose sslserver -verify_hostname vaultwarden \
        "$(hostpath "$crt")" > /dev/null 2>&1 \
        || fail "the vault certificate is not signed by the CA from before the upgrade: the CA switched at once instead of after the overlap"
    ok "the CA from before the upgrade still signs the vault certificate (no switch before the overlap ends)"
}

# 6. Vaultwarden is reached only through traefik, with post-quantum TLS
# (docs/tls.md, "The terminator in front of Vaultwarden"). What the file
# declares: Vaultwarden on vaultwarden-backend (internal, traefik and Vaultwarden
# only) and its own egress network, nothing published; traefik is `vaultwarden`
# on vault-internal; the vault URL is https. What a container on vault-internal,
# where Ferrowarden is, finds (tests/deploy-check/tls-probe.js): Vaultwarden's
# own port is unreachable, and https://vaultwarden negotiates each
# post-quantum group alone, with a certificate of the expected key that
# verifies against the published CA, and passes a request and a websocket
# through to Vaultwarden. MLKEM1024 alone is what the cnsa2 profile offers.
probe() { # tls-probe.js arguments
    docker run --rm --user "$(id -u):$(id -g)" --network "${PROJECT}_vault-internal" \
        -v "${PROJECT}_internal-ca-public:/ca:ro" -e NODE_EXTRA_CA_CERTS= \
        -v "$(hostpath "$OVERRIDES/tls-probe.js"):/probe/tls-probe.js:ro" \
        --entrypoint node "$SETUP_IMAGE" /probe/tls-probe.js "$@" | tr -d '\r'
}

check_vault_path() { # the vault certificate's key: secp384r1 or ml-dsa-87
    local want_key="$1" json="$WORK/config-$TAG.json" out group host
    dc config --format json > "$json" || fail "docker compose config failed"
    py -c 'import json, sys
c = json.load(open(sys.argv[1]))
svc, nets = c["services"], c.get("networks", {})
bad = []
vw = svc["vaultwarden"]
extra = set(vw.get("networks") or {}) - {"vaultwarden-backend", "vaultwarden-egress"}
if extra:
    bad.append("vaultwarden is also on %s" % sorted(extra))
if vw.get("ports"):
    bad.append("vaultwarden publishes a port")
members = sorted(n for n, s in svc.items() if "vaultwarden-backend" in (s.get("networks") or {}))
if members != ["traefik", "vaultwarden"]:
    bad.append("vaultwarden-backend holds %s, not traefik and vaultwarden only" % members)
if not nets.get("vaultwarden-backend", {}).get("internal"):
    bad.append("vaultwarden-backend is not internal")
egress = sorted(n for n, s in svc.items() if "vaultwarden-egress" in (s.get("networks") or {}))
if egress not in ([], ["vaultwarden"]):
    bad.append("vaultwarden-egress holds %s" % egress)
aliases = (((svc["traefik"].get("networks") or {}).get("vault-internal")) or {}).get("aliases") or []
if "vaultwarden" not in aliases:
    bad.append("traefik is not \"vaultwarden\" on vault-internal")
# No CA key within reach of traefik: it must not mount internal-pki.
for v in svc["traefik"].get("volumes") or []:
    if v.get("type") == "volume" and v.get("source") == "internal-pki":
        bad.append("traefik mounts internal-pki (the CA keys) at %s" % v.get("target"))
url = (svc["ferrowarden"].get("environment") or {}).get("FERROWARDEN_VAULT__URL", "")
if not url.startswith("https://"):
    bad.append("the vault URL is not https: %r" % url)
if bad:
    sys.stderr.write("\n".join(bad) + "\n")
    sys.exit(1)' "$(hostpath "$json")" || fail "the compose file does not keep Vaultwarden behind traefik"
    for host in vaultwarden vaultwarden-app; do
        out="$(probe direct "$host")"
        case "$out" in unreachable*) ;; *) fail "Vaultwarden's own port answers on vault-internal as $host:8080 ($out)" ;; esac
    done
    for group in X25519MLKEM768 SecP384r1MLKEM1024 MLKEM1024; do
        out="$(probe tls "$group")"
        [ "$out" = "$group $want_key 200" ] \
            || fail "https://vaultwarden offering only $group: expected '$group $want_key 200', got '$out'"
    done
    out="$(probe ws X25519MLKEM768)"
    [ "$out" = "X25519MLKEM768 $want_key 101" ] \
        || fail "the websocket upgrade through traefik: expected '... 101', got '$out'"
    # What traefik can read of the internal PKI: vaultwarden.pem (the
    # certificate and its key), nothing else (internal-certs copies it;
    # docs/tls.md). One name per line from ls, joined with spaces; tr drops
    # the CR Docker Desktop adds.
    out="$(dc exec -T traefik ls -A /pki | tr -d '\r' | sort | tr '\n' ' ')"
    [ "$out" = "vaultwarden.pem " ] \
        || fail "traefik's /pki holds '$out', not vaultwarden.pem only"
    ok "Vaultwarden only behind traefik: X25519MLKEM768, SecP384r1MLKEM1024 and MLKEM1024 with a $want_key certificate, requests and websockets pass; traefik holds no CA key"
}

# The web vault answers on its published port, with the certificate a browser
# would check against the given file. Python's ssl (OpenSSL) verifies the chain
# and the address, as Ferrowarden does, and checks no revocation: the internal
# CA publishes none, and Windows curl (Schannel) refuses a chain whose
# revocation status it cannot learn.
check_web_vault() { # CA (or certificate) file a browser would trust
    local result
    result="$(py -c 'import ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile=sys.argv[1])
try:
    with urllib.request.urlopen(sys.argv[2], context=ctx, timeout=30) as r:
        sys.stdout.write(str(r.status))
except Exception as e:
    sys.stdout.write("error: %s" % e)' "$(hostpath "$1")" "https://127.0.0.1:$VW_PORT/alive")"
    [ "$result" = "200" ] || fail "the web vault at https://127.0.0.1:$VW_PORT: $result"
    ok "the web vault answers at https://127.0.0.1:$VW_PORT"
}

check_ca_kept() { # file holding the ca.crt from before the upgrade
    local now="$WORK/ca-after-$TAG.crt" crt="$WORK/vaultwarden-after-$TAG.crt"
    fetch_ca_and_cert "$now" "$crt"
    py -c 'import re, sys
def certs(path):
    text = open(path).read()
    return [re.sub(r"\s+", "", b) for b in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)]
old, new = certs(sys.argv[1]), certs(sys.argv[2])
if not old or not all(c in new for c in old):
    sys.exit(1)' "$(hostpath "$1")" "$(hostpath "$now")" || fail "the published ca.crt no longer holds the CA certificate from before the upgrade"
    ok "the internal CA was kept: the published ca.crt still holds the old CA certificate"
}

# ── Stages ────────────────────────────────────────────────────────────────────

start_stage() { # project tag image ports
    PROJECT="$1" TAG="$2" IMAGE="$3"
    FW_PORT="${4%%:*}" VW_PORT="${4##*:}"
    AGENT_TOKEN=""
    STACK_DIR="$WORK/$TAG"
    COMPOSE_DIR="$STACK_DIR"
    check_lock_held
    ACTIVE_PROJECTS+=("$PROJECT")
    # A leftover of an interrupted earlier run (the deploy-check names only).
    # A store volume left behind would make the next init fail, so it must be
    # gone, not just asked to go.
    down_project "$PROJECT" || fail "could not remove project $PROJECT"
    check_project_removed "$PROJECT"
}

# down_project ignores errors (it also runs in the exit trap); this says
# whether a project's containers, volumes, networks and mock API are really
# gone, and names what is left. Only containers Compose made count (they have
# a container number): Compose puts the project label on the images it builds
# too, so a container someone ran from the check's image by hand has it, and
# is not the project's.
check_project_removed() { # project
    local containers mock volumes networks left=""
    containers="$(docker ps -a --format '{{.Names}}' --filter "label=com.docker.compose.project=$1" --filter "label=com.docker.compose.container-number")" \
        && mock="$(docker ps -a --format '{{.Names}}' --filter "name=^/?$1-mock-api\$")" \
        && volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$1")" \
        && networks="$(docker network ls --format '{{.Name}}' --filter "label=com.docker.compose.project=$1")" \
        || fail "could not list what is left of project $1"
    [ -z "$containers$mock" ] || left="$left containers: $(echo $containers $mock);"
    [ -z "$volumes" ] || left="$left volumes: $(echo $volumes);"
    [ -z "$networks" ] || left="$left networks: $(echo $networks);"
    [ -z "$left" ] || fail "project $1 was not removed (another run on this Docker daemon?);$left"
}

finish_stage() {
    down_project "$PROJECT" || fail "could not remove project $PROJECT"
    check_project_removed "$PROJECT"
    ACTIVE_PROJECTS=()
    say "removed project $PROJECT"
}

stage_fresh() {
    local began=$SECONDS
    say "== fresh deploy of this checkout's docker-compose.yml =="
    start_stage "$FRESH_PROJECT" fresh "ferrowarden-deploy-check:fresh" "$FRESH_PORTS"
    WANT_ENV=(FERROWARDEN_ADMIN_KEY_FILE=/run/secrets/ferrowarden_admin_key
        FERROWARDEN_UNLOCK_FILE=/run/secrets/bw_master_password
        FERROWARDEN_VAULT_CLIENT_ID_FILE=/run/secrets/bw_client_id
        FERROWARDEN_VAULT_CLIENT_SECRET_FILE=/run/secrets/bw_client_secret)
    copy_working_tree "$STACK_DIR"
    COMPOSE_FILES=(-f docker-compose.yml -f "$(hostpath "$OVERRIDES/images.yml")" -f "$(hostpath "$OVERRIDES/forward-ca.yml")")
    prepare_files
    write_headers
    setup_account
    # --build: the image tag is fixed and kept between runs, so without it a
    # later run could start an image built from an older checkout.
    say "docker compose up -d --build (builds the image)"
    dc up -d --build
    load_long_running
    start_mock
    check_services
    check_internal_certs
    check_status native
    create_agent_key
    check_agent_key
    check_forward
    check_environments
    check_hardening ferrowarden,internal-certs,traefik,vaultwarden
    check_vault_certificate
    check_p384 fresh
    check_vault_path secp384r1
    check_web_vault "$WORK/ca-$TAG.crt"
    finish_stage
    say "fresh deploy: passed in $((SECONDS - began)) s"
}

# The fresh deploy with PKI_ALGORITHM=ml-dsa-87, as docs/tls.md ("ML-DSA-87")
# says: the web vault gets a certificate of its own (browsers cannot use
# ML-DSA), and the internal certificate names only what Ferrowarden uses
# (vaultwarden, and mock-api, which the check's mock API serves with it).
# Ferrowarden's vault class runs under cnsa2 (tests/deploy-check/cnsa2-vault.yml):
# check_status (the unlock) and check_forward (the credential's lookup) pass
# only if Traefik offers pure ML-KEM-1024.
stage_mldsa() {
    local began=$SECONDS web
    say "== fresh deploy with PKI_ALGORITHM=ml-dsa-87 =="
    start_stage "$MLDSA_PROJECT" ml-dsa "ferrowarden-deploy-check:fresh" "$MLDSA_PORTS"
    WANT_ENV=(FERROWARDEN_ADMIN_KEY_FILE=/run/secrets/ferrowarden_admin_key
        FERROWARDEN_UNLOCK_FILE=/run/secrets/bw_master_password
        FERROWARDEN_VAULT_CLIENT_ID_FILE=/run/secrets/bw_client_id
        FERROWARDEN_VAULT_CLIENT_SECRET_FILE=/run/secrets/bw_client_secret)
    copy_working_tree "$STACK_DIR"
    COMPOSE_FILES=(-f docker-compose.yml -f "$(hostpath "$OVERRIDES/images.yml")" -f "$(hostpath "$OVERRIDES/forward-ca.yml")"
        -f "$(hostpath "$OVERRIDES/cnsa2-vault.yml")")
    prepare_files
    web="$STACK_DIR/certs/web"
    local web_crt="$WORK/web-$TAG.crt" web_key="$WORK/web-$TAG.key"
    mkdir -p "$web"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 2 \
        -keyout "$(hostpath "$web_key")" -out "$(hostpath "$web_crt")" \
        -subj "/CN=vaultwarden-web" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        > /dev/null 2>&1 || fail "generating the web vault's certificate failed"
    # docs/tls.md: one file, the certificate then its key.
    cat "$web_crt" "$web_key" > "$web/vaultwarden.pem"
    rm -f "$web_key"
    if is_linux; then
        # docs/tls.md: traefik reads it as root with no capabilities.
        as_root chown 0:0 "$web/vaultwarden.pem"
        as_root chmod 600 "$web/vaultwarden.pem"
    fi
    sed -i 's/^VAULTWARDEN_CERT_SANS=.*/VAULTWARDEN_CERT_SANS=mock-api/' "$STACK_DIR/.env"
    cat >> "$STACK_DIR/.env" <<EOF
PKI_ALGORITHM=ml-dsa-87
VAULTWARDEN_WEB_CERT_DIR=./certs/web
EOF
    write_headers
    setup_account
    say "docker compose up -d --build (builds the image)"
    dc up -d --build
    load_long_running
    start_mock
    check_services
    check_internal_certs
    check_status native
    create_agent_key
    check_agent_key
    check_forward
    check_environments
    check_hardening ferrowarden,internal-certs,traefik,vaultwarden
    check_vault_path ml-dsa-87
    check_web_vault "$web_crt"
    finish_stage
    say "ml-dsa-87 deploy: passed in $((SECONDS - began)) s"
}

stage_upgrade() {
    local began=$SECONDS
    say "== upgrade in place from $UPGRADE_FROM_TAG =="
    start_stage "$UPGRADE_PROJECT" upgrade "ferrowarden-deploy-check:upgrade" "$UPGRADE_PORTS"
    WANT_ENV=(FERROWARDEN_ADMIN_KEY_FILE=/run/secrets/ferrowarden_admin_key
        FERROWARDEN_UNLOCK_FILE=/run/secrets/bw_master_password
        FERROWARDEN_VAULT_CLIENT_ID_FILE=/run/secrets/bw_client_id
        FERROWARDEN_VAULT_CLIENT_SECRET_FILE=/run/secrets/bw_client_secret)
    copy_release_tree "$STACK_DIR"
    # The previous release as a person runs it: its own compose file. Only the
    # image tag differs (images.yml).
    COMPOSE_FILES=(-f docker-compose.yml -f "$(hostpath "$OVERRIDES/images.yml")")
    prepare_files
    write_headers
    setup_account
    # --build: the last run left this tag holding the *upgraded* release;
    # without it the baseline would start with that binary, and the upgrade
    # would test nothing.
    say "$UPGRADE_FROM_TAG: docker compose up -d --build (builds its image)"
    dc up -d --build
    load_long_running
    check_services
    check_internal_certs
    check_status native
    create_agent_key
    check_agent_key
    local old_ca="$WORK/ca-before-$TAG.crt" old_crt="$WORK/vaultwarden-before-$TAG.crt"
    fetch_ca_and_cert "$old_ca" "$old_crt"
    ok "$UPGRADE_FROM_TAG is running; agent key and credential exist"

    say "switching the directory to this checkout's files (volumes, secrets/, certs/ and .env stay)"
    switch_tree
    COMPOSE_FILES=(-f docker-compose.yml -f "$(hostpath "$OVERRIDES/images.yml")" -f "$(hostpath "$OVERRIDES/forward-ca.yml")")
    # CHANGELOG.md, Upgrading: pull the new files, rebuild, restart:
    # `docker compose up -d --build`, and nothing else. traefik serves the
    # certificate and loads it only at start. Upgrading from 0.3.0, Compose
    # creates it (it is new in 0.4.0) after internal-certs has issued the P-384
    # certificate; from 0.4.0 it already serves a P-384 one. Either way
    # check_served_p384 below shows no restart is needed.
    say "docker compose up -d --build (the documented upgrade)"
    dc up -d --build
    load_long_running
    start_mock
    check_services
    check_internal_certs
    check_status native
    check_agent_key
    check_forward
    check_ca_kept "$old_ca"
    check_old_ca_signs "$old_ca"
    check_vault_certificate
    check_p384 upgrade
    check_served_p384
    check_environments
    check_hardening ferrowarden,internal-certs,traefik,vaultwarden
    check_vault_path secp384r1
    finish_stage
    say "upgrade: passed in $((SECONDS - began)) s"
}

# ── The kv stage: examples/kv in front of a throwaway OpenBao ────────────────

# The operator token of the throwaway store (the guide has a person export
# their own). The check made the store, so the init and the unseal are its
# own: the guide starts with a store that is already running.
KV_ROOT_TOKEN=""

# One command in the store's container, as the invoking user (the files the
# guide's commands write are then ours, as on a person's workstation), in the
# example's directory, with the settings the guide has a person export. The
# operator token goes in through the environment of the process, never an
# argument.
store_exec() {
    (
        export BAO_TOKEN="$KV_ROOT_TOKEN"
        dc exec -T --user "$(id -u):$(id -g)" -w /work \
            -e HOME=/tmp -e BAO_TOKEN -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=/work/ca/kv-ca.crt \
            openbao "$@"
    )
}

# The shell blocks of the guide marked `<!-- deploy-check: NAME -->`, in order,
# as one script on standard output. A marker not followed by a fence is an error.
guide_blocks() { # name
    "$PYTHON" -I -c '
import re, sys
name, path = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf8").read().replace("\r\n", "\n").split("\n")
out, found, i = [], 0, 0
while i < len(lines):
    m = re.fullmatch(r"<!-- deploy-check: (\S+) -->", lines[i].strip())
    i += 1
    if not m or m.group(1) != name:
        continue
    if i >= len(lines) or lines[i].strip() != "```sh":
        sys.exit("a deploy-check marker is not followed by a sh block")
    i += 1
    while i < len(lines) and lines[i].strip() != "```":
        out.append(lines[i])
        i += 1
    i += 1
    found += 1
if not found:
    sys.exit("no block is marked deploy-check: " + name)
sys.stdout.write("\n".join(out) + "\n")' "$1" "$(hostpath "$STACK_DIR/docs/deploy-kv.md")" | tr -d '\r'
}

# Runs the guide's blocks of that name in the store's container. The text is the
# guide's, except that its example API, https://api.example.com, is the check's
# mock. Standard output (which can hold an authenticator link) is dropped;
# errors are shown.
run_guide() { # name
    local name="$1" file="$COMPOSE_DIR/.deploy-check-$1.sh"
    guide_blocks "$name" | sed "s|https://api.example.com|$CRED_URI|g" > "$file" \
        || fail "could not read the guide's $name blocks"
    store_exec sh -eu "/work/.deploy-check-$name.sh" > /dev/null || fail "the guide's $name commands failed"
    rm -f "$file"
}

# The throwaway CA, and the certificate the store and the mock API serve (both
# names are on it, and localhost for the commands run inside the container).
make_store_pki() {
    local pki="$KV_PKI"
    mkdir -p "$pki" "$KV_STORE"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -keyout "$(hostpath "$pki/ca.key")" -out "$(hostpath "$pki/ca.crt")" -subj "/CN=deploy-check-ca" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        > /dev/null 2>&1 || fail "generating the CA failed"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$(hostpath "$KV_STORE/server.key")" -out "$(hostpath "$pki/server.csr")" -subj "/CN=openbao" \
        > /dev/null 2>&1 || fail "generating the store's key failed"
    printf 'subjectAltName=DNS:openbao,DNS:mock-api,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' \
        > "$pki/server.ext"
    openssl x509 -req -in "$(hostpath "$pki/server.csr")" -CA "$(hostpath "$pki/ca.crt")" -CAkey "$(hostpath "$pki/ca.key")" \
        -CAcreateserial -days 2 -extfile "$(hostpath "$pki/server.ext")" -out "$(hostpath "$KV_STORE/server.crt")" \
        > /dev/null 2>&1 || fail "signing the store's certificate failed"
    cp "$pki/ca.crt" "$KV_STORE/ca.crt"
    cp "$OVERRIDES/openbao.hcl" "$KV_STORE/openbao.hcl"
    # The container is root without capabilities (no DAC override): it reads
    # only what others may read, whatever the caller's umask made of the
    # directory and the copies. A throwaway key; the directory is inside the
    # check's temporary directory, which only this script's user can list.
    chmod 755 "$KV_STORE"
    chmod 644 "$KV_STORE/server.key" "$KV_STORE/server.crt" \
        "$KV_STORE/ca.crt" "$KV_STORE/openbao.hcl"
}

# The guide's step 3, on the host: Ferrowarden's own certificate, the admin
# key, the CA file and the .env. The store's role ID and secret ID are made by
# the guide's commands (run_guide store).
prepare_kv_files() {
    local d="$COMPOSE_DIR"
    say "preparing the files of the example ($PROJECT)"
    mkdir -p "$d/ca" "$d/secrets" "$d/certs"
    cp "$KV_PKI/ca.crt" "$d/ca/kv-ca.crt"
    chmod 644 "$d/ca/kv-ca.crt"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -keyout "$(hostpath "$d/certs/server.key")" -out "$(hostpath "$d/certs/server.crt")" \
        -subj "/CN=ferrowarden" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        > /dev/null 2>&1 || fail "generating the TLS certificate failed"
    openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 > "$d/secrets/ferrowarden_admin_key"
    ADMIN_KEY="$(cat "$d/secrets/ferrowarden_admin_key")"
    register_secret "$ADMIN_KEY"
    # .env: the example's own, with the store's address, the ports (clear of
    # the test stack) and the one private target the check's agent may reach.
    sed -e 's|^KV_ADDRESS=.*|KV_ADDRESS=https://openbao:8200|' \
        -e 's|^FERROWARDEN_PUBLISH=.*|FERROWARDEN_PUBLISH=127.0.0.1|' \
        -e "s|^FERROWARDEN_PORT=.*|FERROWARDEN_PORT=$FW_PORT|" \
        -e "s|^FERROWARDEN_UI_PORT=.*|FERROWARDEN_UI_PORT=$UI_PORT|" \
        -e 's|^FERROWARDEN_ALLOWED_TARGETS=.*|FERROWARDEN_ALLOWED_TARGETS=mock-api|' \
        "$d/.env.example" > "$d/.env"
    grep -q '^KV_ADDRESS=https://openbao:8200$' "$d/.env" || fail ".env.example no longer has a KV_ADDRESS line"
}

# The guide's ownership step (Linux only), after its commands made the files.
own_kv_files() {
    local d="$COMPOSE_DIR"
    local f
    if is_linux; then
        as_root chown 999:999 "$d/certs/server.key" "$d/secrets/kv_role_id" "$d/secrets/kv_secret_id" "$d/secrets/ferrowarden_admin_key"
        as_root chmod 600 "$d"/secrets/*
        as_root chmod 400 "$d/certs/server.key"
    else
        # Docker Desktop, where the guide needs no chown: its commands run on
        # the person's own machine. Here they ran in a container, as another
        # user, and the files they made are mode 600 and owned by that user:
        # ferrowarden (999) could not read them. Written again from this side,
        # as the CLI on the person's machine would have written them.
        for f in kv_role_id kv_secret_id; do
            printf '%s' "$(cat "$d/secrets/$f")" > "$d/secrets/$f.host"
            mv -f "$d/secrets/$f.host" "$d/secrets/$f"
        done
    fi
}

# The throwaway store, up, initialised (one key share) and unsealed. The root
# token and the unseal key go to files of the check and to the secrets
# registry; the unseal key reaches the server on standard input.
start_store() {
    local end=$((SECONDS + 90))
    say "starting the store (OpenBao, server mode, TLS)"
    dc up -d openbao
    until store_exec bao status > /dev/null 2>&1 || [ "$?" -eq 2 ]; do
        [ "$SECONDS" -lt "$end" ] || fail "the store did not answer within 90 s"
        sleep 2
    done
    store_exec bao operator init -key-shares=1 -key-threshold=1 -format=json > "$WORK/store-init-$TAG.json" \
        || fail "the store's init failed"
    py -c 'import json, sys
d = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write(d["root_token"])
open(sys.argv[3], "w").write(d["unseal_keys_b64"][0])' \
        "$(hostpath "$WORK/store-init-$TAG.json")" "$(hostpath "$WORK/store-root-token-$TAG")" "$(hostpath "$WORK/store-unseal-key-$TAG")" \
        || fail "the store's init answer was not what was expected"
    rm -f "$WORK/store-init-$TAG.json"
    chmod 600 "$WORK/store-root-token-$TAG" "$WORK/store-unseal-key-$TAG"
    KV_ROOT_TOKEN="$(cat "$WORK/store-root-token-$TAG")"
    register_secret "$KV_ROOT_TOKEN"
    register_secret "$(cat "$WORK/store-unseal-key-$TAG")"
    store_exec bao write sys/unseal key=- < "$WORK/store-unseal-key-$TAG" > /dev/null || fail "unsealing the store failed"
    end=$((SECONDS + 60))
    until store_exec bao secrets list > /dev/null 2>&1; do
        [ "$SECONDS" -lt "$end" ] || fail "the store did not become active within 60 s"
        sleep 2
    done
    ok "the store is initialised, unsealed and active"
}

# The seeded secret's value is in a file before the guide's seed block reads
# it (the guide has a person type it), and is kept for the comparison at the mock.
make_seed_file() {
    SEED_VALUE="deploy-check-$(openssl rand -hex 16)"
    register_secret "$SEED_VALUE"
    printf '%s' "$SEED_VALUE" > "$WORK/seed-value-$TAG"
    printf '%s' "$SEED_VALUE" > "$COMPOSE_DIR/example-token"
}

# 3. the admin UI answers its sign-in page, for the store.
check_ui_login() {
    local page="$WORK/ui-login-$TAG.html" code
    code="$(fw_curl -o "$(hostpath "$page")" -w '%{http_code}' "https://localhost:$UI_PORT/ui/login")" \
        || fail "GET /ui/login failed"
    [ "$code" = "200" ] || fail "GET /ui/login answered HTTP $code"
    grep -q 'Sign in with your' "$page" || fail "the sign-in page is not the KV store's"
    rm -f "$page"
    ok "the admin UI serves the store's sign-in page"
}

# 7. the managed prefix: the guide's steps, then the start check passes.
check_managed() {
    local resp="$WORK/status-managed-$TAG.json" end=$((SECONDS + 90)) result=""
    say "turning on create and rotate, as the guide says"
    run_guide managed
    sed -i 's|^KV_MANAGED_PREFIX=.*|KV_MANAGED_PREFIX=agents/managed/|' "$COMPOSE_DIR/.env"
    grep -q '^KV_MANAGED_PREFIX=agents/managed/$' "$COMPOSE_DIR/.env" || fail ".env.example has no KV_MANAGED_PREFIX line"
    dc up -d
    check_services
    until result="$(admin_curl -f -o "$(hostpath "$resp")" "https://localhost:$FW_PORT/v1/admin/status" 2> /dev/null \
        && py -c 'import json,sys
s = json.load(open(sys.argv[1]))
m = s.get("managed_collection") or {}
sys.stdout.write("backend=%s locked=%s configured=%s usable=%s" % (s.get("vault_backend"), str(s.get("locked")).lower(), str(m.get("configured")).lower(), str(m.get("usable")).lower()))' "$(hostpath "$resp")")" \
        && [ "$result" = "backend=kv locked=false configured=true usable=true" ]; do
        [ "$SECONDS" -lt "$end" ] || fail "with a managed prefix: expected backend=kv locked=false configured=true usable=true, got '${result:-no answer}'"
        sleep 3
    done
    ok "with KV_MANAGED_PREFIX and the managed policy the start check passes: $result"
}

# The settings of a kv stage: the example's directory in the copy, the store,
# the secret the guide seeds (in a folder: a name with a slash is quoted,
# docs/kv-backend.md) and the files ferrowarden's environment names.
start_kv_stage() { # project tag image ports
    start_stage "$@"
    UI_PORT="$VW_PORT"
    COMPOSE_DIR="$STACK_DIR/examples/kv"
    KV_STORE="$WORK/kv-store-$TAG"
    KV_PKI="$WORK/kv-pki-$TAG"
    STORE_DIR="$(hostpath "$KV_STORE")"
    KV_ROOT_TOKEN=""
    OPENBAO_IMAGE="${DEPLOY_CHECK_OPENBAO_IMAGE:-$(sed -n 's/.*KV_SERVER_IMAGE:-\([^}]*\)}.*/\1/p' "$ROOT/docker-compose.test.yml" | head -n 1)}"
    [ -n "$OPENBAO_IMAGE" ] || fail "could not read the store's image from docker-compose.test.yml"
    CRED_REF="'apps/example-api'"
    CRED_LISTED="apps/example-api"
    WANT_ENV=(FERROWARDEN_ADMIN_KEY_FILE=/run/secrets/ferrowarden_admin_key
        FERROWARDEN_VAULT__KV__ROLE_ID_FILE=/run/secrets/kv_role_id
        FERROWARDEN_VAULT__KV__SECRET_ID_FILE=/run/secrets/kv_secret_id)
    COMPOSE_FILES=(-f docker-compose.yml -f "$(hostpath "$OVERRIDES/kv.yml")" -f "$(hostpath "$OVERRIDES/openbao.yml")")
}

# The store and the example's files, by the guide of the copy (for the upgrade
# stage, the previous release's docs/deploy-kv.md).
prepare_kv_deployment() {
    make_store_pki
    prepare_kv_files
    write_headers
    start_store
    say "the guide's store steps (docs/deploy-kv.md, step 2)"
    make_seed_file
    run_guide store
    run_guide seed
    run_guide ui
    { [ -s "$COMPOSE_DIR/secrets/kv_role_id" ] && [ -s "$COMPOSE_DIR/secrets/kv_secret_id" ]; } \
        || fail "the guide's commands did not make the role ID and the secret ID files"
    register_secret "$(cat "$COMPOSE_DIR/secrets/kv_role_id")"
    register_secret "$(cat "$COMPOSE_DIR/secrets/kv_secret_id")"
    [ ! -e "$COMPOSE_DIR/example-token" ] || fail "the guide's seed block left the value file"
    ok "the store is configured: policy, role, a seeded secret, an admin UI account"
    own_kv_files
}

stage_kv() {
    local began=$SECONDS
    say "== examples/kv in front of a throwaway OpenBao =="
    start_kv_stage "$KV_PROJECT" kv "ferrowarden-deploy-check:kv" "$KV_PORTS"
    copy_working_tree "$STACK_DIR"
    prepare_kv_deployment
    say "docker compose up -d --build (builds the image)"
    dc up -d --build
    load_long_running
    start_mock "$KV_STORE" server.crt server.key
    check_services
    check_status kv
    check_ui_login
    create_agent_key
    check_agent_key
    check_forward
    check_environments
    check_hardening ferrowarden,openbao
    check_managed
    finish_stage
    say "kv: passed in $((SECONDS - began)) s"
}

stage_kv_upgrade() {
    local began=$SECONDS
    say "== examples/kv: upgrade in place from $UPGRADE_FROM_TAG =="
    start_kv_stage "$KV_UPGRADE_PROJECT" kv-upgrade "ferrowarden-deploy-check:kv-upgrade" "$KV_UPGRADE_PORTS"
    # The previous release as a person runs it: its example and its guide. The
    # overrides are this checkout's (the image tag, the store, the mock's CA).
    copy_release_tree "$STACK_DIR"
    prepare_kv_deployment
    # --build: the last run left this tag holding the *upgraded* release;
    # without it the baseline would start with that binary.
    say "$UPGRADE_FROM_TAG: docker compose up -d --build (builds its image)"
    dc up -d --build
    load_long_running
    start_mock "$KV_STORE" server.crt server.key
    check_services
    check_status kv
    create_agent_key
    check_agent_key
    check_forward
    ok "$UPGRADE_FROM_TAG is running; the agent key lists and forwards the secret"

    say "switching the directory to this checkout's files (volumes, and examples/kv's secrets/, certs/, ca/ and .env stay)"
    switch_tree_kv
    # CHANGELOG.md, [Unreleased] > Upgrading: pull the new files, rebuild,
    # restart: `docker compose up -d --build`. The store's service is the same
    # as before, so Compose leaves it running and unsealed, as a person's
    # store (outside the file) is.
    say "docker compose up -d --build (the documented upgrade)"
    dc up -d --build
    load_long_running
    start_mock "$KV_STORE" server.crt server.key
    check_services
    check_status kv
    check_agent_key
    check_forward
    check_environments
    check_hardening ferrowarden,openbao
    finish_stage
    say "kv upgrade: passed in $((SECONDS - began)) s"
}

# ── Main ──────────────────────────────────────────────────────────────────────

mode="${1:-all}"
case "$mode" in
    all | fresh | ml-dsa | upgrade | kv | kv-upgrade) ;;
    *) echo "usage: $0 [all|fresh|ml-dsa|upgrade|kv|kv-upgrade]" >&2; exit 2 ;;
esac

take_lock
build_helper_images
if [ "$mode" = "all" ] || [ "$mode" = "fresh" ]; then stage_fresh; fi
if [ "$mode" = "all" ] || [ "$mode" = "ml-dsa" ]; then stage_mldsa; fi
if [ "$mode" = "all" ] || [ "$mode" = "upgrade" ]; then stage_upgrade; fi
if [ "$mode" = "all" ] || [ "$mode" = "kv" ]; then stage_kv; fi
if [ "$mode" = "all" ] || [ "$mode" = "kv-upgrade" ]; then stage_kv_upgrade; fi
say "all checks passed"
