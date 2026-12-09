#!/bin/bash
# Runs the wrapper behind a real sshd, in a Debian container: builds
# ferrowarden-exec, installs it as the run user's login shell (root-owned,
# mode 0711, with the root-owned authorized_keys the wrapper's sweep
# requires), and runs the `ssh_session` tests of src/exec_wrapper/tests.rs
# through `ssh -T`. Then it checks the refusals of a host that is not set up
# so: a wrapper readable by its user, one behind a shell, and one that a
# shell execs, and a system sshrc that prints.
#
#   docker run --rm --init -v "$PWD":/src -w /src rust:1-bookworm \
#     bash scripts/wrapper-ssh-test.sh
#
# (On Windows Git Bash prefix the command with MSYS_NO_PATHCONV=1.) The
# container is the only place it changes anything: it creates a user, writes
# /etc/ssh and /run/ferrowarden-exec, and starts an sshd. Do not run it on a
# host you care about.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root, in a container" >&2; exit 1; }
[ -f /.dockerenv ] || [ -n "${FW_SSH_TEST_ALLOW_HOST:-}" ] || {
  echo "this changes /etc/ssh and creates a user: run it in a container" >&2
  exit 1
}

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends openssh-server openssh-client procps >/dev/null

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/t}"
cargo build --bin ferrowarden-exec 2>&1 | tail -3
WRAPPER=/usr/local/bin/ferrowarden-exec
# Execute-only: the kernel makes a process non-dumpable at `execve` of a file
# its user cannot read, so there is no window before the wrapper's first
# statement.
install -o root -g root -m 0711 "$CARGO_TARGET_DIR/debug/ferrowarden-exec" "$WRAPPER"
cargo test --no-run --bin ferrowarden-exec >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
EXE=$(grep 'Executable unittests' /tmp/build.log | head -1 | sed 's/.*(//; s/)$//')
[ -x "$EXE" ] || { echo "no test executable" >&2; exit 1; }

# The run user, with the wrapper as its login shell: sshd then starts it
# directly (`ferrowarden-exec -c "<forced command>"`), with no shell between.
# `*` (not `!`) so that sshd does not treat the account as locked; there is no
# password to log in with either way.
RUN_USER=runner
id "$RUN_USER" >/dev/null 2>&1 || useradd -m -s "$WRAPPER" "$RUN_USER"
usermod -s "$WRAPPER" -p '*' "$RUN_USER"
RUN_UID=$(id -u "$RUN_USER")

# The client key, and authorized_keys as the wrapper requires it: root-owned,
# in a root-owned directory, with the forced command.
mkdir -p /root/.ssh
chmod 700 /root/.ssh
KEY=/root/.ssh/id_test
rm -f "$KEY" "$KEY.pub"
ssh-keygen -q -t ed25519 -N '' -f "$KEY"
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
AUTH="/etc/ssh/authorized_keys/$RUN_USER"
printf 'restrict,command="/usr/local/bin/ferrowarden-exec" %s\n' "$(cat "$KEY.pub")" > "$AUTH"
chown root:root "$AUTH"
chmod 0644 "$AUTH"

# The state directory, as install makes it.
rm -rf /run/ferrowarden-exec
install -d -o root -g root -m 0755 /run/ferrowarden-exec /run/ferrowarden-exec/locks
install -o "$RUN_USER" -g "$RUN_USER" -m 0600 /dev/null "/run/ferrowarden-exec/locks/$RUN_UID"
install -d -o "$RUN_USER" -g "$RUN_USER" -m 0700 "/run/ferrowarden-exec/$RUN_UID"

# sshd, on a loopback port of its own.
PORT=2222
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
cat > /etc/ssh/sshd_config_test <<CONF
Port $PORT
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
AllowUsers $RUN_USER
PidFile /run/sshd_test.pid
LogLevel ERROR
CONF
/usr/sbin/sshd -t -f /etc/ssh/sshd_config_test
/usr/sbin/sshd -f /etc/ssh/sshd_config_test
for _ in $(seq 50); do
  (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break
  sleep 0.1
done

echo "sshd $(/usr/sbin/sshd -V 2>&1 | head -1) on 127.0.0.1:$PORT, run user $RUN_USER ($RUN_UID)"
set +e
FW_EXEC_SSH_TEST_USER="$RUN_USER" FW_EXEC_SSH_TEST_PORT="$PORT" FW_EXEC_SSH_TEST_KEY="$KEY" \
  "$EXE" --ignored --test-threads=1 ssh_session
rc=$?

# A host that is not set up as install leaves it: the wrapper refuses before it
# reads a byte of the request, so an empty stdin is enough, and the frame holds
# the reason and the message as plain text.
ssh_reply() {
  ssh -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$KEY" -p "$PORT" \
    "$RUN_USER@127.0.0.1" </dev/null 2>/dev/null | tr -c '[:print:]' ' '
}
expect_refusal() { # name, message fragment
  local out
  out=$(ssh_reply)
  if [[ "$out" == *host_not_prepared* && "$out" == *"$2"* ]]; then
    echo "ok: $1"
  else
    echo "FAILED: $1 (got: $out)" >&2
    rc=1
  fi
}

# (i) readable by its user (mode 0755): dumpable from `execve` on.
chmod 0755 "$WRAPPER"
expect_refusal "a wrapper readable by its user is refused" "started readable by its user"
chmod 0711 "$WRAPPER"

# (ii) behind a shell: the run user's login shell is /bin/sh (dash, which stays
# between sshd and the wrapper: the parent is not a session root).
usermod -s /bin/sh "$RUN_USER"
expect_refusal "a wrapper behind a shell is refused" "not the user's login shell"
# (iii) a shell that execs the wrapper as its last command (bash does): the
# parent is the session root, but the wrapper gets the forced command's words,
# not `-c <command>`.
usermod -s /bin/bash "$RUN_USER"
expect_refusal "a wrapper exec'd by a shell is refused" "not the user's login shell"
usermod -s "$WRAPPER" "$RUN_USER"

# (iv) the SSH startup must write nothing to stdout: sshd runs the system
# /etc/ssh/sshrc before the login shell (`restrict` disables only the user's
# own rc), and what it prints reaches the client ahead of the first frame, so
# the reply no longer starts with the stream header.
# The probe says what it shows on one connection: the noise comes first, and
# the wrapper's own reply (here the refusal of the empty request) follows it
# whole: the bytes after the noise line are exactly the reply the same
# request gets without it.
# It changes /etc/ssh, so it runs only in the disposable container, not on a
# host allowed by FW_SSH_TEST_ALLOW_HOST. An sshrc that is already there is
# not ours to replace either (`-L` too: a dangling link is not "missing", and
# writing through it would create its target).
ssh_raw() { # file
  ssh -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no     -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$KEY" -p "$PORT"     "$RUN_USER@127.0.0.1" </dev/null >"$1" 2>/dev/null || true
}
if [[ ! -f /.dockerenv ]]; then
  echo "skipped: the sshrc probe runs only in the test container"
elif [[ -e /etc/ssh/sshrc || -L /etc/ssh/sshrc ]]; then
  echo "skipped: /etc/ssh/sshrc exists and is left alone"
else
  plain=$(mktemp) noisy=$(mktemp) expected=$(mktemp)
  ssh_raw "$plain"
  trap 'rm -f /etc/ssh/sshrc' EXIT
  echo 'echo startup-noise' > /etc/ssh/sshrc
  ssh_raw "$noisy"
  rm -f /etc/ssh/sshrc
  trap - EXIT
  { echo startup-noise; cat "$plain"; } >"$expected"
  # The baseline itself is decoded to its end: one complete bad_request
  # refusal and nothing more, so the comparison is against a whole reply.
  if FW_EXEC_SSH_TEST_REPLY="$plain" "$EXE" --ignored --exact        exec_wrapper::tests::recorded_reply_is_one_bad_request_refusal >/dev/null 2>&1 &&
     cmp -s "$noisy" "$expected"; then
    echo "ok: a system sshrc that prints comes before the wrapper's whole reply (the host must have none)"
  else
    echo "FAILED: the startup text and the wrapper's reply are not as expected (got: $(tr -c '[:print:]' ' ' <"$noisy"))" >&2
    rc=1
  fi
  rm -f "$plain" "$noisy" "$expected"
fi

# The good setup again: an empty request is refused for what it is (a bad
# request), not for the host.
out=$(ssh_reply)
if [[ "$out" == *bad_request* ]]; then
  echo "ok: the restored setup reads the request"
else
  echo "FAILED: the restored setup does not read the request (got: $out)" >&2
  rc=1
fi

kill "$(cat /run/sshd_test.pid)" 2>/dev/null
exit $rc
