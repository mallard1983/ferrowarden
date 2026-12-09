#!/bin/bash
# Runs the wrapper behind a real sshd, in a Debian container: builds
# ferrowarden-exec, installs it as the forced command of a run user (with the
# root-owned authorized_keys the wrapper's sweep requires), and runs the
# `ssh_session` tests of src/exec_wrapper/tests.rs through `ssh -T`.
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
install -o root -g root -m 0755 "$CARGO_TARGET_DIR/debug/ferrowarden-exec" /usr/local/bin/ferrowarden-exec
cargo test --no-run --bin ferrowarden-exec >/tmp/build.log 2>&1 || { cat /tmp/build.log; exit 1; }
EXE=$(grep 'Executable unittests' /tmp/build.log | head -1 | sed 's/.*(//; s/)$//')
[ -x "$EXE" ] || { echo "no test executable" >&2; exit 1; }

# The run user. `*` (not `!`) so that sshd does not treat the account as
# locked; there is no password to log in with either way.
RUN_USER=runner
id "$RUN_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash "$RUN_USER"
usermod -p '*' "$RUN_USER"
RUN_UID=$(id -u "$RUN_USER")

# The client key, and authorized_keys as the wrapper requires it: root-owned,
# in a root-owned directory, with the forced command.
mkdir -p /root/.ssh
chmod 700 /root/.ssh
KEY=/root/.ssh/id_test
rm -f "$KEY" "$KEY.pub"
ssh-keygen -q -t ed25519 -N '' -f "$KEY"
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
printf 'restrict,command="/usr/local/bin/ferrowarden-exec" %s\n' "$(cat "$KEY.pub")" \
  > "/etc/ssh/authorized_keys/$RUN_USER"
chown root:root "/etc/ssh/authorized_keys/$RUN_USER"
chmod 0644 "/etc/ssh/authorized_keys/$RUN_USER"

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
kill "$(cat /run/sshd_test.pid)" 2>/dev/null
exit $rc
