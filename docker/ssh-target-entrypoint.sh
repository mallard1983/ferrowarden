#!/bin/bash
# The entrypoint of the `ssh-target` service (docker/ssh-target.Dockerfile,
# docker-compose.test.yml): sets the host up the way docs/ferrowarden-exec.md
# requires and scripts/wrapper-ssh-test.sh does it, then runs sshd in the
# foreground. Done at every start, so a container that is restarted or
# recreated is as good as a new one.
#
#   * The wrapper is the run users' login shell (set when the image was
#     built), root-owned and mode 0711.
#   * authorized_keys files that only root can write, with the forced command:
#     `restrict,command="/usr/local/bin/ferrowarden-exec" <public key>`. The
#     public keys come from two files (the compose secrets
#     ssh_target_read_pub and ssh_target_write_pub, made by
#     scripts/dev-setup.*): the read key may log in as `fwread` only, the write
#     key as `fwwrite` only.
#   * The state directory /run/ferrowarden-exec as an install leaves it.
#   * sshd with `AuthorizedKeysFile /etc/ssh/authorized_keys/%u`, UsePAM no,
#     StrictModes yes, and no /etc/ssh/sshrc. A host key of its own, made at the
#     first start of the container: tests/ssh.rs pins it, reading it with
#     `docker compose exec` (docs/cicd.md).
#   * The files and directories the tests use (below).
#
# The files hold stand-in text only; no secret is made or kept here.
set -euo pipefail

READ_PUB=/run/secrets/ssh_target_read_pub
WRITE_PUB=/run/secrets/ssh_target_write_pub
WRAPPER=/usr/local/bin/ferrowarden-exec

for f in "$READ_PUB" "$WRITE_PUB"; do
  [ -s "$f" ] || { echo "ssh-target: $f is missing or empty (run scripts/dev-setup.sh)" >&2; exit 1; }
done
[ -x "$WRAPPER" ] || { echo "ssh-target: $WRAPPER is missing" >&2; exit 1; }
[ "$(stat -c '%U:%G:%a' "$WRAPPER")" = "root:root:711" ] || {
  echo "ssh-target: $WRAPPER is not root:root mode 0711" >&2; exit 1; }

# authorized_keys: root-owned, in a root-owned directory, with the forced
# command. One key per user.
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
write_keys() { # user, public key file
  local line
  line="$(head -n 1 "$2" | tr -d '\r')"
  case "$line" in
    ssh-ed25519\ *) ;;
    *) echo "ssh-target: $2 does not hold an ssh-ed25519 public key" >&2; exit 1 ;;
  esac
  printf 'restrict,command="%s" %s\n' "$WRAPPER" "$line" > "/etc/ssh/authorized_keys/$1"
  chown root:root "/etc/ssh/authorized_keys/$1"
  chmod 0644 "/etc/ssh/authorized_keys/$1"
}
write_keys fwread "$READ_PUB"
write_keys fwwrite "$WRITE_PUB"

# The state directory, as install makes it (a tmpfs on a real host, so made at
# every boot).
rm -rf /run/ferrowarden-exec
install -d -o root -g root -m 0755 /run/ferrowarden-exec /run/ferrowarden-exec/locks
for user in fwread fwwrite; do
  uid="$(id -u "$user")"
  install -o "$user" -g "$user" -m 0600 /dev/null "/run/ferrowarden-exec/locks/$uid"
  install -d -o "$user" -g "$user" -m 0700 "/run/ferrowarden-exec/$uid"
done

# Host key: ed25519 only, so a target pins one key.
if [ ! -s /etc/ssh/ssh_host_ed25519_key ]; then
  rm -f /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub
  ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
fi
mkdir -p /run/sshd
rm -f /etc/ssh/sshrc
cat > /etc/ssh/sshd_config <<'CONF'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
StrictModes yes
AllowUsers fwread fwwrite
PidFile none
LogLevel INFO
CONF
/usr/sbin/sshd -t

# What the tests use. All of it is root's, so that a read run, which may not run
# or read anything its user can change, is let through, except where the
# comment says otherwise.
#
#   /srv/work             a directory of files for read runs to read (the
#                         `reads` of the rules)
#   /srv/scratch          world-writable and sticky: what the write user may
#                         write and the read user, confined by Landlock, may not
#   /srv/plans            the directory of a plan file: set-group-ID, group
#                         fwshare, group-writable, because the wrapper of the
#                         read user delivers the plan there (docs/ferrowarden-exec.md,
#                         "Bind files") and the write user reads it through the
#                         group
#   /srv/protected/app    a file the run users cannot open (root, mode 0600), as
#                         write-file leaves one, and a readable one next to it
#   /srv/protected/open   a file that both can open: a target that names it as
#                         protected is refused `host_not_prepared`
install -d -o root -g root -m 0755 /srv /srv/work /srv/protected /srv/protected/app /srv/protected/open
install -d -o root -g root -m 1777 /srv/scratch
install -d -o root -g fwshare -m 2770 /srv/plans
printf 'fw-work-line\n' > /srv/work/notes.txt
chmod 0644 /srv/work/notes.txt
printf 'fw-protected-line\n' > /srv/protected/app/.env
chown root:root /srv/protected/app/.env
chmod 0600 /srv/protected/app/.env
printf 'fw-readable-line\n' > /srv/protected/app/readme
chmod 0644 /srv/protected/app/readme
printf 'fw-open-line\n' > /srv/protected/open/.env
chmod 0644 /srv/protected/open/.env

echo "ssh-target: $(/usr/sbin/sshd -V 2>&1 | head -n 1), run users fwread ($(id -u fwread)) and fwwrite ($(id -u fwwrite))"
echo "ssh-target: host key $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)"
exec /usr/sbin/sshd -D -e
