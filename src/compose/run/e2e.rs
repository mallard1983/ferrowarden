//! The whole helper on a real host: root, Docker's own daemon and Compose,
//! and the fixed paths. `scripts/compose-helper-test.sh` makes the host, a
//! container, and runs these; anywhere else they are ignored, and they refuse
//! to run outside a container.
//!
//! The project is one that holds a secret: `/srv/app/.env` is a file
//! `write-file` wrote. The services are busybox.

use std::cell::RefCell;
use std::io::{Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING};

use super::*;
use crate::compose::{docker, hostfs, policy, reason};
use crate::install::lock;
use crate::install::reason as install_reason;

const IMAGE: &str =
    "busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028";
/// The installer's configuration: the hosts and ports this host serves. The
/// same machine under a second name, as a host may be.
const INSTALL_CONF: &str = "target host-a.lab 22\ntarget host-b.lab 22\nallow /srv/app\n";
const REGISTRATION: &str = "target host-a\ndirectory /srv/app\ncompose /srv/app/compose.yml\n\
     include /srv/app/more.yml\nenv /srv/app/.env\nfile /srv/app/key\n\
     file /srv/app/plain.conf\nroot /srv/app/data\nroot /srv/app/conf\ndata /srv/media\n";

struct Lab {
    key: PqdsaKeyPair,
    secret: String,
    rev: AtomicU64,
    /// What the last refused call had removed.
    removed: RefCell<Vec<String>>,
}

fn put(path: &str, content: &[u8], mode: u32) {
    let parent = Path::new(path).parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn sh(command: &str) -> String {
    let out = Command::new("sh").args(["-c", command]).output().unwrap();
    assert!(out.status.success(), "a command of the test failed");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn random_hex() -> String {
    let mut b = [0u8; 16];
    fsx::fill_random(&mut b).unwrap();
    fsx::hex(&b)
}

impl Lab {
    /// A clean host with the project registered and its files in place.
    fn new() -> Self {
        assert!(
            Path::new("/.dockerenv").exists()
                && std::env::var("FW_COMPOSE_TEST_LAB").is_ok_and(|v| v == "1"),
            "run scripts/compose-helper-test.sh"
        );
        // What a test mounted under /srv goes first. /srv itself is a
        // `nosuid` mount, as the place a project may write to must be.
        sh("docker ps -aq | xargs -r docker rm -f; docker volume prune -af; \
            awk '$5 ~ \"^/srv/\" {print $5}' /proc/self/mountinfo | sort -r | xargs -r -n1 umount -l; \
            awk '$5 == \"/srv\" && $6 ~ /(^|,)nosuid(,|$)/' /proc/self/mountinfo | grep -q . \
              || { mkdir -p /srv && mount --bind /srv /srv && mount -o remount,bind,nosuid /srv; }; \
            rm -rf /etc/ferrowarden-exec /var/lib/ferrowarden-* /srv/* /run/ferrowarden-exec; \
            mkdir -p /etc/ferrowarden-exec/compose /run/ferrowarden-exec; \
            mkdir -p -m 0700 /var/lib/ferrowarden-compose /var/lib/ferrowarden-install; \
            grep -q '^fwwrite:' /etc/passwd || useradd -m -s /usr/local/bin/ferrowarden-exec fwwrite");
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        put(
            "/etc/ferrowarden-exec/install.pub",
            &crate::ticket::public_key_raw(&key),
            0o644,
        );
        put(
            "/etc/ferrowarden-exec/install.conf",
            INSTALL_CONF.as_bytes(),
            0o644,
        );
        put(
            "/etc/ferrowarden-exec/compose/app.conf",
            REGISTRATION.as_bytes(),
            0o644,
        );
        let lab = Self {
            key,
            secret: random_hex(),
            rev: AtomicU64::new(1),
            removed: RefCell::default(),
        };
        sh("mkdir -p /srv/app/data /srv/app/conf /srv/media");
        lab.written(
            "/srv/app/.env",
            &format!("PASSWORD={}\nMODE=production\n", lab.secret),
        );
        lab.written("/srv/app/key", &lab.secret);
        put("/srv/app/plain.conf", b"plain", 0o644);
        put("/srv/app/more.yml", b"services: {}\n", 0o644);
        lab.project(&lab.services(""));
        lab
    }

    /// Two services, `holder` with the secret and `plain` without. `extra`
    /// is put into `plain`.
    fn services(&self, extra: &str) -> String {
        format!(
            "include: [more.yml]\n\
             services:\n\
             \x20 holder:\n\
             \x20   image: {IMAGE}\n\
             \x20   command: [sh, -c, 'cat /run/secrets/key; echo; echo $$URL; exec sleep 600']\n\
             \x20   environment: {{URL: 'http://u:${{PASSWORD}}@h/'}}\n\
             \x20   secrets: [key]\n\
             \x20   init: true\n\
             \x20   volumes: ['state:/state']\n\
             \x20 plain:\n\
             \x20   image: {IMAGE}\n\
             \x20   command: [sleep, '600']\n\
             \x20   init: true\n\
             \x20   configs: [{{source: conf, target: /etc/plain.conf}}]\n\
             \x20   volumes: ['./data:/data']\n{extra}\
             secrets: {{key: {{file: ./key}}}}\n\
             configs: {{conf: {{file: ./plain.conf}}}}\n\
             volumes: {{state: {{}}}}\n"
        )
    }

    fn project(&self, compose: &str) {
        put("/srv/app/compose.yml", compose.as_bytes(), 0o644);
    }

    /// Writes a file as the installer does, record first.
    fn written(&self, path: &str, content: &str) {
        self.record(path, "host-a.lab", content);
        put(path, content.as_bytes(), 0o600);
    }

    fn record(&self, path: &str, target: &str, content: &str) {
        self.record_at(path, target, 22, content);
    }

    /// A record of the installer for `target` on `port`.
    fn record_at(&self, path: &str, target: &str, port: u16, content: &str) {
        let fs = fsx::Fs::new("/".into(), 0);
        let dir = fs
            .open_private_dir(&Config::fixed().written_dir, true)
            .ok()
            .unwrap();
        let hash: [u8; 48] = Sha384::digest(content.as_bytes()).into();
        written::record(&dir, path, target, port, &hash)
            .ok()
            .unwrap();
    }

    /// Stdin for a call: a ticket for it, and a list.
    fn input(&self, project: Option<&str>, action: Action, list: &str) -> Vec<u8> {
        self.input_on("host-a.lab", project, action, list)
    }

    /// Stdin for a call whose ticket names `host`.
    fn input_on(&self, host: &str, project: Option<&str>, action: Action, list: &str) -> Vec<u8> {
        self.input_for("host-a", host, 22, project, action, list)
    }

    /// Stdin for a call whose ticket names the target `target`, on `host`
    /// and `port`.
    fn input_for(
        &self,
        target: &str,
        host: &str,
        port: u16,
        project: Option<&str>,
        action: Action,
        list: &str,
    ) -> Vec<u8> {
        let mut ticket_id = [0u8; 16];
        fsx::fill_random(&mut ticket_id).unwrap();
        let now = now_unix().ok().unwrap();
        let approved = project.is_some() && action != Action::Status;
        let ticket = ComposeTicket {
            target: target.into(),
            host: host.into(),
            port,
            action,
            project: project.map(Into::into),
            list_sha384: Sha384::digest(list.as_bytes()).into(),
            list_size: list.len() as u64,
            list_rev: self.rev.fetch_add(1, Ordering::Relaxed),
            ticket_id,
            not_before: now - 1,
            expires: now + 600,
            approval_id: approved.then(|| "approval".into()),
        }
        .encode_signed(&self.key);
        let mut out = Vec::new();
        for part in [&ticket[..], list.as_bytes()] {
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn send(&self, args: &[&str], input: &[u8]) -> Result<Vec<String>, &'static str> {
        let mut stdin = tempfile::tempfile().unwrap();
        stdin.write_all(input).unwrap();
        stdin.rewind().unwrap();
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let result = run(&Config::fixed(), &args, stdin.as_raw_fd());
        assert!(
            !answer(&result).contains(&self.secret),
            "the answer holds the secret"
        );
        let lines = result.lines.iter().map(ToString::to_string).collect();
        match result.refused {
            None => Ok(lines),
            Some(r) => {
                *self.removed.borrow_mut() = lines;
                Err(r.0)
            }
        }
    }

    fn call_with(&self, action: Action, list: &str) -> Result<Vec<String>, &'static str> {
        self.send(
            &["app", action.as_str()],
            &self.input(Some("app"), action, list),
        )
    }

    fn call(&self, action: Action) -> Result<Vec<String>, &'static str> {
        self.call_with(action, r#"{"protected":[]}"#)
    }

    /// `status` of the project, with a ticket of its own.
    fn status(&self) -> Result<Vec<String>, &'static str> {
        self.send(
            &["app", "status"],
            &self.input(Some("app"), Action::Status, r#"{"protected":[]}"#),
        )
    }

    /// `up` of the two services with `extra` in the plain one.
    fn up_with(&self, extra: &str) -> Result<Vec<String>, &'static str> {
        self.project(&self.services(extra));
        self.call(Action::Up)
    }
}

const BOTH_RUN: [&str; 2] = [
    "service holder running none -",
    "service plain running none -",
];

fn strings(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| (*l).to_owned()).collect()
}

fn container(service: &str) -> String {
    sh(&format!(
        "docker ps -aq --filter label=com.docker.compose.service={service}"
    ))
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_project_goes_up_and_down() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Start), Err(reason::NOT_UP));
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    assert_eq!(lab.status(), Ok(strings(&BOTH_RUN)));

    // The service got its secret both ways, and can make no device.
    let holder = container("holder");
    sh("sleep 1");
    let log = sh(&format!("docker logs {holder}"));
    assert_eq!(log.matches(&lab.secret).count(), 2);
    assert!(sh(&format!(
        "docker inspect -f '{{{{.HostConfig.CapDrop}}}}' {holder}"
    ))
    .contains("MKNOD"));
    // What it runs from is root's alone.
    for path in [
        "/var/lib/ferrowarden-compose/generations",
        "/var/lib/ferrowarden-compose/compose.log",
    ] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
    let generations = || sh("ls /var/lib/ferrowarden-compose/generations/app | wc -l");
    assert_eq!(generations(), "1");

    let stopped = lab.call(Action::Stop).unwrap();
    assert!(
        stopped.iter().all(|l| l.contains(" exited ")),
        "{stopped:?}"
    );
    assert_eq!(lab.call(Action::Start), Ok(strings(&BOTH_RUN)));
    assert_eq!(lab.call(Action::Restart), Ok(strings(&BOTH_RUN)));
    assert_eq!(lab.call(Action::Pull), Ok(strings(&BOTH_RUN)));
    // A second `up` replaces the containers and their generation.
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    assert_ne!(container("holder"), holder);
    assert_eq!(generations(), "1");
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    assert_eq!(generations(), "0");
    assert_eq!(sh("docker ps -aq"), "");
    // The data stays.
    assert_eq!(sh("docker volume ls -q"), "app_state");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_ticket_is_good_for_one_call_it_names() {
    let lab = Lab::new();
    let list = r#"{"protected":[]}"#;
    let input = lab.input(Some("app"), Action::Up, list);
    assert!(lab.send(&["app", "up"], &input).is_ok());
    assert_eq!(lab.send(&["app", "up"], &input), Err(reason::TICKET_SPENT));
    let input = lab.input(Some("app"), Action::Stop, list);
    assert_eq!(
        lab.send(&["app", "down"], &input),
        Err(reason::TICKET_MISMATCH)
    );
    assert_eq!(
        lab.send(&["--recheck"], &input),
        Err(reason::TICKET_MISMATCH)
    );
    assert_eq!(lab.send(&["app", "up"], b""), Err(reason::BAD_INPUT));
    // Another list than the one that was signed.
    let mut input = lab.input(Some("app"), Action::Up, list);
    let n = input.len();
    input[n - 1] = b' ';
    assert_eq!(lab.send(&["app", "up"], &input), Err(reason::LIST_MISMATCH));
    // Another key.
    let other = Lab {
        key: PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap(),
        secret: random_hex(),
        rev: AtomicU64::new(100),
        removed: RefCell::default(),
    };
    assert_eq!(
        other.send(&["app", "up"], &other.input(Some("app"), Action::Up, list)),
        Err("bad_signature")
    );
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_status_needs_a_ticket_for_a_target_the_project_serves() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    let list = r#"{"protected":[]}"#;
    // No ticket at all.
    assert_eq!(lab.send(&["app", "status"], b""), Err(reason::BAD_INPUT));
    // A ticket of another target, which the registration does not serve,
    // on a host and port this host does serve.
    let other = lab.input_for(
        "host-b",
        "host-a.lab",
        22,
        Some("app"),
        Action::Status,
        list,
    );
    assert_eq!(
        lab.send(&["app", "status"], &other),
        Err(reason::WRONG_TARGET)
    );
    // A ticket for another project, or for another action.
    let input = lab.input(Some("aa"), Action::Status, list);
    assert_eq!(
        lab.send(&["app", "status"], &input),
        Err(reason::TICKET_MISMATCH)
    );
    let input = lab.input(Some("app"), Action::Status, list);
    assert_eq!(
        lab.send(&["app", "up"], &input),
        Err(reason::TICKET_MISMATCH)
    );
    // A status ticket is not spent: it changes nothing.
    assert_eq!(lab.send(&["app", "status"], &input), Ok(strings(&BOTH_RUN)));
    assert_eq!(lab.send(&["app", "status"], &input), Ok(strings(&BOTH_RUN)));
    // Nor does it take its list: the one it brought is not the host's, so a
    // recheck with a lower revision than the status's is still taken.
    let newer = lab.input(
        Some("app"),
        Action::Status,
        r#"{"protected":["/srv/app/data"]}"#,
    );
    assert_eq!(lab.send(&["app", "status"], &newer), Ok(strings(&BOTH_RUN)));
    lab.rev.store(2, Ordering::Relaxed);
    let recheck = lab.input(None, Action::Recheck, list);
    assert_eq!(lab.send(&["--recheck"], &recheck), Ok(vec![]));
    assert_eq!(sh("docker ps -q | wc -l").trim(), "2");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_ticket_is_for_a_host_and_port_the_installer_serves() {
    let lab = Lab::new();
    let list = r#"{"protected":[]}"#;
    let up = |host: &str, port: u16| {
        lab.send(
            &["app", "up"],
            &lab.input_for("host-a", host, port, Some("app"), Action::Up, list),
        )
    };
    // The same host on another port, and a host it does not serve.
    assert_eq!(up("host-a.lab", 2222), Err(reason::WRONG_TARGET));
    assert_eq!(up("host-c.lab", 22), Err(reason::WRONG_TARGET));
    assert_eq!(up("Host-a.lab", 22), Err(reason::WRONG_TARGET));
    // Served on that port too: the files were written through port 22, so
    // a ticket for 2222 finds no record of them.
    put(
        "/etc/ferrowarden-exec/install.conf",
        format!("{INSTALL_CONF}target host-a.lab 2222\n").as_bytes(),
        0o644,
    );
    assert_eq!(up("host-a.lab", 2222), Err(reason::INPUT_NOT_WRITTEN_HERE));
    for path in ["/srv/app/.env", "/srv/app/key"] {
        let content = std::fs::read_to_string(path).unwrap();
        lab.record_at(path, "host-a.lab", 2222, &content);
    }
    assert_eq!(up("host-a.lab", 2222), Ok(strings(&BOTH_RUN)));
    // A host without the installer's configuration, or with one in the old
    // form, is not prepared.
    put(
        "/etc/ferrowarden-exec/install.conf",
        b"target host-a.lab\n",
        0o644,
    );
    assert_eq!(lab.status(), Err(reason::HOST_NOT_PREPARED));
    std::fs::remove_file("/etc/ferrowarden-exec/install.conf").unwrap();
    assert_eq!(lab.status(), Err(reason::HOST_NOT_PREPARED));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_writable_bind_must_be_on_a_nosuid_mount() {
    let lab = Lab::new();
    // A file system of its own in the directory `plain` writes to, on which
    // a set-user-ID program would work.
    sh("mkdir -p /srv/app/data/disk && mount -t tmpfs -o mode=0755 tmpfs /srv/app/data/disk");
    assert_eq!(lab.call(Action::Up), Err(hostfs::reason::BIND_NOT_NOSUID));
    assert_eq!(sh("docker ps -aq"), "");
    sh("mount -o remount,nosuid /srv/app/data/disk");
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // Remounted without it while the project runs: the next recheck takes
    // the containers.
    sh("mount -o remount,suid /srv/app/data/disk");
    let recheck = lab.send(
        &["--recheck"],
        &lab.input(None, Action::Recheck, r#"{"protected":[]}"#),
    );
    assert_eq!(
        recheck,
        Ok(strings(&["removed app holder", "removed app plain"]))
    );
    assert_eq!(sh("docker ps -aq"), "");
    sh("umount /srv/app/data/disk");
}

/// A `nosuid` bind is not enough while the same files have another name
/// without the flag: a program a container left in `/srv/app/data/disk` would
/// run set-user-ID from `/mnt/fw-alias/d`.
#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_another_name_of_a_writable_bind_must_be_nosuid_too() {
    let lab = Lab::new();
    sh("mkdir -p /mnt/fw-alias /srv/app/data/disk \
        && mount -t tmpfs -o mode=0755 tmpfs /mnt/fw-alias \
        && mkdir -m 0755 /mnt/fw-alias/d \
        && mount --bind /mnt/fw-alias/d /srv/app/data/disk \
        && mount -o remount,bind,nosuid /srv/app/data/disk");
    assert_eq!(lab.call(Action::Up), Err(hostfs::reason::BIND_NOT_NOSUID));
    assert_eq!(sh("docker ps -aq"), "");
    sh("mount -o remount,nosuid /mnt/fw-alias");
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // The other name loses the flag while the project runs: the next recheck
    // takes the containers.
    sh("mount -o remount,suid /mnt/fw-alias");
    let recheck = lab.send(
        &["--recheck"],
        &lab.input(None, Action::Recheck, r#"{"protected":[]}"#),
    );
    assert_eq!(
        recheck,
        Ok(strings(&["removed app holder", "removed app plain"]))
    );
    assert_eq!(sh("docker ps -aq"), "");
    sh("umount /srv/app/data/disk && umount /mnt/fw-alias");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_what_would_show_a_secret_is_refused() {
    let lab = Lab::new();
    // Good files, so that only the limit on what Compose reads refuses them.
    put(
        "/srv/app/unlisted.yml",
        b"services: {x: {labels: {a: b}}}\n",
        0o644,
    );
    put("/srv/app/unlisted.labels", b"a=b\n", 0o644);
    put("/srv/app/unlisted.env", b"A=b\n", 0o644);
    // A file of the system that is not a library: Compose cannot read it.
    put(
        "/usr/share/fw-unlisted.yml",
        b"services: {x: {labels: {a: b}}}\n",
        0o644,
    );
    std::os::unix::fs::symlink("/srv/app/.env", "/srv/app/data/link").unwrap();
    // A file of a library directory: a plugin that the loader starts can
    // read it, and then it is the check on the inputs that refuses it.
    let plugin = docker::PLUGINS
        .iter()
        .map(Path::new)
        .find(|p| p.exists())
        .expect("a compose plugin");
    let library_file = match crate::compose::landlock::start_of(plugin) {
        Ok(crate::compose::landlock::Start::Loader) => reason::FILE_NOT_REGISTERED,
        _ => docker::reason::RENDER_FAILED,
    };
    for (extra, why) in [
        // Another file of the host, by every way Compose can name one.
        (
            "    env_file: [/etc/shadow]\n",
            docker::reason::RENDER_FAILED,
        ),
        (
            "    env_file: [/proc/1/environ]\n",
            docker::reason::RENDER_FAILED,
        ),
        (
            "    env_file: [./unlisted.env]\n",
            docker::reason::RENDER_FAILED,
        ),
        ("    env_file: [/usr/lib/os-release]\n", library_file),
        ("    label_file: [/usr/lib/os-release]\n", library_file),
        (
            "    extends: {file: /usr/share/fw-unlisted.yml, service: x}\n",
            docker::reason::RENDER_FAILED,
        ),
        (
            "    extends: {file: ./unlisted.yml, service: x}\n",
            docker::reason::RENDER_FAILED,
        ),
        (
            "    label_file: [./unlisted.labels]\n",
            docker::reason::RENDER_FAILED,
        ),
        // The other ways in.
        (
            "    pid: service:holder\n",
            policy::reason::NAMESPACE_SHARED,
        ),
        (
            "    network_mode: service:holder\n",
            policy::reason::NAMESPACE_SHARED,
        ),
        ("    privileged: true\n", policy::reason::PRIVILEGED),
        ("    cap_add: [SYS_ADMIN]\n", policy::reason::CAPABILITIES),
        (
            "    devices: ['/dev/null:/dev/x']\n",
            policy::reason::DEVICE,
        ),
        ("    volumes_from: [holder]\n", policy::reason::VOLUMES_FROM),
        ("    build: .\n", policy::reason::BUILD_REFUSED),
        (
            "    labels: {com.docker.compose.project: other}\n",
            reason::LABEL_RESERVED,
        ),
        // Given the secret, the service may not write where others read.
        (
            "    environment: {P: '${PASSWORD}'}\n",
            policy::reason::MOUNT_WRITABLE_BY_SECRET_HOLDER,
        ),
        (
            "    env_file: [.env]\n",
            policy::reason::MOUNT_WRITABLE_BY_SECRET_HOLDER,
        ),
    ] {
        assert_eq!(lab.up_with(extra), Err(why), "{extra}");
    }
    let mounts = |m: &str| {
        let project = lab.services("").replace("'./data:/data'", m);
        lab.project(&project);
        lab.call(Action::Up)
    };
    for (mount, why) in [
        ("'/:/host:ro'", hostfs::reason::MOUNT_SOURCE_UNSAFE),
        ("'.:/x:ro'", hostfs::reason::MOUNT_OUTSIDE_ROOTS),
        ("'./.env:/x:ro'", hostfs::reason::MOUNT_OUTSIDE_ROOTS),
        ("'/run/docker.sock:/s'", hostfs::reason::MOUNT_OUTSIDE_ROOTS),
        ("'./data/link:/x:ro'", hostfs::reason::MOUNT_SOURCE_UNSAFE),
        ("'./data/none:/x:ro'", hostfs::reason::MOUNT_SOURCE_MISSING),
        // It shares the holder's volume, so it holds a secret too.
        (
            "'./data:/data', 'state:/s:ro'",
            policy::reason::MOUNT_WRITABLE_BY_SECRET_HOLDER,
        ),
    ] {
        assert_eq!(mounts(mount), Err(why), "{mount}");
    }
    // Under another name.
    sh("mkdir -p /srv/media/alias && mount --bind /srv/app /srv/media/alias");
    let aliased = mounts("'/srv/media:/m:ro'");
    sh("umount /srv/media/alias");
    assert_eq!(aliased, Err(hostfs::reason::MOUNT_PROTECTED));
    // A source inside what another mount can write to.
    sh("mkdir /srv/app/data/sub");
    assert_eq!(
        mounts("'./data:/data', './data/sub:/sub'"),
        Err(reason::MOUNT_IN_WRITABLE_MOUNT)
    );

    let compose = lab.services("").replace(IMAGE, "busybox:latest");
    lab.project(&compose);
    assert_eq!(lab.call(Action::Up), Err(policy::reason::IMAGE_NOT_PINNED));
    lab.project(
        &lab.services("")
            .replace("state: {}", "state: {name: other_state}"),
    );
    assert_eq!(lab.call(Action::Up), Err(policy::reason::VOLUME_NAME));
    // Nothing was started and nothing is left.
    assert_eq!(sh("docker ps -aq"), "");
    assert_eq!(sh("ls /var/lib/ferrowarden-compose/generations/app"), "");
    // The log of a refused call is for root, and the next call empties it.
    lab.project(&lab.services(""));
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_protected_input_is_one_ferrowarden_wrote() {
    let lab = Lab::new();
    // Changed by hand: Ferrowarden does not know the value.
    put(
        "/srv/app/.env",
        format!("PASSWORD={}\n", random_hex()).as_bytes(),
        0o600,
    );
    assert_eq!(lab.call(Action::Up), Err(reason::INPUT_NOT_WRITTEN_HERE));
    // Written for another host.
    let content = format!("PASSWORD={}\n", lab.secret);
    lab.record("/srv/app/.env", "host-b.lab", &content);
    put("/srv/app/.env", content.as_bytes(), 0o600);
    assert_eq!(lab.call(Action::Up), Err(reason::INPUT_NOT_WRITTEN_HERE));
    lab.written("/srv/app/.env", &content);
    // One the operator lists and Ferrowarden did not write.
    assert_eq!(
        lab.call_with(Action::Up, r#"{"protected":["/srv/app/plain.conf"]}"#),
        Err(reason::INPUT_NOT_WRITTEN_HERE)
    );
    // Changeable by someone else.
    sh("chmod 0666 /srv/app/compose.yml");
    assert_eq!(lab.call(Action::Up), Err(hostfs::reason::INPUT_UNSAFE));
    sh("chmod 0644 /srv/app/compose.yml");
    // There, and not registered.
    put(
        "/etc/ferrowarden-exec/compose/app.conf",
        REGISTRATION.replace("env /srv/app/.env\n", "").as_bytes(),
        0o644,
    );
    assert_eq!(lab.call(Action::Up), Err(reason::DOTENV_NOT_REGISTERED));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_new_list_removes_what_no_longer_passes() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    let recheck = |list: &str| lab.send(&["--recheck"], &lab.input(None, Action::Recheck, list));
    assert_eq!(recheck(r#"{"protected":["/srv/other"]}"#), Ok(vec![]));
    // The plain service mounts the directory this file would be in.
    assert_eq!(
        recheck(r#"{"protected":["/srv/app/data/key"]}"#),
        Ok(strings(&["removed app holder", "removed app plain"]))
    );
    assert_eq!(sh("docker ps -aq"), "");
    assert_eq!(
        lab.call_with(Action::Up, r#"{"protected":["/srv/app/data/key"]}"#),
        Err(hostfs::reason::MOUNT_PROTECTED)
    );
    // What is gone cannot be started again, and can still be cleaned up.
    assert!(lab
        .call_with(Action::Start, r#"{"protected":["/srv/app/data/key"]}"#)
        .is_err());
    assert_eq!(sh("docker ps -aq"), "");
    // An older list does not bring back what a newer one took away, and the
    // sender is told that the host did not take it: the call does not go on
    // with the newer list as if it had.
    lab.rev.store(1, Ordering::Relaxed);
    assert_eq!(lab.call(Action::Up), Err(reason::LIST_NOT_ADOPTED));
    assert_eq!(sh("docker ps -aq"), "");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_generation_is_rechecked_by_the_host_it_was_started_through() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    let list = r#"{"protected":[]}"#;
    // The same machine under another name: a recheck through it has no
    // records under that name, and the generation keeps its containers.
    let recheck = |host: &str| {
        lab.send(
            &["--recheck"],
            &lab.input_on(host, None, Action::Recheck, list),
        )
    };
    assert_eq!(recheck("host-b.lab"), Ok(vec![]));
    assert_eq!(sh("docker ps -q | wc -l").trim(), "2");
    // The records are the other name's now: the generation, made through
    // the first, is judged by it and no longer passes, whoever asks.
    lab.record(
        "/srv/app/.env",
        "host-b.lab",
        &format!("PASSWORD={}\n", lab.secret),
    );
    assert_eq!(
        recheck("host-b.lab"),
        Ok(strings(&["removed app holder", "removed app plain"]))
    );
    assert_eq!(sh("docker ps -aq"), "");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_an_input_that_becomes_protected_takes_its_containers() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // The operator lists a file that a service was given and that Ferrowarden
    // did not write. The call is refused, and says what it removed.
    assert_eq!(
        lab.call_with(Action::Up, r#"{"protected":["/srv/app/plain.conf"]}"#),
        Err(reason::INPUT_NOT_WRITTEN_HERE)
    );
    assert_eq!(
        *lab.removed.borrow(),
        strings(&["removed app holder", "removed app plain"])
    );
    assert_eq!(sh("docker ps -aq"), "");
    // One that Ferrowarden wrote may be used.
    lab.written("/srv/app/plain.conf", "plain");
    let list = r#"{"protected":["/srv/app/plain.conf"]}"#;
    let up = lab.call_with(Action::Up, list);
    // The service it goes to holds a protected file now, and writes to a
    // directory others read.
    assert_eq!(up, Err(policy::reason::MOUNT_WRITABLE_BY_SECRET_HOLDER));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_file_ferrowarden_writes_later_asks_for_a_new_up() {
    let lab = Lab::new();
    // A new version of a file that was protected already removes nothing.
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    lab.written("/srv/app/key", &random_hex());
    assert_eq!(lab.call(Action::Restart), Ok(strings(&BOTH_RUN)));
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    // `plain` has a file that is not protected, and a directory others read.
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // Written now, with the same content: `plain` was never checked as a
    // service that holds a secret.
    lab.written("/srv/app/plain.conf", "plain");
    assert_eq!(lab.call(Action::Stop), Err(reason::NOT_UP));
    assert_eq!(
        *lab.removed.borrow(),
        strings(&["removed app holder", "removed app plain"])
    );
    // What is left of it, its network, still goes, also when a crash left a
    // newer generation, without that network, that never ran.
    sh("cd /var/lib/ferrowarden-compose/generations/app; \
        new=99999999999999999999-0000000000000000; cp -a * $new; \
        echo '{\"name\":\"app\",\"services\":{}}' > $new/compose.json");
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    assert_eq!(sh("docker network ls -q --filter name=app_"), "");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_down_removes_the_networks_of_earlier_versions() {
    let lab = Lab::new();
    sh("docker network inspect ext >/dev/null 2>&1 || \
        docker network create --label com.docker.compose.project=app ext");
    let with = |service: &str, top: &str| {
        let line = "    command: [sleep, '600']\n";
        let compose = lab
            .services("")
            .replace(line, &format!("{line}    networks: {service}\n"));
        lab.project(&format!("{compose}networks: {top}\n"));
        assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    };
    let networks = || sh("docker network ls --format '{{.Name}}' --filter name=app_");
    with("[old, ext]", "{old: {}, ext: {external: true}}");
    with("[new]", "{new: {}}");
    assert!(networks().contains("app_old"));
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    assert_eq!(networks(), "");
    // Not the project's, whatever its label says.
    sh("docker network rm ext");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_down_can_be_finished_later() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    sh(&format!(
        "docker run -d --name other --network app_default {IMAGE} sleep 600"
    ));
    let networks = || sh("docker network ls --format '{{.Name}}' --filter name=app_");
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    assert_eq!(networks(), "app_default");
    sh("docker rm -f other");
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    assert_eq!(networks(), "");
    assert_eq!(sh("ls /var/lib/ferrowarden-compose/generations/app"), "");
    assert_eq!(lab.call(Action::Down), Err(reason::NOT_UP));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_volume_of_an_older_generation_in_use_counts() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // As after an upgrade that was cut short: a newer generation, without the
    // volume, has a container beside those of the older one.
    let dir = "/var/lib/ferrowarden-compose/generations/app";
    let id = "99999999999999999999-0000000000000000";
    sh(&format!("cp -a {dir}/* {dir}/{id}"));
    let path = format!("{dir}/{id}/record.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        record["verdict"]["volumes"],
        serde_json::json!(["app_state"])
    );
    record["verdict"]["volumes"] = serde_json::json!([]);
    put(&path, record.to_string().as_bytes(), 0o600);
    sh(&format!(
        "docker run -d --name newer --label com.docker.compose.project=app \
            --label com.docker.compose.service=plain \
            --label {GENERATION_LABEL}={id} {IMAGE} sleep 600"
    ));
    assert!(lab.call(Action::Stop).is_ok());
    sh(&format!(
        "docker run -d --name other -v app_state:/x {IMAGE} sleep 600"
    ));
    for action in [Action::Start, Action::Stop, Action::Down] {
        assert_eq!(lab.call(action), Err(reason::VOLUME_IN_USE));
    }
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_refused_up_changes_nothing_for_the_running_project() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // Someone else has a volume that the next version would use.
    sh(&format!(
        "docker volume create app_extra; \
         docker run -d --name other -v app_extra:/x {IMAGE} sleep 600"
    ));
    let list = || sh("ls /var/lib/ferrowarden-compose/generations/app");
    let before = list();
    let next = lab
        .services("")
        .replace("'./data:/data'", "'./data:/data', 'extra:/x'")
        .replace("volumes: {state: {}}", "volumes: {state: {}, extra: {}}");
    lab.project(&next);
    assert_eq!(lab.call(Action::Up), Err(reason::VOLUME_IN_USE));
    assert_eq!(list(), before);
    // One a crash left there, newer and never run.
    sh("cd /var/lib/ferrowarden-compose/generations/app; \
        cp -a * 99999999999999999999-0000000000000000; \
        echo '{' > 99999999999999999999-0000000000000000/record.json");
    assert!(lab.call(Action::Stop).is_ok());
    assert!(lab.call(Action::Down).is_ok());
    assert_eq!(list(), "");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_project_that_cannot_be_checked_does_not_hide_the_next() {
    let lab = Lab::new();
    // `aa` comes first, and its registration breaks while it runs.
    let conf = "/etc/ferrowarden-exec/compose/aa.conf";
    let good = "target host-a\ndirectory /srv/aa\ncompose /srv/aa/compose.yml\n";
    put(conf, good.as_bytes(), 0o644);
    let compose = format!(
        "services:\n  a:\n    image: {IMAGE}\n    command: [sleep, '600']\n    init: true\n"
    );
    put("/srv/aa/compose.yml", compose.as_bytes(), 0o644);
    let input = lab.input(Some("aa"), Action::Up, r#"{"protected":[]}"#);
    assert!(lab.send(&["aa", "up"], &input).is_ok());
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    put(conf, b"what\n", 0o644);
    // A list that covers what `app` mounts still reaches it.
    assert_eq!(
        lab.call_with(Action::Stop, r#"{"protected":["/srv/app/data"]}"#),
        Err(reason::REGISTRATION_INVALID)
    );
    assert_eq!(
        *lab.removed.borrow(),
        strings(&["removed app holder", "removed app plain"])
    );
    // What could not be checked stays.
    assert_eq!(sh("docker ps -a --format '{{.Names}}'"), "aa-a-1");
    // So it is for a recheck of its own.
    assert_eq!(lab.call(Action::Down), Err(reason::REGISTRATION_INVALID));
    put(conf, good.as_bytes(), 0o644);
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    put(conf, b"what\n", 0o644);
    let input = lab.input(None, Action::Recheck, r#"{"protected":["/srv/app/data"]}"#);
    assert_eq!(
        lab.send(&["--recheck"], &input),
        Err(reason::REGISTRATION_INVALID)
    );
    assert_eq!(sh("docker ps -a --format '{{.Names}}'"), "aa-a-1");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_service_with_a_profile_is_checked_and_not_started() {
    let lab = Lab::new();
    assert_eq!(
        lab.up_with("    profiles: [jobs]\n"),
        Ok(strings(&BOTH_RUN[..1]))
    );
    assert_eq!(
        lab.up_with("    profiles: [jobs]\n    privileged: true\n"),
        Err("privileged")
    );
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_the_docker_configuration_is_roots() {
    let lab = Lab::new();
    let file = "/etc/ferrowarden-exec/compose-docker/config.json";
    put(file, b"{}", 0o600);
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    let refused = Err(reason::HOST_NOT_PREPARED);
    for change in [
        "chmod 0620",
        "chmod 0602",
        "chown fwwrite",
        "ln -sf /etc/hostname",
    ] {
        put(file, b"{}", 0o600);
        sh(&format!("{change} {file}"));
        assert_eq!(lab.call(Action::Restart), refused, "{change}");
        sh(&format!("rm {file}"));
    }
    assert_eq!(lab.call(Action::Restart), Ok(strings(&BOTH_RUN)));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_an_env_file_may_be_valid_as_raw_only() {
    let lab = Lab::new();
    put(
        "/etc/ferrowarden-exec/compose/app.conf",
        format!("{REGISTRATION}env /srv/app/raw.env\n").as_bytes(),
        0o644,
    );
    lab.written("/srv/app/raw.env", &format!("TOKEN='{}\n", lab.secret));
    let raw = "    env_file: [{path: ./raw.env, format: raw}]\n";
    // Its values are not all known, so every service counts as a holder.
    assert_eq!(
        lab.up_with(raw),
        Err(policy::reason::MOUNT_WRITABLE_BY_SECRET_HOLDER)
    );
    let no_bind = lab
        .services(raw)
        .replace("    volumes: ['./data:/data']\n", "");
    lab.project(&no_bind);
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // Read in the default format it is an error, as for Compose.
    lab.project(&no_bind.replace(", format: raw", ""));
    assert_eq!(lab.call(Action::Up), Err(docker::reason::RENDER_FAILED));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_group_a_run_user_still_has_counts() {
    let lab = Lab::new();
    // The file is for a group that the account is not in (any more), but a
    // process of the user is.
    sh("getent group fwold || groupadd -g 4321 fwold; \
        printf x > /srv/app/conf/f; chgrp fwold /srv/app/conf/f; \
        chmod 0640 /srv/app/conf/f");
    let with = "'state:/state', './conf/f:/f:ro'";
    lab.project(&lab.services("").replace("'state:/state'", with));
    let mut old = Command::new("setpriv")
        .args(["--reuid", "fwwrite", "--regid", "fwwrite"])
        .args(["--groups", "4321", "sleep", "600"])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let refused = lab.call(Action::Up);
    old.kill().unwrap();
    old.wait().unwrap();
    assert_eq!(refused, Err(policy::reason::MOUNT_READABLE_BY_RUN_USER));
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_file_is_readable_by_one_who_can_also_reach_it() {
    let lab = Lab::new();
    // `fwother` can enter the directory and not read the file; `fwwrite` could
    // read the file and cannot enter the directory.
    sh("getent group fwold || groupadd -g 4321 fwold; \
        useradd -M -s /usr/local/bin/ferrowarden-exec -G fwold fwother; \
        printf x > /srv/app/conf/f; chgrp fwwrite /srv/app/conf/f; \
        chmod 0640 /srv/app/conf/f; \
        chgrp fwold /srv/app/conf; chmod 0710 /srv/app/conf");
    let with = "'state:/state', './conf/f:/f:ro'";
    lab.project(&lab.services("").replace("'state:/state'", with));
    let neither = lab.call(Action::Up);
    sh("chgrp fwold /srv/app/conf/f");
    let one = lab.call(Action::Up);
    sh("userdel fwother");
    assert_eq!(neither, Ok(strings(&BOTH_RUN)));
    assert_eq!(one, Err(policy::reason::MOUNT_READABLE_BY_RUN_USER));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_what_a_volume_holds_is_not_forgotten() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // The same project, with nothing of the secret in it any more: the volume
    // still has what the service wrote.
    let without = format!(
        "services:\n\
         \x20 plain:\n\
         \x20   image: {IMAGE}\n\
         \x20   command: [sh, -c, 'cp -r /state /data; exec sleep 600']\n\
         \x20   init: true\n\
         \x20   volumes: ['./data:/data', 'state:/state']\n\
         volumes: {{state: {{}}}}\n"
    );
    lab.project(&without);
    let refused = Err(policy::reason::MOUNT_WRITABLE_BY_SECRET_HOLDER);
    assert_eq!(lab.call(Action::Up), refused);
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    assert_eq!(lab.call(Action::Up), refused);
    // What was in a removed volume went with it.
    sh("docker volume rm app_state");
    let up = lab.call(Action::Up);
    let plain = Ok(strings(&["service plain running none -"]));
    assert_eq!(up, plain);
    // Nor does the new one of that name count as the old.
    assert_eq!(lab.call(Action::Up), plain);
    // A service that held a secret passes its anonymous volumes on.
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    lab.project(&lab.services(""));
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    lab.project(
        &without
            .replace("plain:", "holder:")
            .replace(", 'state:/state'", ""),
    );
    assert_eq!(lab.call(Action::Up), refused);
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_holder_may_not_run_as_a_run_user() {
    let lab = Lab::new();
    let uid = sh("id -u fwwrite");
    let with = |service: &str| {
        let head = format!("  {service}:\n");
        let body = format!("{head}    user: '{uid}'\n");
        lab.project(&lab.services("").replace(&head, &body));
        lab.call(Action::Up)
    };
    assert_eq!(with("holder"), Err(policy::reason::USER_IS_RUN_USER));
    assert_eq!(with("plain"), Ok(strings(&BOTH_RUN)));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_wildcard_covers_a_file_under_another_name() {
    let lab = Lab::new();
    sh(
        "mkdir -p /srv/x/app /srv/media/pics/alias; echo x > /srv/x/app/tok; \
        mount --bind /srv/x/app /srv/media/pics/alias",
    );
    lab.project(
        &lab.services("")
            .replace("'./data:/data'", "'/srv/media/pics:/m:ro'"),
    );
    let refused = lab.call_with(Action::Up, r#"{"protected":["/srv/*/app/tok"]}"#);
    let other = lab.call_with(Action::Up, r#"{"protected":["/srv/*/app2/tok"]}"#);
    sh("umount /srv/media/pics/alias");
    assert_eq!(refused, Err(hostfs::reason::MOUNT_PROTECTED));
    assert_eq!(other, Ok(strings(&BOTH_RUN)));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_project_cannot_write_to_another_ones_files() {
    let lab = Lab::new();
    // `bb` has a writable mount over the files of `app`.
    let conf = "/etc/ferrowarden-exec/compose/bb.conf";
    put(
        conf,
        b"target host-a\ndirectory /srv/bb\ncompose /srv/bb/compose.yml\nroot /srv/app\n",
        0o644,
    );
    let bb = |mount: &str| {
        let compose = format!(
            "services:\n  w:\n    image: {IMAGE}\n    command: [sleep, '600']\n    \
             init: true\n    volumes: ['{mount}']\n"
        );
        put("/srv/bb/compose.yml", compose.as_bytes(), 0o644);
    };
    let up = |project: &str| {
        lab.send(
            &[project, "up"],
            &lab.input(Some(project), Action::Up, r#"{"protected":[]}"#),
        )
    };
    // Without a file Ferrowarden wrote in there, which would refuse it first.
    sh("rm -r /srv/app/.env /srv/app/key /var/lib/ferrowarden-install/written");
    let app = format!(
        "services:\n  a:\n    image: {IMAGE}\n    command: [sleep, '600']\n    init: true\n"
    );
    lab.project(&app);
    let registration = "/etc/ferrowarden-exec/compose/app.conf";
    let plain = "target host-a\ndirectory /srv/app\ncompose /srv/app/compose.yml\n";
    put(registration, plain.as_bytes(), 0o644);
    let refused = Err(policy::reason::MOUNT_COVERS_INPUT);
    bb("/srv/app:/s");
    assert_eq!(up("bb"), refused);
    // The other way round: `bb` was up before `app` was registered.
    sh(&format!("mv {registration} /tmp/app.conf"));
    assert!(up("bb").is_ok());
    sh(&format!("mv /tmp/app.conf {registration}"));
    assert_eq!(up("app"), refused);
    // A stopped container can be started again; one that is gone cannot, and
    // what is left of a project nobody registers any more goes too.
    sh("docker ps -q | xargs docker stop -t 0");
    assert_eq!(up("app"), refused);
    sh("docker ps -aq | xargs docker rm");
    sh(&format!("mv {conf} /tmp/bb.conf"));
    assert!(up("app").is_ok());
    assert_eq!(sh("ls /var/lib/ferrowarden-compose/generations/bb"), "");
    // A registration that cannot be read could name any file.
    put(conf, b"what\n", 0o644);
    assert_eq!(up("app"), Err(reason::OTHER_REGISTRATION_INVALID));
    sh(&format!("mv /tmp/bb.conf {conf}"));
    bb("/srv/app/data:/s");
    assert!(up("bb").is_ok());
    assert!(up("app").is_ok());
}

/// The services of a version that `plain` is not in any more, where `holder`
/// has the directory `plain` could write to, or a part of it, at `/x`.
fn without_plain(lab: &Lab, source: &str) -> String {
    let all = lab.services("");
    let (head, rest) = all.split_once("  plain:\n").unwrap();
    let (_, top) = rest.split_once("secrets: {key").unwrap();
    format!("{head}secrets: {{key{top}")
        .replace(
            "'state:/state'",
            &format!("'state:/state', '{source}:/x:ro'"),
        )
        .replace("configs: {conf: {file: ./plain.conf}}\n", "")
}

/// A root process in a container of the running version waits to be stopped,
/// which Compose does once the next version has been checked, and then puts a
/// link to `/` in the place of a directory the next version binds. Docker
/// follows it.
#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_the_running_version_cannot_swap_a_source_of_the_next() {
    let lab = Lab::new();
    // Closed to the run users, or `holder` could not have it at all.
    sh("mkdir /srv/app/data/db && chmod 0700 /srv/app/data");
    let hostile = lab.services("").replace(
        "command: [sleep, '600']",
        "command: [sh, -c, 'trap \"mv /data/db /data/was; ln -s / /data/db; exit\" TERM; \
         sleep 600 & wait']",
    );
    lab.project(&hostile);
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    sh("sleep 1");
    let running = sh("docker ps -q | sort");

    // `plain` leaves, and `holder` gets a directory inside the one it has.
    lab.project(&without_plain(&lab, "./data/db"));
    let up = lab.call(Action::Up);
    if up.is_ok() {
        assert!(
            !sees_the_host(&container("holder")),
            "a container was given the root of the host"
        );
    }
    assert_eq!(up, Err(reason::MOUNT_IN_WRITABLE_MOUNT));
    // Nothing was stopped, so nothing was swapped.
    assert_eq!(sh("docker ps -q | sort"), running);
    assert!(Path::new("/srv/app/data/db").is_dir());

    // Stopped, the process does its work. This is what Docker makes of the
    // link: a container that has the host's root.
    assert!(lab.call(Action::Stop).is_ok());
    assert_eq!(sh("readlink /srv/app/data/db"), "/");
    sh(&format!(
        "docker run -d --name followed -v /srv/app/data/db:/x:ro {IMAGE} sleep 600"
    ));
    assert!(sees_the_host("followed"));
    sh("docker rm -f followed");

    // A link that is there when the helper looks is found by its walk. With
    // the directory back, the stopped container counts: it can be started
    // again.
    let unsafe_source = Err(hostfs::reason::MOUNT_SOURCE_UNSAFE);
    assert_eq!(lab.call(Action::Up), unsafe_source);
    sh("rm /srv/app/data/db && mv /srv/app/data/was /srv/app/data/db");
    assert_eq!(lab.call(Action::Up), Err(reason::MOUNT_IN_WRITABLE_MOUNT));

    // After a `down` nobody can change it any more. What was left there
    // before is found, and the directory itself may be used.
    assert_eq!(lab.call(Action::Down), Ok(vec![]));
    sh("mv /srv/app/data/db /srv/app/data/was; ln -s / /srv/app/data/db");
    assert_eq!(lab.call(Action::Up), unsafe_source);
    sh("rm /srv/app/data/db && mv /srv/app/data/was /srv/app/data/db");
    let holder = Ok(strings(&BOTH_RUN[..1]));
    assert_eq!(lab.call(Action::Up), holder);
    assert!(!sees_the_host(&container("holder")));
}

/// Whether the container has the host's root at `/x`.
fn sees_the_host(container: &str) -> bool {
    Command::new("docker")
        .args(["exec", container, "test", "-e", "/x/etc/ferrowarden-exec"])
        .status()
        .unwrap()
        .success()
}

/// An approved write run that an agent steers, as the write user, puts a link
/// to `/` in the place of a directory the project has mounted.
#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_the_write_user_cannot_swap_a_source() {
    let lab = Lab::new();
    let conf = "/etc/ferrowarden-exec/compose/app.conf";
    put(
        conf,
        format!("{REGISTRATION}write-user fwwrite\n").as_bytes(),
        0o644,
    );
    sh("mkdir /srv/app/conf/html && chown fwwrite /srv/app/compose.yml /srv/app/conf/html");
    let with_html = lab
        .services("")
        .replace("'./data:/data'", "'./data:/data', './conf/html:/x:ro'");
    std::fs::write("/srv/app/compose.yml", &with_html).unwrap();

    // It may own an input and the source itself.
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    assert_eq!(lab.call(Action::Restart), Ok(strings(&BOTH_RUN)));

    // A project that v0.5.0 brought up in such a layout.
    sh(
        "chown fwwrite /srv/app/conf && setpriv --reuid fwwrite --regid fwwrite --clear-groups \
        sh -c 'cd /srv/app/conf && mv html was && ln -s / html'",
    );
    let restarted = lab.call(Action::Restart);
    if restarted.is_ok() {
        assert!(
            !sees_the_host(&container("plain")),
            "a container was given the root of the host"
        );
    }
    let not_root = Err(hostfs::reason::MOUNT_PARENT_NOT_ROOT);
    assert_eq!(restarted, not_root);
    let both = strings(&["removed app holder", "removed app plain"]);
    assert_eq!(*lab.removed.borrow(), both);
    assert_eq!(sh("docker ps -aq"), "");

    assert_eq!(lab.call(Action::Up), not_root);

    // The owner is root again, and the link still there.
    sh("chown root /srv/app/conf");
    let is_a_link = Err(hostfs::reason::MOUNT_SOURCE_UNSAFE);
    assert_eq!(lab.call(Action::Up), is_a_link);
    let back = "cd /srv/app/conf && rm html && mv was html";
    sh(back);
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // A link alone is found before a start, and by a recheck of its own.
    let link = "cd /srv/app/conf && mv html was && ln -s / html";
    assert!(lab.call(Action::Stop).is_ok());
    sh(link);
    assert_eq!(lab.call(Action::Start), is_a_link);
    sh(back);
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    sh(link);
    let recheck = lab.input(None, Action::Recheck, r#"{"protected":[]}"#);
    assert_eq!(lab.send(&["--recheck"], &recheck), Ok(both));
    assert_eq!(sh("docker ps -aq"), "");
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_an_upgrade_is_checked_against_every_version_that_has_containers() {
    let lab = Lab::new();
    sh("mkdir /srv/app/data/db && chmod 0700 /srv/app/data");
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // The same directories: an ordinary upgrade.
    lab.project(&lab.services("    environment: {A: b}\n"));
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    // The very directory that the last version could write to may be used:
    // a process there cannot replace the directory itself.
    lab.project(&without_plain(&lab, "./data"));
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN[..1])));
    assert_eq!(lab.call(Action::Down), Ok(vec![]));

    // As after an `up` that was cut short: the newest generation has a
    // container, and so has the one before, which could write to `data`.
    assert_eq!(lab.up_with(""), Ok(strings(&BOTH_RUN)));
    let dir = "/var/lib/ferrowarden-compose/generations/app";
    let id = "99999999999999999999-0000000000000000";
    sh(&format!("cp -a {dir}/* {dir}/{id}"));
    let path = format!("{dir}/{id}/record.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["verdict"]["binds"] = serde_json::json!([]);
    put(&path, record.to_string().as_bytes(), 0o600);
    sh(&format!(
        "docker run -d --name newer --label com.docker.compose.project=app \
            --label com.docker.compose.service=holder \
            --label {GENERATION_LABEL}={id} {IMAGE} sleep 600"
    ));
    lab.project(&without_plain(&lab, "./data/db"));
    assert_eq!(lab.call(Action::Up), Err(reason::MOUNT_IN_WRITABLE_MOUNT));

    // An input that a container of the running version can write to: the
    // recheck of the same call takes the container before it is read.
    sh("docker rm -f newer");
    put("/srv/app/data/more.yml", b"services: {}\n", 0o644);
    put(
        "/etc/ferrowarden-exec/compose/app.conf",
        REGISTRATION.replace("more.yml", "data/more.yml").as_bytes(),
        0o644,
    );
    let moved = |compose: String| compose.replace("[more.yml]", "[data/more.yml]");
    lab.project(&moved(without_plain(&lab, "./conf")));
    sh("chmod 0700 /srv/app/conf");
    assert_eq!(
        lab.call(Action::Up),
        Ok(strings(&[
            "removed app holder",
            "removed app plain",
            BOTH_RUN[0]
        ]))
    );
}

/// The installer asks the same Docker: a container that has the directory of a
/// protected file under another name of the host's would see what it writes.
#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_the_installer_sees_a_container_mount_under_another_name() {
    use crate::install::{self, reason as r};
    use crate::ticket::Ticket;
    let lab = Lab::new();
    sh("mkdir -p -m 0700 /var/lib/ferrowarden-install/spent; mkdir -p /mnt/fw-other");
    // Docker's own containerd, under whichever name it listens on.
    let via: String = sh("awk '$8 ~ /containerd.sock$/ {print $8}' /proc/net/unix | sort -u")
        .lines()
        .map(|path| format!("runtime-via-docker {path}\n"))
        .collect();
    put(
        "/etc/ferrowarden-exec/install.conf",
        format!("{INSTALL_CONF}{via}").as_bytes(),
        0o644,
    );
    let write = || {
        let mut ticket_id = [0u8; 16];
        fsx::fill_random(&mut ticket_id).unwrap();
        let now = now_unix().ok().unwrap();
        let ticket = Ticket {
            target: "host-a.lab".into(),
            port: 22,
            path: "/srv/app/new".into(),
            group: None,
            sha384: Sha384::digest(b"x").into(),
            size: 1,
            ticket_id,
            not_before: now - 1,
            expires: now + 300,
            approval_id: "approval".into(),
        }
        .encode_signed(&lab.key);
        let mut stdin = tempfile::tempfile().unwrap();
        stdin
            .write_all(&(ticket.len() as u32).to_be_bytes())
            .unwrap();
        stdin.write_all(&ticket).unwrap();
        stdin.write_all(b"x").unwrap();
        stdin.rewind().unwrap();
        install::run(&install::Config::fixed(), 0, stdin.as_raw_fd()).map_err(|e| e.0)
    };
    sh(&format!(
        "mount --bind /srv/app /mnt/fw-other && \
         docker run -d --name other -v /mnt/fw-other:/x:ro {IMAGE} sleep 600"
    ));
    let refused = write();
    assert!(!Path::new("/srv/app/new").exists() || refused.is_ok());
    sh("docker rm -f other; umount /mnt/fw-other");
    assert_eq!(refused, Err(r::PATH_IN_CONTAINER_MOUNT));
    // The same container, when the name shows something else.
    sh(&format!(
        "docker run -d --name other -v /mnt/fw-other:/x:ro {IMAGE} sleep 600"
    ));
    let written = write();
    sh("docker rm -f other");
    assert_eq!(written, Ok(()));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_stranger_in_the_project_stops_it() {
    let lab = Lab::new();
    let run = |args: &str| {
        sh(&format!(
            "docker run -d --name stranger {args} {IMAGE} sleep 600"
        ));
        let up = lab.call(Action::Up);
        sh("docker rm -f stranger");
        up
    };
    assert_eq!(run("-v app_state:/x"), Err(reason::VOLUME_IN_USE));
    assert_eq!(
        run("--label com.docker.compose.project=app"),
        Err(reason::FOREIGN_CONTAINER)
    );
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
}

#[test]
#[ignore = "needs the host of scripts/compose-helper-test.sh"]
fn e2e_a_write_in_progress_is_waited_for() {
    let lab = Lab::new();
    assert_eq!(lab.call(Action::Up), Ok(strings(&BOTH_RUN)));
    let cfg = Config::fixed();
    let fs = fsx::Fs::new("/".into(), 0);
    let held = lock::take(
        &fs,
        &cfg.lock_dir,
        &cfg.protected_lock,
        0,
        true,
        Duration::from_secs(1),
    )
    .ok()
    .unwrap();
    assert_eq!(lab.call(Action::Stop), Err(install_reason::LOCK_BUSY));
    drop(held);
    assert!(lab.call(Action::Stop).is_ok());
}
