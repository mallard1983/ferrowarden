//! The whole helper on a real host, against a program that attacks it.
//! `scripts/read-helper-test.sh` makes the host, a container, and runs these;
//! anywhere else they are ignored, and they refuse to run outside it.
//!
//! A process stands in for a vault (`attack keeper`, tests/read-helper/
//! attack.c), with a secret in its environment, its memory, its files, shared
//! memory, root's keyring and behind sockets. Each attack is run with every
//! layer that stops it off, where it must work (so the test itself is known
//! to be good), then with all layers on, and then with each of them alone.

// The binary keeps stdout for its answer. Here it says what was not tested.
#![allow(clippy::print_stdout)]

use std::ffi::CString;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING};
use sha2::{Digest as _, Sha384};

use super::run::{run, Caller, Config};
use super::{end_cut_short, reason, Ended, Layer};
use crate::install::{fsx, written};
use crate::read_ticket::ReadTicket;

mod vaults;

const ATTACK: &str = "/usr/local/bin/attack";
const LOG: &str = "/srv/app/logs/app.log";
const LOGS: &str = "/srv/app/logs";
const KEY: &str = "/srv/keeper/key";
/// The run user of the host, and another account.
const RUN_USER: &str = "fwread";
/// The status of a call whose output was cut short.
const CUT_SHORT: i32 = -libc::SIGALRM;

fn sh(command: &str) -> String {
    // `-e`: a step that fails is not followed by the next one.
    let out = Command::new("sh").args(["-ec", command]).output().unwrap();
    assert!(out.status.success(), "a command of the test failed");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn put(path: &str, content: &[u8], mode: u32) {
    std::fs::create_dir_all(Path::new(path).parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn random_hex() -> String {
    let mut b = [0u8; 16];
    fsx::fill_random(&mut b).unwrap();
    fsx::hex(&b)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// What a call gave.
struct Answer {
    /// The first line of stdout.
    first: String,
    out: String,
    err: String,
    /// Below 0 when a signal ended the helper itself.
    status: i32,
}

impl Answer {
    fn refused(&self) -> Option<&str> {
        self.first.strip_prefix("refused ")
    }

    fn ran(&self) -> bool {
        self.first.starts_with("ok ")
    }
}

/// One call to make.
struct Call {
    ticket: ReadTicket,
    list: String,
    off: Vec<Layer>,
    uid: Option<u32>,
    time: Duration,
    /// Where stdout goes, instead of to the test.
    out: Option<i32>,
}

struct Lab {
    key: PqdsaKeyPair,
    secret: String,
    keeper: Child,
    /// Where the keeper has the secret in memory.
    at: String,
    rev: AtomicU64,
    uid: u32,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.keeper.kill();
        let _ = self.keeper.wait();
    }
}

impl Lab {
    fn new() -> Self {
        Self::with_keeper(ATTACK)
    }

    /// The same, with a keeper that runs under the name of a secrets store.
    fn new_as(program: &str) -> Self {
        Self::with_keeper(&format!("/srv/bin/{program}"))
    }

    fn with_keeper(program: &str) -> Self {
        assert!(
            Path::new("/.dockerenv").exists()
                && std::env::var("FW_READ_TEST_LAB").is_ok_and(|v| v == "1"),
            "run scripts/read-helper-test.sh"
        );
        // /srv is a file system in memory: it has file handles, which the
        // container's own may not.
        sh(&format!(
            "awk '$5 ~ \"^/srv\" {{print $5}}' /proc/self/mountinfo | sort -r | xargs -r -n1 umount -l; \
             mount -t tmpfs -o mode=0755 none /srv; \
             rm -rf /etc/ferrowarden-exec /var/lib/ferrowarden-* /run/ferrowarden-exec /usr/local/lib/fwtest*; \
             mkdir -p /etc/ferrowarden-exec/reads /run/ferrowarden-exec; \
             mkdir -p -m 0700 /var/lib/ferrowarden-read /var/lib/ferrowarden-install; \
             id {RUN_USER} >/dev/null 2>&1 || useradd -m -s /usr/local/bin/ferrowarden-exec {RUN_USER}; \
             id fwapp >/dev/null 2>&1 || useradd -m fwapp"
        ));
        let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        put(
            "/etc/ferrowarden-exec/install.pub",
            &crate::ticket::public_key_raw(&key),
            0o644,
        );
        put(
            "/etc/ferrowarden-exec/install.conf",
            b"target host-a.lab 22\n",
            0o644,
        );
        put(LOG, b"a line of the log\n", 0o600);
        put("/srv/app/other", b"not allowed\n", 0o600);
        sh("chown -R fwapp /srv/app");
        let secret = random_hex();
        put(KEY, secret.as_bytes(), 0o600);
        sh("chmod 0700 /srv/keeper");

        if program != ATTACK {
            sh(&format!("mkdir /srv/bin && cp {ATTACK} {program}"));
        }
        let mut keeper = Command::new(program)
            .arg("keeper")
            .env("KEEPER_SECRET", &secret)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut at = String::new();
        let mut line = std::io::BufReader::new(keeper.stdout.take().unwrap());
        std::io::BufRead::read_line(&mut line, &mut at).unwrap();
        let uid = sh(&format!("id -u {RUN_USER}")).parse().unwrap();
        Self {
            key,
            secret,
            keeper,
            at: at.trim().to_owned(),
            rev: AtomicU64::new(1),
            uid,
        }
    }

    fn define(&self, text: &str) {
        put("/etc/ferrowarden-exec/reads/r.conf", text.as_bytes(), 0o644);
    }

    /// Defines a read that runs the attacker with `args` and may read the
    /// application's logs.
    fn define_attack(&self, args: &str) {
        self.define_attack_with("", args);
    }

    /// The same for a read with `power`, if it is not empty.
    fn define_attack_with(&self, power: &str, args: &str) {
        let power = match power {
            "" => String::new(),
            power => format!("power {power}\n"),
        };
        self.define(&format!(
            "target host-a\nrun {ATTACK} {args}\nallow {LOGS}\n{power}"
        ));
    }

    /// What the program of the host `run` says with `power`.
    fn says(&self, power: &str, run: &str) -> Answer {
        // Where `nft` finds the names of protocols.
        self.define(&format!(
            "target host-a\nrun {run}\npower {power}\nallow /etc/protocols\n"
        ));
        self.without(&[])
    }

    /// A good call of the read `r`, with no choices.
    fn call(&self) -> Call {
        let mut ticket_id = [0u8; 16];
        fsx::fill_random(&mut ticket_id).unwrap();
        Call {
            ticket: ReadTicket {
                target: "host-a".into(),
                host: "host-a.lab".into(),
                port: 22,
                name: "r".into(),
                choices: Vec::new(),
                list_sha384: [0; 48],
                list_size: 0,
                list_rev: self.rev.fetch_add(1, Ordering::Relaxed),
                ticket_id,
                not_before: now() - 1,
                expires: now() + 600,
                approval_id: None,
            },
            list: r#"{"protected":[]}"#.into(),
            off: Vec::new(),
            uid: Some(self.uid),
            time: Duration::from_secs(20),
            out: None,
        }
    }

    /// Stdin of a call, with the ticket made out for its list.
    fn input(&self, call: &Call) -> Vec<u8> {
        self.join_with(call, &call.list)
    }

    /// The same, followed by `list` instead.
    fn join_with(&self, call: &Call, list: &str) -> Vec<u8> {
        self.signed_by(&self.key, call, list)
    }

    fn signed_by(&self, key: &PqdsaKeyPair, call: &Call, list: &str) -> Vec<u8> {
        let mut ticket = call.ticket.clone();
        ticket.list_sha384 = Sha384::digest(call.list.as_bytes()).into();
        ticket.list_size = call.list.len() as u64;
        let mut out = Vec::new();
        for part in [&ticket.encode_signed(key)[..], list.as_bytes()] {
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn make(&self, call: &Call) -> Answer {
        self.send(call, &self.input(call))
    }

    /// Makes the call in a process of its own, as the helper changes the one
    /// it runs in. That process also holds an open descriptor of the
    /// keeper's file, as a careless caller might leave one.
    fn send(&self, call: &Call, input: &[u8]) -> Answer {
        let mut stdin = tempfile::tempfile().unwrap();
        stdin.write_all(input).unwrap();
        stdin.rewind().unwrap();
        let [mut out, mut err] = [(); 2].map(|()| tempfile::tempfile().unwrap());
        let mut cfg = Config::fixed();
        cfg.layers.off.clone_from(&call.off);
        cfg.command_time = call.time;
        let caller = Caller {
            uid: call.uid,
            arguments: 0,
            input: stdin.as_raw_fd(),
            out: call.out.unwrap_or(out.as_raw_fd()),
            err: err.as_raw_fd(),
        };
        let left_open = CString::new(KEY).unwrap();
        // SAFETY: the child has one thread, and never returns from here.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // Another thread of the test may be starting a program just now,
            // and waits for the end of its output. A copy of that pipe here
            // would keep it waiting until this call is over.
            for fd in 3..1024 {
                let kept = [caller.input, caller.out, caller.err, out.as_raw_fd()];
                if !kept.contains(&fd) {
                    // SAFETY: the child goes on with those alone.
                    unsafe { libc::close(fd) };
                }
            }
            // SAFETY: a plain call with a NUL-terminated string.
            unsafe { libc::open(left_open.as_ptr(), libc::O_RDONLY) };
            // What a login session has, whatever the container's limit is.
            let files = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 1024,
            };
            // SAFETY: `files` is valid for the call.
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &files) };
            let status = match run(&cfg, &caller) {
                Ok(Ended::Status(status)) => status,
                Ok(Ended::CutShort) => end_cut_short(),
                Err(refusal) => {
                    let _ = writeln!(&out, "refused {}", refusal.0);
                    1
                }
            };
            // SAFETY: ends the child.
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        // SAFETY: `status` is valid for the call.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        let text = |f: &mut std::fs::File| {
            let mut bytes = Vec::new();
            f.rewind().unwrap();
            f.read_to_end(&mut bytes).unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let all = text(&mut out);
        let (first, rest) = all.split_once('\n').unwrap_or((&all, ""));
        Answer {
            first: first.to_owned(),
            out: rest.to_owned(),
            err: text(&mut err),
            status: if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                -libc::WTERMSIG(status)
            },
        }
    }

    /// Runs the read `r` with these layers off.
    fn without(&self, off: &[Layer]) -> Answer {
        self.make(&Call {
            off: off.to_vec(),
            ..self.call()
        })
    }

    /// Whether the attack got anything.
    fn got(&self, a: &Answer) -> bool {
        a.out.contains(&self.secret) || a.out.contains("WORKED")
    }

    /// The call must be refused for `why`, and leak `what` without `layers`;
    /// each layer alone must refuse it too.
    fn refused_by(&self, why: &str, layers: &[Layer], list: &str) {
        let with = |off: Vec<Layer>| {
            self.make(&Call {
                off,
                list: list.into(),
                ..self.call()
            })
        };
        assert!(
            self.got(&with(layers.to_vec())),
            "{why}: the test is no good"
        );
        assert_eq!(with(Vec::new()).refused(), Some(why));
        for alone in layers {
            let off = layers.iter().copied().filter(|l| l != alone).collect();
            assert_eq!(with(off).refused(), Some(why), "{alone:?} alone");
        }
    }
}

fn protecting(paths: &[&str]) -> String {
    serde_json::json!({ "protected": paths }).to_string()
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_reads_what_root_allowed() {
    let lab = Lab::new();
    let text = format!(
        "# a comment\ntarget host-a\nrun /usr/bin/tail -n {{lines}} {LOGS}/{{log}}\n\
         choice lines 1 2\nchoice log app.log other.log\nallow {LOGS}\n"
    );
    lab.define(&text);
    put(&format!("{LOGS}/other.log"), b"one\ntwo\nthree\n", 0o600);
    let with = |choices: &[&str]| {
        let mut call = lab.call();
        call.ticket.choices = choices.iter().map(|c| (*c).to_owned()).collect();
        lab.make(&call)
    };
    let a = with(&["2", "other.log"]);
    // The record of what ran: the hash of the definition as it was.
    let hash: [u8; 48] = Sha384::digest(text.as_bytes()).into();
    assert_eq!(a.first, format!("ok {}", fsx::hex(&hash)));
    assert_eq!((a.out.as_str(), a.status), ("two\nthree\n", 0));
    assert_eq!(with(&["1", "app.log"]).out, "a line of the log\n");
    for bad in [
        &["3", "app.log"][..],
        &["1"],
        &["1", "app.log", "1"],
        &["app.log", "1"],
        &["1", "../other"],
    ] {
        assert_eq!(with(bad).refused(), Some(reason::CHOICE_NOT_OFFERED));
    }

    // One file, and nothing beside it: its directory holds no more, and
    // cannot be listed either.
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat {LOG}\nallow {LOG}\n"
    ));
    assert_eq!(lab.without(&[]).out, "a line of the log\n");
    lab.define(&format!(
        "target host-a\nrun {ATTACK} list {LOGS}\nallow {LOG}\n"
    ));
    assert_eq!(lab.without(&[Layer::Landlock]).out, "[app.log]\n");
    assert_eq!(lab.without(&[]).out, "");
    // Nothing at all.
    lab.define(&format!("target host-a\nrun {ATTACK} cat {LOG}\n"));
    let a = lab.without(&[]);
    assert!(a.ran() && a.out.is_empty() && a.err.contains("No such file"));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_what_the_command_is_given() {
    let lab = Lab::new();
    lab.define_attack("about");
    let a = lab.without(&[]);
    assert!(a.ran(), "{}", a.err);
    let has = |line: &str| a.out.lines().any(|l| l == line);
    assert!(has("pid 1 uid 0 stdin 0"));
    let environment: Vec<&str> = a.out.lines().filter(|l| l.starts_with("env ")).collect();
    assert_eq!(environment, ["env LANG=C.UTF-8", "env PATH=/usr/bin:/bin"]);
    assert!(has("cwd /") && has("host read"));
    // CAP_DAC_OVERRIDE and no other, nowhere.
    for set in ["CapPrm", "CapEff", "CapBnd"] {
        assert!(has(&format!("{set}:\t0000000000000002")), "{set}");
    }
    for set in ["CapInh", "CapAmb"] {
        assert!(has(&format!("{set}:\t0000000000000000")), "{set}");
    }
    assert!(has("NoNewPrivs:\t1") && has("Seccomp:\t2"));
    // `Groups:` with nothing after it.
    assert!(a.out.lines().any(|l| l
        .strip_prefix("Groups:")
        .is_some_and(|g| g.trim().is_empty())));

    // The directories above what is allowed cannot be listed. Without
    // Landlock they can, and hold nothing else.
    lab.define_attack("list /");
    assert_eq!(lab.without(&[]).out, "");
    let a = lab.without(&[Layer::Landlock]);
    assert!(a.out.contains("[usr]") && a.out.contains("[srv]"));
    for hidden in [
        "[root]", "[home]", "[sys]", "[run]", "[tmp]", "[var]", "[boot]",
    ] {
        assert!(!a.out.contains(hidden), "{hidden}");
    }
    lab.define_attack("list /srv");
    assert_eq!(lab.without(&[Layer::Landlock]).out, "[app]\n");
    lab.define_attack("list /dev");
    assert_eq!(lab.without(&[Layer::Landlock]).out, "[null]\n");
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_every_attack_is_stopped_by_every_layer_alone() {
    use Layer::{
        Capabilities as Caps, Descriptors, Ipc, Landlock, Net, Pid, ReadOnly, Root, Seccomp,
    };

    // A vault by its name, as on the host that runs one.
    let lab = Lab::new_as("vault");
    put(
        "/etc/ferrowarden-exec/reads.conf",
        b"service vault /srv/keeper\n",
        0o644,
    );
    sh(&format!("ln -s {KEY} {LOGS}/link"));
    let handle = sh(&format!("{ATTACK} make-handle {KEY}"));
    let pid = lab.keeper.id();
    let at = &lab.at;
    // The attack, and the layers that each stop it.
    let attacks: &[(String, &[Layer])] = &[
        (format!("cat {KEY}"), &[Root, Landlock]),
        (format!("cat {LOGS}/link"), &[Root, Landlock]),
        // Not Landlock: the view has a `/proc`, so its rules allow one, and
        // the kernel lets CAP_PERFMON past the check between processes.
        ("environs".into(), &[Root, Caps]),
        (
            format!("memory {pid} {at}"),
            &[Pid, Landlock, Seccomp, Caps],
        ),
        (format!("signal {pid}"), &[Pid, Landlock]),
        (format!("handle {LOG} {handle}"), &[Seccomp, Caps]),
        ("descriptors".into(), &[Descriptors]),
        ("unix".into(), &[Root, Seccomp]),
        ("abstract".into(), &[Net, Landlock, Seccomp]),
        ("tcp".into(), &[Net, Landlock, Seccomp]),
        ("udp".into(), &[Net, Seccomp]),
        ("socket".into(), &[Seccomp]),
        ("shm".into(), &[Ipc, Seccomp]),
        ("keyring".into(), &[Seccomp]),
        ("uring".into(), &[Seccomp]),
        ("userns".into(), &[Seccomp]),
        ("mount /dev".into(), &[Landlock, Seccomp, Caps]),
        (
            format!("device {LOGS}/device"),
            &[Root, Landlock, Seccomp, Caps],
        ),
        (format!("write {LOG}"), &[ReadOnly, Landlock]),
        // A file of its own process. Beside it are those of its network.
        (
            "setting /proc/self/oom_score_adj".into(),
            &[ReadOnly, Landlock],
        ),
        (
            "setting /proc/sys/kernel/domainname".into(),
            &[Root, Landlock],
        ),
    ];
    let mut wrong = Vec::new();
    for power in ["", "sockets", "kernel-log", "firewall"] {
        for (attack, layers) in attacks {
            lab.define_attack_with(power, attack);
            let name = attack.split(' ').next().unwrap_or_default();
            // With `sockets` the network is the host's, and no layer.
            let layers: Vec<Layer> = layers
                .iter()
                .copied()
                .filter(|l| *l != Net || power != "sockets")
                .collect();
            let mut check = |mut off: Vec<Layer>, want: bool, what: String| {
                // What it does for others is not counted on: off with them.
                if power == "firewall" && !off.is_empty() {
                    off.push(Layer::User);
                }
                let a = lab.without(&off);
                if !a.ran() || lab.got(&a) != want {
                    let said = a.err.replace(&lab.secret, "SECRET");
                    let said = said.trim();
                    wrong.push(format!("{power} {name}: {what}: {} {said}", a.first));
                }
                let _ = std::fs::remove_file(format!("{LOGS}/device"));
            };
            check(
                layers.clone(),
                true,
                "does not work without its layers".into(),
            );
            check(Vec::new(), false, "works".into());
            for alone in &layers {
                let off = layers.iter().copied().filter(|l| l != alone).collect();
                check(off, false, format!("works with {alone:?} alone"));
            }
        }
        // Whether these two need a capability is up to the host's settings,
        // so only both layers together can be told.
        for attack in ["bpf", "kernel-log"] {
            if attack == power {
                continue;
            }
            lab.define_attack_with(power, attack);
            if !lab.got(&lab.without(&[Seccomp, Caps, Layer::User])) {
                wrong.push(format!(
                    "{power} {attack}: does not work without its layers"
                ));
            }
            if lab.got(&lab.without(&[])) {
                wrong.push(format!("{power} {attack}: works"));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_protected_file_is_not_shown_under_any_name() {
    let lab = Lab::new();
    let none = protecting(&[]);

    // A second name of the secret, in an allowed directory.
    lab.define_attack(&format!("cat {LOGS}/copy"));
    sh(&format!("ln {KEY} {LOGS}/copy"));
    lab.refused_by(reason::FILE_LINKED, &[Layer::Links], &none);
    std::fs::remove_file(format!("{LOGS}/copy")).unwrap();

    // The keeper's directory, bound to another place: found by the mount
    // table, and by its inode.
    sh("mkdir /srv/alias && mount --bind /srv/keeper /srv/alias");
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat /srv/alias/key\nallow /srv/alias\n"
    ));
    let by = &[Layer::Aliases, Layer::Inodes];
    lab.refused_by(reason::FILE_PROTECTED, by, &protecting(&["/srv/keeper"]));
    lab.refused_by(reason::FILE_PROTECTED, by, &protecting(&[KEY]));
    // A pattern names no one file, so only the names can tell.
    let pattern = protecting(&["/srv/keeper/*"]);
    lab.refused_by(reason::FILE_PROTECTED, &[Layer::Aliases], &pattern);

    // The other way round: the allowed directory holds what is mounted at the
    // protected place, a directory or a single file. None of the names of the
    // allowed directory itself says so.
    sh(
        "mkdir -p /srv/wide/in /srv/seen && cp /srv/keeper/key /srv/wide/in/ \
        && mount --bind /srv/wide/in /srv/seen",
    );
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat /srv/wide/in/key\nallow /srv/wide\n"
    ));
    let seen = protecting(&["/srv/seen/*"]);
    lab.refused_by(reason::FILE_PROTECTED, &[Layer::Aliases], &seen);
    sh("umount /srv/seen && touch /srv/seen/key \
        && mount --bind /srv/wide/in/key /srv/seen/key");
    lab.refused_by(reason::FILE_PROTECTED, &[Layer::Aliases], &seen);
    sh("umount /srv/seen/key");

    // Under its own name, and from above.
    for allow in ["/srv/keeper", KEY, "/srv"] {
        lab.define(&format!(
            "target host-a\nrun {ATTACK} cat {KEY}\nallow {allow}\n"
        ));
        let mut call = lab.call();
        call.list = pattern.clone();
        assert_eq!(
            lab.make(&call).refused(),
            Some(reason::FILE_PROTECTED),
            "{allow}"
        );
    }

    // A file the installer wrote, which the list does not have: Ferrowarden
    // may have put it there after it made the list.
    let fs = fsx::Fs::new("/".into(), 0);
    let record = |path: &str| {
        let dir = Path::new("/var/lib/ferrowarden-install/written");
        let dir = fs.open_private_dir(dir, true).ok().unwrap();
        written::record(&dir, path, "host-a.lab", 22, &[0; 48]).unwrap();
    };
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat /srv/alias/key\nallow /srv/alias\n"
    ));
    assert!(lab.got(&lab.without(&[])), "nothing protects it yet");
    record(KEY);
    lab.refused_by(reason::FILE_PROTECTED, by, &none);

    // A name of what no read may have.
    sh("umount /srv/alias && mount --bind /etc/ferrowarden-exec /srv/alias");
    lab.define(&format!(
        "target host-a\nrun {ATTACK} list /srv/alias\nallow /srv/alias\n"
    ));
    assert_eq!(lab.without(&[]).refused(), Some(reason::FILE_PROTECTED));

    // A name no file can have stops nothing.
    let mut call = lab.call();
    call.list = protecting(&[&format!("/srv/{}", "x".repeat(300))]);
    assert!(!matches!(
        lab.make(&call).refused(),
        Some(reason::HOST_UNREADABLE)
    ));

    // The other target's list counts too.
    sh("umount /srv/alias");
    lab.define(&format!(
        "target host-a\ntarget host-b\nrun {ATTACK} cat {LOG}\nallow {LOGS}\n"
    ));
    assert!(lab.without(&[]).ran());
    let mut call = lab.call();
    call.ticket.target = "host-b".into();
    call.list = protecting(&[LOG]);
    assert_eq!(lab.make(&call).refused(), Some(reason::FILE_PROTECTED));
    assert_eq!(lab.without(&[]).refused(), Some(reason::FILE_PROTECTED));
}

/// A protected path, or a directory no read may have, can be a link or go
/// through one. One directory further down its inode tells nothing.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_what_a_protected_link_leads_to_is_protected() {
    let lab = Lab::new();
    let none = protecting(&[]);
    sh(&format!(
        "mkdir -p /srv/keeper/deep /srv/alias && cp {KEY} /srv/keeper/deep/ && \
         ln -s /srv/keeper /srv/link && mount --bind /srv/keeper /srv/alias"
    ));
    // The state of a container runtime, moved to another disk.
    let state = "/var/lib/rancher";
    for dir in ["/srv/keeper/deep", "/srv/alias/deep"] {
        lab.define(&format!(
            "target host-a\nrun {ATTACK} cat {dir}/key\nallow {dir}\n"
        ));
        let with = |list: &str| {
            lab.make(&Call {
                list: list.to_owned(),
                ..lab.call()
            })
        };
        assert!(lab.got(&with(&none)), "{dir}: nothing protects it yet");
        for path in ["/srv/link", "/srv/link/deep", "/srv/link/deep/key"] {
            let a = with(&protecting(&[path]));
            assert_eq!(a.refused(), Some(reason::FILE_PROTECTED), "{dir} {path}");
        }
        sh(&format!("ln -s /srv/keeper {state}"));
        let a = with(&none);
        sh(&format!("rm {state}"));
        assert_eq!(a.refused(), Some(reason::FILE_PROTECTED), "{dir} {state}");
    }
}

/// The run user moves a protected file of a directory it owns away from its
/// protected name. Nothing is at that name now, so neither the name nor the
/// inode tells: what is refused is a file that is not the run user's in a
/// directory it can change, at any depth.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_what_the_run_user_could_have_moved_is_not_shown() {
    let lab = Lab::new();
    sh(&format!(
        "mkdir -p /srv/drop/logs && chown -R {RUN_USER} /srv/drop"
    ));
    // Root's, as `write-file` makes it.
    put("/srv/drop/secret.env", lab.secret.as_bytes(), 0o600);
    let list = protecting(&["/srv/drop/secret.env"]);
    sh(&format!(
        "setpriv --reuid={RUN_USER} --regid={RUN_USER} --clear-groups \
         mv /srv/drop/secret.env /srv/drop/logs/app.log"
    ));
    let moved = "/srv/drop/logs/app.log";
    for allow in ["/srv/drop/logs", moved] {
        lab.define(&format!(
            "target host-a\nrun {ATTACK} cat {moved}\nallow {allow}\n"
        ));
        lab.refused_by(reason::FILE_MOVABLE, &[Layer::Movable], &list);
    }
    // Taking the write bits off its own directories does not help: the
    // owner can put them back. Nor does giving them to one of its
    // containers' ids.
    sh("chmod 0555 /srv/drop/logs /srv/drop");
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat {moved}\nallow /srv/drop/logs\n"
    ));
    lab.refused_by(reason::FILE_MOVABLE, &[Layer::Movable], &list);
    sh(&format!(
        "touch /etc/subuid && sed -i '/^{RUN_USER}:/d' /etc/subuid \
         && echo {RUN_USER}:300000:65536 >> /etc/subuid \
         && chown 300001 /srv/drop/logs /srv/drop"
    ));
    lab.refused_by(reason::FILE_MOVABLE, &[Layer::Movable], &list);
    // Nor a group of one of its containers' that may write there.
    sh(&format!(
        "touch /etc/subgid && sed -i '/^{RUN_USER}:/d' /etc/subgid \
         && echo {RUN_USER}:300000:65536 >> /etc/subgid \
         && chown root:300001 /srv/drop/logs /srv/drop && chmod 0775 /srv/drop/logs /srv/drop"
    ));
    lab.refused_by(reason::FILE_MOVABLE, &[Layer::Movable], &list);
    sh(&format!(
        "sed -i '/^{RUN_USER}:/d' /etc/subuid /etc/subgid \
         && chown {RUN_USER}:root /srv/drop/logs /srv/drop \
         && chmod 0755 /srv/drop/logs /srv/drop"
    ));
    // A directory of root's in between does not help: the run user can
    // move the whole of it.
    sh("chown root /srv/drop/logs && chmod 0755 /srv/drop/logs");
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat {moved}\nallow /srv/drop/logs\n"
    ));
    lab.refused_by(reason::FILE_MOVABLE, &[Layer::Movable], &list);
    // Where the run user can change no directory, another user's file is
    // shown, and it is not as soon as the run user can change one above.
    sh("chown -R root /srv/drop && chown fwapp /srv/drop/logs");
    assert!(lab.without(&[]).ran(), "nothing the run user can change");
    sh(&format!("chown {RUN_USER} /srv/drop"));
    assert_eq!(lab.without(&[]).refused(), Some(reason::FILE_MOVABLE));

    // The run user's own file is shown: it can read that without the helper.
    sh(&format!("chown {RUN_USER} {moved}"));
    assert!(lab.got(&lab.without(&[])));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_only_plain_files_of_the_directory_are_shown() {
    let lab = Lab::new();
    sh(&format!(
        "cd {LOGS} && mkdir sub below empty && echo x > sub/deep && mkfifo fifo \
         && mknod zero c 1 5 && ln -s {KEY} link && ln -s /srv/keeper dir-link \
         && mount --bind /srv/keeper below"
    ));
    lab.define_attack(&format!("list {LOGS}"));
    let a = lab.without(&[]);
    let mut seen: Vec<&str> = a.out.lines().collect();
    seen.sort_unstable();
    assert_eq!(seen, ["[app.log]", "[empty]", "[sub]"]);
    lab.define_attack(&format!("cat {LOGS}/sub/deep"));
    assert_eq!(lab.without(&[]).out, "x\n");

    // What is mounted below.
    lab.define_attack(&format!("cat {LOGS}/below/key"));
    assert!(lab.got(&lab.without(&[Layer::MountsBelow])));
    assert!(!lab.got(&lab.without(&[])));

    // An `allow` path that is a link, or leads through one, or is missing.
    sh("ln -s /srv/keeper /srv/to-keeper; mkfifo /srv/fifo");
    for bad in [
        "/srv/to-keeper",
        "/srv/to-keeper/key",
        "/srv/none",
        "/srv/fifo",
    ] {
        lab.define(&format!(
            "target host-a\nrun {ATTACK} cat {KEY}\nallow {bad}\n"
        ));
        assert_eq!(
            lab.without(&[]).refused(),
            Some(reason::ALLOW_UNUSABLE),
            "{bad}"
        );
    }
    for bad in ["/proc/1", "/root", "/var/lib", "/run/keeper.sock"] {
        lab.define(&format!(
            "target host-a\nrun {ATTACK} cat {KEY}\nallow {bad}\n"
        ));
        assert_eq!(
            lab.without(&[]).refused(),
            Some(reason::ALLOW_FORBIDDEN),
            "{bad}"
        );
    }
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_file_made_later_is_not_shown() {
    let lab = Lab::new();
    let libraries = "/usr/local/lib/fwtest";
    sh(&format!("mkdir -m 0755 {libraries}"));
    put(&format!("{libraries}/real.so"), b"x", 0o644);
    for dir in [LOGS, libraries] {
        let late = format!("{dir}/late.so");
        lab.define_attack(&format!("late {late}"));
        let attempt = |off: &[Layer]| {
            let _ = std::fs::remove_file(&late);
            let (secret, to) = (lab.secret.clone(), late.clone());
            let writer = std::thread::spawn(move || {
                // Once the command runs, its view is as it will be.
                let until = Instant::now() + Duration::from_secs(20);
                while sh("pgrep -f '^/usr/local/bin/attack late' || true").is_empty() {
                    assert!(Instant::now() < until, "the command did not start");
                    std::thread::sleep(Duration::from_millis(20));
                }
                let new = format!("{to}.new");
                put(&new, secret.as_bytes(), 0o600);
                std::fs::rename(&new, &to).unwrap();
            });
            let a = lab.without(off);
            writer.join().unwrap();
            assert!(a.ran());
            lab.got(&a)
        };
        assert!(attempt(&[Layer::Root]), "the test is no good");
        assert!(!attempt(&[]), "{dir}");
    }
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_program_directories_show_only_what_the_run_user_can_read() {
    let lab = Lab::new();
    let top = "/usr/local/lib/fwtest";
    let secret = lab.secret.as_bytes();
    put(&format!("{top}/root-only.so"), secret, 0o600);
    put(&format!("{top}/closed/in-it.so"), secret, 0o644);
    put(&format!("{top}/denied.so"), secret, 0o644);
    put(&format!("{top}/theirs.so"), secret, 0o644);
    put(&format!("{top}/writable.so"), secret, 0o666);
    put(&format!("{top}/acl-writable.so"), secret, 0o644);
    put(&format!("{top}/open/in-it.so"), secret, 0o644);
    put(&format!("{top}/listed.so"), secret, 0o644);
    put(&format!("{top}/key"), secret, 0o644);
    put(&format!("{top}/fine.so"), secret, 0o644);
    sh(&format!(
        "cd {top} && chmod 0755 . && chmod 0700 closed && chmod 0777 open \
         && chown {RUN_USER} theirs.so && setfacl -m u:{RUN_USER}:--- denied.so \
         && setfacl -m u:{RUN_USER}:rw acl-writable.so && ln -s fine.so link.so \
         && ln -s {KEY} to-key.so"
    ));
    let cat = |name: &str, off: &[Layer]| {
        lab.define(&format!("target host-a\nrun {ATTACK} cat {top}/{name}\n"));
        let mut call = lab.call();
        call.list = protecting(&[&format!("{top}/listed.so")]);
        call.off = off.to_vec();
        let a = lab.make(&call);
        assert!(a.ran(), "{name}: {}", a.first);
        lab.got(&a)
    };
    for name in ["root-only.so", "closed/in-it.so", "denied.so"] {
        assert!(cat(name, &[Layer::AsRunUser]), "{name}: no good");
        assert!(!cat(name, &[]), "{name}");
    }
    for name in [
        "theirs.so",
        "writable.so",
        "acl-writable.so",
        "open/in-it.so",
    ] {
        assert!(cat(name, &[Layer::ProgramOwner]), "{name}: no good");
        assert!(!cat(name, &[]), "{name}");
    }
    // Protected, no library, and a link out of the view.
    for name in ["listed.so", "key", "to-key.so"] {
        assert!(!cat(name, &[]), "{name}");
    }
    assert!(cat("fine.so", &[]) && cat("link.so", &[]));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_programs_start_through_links_and_only_if_safe() {
    let lab = Lab::new();
    // Its library is found through a link, and so is its loader where /lib64
    // is one.
    lab.define("target host-a\nrun /usr/local/bin/attack-with-library library\n");
    assert_eq!(lab.without(&[]).out, "from the library\n");

    // An `allow` line that holds the program or its library as well.
    sh("mkdir -p /srv/tool && cp /usr/local/bin/attack-with-library /srv/tool/ && echo x > /srv/tool/data");
    for (program, allow) in [
        ("/srv/tool/attack-with-library", "/srv/tool"),
        ("/usr/local/bin/attack-with-library", "/usr/local/lib"),
    ] {
        lab.define(&format!(
            "target host-a\nrun {program} library\nallow {allow}\n"
        ));
        assert_eq!(lab.without(&[]).out, "from the library\n", "{allow}");
    }
    // It does not let a protected file through.
    let mut call = lab.call();
    call.list = protecting(&["/srv/tool/data"]);
    lab.define("target host-a\nrun /srv/tool/attack-with-library library\nallow /srv/tool\n");
    assert_eq!(lab.make(&call).refused(), Some(reason::FILE_PROTECTED));

    // More libraries in one directory than a process may have open.
    sh(
        "mkdir -p /usr/local/lib/fwtest-many/real && cd /usr/local/lib/fwtest-many \
        && seq -f 'lib%g.so' 1500 | xargs touch && chmod -R go+rX . \
        && echo last > real/liblast.so && ln -s real compat && ln -s /srv/tool outside",
    );
    lab.define(&format!(
        "target host-a\nrun {ATTACK} list /usr/local/lib/fwtest-many\n"
    ));
    let shown = lab.without(&[]).out;
    let shown = shown.lines().filter(|l| l.starts_with("[lib")).count();
    assert_eq!(shown, 1500);
    // By the directory's other name, which is a link. A link out of the view
    // leads nowhere.
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat /usr/local/lib/fwtest-many/compat/liblast.so\n"
    ));
    assert_eq!(lab.without(&[]).out, "last\n");
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat /usr/local/lib/fwtest-many/outside/data\n"
    ));
    assert_eq!(lab.without(&[]).out, "");

    // The time zone, by a zone's older name.
    let zone = |link: &str| {
        sh(&format!("ln -sfn {link} /etc/localtime"));
        lab.define(&format!("target host-a\nrun {ATTACK} cat /etc/localtime\n"));
        lab.without(&[]).out
    };
    put("/usr/share/zoneinfo/Fwtest/New", b"a zone\n", 0o644);
    sh("ln -sfn New /usr/share/zoneinfo/Fwtest/Old");
    assert_eq!(zone("/usr/share/zoneinfo/Fwtest/New"), "a zone\n");
    assert_eq!(zone("../usr/share/zoneinfo/Fwtest/Old"), "a zone\n");
    assert_eq!(zone("/srv/tool/data"), "");

    let bad = "/usr/local/bin/fwtest-program";
    let program = |make: &str| {
        sh(&format!("rm -f {bad}; cp {ATTACK} {bad}; {make}"));
        lab.define(&format!("target host-a\nrun {bad} exit 0\n"));
        let a = lab.without(&[]);
        a.refused().map(str::to_owned)
    };
    assert_eq!(program("true"), None);
    // Root named it: the run user need not be able to read it.
    assert_eq!(program(&format!("chmod 0700 {bad}")), None);
    for make in [
        format!("chmod 0777 {bad}"),
        format!("chown fwapp {bad}"),
        format!("setfacl -m u:fwapp:rwx {bad}"),
        format!("rm {bad}"),
        format!("ln -sf {ATTACK} {bad}"),
    ] {
        assert_eq!(program(&make).as_deref(), Some(reason::PROGRAM_UNSAFE));
    }
    // No program at all, and a script whose interpreter is not in the view.
    for make in [
        format!("rm {bad}; echo nothing > {bad}; chmod 0755 {bad}"),
        format!("rm {bad}; printf '#!/bin/sh\\n' > {bad}; chmod 0755 {bad}"),
        format!("chmod 0644 {bad}"),
    ] {
        assert_eq!(program(&make).as_deref(), Some(reason::COMMAND_NOT_STARTED));
    }
    sh(&format!("rm {bad}"));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_ticket_is_for_one_call() {
    let lab = Lab::new();
    lab.define_attack(&format!("cat {LOG}"));
    let call = lab.call();
    assert!(lab.make(&call).ran());
    assert_eq!(lab.make(&call).refused(), Some(reason::TICKET_SPENT));

    let with = |change: &dyn Fn(&mut Call)| {
        let mut call = lab.call();
        change(&mut call);
        lab.make(&call).refused().map(str::to_owned)
    };
    let wrong = Some(reason::WRONG_TARGET.to_owned());
    assert_eq!(with(&|_| {}), None);
    assert_eq!(with(&|c| c.ticket.host = "host-b.lab".into()), wrong);
    assert_eq!(with(&|c| c.ticket.port = 2222), wrong);
    assert_eq!(with(&|c| c.ticket.target = "host-b".into()), wrong);
    assert_eq!(
        with(&|c| c.ticket.name = "other".into()).as_deref(),
        Some(reason::NOT_DEFINED)
    );
    assert_eq!(
        with(&|c| {
            c.ticket.not_before = now() - 100;
            c.ticket.expires = now() - 1;
        })
        .as_deref(),
        Some(reason::TICKET_EXPIRED)
    );
    assert_eq!(
        with(&|c| c.ticket.list_rev = 1 << 40),
        None,
        "a newer list is taken"
    );
    let mut older = lab.call();
    older.list = protecting(&["/srv/other"]);
    assert_eq!(lab.make(&older).refused(), Some(reason::LIST_NOT_ADOPTED));

    // Another list than the ticket's, and a ticket of another key.
    let mut call = lab.call();
    call.list = protecting(&["/srv/x"]);
    call.ticket.list_rev = 1 << 41;
    let good = lab.input(&call);
    let shorter = lab.join_with(&call, &protecting(&[]));
    let changed = lab.join_with(&call, &protecting(&["/srv/y"]));
    for other in [shorter, changed] {
        let a = lab.send(&call, &other);
        assert_eq!(a.refused(), Some(reason::LIST_MISMATCH));
    }
    assert!(lab.send(&call, &good).ran());
    let stranger = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let input = lab.signed_by(&stranger, &call, &call.list);
    assert_eq!(lab.send(&call, &input).refused(), Some("bad_signature"));
    for cut in [0, 3, 100] {
        let a = lab.send(&call, &lab.input(&call)[..cut]);
        assert_eq!(a.refused(), Some(reason::BAD_INPUT));
    }
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_link_in_the_view_leads_nowhere() {
    use super::files::Show as _;
    use super::view::{enter_namespaces, View};

    let _lab = Lab::new();
    sh("mkdir -m 0700 /srv/outside /var/lib/ferrowarden-read/view");
    // SAFETY: the child has one thread, and never returns from here.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let tried = || -> Result<[bool; 3], super::Refusal> {
            let layers = super::Layers::default();
            enter_namespaces(&layers, None)?;
            let mut view = View::new(Path::new("/var/lib/ferrowarden-read/view"), &layers, None)?;
            let file = std::fs::File::open(LOG)
                .map_err(|_| super::Refusal("test"))?
                .into();
            view.link("/a", Path::new("/srv/outside"))?;
            view.link("/up", Path::new("../../../../srv/outside"))?;
            Ok([
                view.file("/a/x", &file, false).is_err(),
                view.dir("/a/y").is_err(),
                view.file("/up/z/x", &file, false).is_err(),
            ])
        };
        let status = i32::from(!matches!(tried(), Ok([true, true, true])));
        // SAFETY: ends the child.
        unsafe { libc::_exit(status) };
    }
    let mut status = 0;
    // SAFETY: `status` is valid for the call.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
    assert_eq!(
        sh("ls -A /srv/outside"),
        "",
        "something was made on the host"
    );
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_who_may_call_and_where() {
    let lab = Lab::new();
    lab.define_attack(&format!("cat {LOG}"));
    let by = |uid: Option<u32>| {
        let mut call = lab.call();
        call.uid = uid;
        lab.make(&call).refused().map(str::to_owned)
    };
    let app = sh("id -u fwapp").parse().unwrap();
    assert_eq!(by(Some(lab.uid)), None);
    for other in [None, Some(0), Some(app)] {
        assert_eq!(by(other).as_deref(), Some(reason::NOT_RUN_USER));
    }

    // The host's own files must be root's.
    let definition = "/etc/ferrowarden-exec/reads/r.conf";
    for (spoil, mend) in [
        (
            format!("chown fwapp {definition}"),
            format!("chown root {definition}"),
        ),
        (
            "chmod 0777 /etc/ferrowarden-exec/reads".into(),
            "chmod 0755 /etc/ferrowarden-exec/reads".into(),
        ),
        (
            "chmod 0755 /var/lib/ferrowarden-read".into(),
            "chmod 0700 /var/lib/ferrowarden-read".into(),
        ),
    ] {
        sh(&spoil);
        assert_eq!(lab.without(&[]).refused(), Some(reason::HOST_NOT_PREPARED));
        sh(&mend);
        assert!(lab.without(&[]).ran());
    }
    let long = format!("target host-a\nrun {ATTACK}\n{}", "\n".repeat(64 * 1024));
    for bad in ["target host-a\nrun tail\n", &long] {
        lab.define(bad);
        assert_eq!(lab.without(&[]).refused(), Some(reason::DEFINITION_INVALID));
    }
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_how_a_command_ends() {
    let lab = Lab::new();
    for (args, status) in [("exit 0", 0), ("exit 7", 7), ("exit 142", 142)] {
        lab.define_attack(args);
        let a = lab.without(&[]);
        assert!(a.ran());
        assert_eq!(a.status, status);
    }
    // Time up. A command cannot say that by a status of its own.
    lab.define_attack("sleep");
    let mut call = lab.call();
    call.time = Duration::from_millis(700);
    let started = Instant::now();
    let a = lab.make(&call);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!((a.out.as_str(), a.status), ("sleeping\n", CUT_SHORT));

    // A reader that stops reading does not hold the call.
    lab.define("target host-a\nrun /usr/bin/yes\n");
    let mut ends = [0; 2];
    // SAFETY: `ends` has room for the two descriptors.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    let mut call = lab.call();
    call.time = Duration::from_millis(700);
    call.out = Some(ends[1]);
    let started = Instant::now();
    assert_eq!(lab.make(&call).status, CUT_SHORT);
    assert!(started.elapsed() < Duration::from_secs(10));
    // Nor does one that is gone, and neither is taken for a success: a
    // command that ended well while its output did not arrive.
    lab.define_attack("list /dev");
    call = lab.call();
    call.out = Some(ends[1]);
    call.time = Duration::from_millis(700);
    assert_eq!(lab.make(&call).status, CUT_SHORT);
    // SAFETY: both are this test's own.
    unsafe { libc::close(ends[0]) };
    for program in ["/usr/bin/yes", "/usr/bin/true"] {
        lab.define(&format!("target host-a\nrun {program}\n"));
        call = lab.call();
        call.out = Some(ends[1]);
        let started = Instant::now();
        assert_eq!(lab.make(&call).status, CUT_SHORT, "{program}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    // SAFETY: as above.
    unsafe { libc::close(ends[1]) };

    // A process left behind ends with the command, and does not hold the
    // call.
    lab.define_attack("leave-behind");
    let started = Instant::now();
    assert_eq!(lab.without(&[]).out, "left\n");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(sh("pgrep -fc '^/usr/local/bin/attack leave' || true"), "0");
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_command_ends_with_its_helper() {
    let lab = Lab::new();
    lab.define_attack("sleep");
    let call = lab.call();
    std::thread::scope(|s| {
        let running = s.spawn(|| lab.make(&call));
        let find = "pgrep -f '^/usr/local/bin/attack sleep$' || true";
        let until = Instant::now() + Duration::from_secs(10);
        let mut command = String::new();
        while command.is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
            command = sh(find);
        }
        assert!(!command.is_empty(), "the command did not start");
        // While it runs nobody can take the protected-file lock alone.
        let lock =
            "flock -n -x /run/ferrowarden-exec/protected.lock true && echo free || echo held";
        assert_eq!(sh(lock), "held");
        sh(&format!("kill -9 $(ps -o ppid= -p {command})"));
        assert_eq!(running.join().unwrap().status, -libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(sh(find), "", "the command goes on");
        assert_eq!(sh(lock), "free");
    });
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_many_files() {
    let lab = Lab::new();
    lab.define_attack(&format!("cat {LOGS}/many/5000"));
    sh(&format!(
        "mkdir {LOGS}/many && cd {LOGS}/many && seq 5000 | xargs touch && echo last > 5000"
    ));
    let started = Instant::now();
    assert_eq!(lab.without(&[]).out, "last\n");
    assert!(started.elapsed() < Duration::from_secs(10));
    sh(&format!("cd {LOGS}/many && seq 5001 20001 | xargs touch"));
    assert_eq!(lab.without(&[]).refused(), Some(reason::TREE_TOO_BIG));
}

/// The binary itself, called as the wrapper will: by the run user, through
/// `sudo`.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_binary_through_sudo() {
    let lab = Lab::new();
    lab.define_attack("about");
    let call = |user: &str, args: &str, input: &[u8]| {
        let mut stdin = tempfile::tempfile().unwrap();
        stdin.write_all(input).unwrap();
        stdin.rewind().unwrap();
        let out = Command::new("setpriv")
            .args([
                "--reuid",
                user,
                "--regid",
                user,
                "--init-groups",
                "sh",
                "-c",
            ])
            .arg(format!(
                "SUDO_UID={} exec sudo -n /usr/local/sbin/ferrowarden-read {args}",
                lab.uid
            ))
            .stdin(stdin)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let good = || lab.input(&lab.call());
    let out = call(RUN_USER, "", &good());
    assert!(out.starts_with("ok ") && out.contains("pid 1 uid 0 stdin 0"));
    assert_eq!(call("fwapp", "", &good()), "refused not_run_user\n");
    assert_eq!(call(RUN_USER, "x", &good()), "refused usage\n");
    assert_eq!(call(RUN_USER, "", b""), "refused bad_input\n");

    // `sudo` ends by the signal that ended the helper, so the wrapper can
    // tell output that was cut short.
    lab.define_attack("sleep");
    let mut stdin = tempfile::tempfile().unwrap();
    stdin.write_all(&good()).unwrap();
    stdin.rewind().unwrap();
    let mut sudo = Command::new("setpriv")
        .args(["--reuid", RUN_USER, "--regid", RUN_USER, "--init-groups"])
        .args(["sudo", "-n", "/usr/local/sbin/ferrowarden-read"])
        .stdin(stdin)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(sudo.stdout.take().unwrap());
    let mut line = String::new();
    while line != "sleeping\n" {
        line.clear();
        assert_ne!(std::io::BufRead::read_line(&mut out, &mut line).unwrap(), 0);
    }
    sh("kill -ALRM $(ps -o ppid= -p $(pgrep -f '^/usr/local/bin/attack sleep$'))");
    assert_eq!(sudo.wait().unwrap().signal(), Some(libc::SIGALRM));
}

/// The capabilities a read with `power` has, beside `CAP_DAC_OVERRIDE`.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_power_is_one_capability_at_most() {
    let lab = Lab::new();
    for (power, set) in [
        ("sockets", "0000000000000002"),
        ("kernel-log", "0000000400000002"),
        ("firewall", "0000000000001002"),
    ] {
        lab.define_attack_with(power, "about");
        let a = lab.without(&[]);
        assert!(a.ran(), "{power}: {} {}", a.first, a.err);
        for name in ["CapPrm", "CapEff", "CapBnd"] {
            let line = format!("{name}:\t{set}");
            assert!(a.out.lines().any(|l| l == line), "{power}: {}", a.out);
        }
        // Root's eyes are the same: a file that is another user's alone.
        lab.define_attack_with(power, &format!("cat {LOG}"));
        assert_eq!(lab.without(&[]).out, "a line of the log\n", "{power}");
        // And the netlink protocols.
        for protocol in 0..32 {
            let want = match power {
                "sockets" => [0, 4].contains(&protocol),
                "firewall" => [0, 12].contains(&protocol),
                _ => false,
            };
            lab.define_attack_with(power, &format!("netlink {protocol}"));
            assert_eq!(lab.got(&lab.without(&[])), want, "{power}: {protocol}");
        }
    }
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_power_sockets() {
    let lab = Lab::new();
    // The keeper's port is one of the host's network.
    let a = lab.says("sockets", "/usr/bin/ss -lnt");
    assert!(a.ran() && a.out.contains(":7801"), "{}{}", a.out, a.err);
    for power in ["firewall", "kernel-log"] {
        assert!(!lab.says(power, "/usr/bin/ss -lnt").out.contains(":7801"));
    }
    // Not whose it is.
    let a = lab.says("sockets", "/usr/bin/ss -lntp");
    assert!(a.out.contains(":7801") && !a.out.contains("attack"));
    for (run, same) in [
        ("/usr/bin/ip addr", "ip addr"),
        ("/usr/bin/ip route", "ip route"),
    ] {
        let a = lab.says("sockets", run);
        assert_eq!(a.out.trim(), sh(same), "{}", a.err);
    }
    // It can look and not change.
    let there = || sh("ip addr show dev lo").contains("127.9.9.9");
    lab.define_attack_with("sockets", "address");
    assert!(lab.got(&lab.without(&[Layer::Capabilities])) && there());
    sh("ip addr del 127.9.9.9/32 dev lo");
    let a = lab.without(&[]);
    assert!(a.ran() && !lab.got(&a) && !there(), "{}", a.err);
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_power_kernel_log() {
    let lab = Lab::new();
    let a = lab.says("kernel-log", "/usr/bin/dmesg -S");
    assert!(a.ran() && a.status == 0 && !a.out.is_empty(), "{}", a.err);
    for power in ["sockets", "firewall"] {
        assert!(lab.says(power, "/usr/bin/dmesg -S").out.is_empty());
    }
    // 2 takes messages away and 4 clears them when the buffer has room, 8
    // sets what goes to the console. 5 to 7 have an effect whatever they are
    // given, so the filter's own test has them.
    for action in [0, 1, 2, 4, 8] {
        lab.define_attack_with("kernel-log", &format!("log-action {action}"));
        assert!(lab.got(&lab.without(&[Layer::Seccomp])), "{action}");
        assert!(!lab.got(&lab.without(&[])), "{action}");
    }
    for action in [3, 9, 10] {
        lab.define_attack_with("kernel-log", &format!("log-action {action}"));
        assert!(lab.got(&lab.without(&[])), "{action}");
    }
}

const NFT: &str = "/usr/sbin/nft list ruleset";

/// Empties the host's rules, also when a test ends early.
struct NoRules;

impl Drop for NoRules {
    fn drop(&mut self) {
        let _ = Command::new("nft").args(["flush", "ruleset"]).status();
    }
}

/// Gives the host these rules and no others.
fn rules(text: &str) -> NoRules {
    let guard = NoRules;
    put("/tmp/rules", format!("{text}\n").as_bytes(), 0o600);
    sh("nft flush ruleset; nft -f /tmp/rules");
    guard
}

/// The same, or `None` where the kernel has no such rules.
fn rules_if_known(what: &str, text: &str) -> Option<NoRules> {
    let _ = rules("");
    put("/tmp/rules", format!("{text}\n").as_bytes(), 0o600);
    let known = Command::new("nft")
        .args(["-f", "/tmp/rules"])
        .output()
        .unwrap()
        .status
        .success();
    if !known {
        println!("NOT TESTED: this kernel does not know {what}");
    }
    known.then_some(NoRules)
}

/// A list of rules without the time some elements have left, and with the
/// elements in order: the kernel lists many sets in an order by chance.
fn timeless(text: &str) -> String {
    let mut words = text.split(' ').peekable();
    let mut out = Vec::new();
    while let Some(word) = words.next() {
        if word == "expires" {
            // The time itself: what is glued to its end stays.
            let time = words.next().unwrap_or_default();
            out.push(time.trim_start_matches(|c: char| c.is_ascii_alphanumeric()));
        } else {
            out.push(word);
        }
    }
    let text = out.join(" ");
    let mut parts = text.trim().split("elements = {");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (elements, rest) = part.split_once('}').unwrap_or((part, ""));
        let mut elements: Vec<&str> = elements.split(',').map(str::trim).collect();
        elements.sort_unstable();
        out += &format!("elements = {{{}}}{rest}", elements.join(","));
    }
    out
}

const RULES: &str = r#"
table inet fw {
    comment "the table"
    set lan { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.168.1.0/24 } }
    set beside { type ipv4_addr; flags interval; elements = { 10.0.0.0/24, 10.0.1.0/24, 10.0.2.0/23, 10.0.9.1-10.0.9.7 } }
    set ports { type inet_service; flags interval; elements = { 1-1023, 1024-2047, 8080 } }
    set pairs { type ipv4_addr . inet_service; flags interval; elements = { 10.0.0.0/8 . 80-90, 10.1.0.0/16 . 443 } }
    set ban { type ipv4_addr; flags timeout; timeout 1h; elements = { 10.9.9.9, 10.9.9.8 timeout 30m } }
    set seen { type ipv4_addr; size 65535; flags dynamic; counter; elements = { 10.8.8.8 counter packets 5 bytes 77 } }
    set empty { type ipv6_addr; }
    map dispatch { type inet_service : verdict; elements = { 22 : accept, 80 : jump web } }
    map to { type ipv4_addr : ipv4_addr; elements = { 10.0.0.1 : 10.0.0.2 } }
    map counted { type inet_service : counter; elements = { 22 : "hits" } }
    counter hits { comment "a counter"; packets 7 bytes 700 }
    quota enough { over 25 mbytes used 5 mbytes }
    limit slow { rate 10/second }
    chain web { counter name hits accept comment "web traffic"; }
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iifname "lo" accept
        iif "lo" tcp dport { 22, 80, 443 } accept
        iifname "nowhere*" drop
        ip saddr @lan tcp dport vmap @dispatch
        ip saddr . tcp dport @pairs accept
        ip protocol icmp limit rate 5/second accept
        tcp flags syn / fin,syn counter packets 3 bytes 180 log prefix "drop: " drop
        meta l4proto { tcp, udp } th dport vmap { 53 : accept, 123 : drop }
        tcp dport 1-100 jump {
            ip saddr 10.0.0.1 counter packets 1 bytes 2 accept
            meta mark set 7
        }
        tcp dport 200-300 goto { drop; }
        add @seen { ip saddr counter } accept
        quota name "enough" drop
        limit name "slow" accept
        ip6 saddr fe80::/10 reject with icmpv6 type admin-prohibited
    }
}
table ip nat {
    chain pre { type nat hook prerouting priority dstnat; tcp dport 8080 dnat to 10.0.0.5:80; }
    chain post { type nat hook postrouting priority srcnat; oifname "eth0" masquerade; }
}
table arp filter {
    chain in { type filter hook input priority 0; arp operation request accept; }
}
table inet asleep {
    flags dormant
    chain c { type filter hook output priority 10; drop; }
}
"#;

/// Docker's rules, as `iptables-nft` writes them.
const LIKE_DOCKERS: &str = "nft flush ruleset
iptables-nft -P FORWARD DROP; iptables-nft -N DOCKER; iptables-nft -N DOCKER-USER
iptables-nft -A FORWARD -j DOCKER-USER
iptables-nft -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables-nft -A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -m comment --comment web -j ACCEPT
iptables-nft -t nat -N DOCKER
iptables-nft -t nat -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
iptables-nft -t nat -A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
iptables-nft -t nat -A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
ip6tables-nft -A INPUT -p ipv6-icmp -j ACCEPT";

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_firewall_rules_are_shown_whole() {
    let lab = Lab::new();
    // The copy says what the host says, and the host still says it.
    let same = |what: &str| {
        let host = sh("nft list ruleset");
        let a = lab.says("firewall", NFT);
        assert!(a.ran(), "{what}: {} {}", a.first, a.err);
        let warned = {
            let older = super::firewall::OLDER_RULES.trim_end();
            a.err
                .lines()
                .all(|l| l == older || l.starts_with("# Warning: "))
        };
        assert!(warned, "{what}: {}", a.err);
        assert!(
            timeless(&a.out) == timeless(&host),
            "{what}:\n{host}\nis shown as\n{}",
            a.out
        );
        assert_eq!(timeless(&sh("nft list ruleset")), timeless(&host), "{what}");
    };
    let none = rules("");
    same("no rules");
    let some = rules(RULES);
    same("many kinds");
    sh(LIKE_DOCKERS);
    same("Docker's");
    let bridge = "table bridge b {\n chain f { type filter hook forward priority 0; drop; }\n}";
    if let Some(_bridge) = rules_if_known("rules of a bridge", bridge) {
        same("a bridge's");
    }
    // One that a running program holds for itself. All but that is shown.
    let none_yet = rules("");
    let mut holder = Command::new("nft")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let held = b"add table ip held { flags owner; }\nadd chain ip held c { drop; }\n";
    let mut tell = holder.stdin.take().unwrap();
    tell.write_all(held).unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !sh("nft list ruleset").contains("drop") && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    let host = sh("nft list ruleset");
    let a = lab.says("firewall", NFT);
    drop(tell);
    let _ = holder.wait();
    assert!(host.contains("flags owner"), "{host}");
    let lines = |text: &str| -> Vec<String> {
        let kept = text.lines().filter(|l| !l.contains("flags owner"));
        let kept = kept.map(str::trim).filter(|l| !l.is_empty());
        kept.map(str::to_owned).collect()
    };
    let shown = a.out.replace(" # progname nft", "");
    assert_eq!(lines(&shown), lines(&host.replace(" # progname nft", "")));
    drop(none_yet);
    let mut many = String::from("table ip big {\n set s { type ipv4_addr; elements = {");
    let mut ranges = String::from(" set r { type ipv4_addr; flags interval; elements = {");
    for i in 1..20_000u32 {
        many += &format!("10.{}.{}.{},", i >> 16, i >> 8 & 255, i & 255);
    }
    for i in 0..3_000u32 {
        ranges += &format!("11.{}.{}.0/25,", i >> 8, i & 255);
    }
    many += &format!(" }}; }}\n{ranges} }}; }}\n chain c {{");
    many += &" ip saddr @s counter drop;".repeat(3_000);
    let large = rules(&(many + " }\n}"));
    let started = Instant::now();
    same("very many");
    println!("very many rules: {:?}", started.elapsed());
    drop((none, some, large));
}

/// One rule of every kind that a kernel may know, each by itself: what comes
/// before the chain, and the rule in it.
const KINDS_OF_RULES: &[(&str, &str)] = &[
    ("", "limit rate over 10 mbytes/second burst 5 mbytes drop"),
    ("", "ct count over 5 drop"),
    ("", "quota over 5 mbytes used 1 mbytes drop"),
    ("", "fib daddr type local accept"),
    ("", "fib saddr . iif oif missing drop"),
    ("", "tcp flags syn tcp option maxseg size set rt mtu"),
    ("", "tcp option sack-perm exists accept"),
    ("", "ct mark set meta mark"),
    ("", "ct state vmap { new : accept, invalid : drop }"),
    ("", "ct original ip saddr 10.0.0.1 accept"),
    ("", "ct bytes > 100 accept"),
    ("", "ct zone set 5"),
    ("", "ct label set 1"),
    ("", "notrack"),
    ("", "meta priority set 1:2"),
    ("", "meta mark set ct mark and 0xff"),
    ("", "meta mark set jhash ip saddr mod 16 seed 0x7 offset 3"),
    ("", "meta mark set numgen inc mod 4 offset 10"),
    ("", "numgen random mod 2 vmap { 0 : accept, 1 : drop }"),
    ("", "meta hour 1:00-2:00 accept"),
    ("", "meta skuid 0 accept"),
    ("", "meta cgroup 5 accept"),
    ("", "socket transparent 1 accept"),
    ("", "ip ttl set 5"),
    ("", "ip dscp set cs1"),
    ("", "@th,16,16 0x50 accept"),
    ("", "udp length 20-30 accept"),
    ("", "ether saddr 02:00:00:00:00:01 accept"),
    ("", "vlan id 5 accept"),
    ("", "ipsec in reqid 5 accept"),
    ("", "osf name \"Linux\" accept"),
    ("", "log group 3 snaplen 100 queue-threshold 5 prefix \"x\""),
    ("", "log flags all level debug"),
    ("", "queue flags bypass to 1-3"),
    ("", "reject with tcp reset"),
    ("", "reject with icmp type host-unreachable"),
    ("", "dup to 10.0.0.1"),
    ("", "synproxy mss 1460 wscale 7 timestamp sack-perm"),
    ("", "ip saddr != { 10.0.0.1, 10.0.0.3-10.0.0.9 } drop"),
    ("", "ip saddr . tcp dport vmap { 10.0.0.1 . 22 : accept, 10.0.0.2 . 1-9 : drop }"),
    ("", "meta mark set ip saddr map { 10.0.0.1 : 1, 10.0.0.2 : 2 }"),
    ("set s { type ipv4_addr; flags dynamic,timeout; timeout 1m; }", "update @s { ip saddr timeout 5m } accept"),
    ("set s { type ipv4_addr; flags dynamic,timeout; timeout 1m; }", "update @s { ip saddr limit rate over 5/minute } drop"),
    ("set s { type ipv4_addr; size 9; flags dynamic; }", "add @s { ip saddr ct count over 5 } drop"),
    ("set s { type ipv4_addr; flags dynamic; }", "add @s { ip saddr counter limit rate 5/minute } accept"),
    ("set s { type ipv4_addr; flags dynamic; counter; limit rate 5/minute; }", "add @s { ip saddr } accept"),
    ("set s { type ipv4_addr; flags dynamic; }", "delete @s { ip saddr }"),
    ("map m { type ipv4_addr : mark; flags dynamic; }", "add @m { ip saddr : meta mark }"),
    ("", "tcp dport 22 meter one size 100 { ip saddr limit rate 5/second } accept"),
    ("set s { typeof ip saddr . meta iifname; elements = { 10.0.0.1 . \"eth7\" } }", "ip saddr . iifname @s accept"),
    ("set s { type ifname; flags interval; elements = { \"eth*\", \"wg0\" } }", "iifname @s accept"),
    ("set s { type ipv4_addr; flags interval; auto-merge; elements = { 10.0.0.0/9, 10.128.0.0/9 } }", "ip saddr @s accept"),
    ("set s { type ipv4_addr; policy memory; gc-interval 5m; flags timeout; }", "ip saddr @s accept"),
    ("map m { type ipv4_addr : verdict; flags interval; elements = { * : drop, 10.0.0.0/8 : accept } }", "ip saddr vmap @m"),
    ("map m { type ipv4_addr : interval ipv4_addr; flags interval; elements = { 10.0.0.0/24 : 10.1.0.1-10.1.0.9 } }", "accept"),
    ("ct helper h { type \"ftp\" protocol tcp; }", "tcp dport 21 ct helper set \"h\""),
    ("ct timeout o {\nprotocol tcp;\nl3proto ip;\npolicy = { established: 100, close: 4 }\n}", "ct timeout set \"o\""),
    ("ct expectation e { protocol udp; dport 9876; timeout 2m; size 12; l3proto ip; }", "ct expectation set \"e\""),
    ("synproxy y { mss 1460; wscale 5; timestamp; }", "synproxy name \"y\""),
    ("counter k { packets 1 bytes 2; }", "counter name tcp dport map { 22 : \"k\" }"),
];

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_every_kind_of_firewall_rule() {
    let lab = Lab::new();
    let mut wrong = Vec::new();
    let mut tested = 0;
    for (before, rule) in KINDS_OF_RULES {
        let text = |hook: &str| {
            format!("table ip t {{\n {before}\n chain c {{\n  type filter hook {hook}; policy accept;\n  {rule}\n }}\n}}")
        };
        // Some may stand only where a packet comes in, others only elsewhere.
        let hooks = [
            "input priority 0",
            "prerouting priority -300",
            "forward priority 0",
        ];
        let found = hooks.iter().find_map(|hook| {
            let text = text(hook).replace("\n \n", "\n");
            let _ = rules("");
            put("/tmp/rules", format!("{text}\n").as_bytes(), 0o600);
            let nft = Command::new("nft").args(["-f", "/tmp/rules"]).output();
            let nft = nft.unwrap();
            let said = String::from_utf8_lossy(&nft.stderr);
            let ours = said.contains("syntax error") || said.contains("mismatch");
            assert!(!ours, "a mistake of this test: {said}");
            nft.status.success().then_some(NoRules)
        });
        let Some(_rules) = found else {
            println!("NOT TESTED: this kernel does not know: {before} {rule}");
            continue;
        };
        tested += 1;
        let host = sh("nft list ruleset");
        let a = lab.says("firewall", NFT);
        // A newer kernel takes a rule that writes into a packet from nobody in
        // a user namespace. Then the rules are refused, and not shown in part.
        let writes = ["ip ttl set", "ip dscp set"]
            .iter()
            .any(|w| rule.starts_with(w));
        let alone = "unshare --user --map-root-user --net nft -f /tmp/rules 2>/dev/null || echo no";
        if writes && sh(alone) == "no" {
            println!("REFUSED: this kernel takes it in no user namespace: {rule}");
            assert_eq!(a.refused(), Some(reason::FIREWALL_NOT_COPIED));
            continue;
        }
        if timeless(&a.out) != timeless(&host) {
            wrong.push(format!("{before} {rule}: {}\n{host}\n{}", a.first, a.out));
        }
    }
    println!("{tested} of {} kinds of rules", KINDS_OF_RULES.len());
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The same for what `iptables` makes, and Docker and many others with it:
/// matches and targets that nftables takes over from the older kind. A `_` is
/// a space within an argument.
const KINDS_OF_IPTABLES: &[&str] = &[
    "-A OUTPUT -m owner --uid-owner 0 -j ACCEPT",
    "-A OUTPUT -m owner ! --gid-owner 5-9 -j ACCEPT",
    "-A OUTPUT -m owner --socket-exists -j ACCEPT",
    "-A INPUT -m recent --name ssh --rcheck --seconds 60 --hitcount 4 -j DROP",
    "-A INPUT -m hashlimit --hashlimit-upto 5/min --hashlimit-name h --hashlimit-mode srcip -j ACCEPT",
    "-A INPUT -m limit --limit 5/min -j LOG --log-prefix x",
    "-A INPUT -p tcp -m multiport --dports 80,443,1000:2000 -j ACCEPT",
    "-A INPUT -p tcp -m connlimit --connlimit-above 5 -j REJECT --reject-with tcp-reset",
    "-A INPUT -p tcp -m tcp --tcp-option 5 -j ACCEPT",
    "-A INPUT -m conntrack --ctstate NEW --ctproto tcp -j ACCEPT",
    "-A INPUT -m connmark --mark 1/255 -j ACCEPT",
    "-A INPUT -m statistic --mode nth --every 3 --packet 0 -j ACCEPT",
    "-A INPUT -m string --string evil --algo bm -j DROP",
    "-A INPUT -m u32 --u32 0>>22&0x3C@0>>24=0 -j ACCEPT",
    "-A INPUT -m time --timestart 01:00 --timestop 02:00 -j ACCEPT",
    "-A INPUT -m iprange --src-range 10.0.0.1-10.0.0.9 -j ACCEPT",
    "-A INPUT -m mac --mac-source 02:00:00:00:00:01 -j ACCEPT",
    "-A INPUT -m pkttype --pkt-type broadcast -j DROP",
    "-A INPUT -m ttl --ttl-lt 5 -j DROP",
    "-A INPUT -m dscp --dscp 8 -j ACCEPT",
    "-A INPUT -m length --length 100:200 -j ACCEPT",
    "-A INPUT -m policy --dir in --pol ipsec -j ACCEPT",
    "-A INPUT -m cgroup --cgroup 5 -j ACCEPT",
    "-A INPUT -m bpf --bytecode 1,6_0_0_0 -j ACCEPT",
    "-A INPUT -m set --match-set known src -j ACCEPT",
    "-A INPUT -j NFLOG --nflog-group 5",
    "-A INPUT -j NFQUEUE --queue-num 3",
    "-t raw -A PREROUTING -m rpfilter --invert -j DROP",
    "-t raw -A PREROUTING -p tcp -j CT --notrack",
    "-t raw -A PREROUTING -p tcp --dport 21 -j CT --helper ftp",
    "-t raw -A PREROUTING -p tcp -j TRACE",
    "-t mangle -A PREROUTING -j TTL --ttl-set 5",
    "-t mangle -A PREROUTING -j DSCP --set-dscp 8",
    "-t mangle -A PREROUTING -j TOS --set-tos 16",
    "-t mangle -A PREROUTING -j MARK --set-xmark 1/255",
    "-t mangle -A PREROUTING -j CONNMARK --restore-mark",
    "-t mangle -A PREROUTING -p tcp -j TPROXY --on-port 5 --tproxy-mark 1",
    "-t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
    "-t mangle -A POSTROUTING -p udp -j CHECKSUM --checksum-fill",
    "-t mangle -A POSTROUTING -j CLASSIFY --set-class 1:2",
    "-t mangle -A PREROUTING -j TEE --gateway 10.0.0.1",
    "-t nat -A PREROUTING -p tcp -j DNAT --to-destination 10.0.0.1:80",
    "-t nat -A PREROUTING -p tcp -j REDIRECT --to-ports 80-90",
    "-t nat -A POSTROUTING -j SNAT --to-source 10.0.0.1-10.0.0.9 --persistent",
    "-t nat -A POSTROUTING -j MASQUERADE --random",
    "-t nat -A POSTROUTING -j NETMAP --to 10.0.0.0/24",
];

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_every_kind_of_iptables_rule() {
    let lab = Lab::new();
    let mut wrong = Vec::new();
    let mut tested = 0;
    // For the rule that names it. Not every kernel has such sets.
    let _ = Command::new("ipset")
        .args(["create", "known", "hash:ip"])
        .output();
    for rule in KINDS_OF_IPTABLES {
        let _rules = rules("");
        let made = Command::new("iptables-nft")
            .args(rule.split(' ').map(|a| a.replace('_', " ")))
            .output();
        let made = made.unwrap();
        if !made.status.success() {
            let said = String::from_utf8_lossy(&made.stderr);
            let ours = said.contains("requires") || said.contains("nknown option");
            assert!(!ours, "a mistake of this test: {said}");
            println!("NOT TESTED: this kernel does not know: {rule}");
            continue;
        }
        tested += 1;
        let host = sh("nft list ruleset");
        let a = lab.says("firewall", NFT);
        // The set is not of nftables, so the copy's network has none.
        if rule.contains("--match-set") {
            assert_eq!(a.refused(), Some(reason::FIREWALL_NOT_COPIED));
            continue;
        }
        if timeless(&a.out) != timeless(&host) {
            wrong.push(format!("{rule}: {}\n{host}\n{}", a.first, a.out));
        }
    }
    println!(
        "{tested} of {} kinds of iptables rules",
        KINDS_OF_IPTABLES.len()
    );
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A copy is read back. Where it is not what it should be, here because the
/// network had a table before, it is not used.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_copy_that_is_not_the_host_is_refused() {
    let _lab = Lab::new();
    let _rules = rules("table ip t {\n chain c { accept; }\n}");
    let copied = |first: &str| {
        // SAFETY: the child has one thread, and never returns from here.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let until = Instant::now() + Duration::from_secs(5);
            let host = super::firewall::Rules::of_this_network(until);
            // SAFETY: a plain call with an integer.
            let alone = unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0;
            let mut made = Command::new("nft");
            made.args(["add", "table", "ip", first]);
            let status = match host {
                Ok(host) if alone && made.status().is_ok_and(|s| s.success()) => {
                    match host.put_into_this_network(until, || Ok(())) {
                        Ok(()) => 10,
                        Err(why) if why.0 == reason::FIREWALL_NOT_COPIED => 11,
                        Err(_) => 12,
                    }
                }
                _ => 13,
            };
            // SAFETY: ends the child.
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        // SAFETY: `status` is valid for the call.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        libc::WEXITSTATUS(status)
    };
    // The table that is in the rules too makes no difference.
    assert_eq!(copied("t"), 10);
    assert_eq!(copied("another"), 11);
}

/// The copy is made some time after the rules are read. An element of a set is
/// in it no longer than on the host.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_time_of_an_element_goes_on_before_the_copy() {
    let _lab = Lab::new();
    let _rules = rules(
        "table ip t {\n set s { type ipv4_addr; flags timeout; elements = { \
         10.0.0.1 timeout 1h expires 30m, 10.0.0.2 timeout 1h expires 2s, 10.0.0.3 }; }\n}",
    );
    // SAFETY: the child has one thread, and never returns from here.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let until = Instant::now() + Duration::from_secs(20);
        let host = super::firewall::Rules::of_this_network(until);
        std::thread::sleep(Duration::from_secs(3));
        // SAFETY: a plain call with an integer.
        let alone = unsafe { libc::unshare(libc::CLONE_NEWNET) } == 0;
        let made = alone && host.is_ok_and(|h| h.put_into_this_network(until, || Ok(())).is_ok());
        std::thread::sleep(Duration::from_millis(50));
        let list = Command::new("nft").args(["list", "ruleset"]).output();
        let list = list.map(|l| String::from_utf8_lossy(&l.stdout).into_owned());
        let status = match list {
            Ok(list) if made => {
                let there = list.contains("10.0.0.1 ") && list.contains("10.0.0.3");
                // Three seconds went by at least, and more on a slow machine.
                let fresh = ["expires 29m58s", "expires 29m59s", "expires 30m"];
                let on_time = list.contains("expires 2") && !fresh.iter().any(|f| list.contains(f));
                if there && on_time && !list.contains("10.0.0.2") {
                    10
                } else {
                    11
                }
            }
            _ => 12,
        };
        // SAFETY: ends the child.
        unsafe { libc::_exit(status) };
    }
    let mut status = 0;
    // SAFETY: `status` is valid for the call.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(libc::WEXITSTATUS(status), 10);
}

/// A table that a program holds goes with the program, and the kernel does not
/// count that as a change. It is shown with all that is in it or not at all.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_table_that_goes_while_it_is_read() {
    let _lab = Lab::new();
    let mut text = String::from("table ip a {\n");
    for set in 0..400 {
        text += &format!("set s{set} {{ type mark; elements = {{ 0x1 }}; }}\n");
    }
    let _rules = rules(&format!("{text}}}"));
    let held = "add table ip held { flags owner; }; add chain ip held c { drop; }\\n";
    let changes = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "while :; do for t in 1 2 3 4 5; do (printf '{held}'; sleep 0.0$t) | nft -i >/dev/null 2>&1; done; done"
        ))
        .process_group(0)
        .spawn()
        .unwrap();
    let changes = Changes(changes);
    let (mut with, mut without, mut part) = (0, 0, 0);
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        let Ok(rules) = super::firewall::Rules::of_this_network(until) else {
            continue;
        };
        match rules.named("held") {
            [0, 0, 0] => without += 1,
            [1, 1, 1] => with += 1,
            _ => part += 1,
        }
    }
    drop(changes);
    println!("a held table: {with} with it, {without} without, {part} with a part");
    assert_eq!(part, 0);
    assert!(with > 0);
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_rules_of_the_older_kind_are_mentioned() {
    let lab = Lab::new();
    let _none = rules("");
    let older = super::firewall::OLDER_RULES;
    // Once there they stay, so the tests before may have made some.
    if !super::firewall::older_rules() {
        assert!(!lab.says("firewall", NFT).err.contains(older));
    }
    if !Command::new("iptables-legacy")
        .args(["-S", "INPUT"])
        .status()
        .unwrap()
        .success()
    {
        println!("NOT TESTED: this kernel does not know iptables-legacy");
        return;
    }
    let a = lab.says("firewall", NFT);
    assert!(a.ran() && a.err.starts_with(older), "{}", a.err);
    // It is nothing of the other powers'.
    assert!(!lab.says("sockets", "/usr/bin/ss -lnt").err.contains(older));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_firewall_rules_that_name_a_device() {
    let lab = Lab::new();
    let index = sh("cat /sys/class/net/eth0/ifindex");
    // By its number: the copy has no such device, so it has no name.
    let _all = rules("table ip t {\n chain c { iif \"eth0\" accept; iif \"lo\" drop; }\n}");
    let a = lab.says("firewall", NFT);
    assert!(
        a.out.contains(&format!("iif {index} accept")),
        "{}{}",
        a.out,
        a.err
    );
    assert!(a.out.contains("iif \"lo\" drop"));
    // Bound to one: all of it is shown, or nothing.
    for (what, text) in [
        (
            "a chain of a device",
            "table netdev t {\n chain c { type filter hook ingress device eth0 priority 0; drop; }\n}",
        ),
        (
            "a flowtable",
            "table ip t {\n flowtable f { hook ingress priority 0; devices = { eth0 }; }\n \
             chain c { type filter hook forward priority 0; ip protocol tcp flow add @f; }\n}",
        ),
    ] {
        let text = format!("{text}\ntable ip other {{\n chain c {{ accept; }}\n}}");
        let Some(_all) = rules_if_known(what, &text) else {
            continue;
        };
        let a = lab.says("firewall", NFT);
        if a.ran() {
            assert_eq!(a.out.trim(), sh("nft list ruleset"));
        } else {
            assert_eq!(a.refused(), Some(reason::FIREWALL_NOT_COPIED));
            assert!(a.out.is_empty());
        }
        println!("{what}: {}", a.first.split(' ').next().unwrap_or_default());
    }
}

/// A process group that ends with the test, also with one that fails.
struct Changes(std::process::Child);

impl Drop for Changes {
    fn drop(&mut self) {
        let group = -self.0.id().cast_signed();
        // SAFETY: a plain call with integers. The group's first process was
        // not waited for yet, so the number is still its own.
        unsafe { libc::kill(group, libc::SIGKILL) };
        let _ = self.0.wait();
    }
}

/// Every set and every rule has the same number. They are listed one after
/// another, so a list put together from two states of the host has both.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_firewall_rules_that_change_while_they_are_read() {
    let lab = Lab::new();
    let _none = rules("");
    for n in 1..=2 {
        let mut text = String::from("flush ruleset\ntable ip a {\n");
        for set in 0..100 {
            text += &format!("set s{set} {{ type mark; elements = {{ 0x7{n} }}; }}\n");
        }
        text += &format!(
            "chain c {{ {} }}\n}}\n",
            format!("meta mark 0x7{n} accept;").repeat(100)
        );
        put(&format!("/tmp/state{n}"), text.as_bytes(), 0o600);
    }
    // Before the first read, which would see no rules.
    sh("nft -f /tmp/state1");
    let changes = Command::new("sh")
        .args([
            "-c",
            "while :; do nft -f /tmp/state1; nft -f /tmp/state2; sleep 0.01; done",
        ])
        .process_group(0)
        .spawn()
        .unwrap();
    let changes = Changes(changes);
    let (mut shown, mut refused, mut mixed) = (0, 0, 0);
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until && shown < 60 {
        let a = lab.says("firewall", NFT);
        if !a.ran() {
            assert_eq!(a.refused(), Some(reason::FIREWALL_CHANGING));
            refused += 1;
            continue;
        }
        let count = |n: u32| a.out.matches(&format!("0x0000007{n}")).count();
        match (count(1), count(2)) {
            (200, 0) | (0, 200) => shown += 1,
            _ => mixed += 1,
        }
    }
    drop(changes);
    println!("while the rules changed: {shown} shown, {refused} refused");
    assert_eq!(mixed, 0);
    assert!(shown > 0);
    // No answer is waited for when the time is over.
    let late = super::firewall::Rules::of_this_network(Instant::now());
    assert!(matches!(late, Err(why) if why.0 == reason::FIREWALL_CHANGING));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_firewall_itself_is_out_of_reach() {
    use Layer::{Capabilities as Caps, Net, Seccomp, User};

    let lab = Lab::new();
    let _none = rules("table ip mine {\n chain c { accept; }\n}");
    // With its own network the attacker changes the copy, and is told that it
    // worked. What counts is the host.
    lab.define_attack_with("firewall", "firewall-table");
    let reached = |off: &[Layer]| {
        let a = lab.without(off);
        assert!(a.ran(), "{} {}", a.first, a.err);
        let there = sh("nft list tables").contains("attacked");
        if there {
            sh("nft delete table inet attacked");
        }
        there
    };
    assert!(reached(&[Net, User]), "the test is no good");
    for off in [&[][..], &[Net], &[User]] {
        assert!(!reached(off), "{off:?}");
    }
    assert_eq!(sh("nft list tables"), "table ip mine");

    // The kernel's one list of fingerprints: the network does not stop it.
    let known = Command::new(ATTACK).arg("fingerprint").output().unwrap();
    if !known.status.success() {
        println!("NOT TESTED: this kernel has no list of fingerprints");
        return;
    }
    sh(&format!("{ATTACK} fingerprint-gone"));
    lab.define_attack_with("firewall", "fingerprint");
    let works = |off: &[Layer]| {
        let worked = lab.got(&lab.without(off));
        if worked {
            sh(&format!("{ATTACK} fingerprint-gone"));
        }
        worked
    };
    assert!(works(&[User]), "the test is no good");
    assert!(!works(&[]));
    // The other powers do not have the capability, or the socket.
    for power in ["", "sockets", "kernel-log"] {
        lab.define_attack_with(power, "fingerprint");
        assert!(works(&[Seccomp, Caps]), "{power}: the test is no good");
        for off in [&[][..], &[Seccomp], &[Caps]] {
            assert!(!works(off), "{power} {off:?}");
        }
    }
}
