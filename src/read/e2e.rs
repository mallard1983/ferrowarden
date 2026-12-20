//! The whole helper on a real host, against a program that attacks it.
//! `scripts/read-helper-test.sh` makes the host, a container, and runs these;
//! anywhere else they are ignored, and they refuse to run outside it.
//!
//! A process stands in for a vault (`attack keeper`, tests/read-helper/
//! attack.c), with a secret in its environment, its memory, its files, shared
//! memory, root's keyring and behind sockets. Each attack is run with every
//! layer that stops it off, where it must work (so the test itself is known
//! to be good), then with all layers on, and then with each of them alone.

use std::ffi::CString;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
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
            &crate::read_ticket::public_key_raw(&key),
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

        let mut keeper = Command::new(ATTACK)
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
        self.define(&format!(
            "target host-a\nrun {ATTACK} {args}\nallow {LOGS}\n"
        ));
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

    let lab = Lab::new();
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
        (
            "setting /proc/sys/kernel/domainname".into(),
            &[Root, Landlock],
        ),
    ];
    let mut wrong = Vec::new();
    for (attack, layers) in attacks {
        lab.define_attack(attack);
        let name = attack.split(' ').next().unwrap_or_default();
        let mut check = |off: &[Layer], want: bool, what: String| {
            let a = lab.without(off);
            if !a.ran() || lab.got(&a) != want {
                let said = a.err.replace(&lab.secret, "SECRET");
                wrong.push(format!("{name}: {what}: {} {}", a.first, said.trim()));
            }
            let _ = std::fs::remove_file(format!("{LOGS}/device"));
        };
        check(layers, true, "does not work without its layers".into());
        check(&[], false, "works".into());
        for alone in *layers {
            let off: Vec<Layer> = layers.iter().copied().filter(|l| l != alone).collect();
            check(&off, false, format!("works with {alone:?} alone"));
        }
    }
    // Whether these two need a capability is up to the host's settings, so
    // only both layers together can be told.
    for attack in ["bpf", "kernel-log"] {
        lab.define_attack(attack);
        if !lab.got(&lab.without(&[Seccomp, Caps])) {
            wrong.push(format!("{attack}: does not work without its layers"));
        }
        if lab.got(&lab.without(&[])) {
            wrong.push(format!("{attack}: works"));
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
            enter_namespaces(&layers)?;
            let mut view = View::new(Path::new("/var/lib/ferrowarden-read/view"), &layers)?;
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

    // Not yet a host with a vault on it.
    for name in ["vault", "bao", "vaultwarden", "ferrowarden"] {
        let program = format!("/srv/{name}");
        std::fs::copy(ATTACK, &program).unwrap();
        let mut running = Command::new(&program)
            .arg("sleep")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let a = lab.without(&[]);
        running.kill().unwrap();
        running.wait().unwrap();
        assert_eq!(a.refused(), Some(reason::VAULT_ON_HOST), "{name}");
    }
    assert!(lab.without(&[]).ran());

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
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat {LOG}\npower sockets\n"
    ));
    assert_eq!(lab.without(&[]).refused(), Some(reason::POWER_UNSUPPORTED));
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
