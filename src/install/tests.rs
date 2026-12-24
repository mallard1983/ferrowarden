//! Whole calls of the installer against a made-up host in a temporary tree,
//! with the tree's owner standing in for root.

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;

use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING};

use super::*;
use crate::ticket::{public_key_raw, MAX_LIFETIME};

const NOW: u64 = 1_800_000_000;
const TARGET: &str = "app-host";
const PORT: u16 = 2222;

fn euid() -> u32 {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::geteuid() }
}

fn egid() -> u32 {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::getegid() }
}

/// A group id that is not root's and that the test may give a file to.
fn svc_gid() -> u32 {
    if egid() != 0 {
        egid()
    } else {
        4242
    }
}

/// The run user's primary gid in the made-up passwd and group: a value no
/// real group of the test runner has, so it never equals [`svc_gid`] (which
/// may be the runner's own egid). The fixture checks that.
const RUN_GID: u32 = 2_000_002;

/// A host with one file system.
const PLAIN_MOUNTS: &str = "1 0 8:1 / / rw - ext4 x rw\n";

/// A clock that always says `t`.
fn clock_at(t: u64) -> Clock {
    Arc::new(move || t)
}

struct Host {
    _dir: tempfile::TempDir,
    root: PathBuf,
    cfg: Config,
    key: PqdsaKeyPair,
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir_all(path).unwrap();
    set_mode(path, mode);
}

fn host() -> Host {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    set_mode(&root, 0o755);
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    assert_ne!(
        RUN_GID,
        svc_gid(),
        "the run user's gid is not the service gid"
    );
    for (d, mode) in [
        ("etc/ferrowarden-exec", 0o755),
        ("var/lib/ferrowarden-install/spent", 0o700),
        ("run/ferrowarden-exec", 0o755),
        ("srv/fw-write", 0o755),
        ("srv/fw-write-group", 0o755),
        ("proc/net", 0o755),
        ("proc/self", 0o755),
        ("etc/docker", 0o755),
    ] {
        mkdir(&root.join(d), mode);
    }
    // No listening sockets, and no processes, unless a test makes some.
    std::fs::write(
        root.join("proc/net/unix"),
        "Num       RefCount Protocol Flags    Type St Inode Path\n",
    )
    .unwrap();
    std::fs::write(root.join("proc/self/mountinfo"), PLAIN_MOUNTS).unwrap();
    // The parents the tree made on the way are the tree's owner's, too.
    for d in ["etc", "var", "var/lib", "run", "srv"] {
        set_mode(&root.join(d), 0o755);
    }
    set_mode(&root.join("var/lib/ferrowarden-install"), 0o755);
    let key_path = root.join("etc/ferrowarden-exec/install.pub");
    std::fs::write(&key_path, public_key_raw(&key)).unwrap();
    set_mode(&key_path, 0o644);
    std::fs::write(
        root.join("etc/passwd"),
        format!(
            "root:x:0:0:root:/root:/bin/sh\nfwwrite:x:2002:{RUN_GID}::/home/fwwrite:{RUN_SHELL}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("etc/group"),
        format!("root:x:0:\nfwwrite:x:{RUN_GID}:\nfwsvc:x:{}:\n", svc_gid()),
    )
    .unwrap();
    let mut cfg = Config::in_root(root.clone(), euid(), egid());
    cfg.now = Some(clock_at(NOW));
    let h = Host {
        _dir: dir,
        root,
        cfg,
        key,
    };
    h.set_conf(&format!(
        "target {TARGET} {PORT}\nallow /srv/fw-write\nallow /srv/fw-write-group group fwsvc\n"
    ));
    h
}

impl Host {
    fn set_conf(&self, text: &str) {
        let p = self.root.join("etc/ferrowarden-exec/install.conf");
        std::fs::write(&p, text).unwrap();
        set_mode(&p, 0o644);
    }

    fn ticket(&self, path: &str, content: &[u8]) -> Ticket {
        let mut ticket_id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut ticket_id).unwrap();
        Ticket {
            target: TARGET.into(),
            port: PORT,
            path: path.into(),
            group: None,
            sha384: Sha384::digest(content).into(),
            size: content.len() as u64,
            ticket_id,
            not_before: NOW - 5,
            expires: NOW + 300,
            approval_id: "approval".into(),
        }
    }

    fn signed(&self, t: &Ticket) -> Vec<u8> {
        t.encode_signed(&self.key)
    }

    fn spent_entries(&self) -> usize {
        std::fs::read_dir(self.root.join("var/lib/ferrowarden-install/spent"))
            .unwrap()
            .count()
    }

    fn call(&self, ticket: &[u8], content: &[u8]) -> Result<(), Refusal> {
        self.call_with(&self.cfg, ticket, content)
    }

    fn call_with(&self, cfg: &Config, ticket: &[u8], content: &[u8]) -> Result<(), Refusal> {
        let mut input = (ticket.len() as u32).to_be_bytes().to_vec();
        input.extend_from_slice(ticket);
        input.extend_from_slice(content);
        self.call_raw(cfg, input)
    }

    fn call_raw(&self, cfg: &Config, input: Vec<u8>) -> Result<(), Refusal> {
        let (read, write) = pipe();
        let writer = std::thread::spawn(move || {
            let mut f = std::fs::File::from(write);
            // The reader may stop early; that is fine.
            let _ = f.write_all(&input);
        });
        let result = run(cfg, 0, read.as_raw_fd());
        drop(read);
        writer.join().unwrap();
        result
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.root.join(rel)).unwrap()
    }
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the call succeeded, so both are new descriptors.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn refused(r: Result<(), Refusal>) -> &'static str {
    r.expect_err("the call should have been refused").0
}

#[test]
fn installs_a_file_and_answers_ok() {
    let h = host();
    let content = b"setting = 1\n";
    let t = h.ticket("/srv/fw-write/app.conf", content);
    let result = h.call(&h.signed(&t), content);
    assert_eq!(answer(&result), "ok\n");
    assert_eq!(h.read("srv/fw-write/app.conf"), content);
    let meta = std::fs::metadata(h.root.join("srv/fw-write/app.conf")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    assert_eq!(h.spent_entries(), 1);
}

fn temp_name() -> String {
    let mut random = [0u8; 16];
    fsx::fill_random(&mut random).unwrap();
    format!(".fwinst-{}", fsx::hex(&random))
}

#[test]
fn an_install_removes_what_a_killed_install_left_and_keeps_a_written_file() {
    let h = host();
    let dir = h.root.join("srv/fw-write");
    // What a helper killed before its rename leaves: a temp file with values.
    let left = temp_name();
    std::fs::write(dir.join(&left), temp_name()).unwrap();
    set_mode(&dir.join(&left), 0o600);
    // A file an older release installed under such a name: it has a record.
    let kept = temp_name();
    std::fs::write(dir.join(&kept), b"installed").unwrap();
    set_mode(&dir.join(&kept), 0o600);
    let fs = fsx::Fs::new(h.root.clone(), euid());
    let written_dir = fs.open_private_dir(&h.cfg.written_dir, true).unwrap();
    written::record(
        &written_dir,
        &format!("/srv/fw-write/{kept}"),
        TARGET,
        PORT,
        &Sha384::digest(b"installed").into(),
    )
    .unwrap();

    let content = b"setting = 1\n";
    let t = h.ticket("/srv/fw-write/app.conf", content);
    assert_eq!(h.call(&h.signed(&t), content), Ok(()));
    assert!(!dir.join(&left).exists(), "the leftover is still there");
    assert_eq!(std::fs::read(dir.join(&kept)).unwrap(), b"installed");
    assert_eq!(h.read("srv/fw-write/app.conf"), content);
}

#[test]
fn a_recorded_file_reached_by_another_path_is_kept() {
    let h = host();
    let dir = h.root.join("srv/fw-write");
    // The record spells the directory another way: a link here, as a bind
    // mount of it would.
    std::os::unix::fs::symlink(&dir, h.root.join("srv/alias")).unwrap();
    let kept = temp_name();
    std::fs::write(dir.join(&kept), b"installed").unwrap();
    set_mode(&dir.join(&kept), 0o600);
    let fs = fsx::Fs::new(h.root.clone(), euid());
    let written_dir = fs.open_private_dir(&h.cfg.written_dir, true).unwrap();
    written::record(
        &written_dir,
        &format!("/srv/alias/{kept}"),
        TARGET,
        PORT,
        &Sha384::digest(b"installed").into(),
    )
    .unwrap();

    let content = b"setting = 1\n";
    let t = h.ticket("/srv/fw-write/app.conf", content);
    assert_eq!(h.call(&h.signed(&t), content), Ok(()));
    assert_eq!(std::fs::read(dir.join(&kept)).unwrap(), b"installed");
}

#[test]
fn a_recorded_file_moved_to_a_temp_name_is_kept() {
    let h = host();
    let dir = h.root.join("srv/fw-write");
    // An installed file, moved to a temp file's name with a link left at
    // its recorded path.
    let moved = temp_name();
    std::fs::write(dir.join(&moved), b"installed").unwrap();
    set_mode(&dir.join(&moved), 0o600);
    std::os::unix::fs::symlink(&moved, dir.join("old.conf")).unwrap();
    let fs = fsx::Fs::new(h.root.clone(), euid());
    let written_dir = fs.open_private_dir(&h.cfg.written_dir, true).unwrap();
    written::record(
        &written_dir,
        "/srv/fw-write/old.conf",
        TARGET,
        PORT,
        &Sha384::digest(b"installed").into(),
    )
    .unwrap();

    let content = b"setting = 1\n";
    let t = h.ticket("/srv/fw-write/app.conf", content);
    assert_eq!(h.call(&h.signed(&t), content), Ok(()));
    assert_eq!(std::fs::read(dir.join(&moved)).unwrap(), b"installed");
}

#[test]
fn nothing_is_swept_when_the_records_cannot_all_be_read() {
    let h = host();
    let dir = h.root.join("srv/fw-write");
    let left = temp_name();
    std::fs::write(dir.join(&left), temp_name()).unwrap();
    set_mode(&dir.join(&left), 0o600);
    let fs = fsx::Fs::new(h.root.clone(), euid());
    drop(fs.open_private_dir(&h.cfg.written_dir, true).unwrap());
    // Not a record: the records are not known to be all there.
    let stray = h
        .root
        .join(h.cfg.written_dir.strip_prefix("/").unwrap())
        .join("stray");
    std::fs::write(&stray, b"x").unwrap();
    set_mode(&stray, 0o600);

    let content = b"setting = 1\n";
    let t = h.ticket("/srv/fw-write/app.conf", content);
    assert_eq!(h.call(&h.signed(&t), content), Ok(()));
    assert!(dir.join(&left).exists(), "swept with records unread");
}

#[test]
fn a_destination_named_as_a_temp_file_is_refused() {
    let h = host();
    let path = format!("/srv/fw-write/{}", temp_name());
    let t = h.ticket(&path, b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::DESTINATION_UNSAFE
    );
}

#[test]
fn installs_with_a_group() {
    let h = host();
    let content = b"shared\n";
    let mut t = h.ticket("/srv/fw-write-group/app.conf", content);
    t.group = Some("fwsvc".into());
    h.call(&h.signed(&t), content).unwrap();
    let meta = std::fs::metadata(h.root.join("srv/fw-write-group/app.conf")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
    use std::os::unix::fs::MetadataExt;
    assert_eq!(meta.gid(), svc_gid());
}

#[test]
fn the_answer_is_one_line() {
    assert_eq!(answer(&Ok(())), "ok\n");
    assert_eq!(
        answer(&Err(Refusal(reason::WRONG_TARGET))),
        "refused wrong_target\n"
    );
}

#[test]
fn a_ticket_is_good_once_and_the_file_is_not_touched_by_the_second_try() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"first");
    let bytes = h.signed(&t);
    h.call(&bytes, b"first").unwrap();
    std::fs::write(h.root.join("srv/fw-write/a"), b"changed").unwrap();
    assert_eq!(refused(h.call(&bytes, b"first")), reason::TICKET_SPENT);
    assert_eq!(h.read("srv/fw-write/a"), b"changed");
}

#[test]
fn a_ticket_is_spent_even_when_the_write_then_fails() {
    let h = host();
    let t = h.ticket("/srv/fw-write/no/such/dir/f", b"x");
    let bytes = h.signed(&t);
    assert_eq!(refused(h.call(&bytes, b"x")), reason::NO_PARENT);
    assert_eq!(h.spent_entries(), 1);
    // Even after the parent exists.
    mkdir(&h.root.join("srv/fw-write/no/such/dir"), 0o755);
    assert_eq!(refused(h.call(&bytes, b"x")), reason::TICKET_SPENT);
}

#[test]
fn old_spent_entries_are_pruned_by_a_call() {
    let h = host();
    let old = h
        .root
        .join("var/lib/ferrowarden-install/spent")
        .join("1".repeat(32));
    std::fs::write(&old, format!("{}\n", NOW - 3601)).unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    h.call(&h.signed(&t), b"x").unwrap();
    assert!(!old.exists());
    assert_eq!(h.spent_entries(), 1);
}

#[test]
fn arguments_are_refused() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"x");
    let (read, _write) = pipe();
    let r = run(&h.cfg, 1, read.as_raw_fd());
    assert_eq!(refused(r), reason::USAGE);
    let _ = t;
}

#[test]
fn another_user_is_not_root() {
    let h = host();
    let mut cfg = h.cfg.clone();
    cfg.trusted_uid = euid().wrapping_add(1);
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call_with(&cfg, &h.signed(&t), b"x")),
        reason::NOT_ROOT
    );
}

#[test]
fn the_host_must_be_prepared() {
    let content = b"x";
    let attempt = |break_it: &dyn Fn(&Host)| {
        let h = host();
        break_it(&h);
        let t = h.ticket("/srv/fw-write/a", content);
        let r = refused(h.call(&h.signed(&t), content));
        assert!(!h.root.join("srv/fw-write/a").exists());
        assert_eq!(h.spent_entries(), 0);
        r
    };
    let conf = |h: &Host| h.root.join("etc/ferrowarden-exec/install.conf");
    let key = |h: &Host| h.root.join("etc/ferrowarden-exec/install.pub");
    type Break = Box<dyn Fn(&Host)>;
    let cases: Vec<(&str, Break)> = vec![
        (
            "missing key",
            Box::new(move |h| std::fs::remove_file(key(h)).unwrap()),
        ),
        (
            "short key",
            Box::new(move |h| std::fs::write(key(h), [1u8; 100]).unwrap()),
        ),
        (
            "key others can write",
            Box::new(move |h| set_mode(&key(h), 0o666)),
        ),
        (
            "key is a symlink",
            Box::new(move |h| {
                let real = h.root.join("etc/real.pub");
                std::fs::rename(key(h), &real).unwrap();
                std::os::unix::fs::symlink(real, key(h)).unwrap();
            }),
        ),
        (
            "missing conf",
            Box::new(move |h| std::fs::remove_file(conf(h)).unwrap()),
        ),
        (
            "bad conf",
            Box::new(move |h| h.set_conf("target a 22\nnonsense\n")),
        ),
        (
            "conf allows /etc",
            Box::new(move |h| h.set_conf("target app-host 2222\nallow /etc/app\n")),
        ),
        (
            "conf group-writable",
            Box::new(move |h| set_mode(&conf(h), 0o664)),
        ),
        (
            "conf dir group-writable",
            Box::new(|h| set_mode(&h.root.join("etc/ferrowarden-exec"), 0o775)),
        ),
        (
            "etc writable",
            Box::new(|h| set_mode(&h.root.join("etc"), 0o777)),
        ),
        (
            "state dir writable",
            Box::new(|h| set_mode(&h.root.join("var/lib/ferrowarden-install"), 0o777)),
        ),
        (
            "spent dir writable",
            Box::new(|h| set_mode(&h.root.join("var/lib/ferrowarden-install/spent"), 0o770)),
        ),
        (
            "spent dir missing",
            Box::new(|h| {
                std::fs::remove_dir(h.root.join("var/lib/ferrowarden-install/spent")).unwrap()
            }),
        ),
    ];
    for (name, f) in cases {
        let r = if name == "spent dir missing" {
            // No spent entries to count in a directory that is not there.
            let h = host();
            f(&h);
            let t = h.ticket("/srv/fw-write/a", content);
            refused(h.call(&h.signed(&t), content))
        } else {
            attempt(&*f)
        };
        assert_eq!(r, reason::HOST_NOT_PREPARED, "{name}");
    }
}

#[test]
fn bad_input_is_refused() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"x");
    let bytes = h.signed(&t);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("half a length", vec![0, 0]),
        ("zero length", vec![0, 0, 0, 0, 1, 2, 3]),
        (
            "ticket too long",
            [(MAX_TICKET as u32 + 1).to_be_bytes().to_vec(), vec![0; 100]].concat(),
        ),
        (
            "length cut short",
            [
                (bytes.len() as u32).to_be_bytes().to_vec(),
                bytes[..10].to_vec(),
            ]
            .concat(),
        ),
        ("huge length", u32::MAX.to_be_bytes().to_vec()),
    ];
    for (name, input) in cases {
        assert_eq!(
            refused(h.call_raw(&h.cfg, input)),
            reason::BAD_INPUT,
            "{name}"
        );
    }
    assert_eq!(h.spent_entries(), 0);
}

/// Runs the installer on input a thread writes (`head`), keeping the write
/// end open until the call has returned, as a caller that stalls does.
fn call_stalled(cfg: &Config, head: Vec<u8>) -> (Result<(), Refusal>, Duration) {
    let (read, write) = pipe();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        let mut f = std::fs::File::from(write);
        let _ = f.write_all(&head);
        // Held open: the end of the input never comes.
        let _ = done_rx.recv();
    });
    let started = Instant::now();
    let result = run(cfg, 0, read.as_raw_fd());
    let took = started.elapsed();
    // The read end goes first: a writer still blocked in `write_all` gets
    // EPIPE and ends instead of being waited for.
    drop(read);
    drop(done_tx);
    writer.join().unwrap();
    (result, took)
}

#[test]
fn a_stalled_input_times_out() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"x");
    let bytes = h.signed(&t);
    let mut cfg = h.cfg.clone();
    cfg.input_limit = Duration::from_millis(300);
    // A ticket that stops half way.
    let mut head = (bytes.len() as u32).to_be_bytes().to_vec();
    head.extend_from_slice(&bytes[..bytes.len() / 2]);
    let (r, took) = call_stalled(&cfg, head);
    assert_eq!(refused(r), reason::BAD_INPUT);
    assert!(took < Duration::from_secs(5), "{took:?}");
    // The same for content that never ends.
    let mut head = (bytes.len() as u32).to_be_bytes().to_vec();
    head.extend_from_slice(&bytes);
    head.push(b'x');
    let (r, took) = call_stalled(&cfg, head);
    assert_eq!(refused(r), reason::BAD_INPUT);
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn content_must_be_exactly_the_size_in_the_ticket() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"abcd");
    let bytes = h.signed(&t);
    assert_eq!(refused(h.call(&bytes, b"abc")), reason::CONTENT_SIZE);
    assert_eq!(refused(h.call(&bytes, b"abcde")), reason::CONTENT_SIZE);
    assert_eq!(refused(h.call(&bytes, b"")), reason::CONTENT_SIZE);
    let big = vec![b'a'; MAX_CONTENT as usize + 10];
    assert_eq!(refused(h.call(&bytes, &big)), reason::CONTENT_SIZE);
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn content_of_the_right_size_but_not_the_approved_bytes() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"abcd");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"abce")),
        reason::CONTENT_MISMATCH
    );
    assert_eq!(h.spent_entries(), 0);
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn the_largest_file_is_installed() {
    let h = host();
    let content = vec![b'z'; MAX_CONTENT as usize];
    let t = h.ticket("/srv/fw-write/big", &content);
    h.call(&h.signed(&t), &content).unwrap();
    assert_eq!(h.read("srv/fw-write/big"), content);
}

#[test]
fn ticket_faults_have_their_reasons() {
    let h = host();
    let content = b"x";
    let good = h.ticket("/srv/fw-write/a", content);
    // Garbage.
    assert_eq!(refused(h.call(b"garbage", content)), "bad_ticket");
    // A signature by another key.
    let other = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    assert_eq!(
        refused(h.call(&good.encode_signed(&other), content)),
        "bad_signature"
    );
    // Time.
    let mut expired = good.clone();
    expired.not_before = NOW - 600;
    expired.expires = NOW - 1;
    assert_eq!(
        refused(h.call(&h.signed(&expired), content)),
        "ticket_expired"
    );
    let mut early = good.clone();
    early.not_before = NOW + 500;
    early.expires = NOW + 500 + MAX_LIFETIME;
    assert_eq!(
        refused(h.call(&h.signed(&early), content)),
        "ticket_not_yet_valid"
    );
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn another_target_is_refused() {
    let h = host();
    let mut t = h.ticket("/srv/fw-write/a", b"x");
    t.target = "other-host".into();
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::WRONG_TARGET);
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn the_same_host_on_another_port_is_another_target() {
    let h = host();
    let mut t = h.ticket("/srv/fw-write/a", b"x");
    t.port = 22;
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::WRONG_TARGET);
    assert_eq!(h.spent_entries(), 0);
    // Served on both, a ticket for either is taken, and the record says which.
    h.set_conf(&format!(
        "target {TARGET} 22\ntarget {TARGET} {PORT}\nallow /srv/fw-write\n"
    ));
    h.call(&h.signed(&t), b"x").unwrap();
    let w = written::lookup(&h.written(), "/srv/fw-write/a")
        .unwrap()
        .unwrap();
    assert_eq!((w.target.as_str(), w.port), (TARGET, 22));
}

#[test]
fn paths_outside_the_allowed_directories_are_refused() {
    let h = host();
    for path in [
        "/srv/fw-write",
        "/srv/fw-write2/a",
        "/srv/other/a",
        "/etc/passwd",
        "/tmp/a",
        "/a",
    ] {
        let t = h.ticket(path, b"x");
        assert_eq!(
            refused(h.call(&h.signed(&t), b"x")),
            reason::PATH_NOT_ALLOWED,
            "{path}"
        );
    }
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn the_ticket_group_must_be_the_entrys() {
    let h = host();
    // A group where the entry names none.
    let mut t = h.ticket("/srv/fw-write/a", b"x");
    t.group = Some("fwsvc".into());
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_NOT_ALLOWED
    );
    // None where the entry names one.
    let t = h.ticket("/srv/fw-write-group/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_NOT_ALLOWED
    );
    // Another group.
    let mut t = h.ticket("/srv/fw-write-group/a", b"x");
    t.group = Some("fwwrite".into());
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_NOT_ALLOWED
    );
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn a_group_a_run_user_is_in_is_refused() {
    let h = host();
    mkdir(&h.root.join("srv/fw-write-root"), 0o755);
    h.set_conf("target app-host 2222\nallow /srv/fw-write group fwwrite\nallow /srv/fw-write-group group nogroup\nallow /srv/fw-write-root group root\n");
    for (path, group) in [
        ("/srv/fw-write/a", "fwwrite"),
        ("/srv/fw-write-group/a", "nogroup"),
        ("/srv/fw-write-root/a", "root"),
    ] {
        let mut t = h.ticket(path, b"x");
        t.group = Some(group.into());
        assert_eq!(
            refused(h.call(&h.signed(&t), b"x")),
            reason::GROUP_REFUSED,
            "{group}"
        );
    }
    assert_eq!(h.spent_entries(), 0);
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn a_busy_lock_is_refused_without_spending_the_ticket() {
    let h = host();
    let lock_path = h.root.join("run/ferrowarden-exec/protected.lock");
    let held = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .unwrap();
    set_mode(&lock_path, 0o600);
    // SAFETY: a plain call on a descriptor we hold.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
    let t = h.ticket("/srv/fw-write/a", b"x");
    let bytes = h.signed(&t);
    let mut cfg = h.cfg.clone();
    cfg.lock_limit = Duration::from_millis(300);
    assert_eq!(refused(h.call_with(&cfg, &bytes, b"x")), reason::LOCK_BUSY);
    assert_eq!(h.spent_entries(), 0);
    drop(held);
    h.call(&bytes, b"x").unwrap();
}

#[test]
fn the_lock_directory_must_be_closed() {
    let h = host();
    set_mode(&h.root.join("run/ferrowarden-exec"), 0o777);
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::HOST_NOT_PREPARED
    );
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn the_lock_is_not_followed_through_a_symlink() {
    let h = host();
    let elsewhere = h.root.join("elsewhere");
    std::fs::write(&elsewhere, b"").unwrap();
    std::os::unix::fs::symlink(
        &elsewhere,
        h.root.join("run/ferrowarden-exec/protected.lock"),
    )
    .unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::HOST_NOT_PREPARED
    );
}

fn docker_reply(sources: &[&str]) -> String {
    let mounts: Vec<String> = sources
        .iter()
        .map(|s| format!(r#"{{"Source":"{s}"}}"#))
        .collect();
    let body = format!(r#"[{{"Mounts":[{}]}}]"#, mounts.join(","));
    format!(
        "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn fake_docker(h: &Host, reply: String) -> mounts::Socket {
    use std::io::Read;
    let path = h.root.join("docker.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        while let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(reply.as_bytes());
        }
    });
    mounts::Socket {
        path,
        api: mounts::Api::Docker,
    }
}

#[test]
fn a_container_mount_of_the_path_or_above_refuses_after_spending() {
    let h = host();
    let mut cfg = h.cfg.clone();
    cfg.sockets = vec![fake_docker(&h, docker_reply(&["/srv", "/unrelated"]))];
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call_with(&cfg, &h.signed(&t), b"x")),
        reason::PATH_IN_CONTAINER_MOUNT
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
    assert_eq!(h.spent_entries(), 1);
}

#[test]
fn a_container_mount_of_the_directory_under_another_name_refuses() {
    let h = host();
    let mountinfo = h.root.join("proc/self/mountinfo");
    for (text, source, why) in [
        // Bound to another place, which the container has, or a directory
        // above that place.
        (
            "2 1 8:1 /srv/fw-write /mnt/w rw - ext4 x rw\n",
            "/mnt/w",
            reason::PATH_IN_CONTAINER_MOUNT,
        ),
        (
            "2 1 8:1 /srv /mnt/w rw - ext4 x rw\n",
            "/mnt",
            reason::PATH_IN_CONTAINER_MOUNT,
        ),
        // A table that is not understood could hold such a line.
        ("what\n", "/srv/other", reason::MOUNTS_UNKNOWN),
    ] {
        std::fs::write(&mountinfo, format!("{PLAIN_MOUNTS}{text}")).unwrap();
        let mut cfg = h.cfg.clone();
        cfg.sockets = vec![fake_docker(&h, docker_reply(&[source]))];
        let t = h.ticket("/srv/fw-write/a", b"x");
        assert_eq!(
            refused(h.call_with(&cfg, &h.signed(&t), b"x")),
            why,
            "{text}"
        );
        assert!(!h.root.join("srv/fw-write/a").exists());
        let _ = std::fs::remove_file(h.root.join("docker.sock"));
    }
    std::fs::remove_file(&mountinfo).unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
}

#[test]
fn a_mount_of_something_else_does_not_stop_a_write() {
    let h = host();
    let mut cfg = h.cfg.clone();
    cfg.sockets = vec![fake_docker(
        &h,
        docker_reply(&["/srv/fw-write/b", "/srv/other"]),
    )];
    let t = h.ticket("/srv/fw-write/a", b"x");
    h.call_with(&cfg, &h.signed(&t), b"x").unwrap();
    assert_eq!(h.read("srv/fw-write/a"), b"x");
}

#[test]
fn a_runtime_that_cannot_be_listed_stops_the_write() {
    let h = host();
    let mut cfg = h.cfg.clone();
    let path = h.root.join("containerd.sock");
    let _listener = UnixListener::bind(&path).unwrap();
    cfg.sockets = vec![mounts::Socket {
        path,
        api: mounts::Api::Grpc,
    }];
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call_with(&cfg, &h.signed(&t), b"x")),
        reason::MOUNTS_UNKNOWN
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn a_symlink_in_the_path_is_refused() {
    let h = host();
    mkdir(&h.root.join("srv/real"), 0o755);
    std::os::unix::fs::symlink(h.root.join("srv/real"), h.root.join("srv/fw-write/ln")).unwrap();
    let t = h.ticket("/srv/fw-write/ln/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::PARENT_UNSAFE);
    assert!(!h.root.join("srv/real/a").exists());
}

// ---- the clock ----

/// A clock that gives these times in turn, the last one for ever after.
fn clock_seq(times: &[u64]) -> Clock {
    let times = times.to_vec();
    let at = std::sync::atomic::AtomicUsize::new(0);
    Arc::new(move || {
        let i = at.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        times[i.min(times.len() - 1)]
    })
}

#[test]
fn the_clock_is_read_after_the_input_has_arrived() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"x");
    let bytes = h.signed(&t);
    let done = Arc::new(AtomicBool::new(false));
    let first_read_saw_done = Arc::new(std::sync::Mutex::new(None::<bool>));
    let mut cfg = h.cfg.clone();
    {
        let (done, seen) = (done.clone(), first_read_saw_done.clone());
        cfg.now = Some(Arc::new(move || {
            seen.lock()
                .unwrap()
                .get_or_insert(done.load(Ordering::SeqCst));
            NOW
        }));
    }
    let (read, write) = pipe();
    let writer = {
        let done = done.clone();
        let content = b"x".to_vec();
        std::thread::spawn(move || {
            let mut f = std::fs::File::from(write);
            f.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
            f.write_all(&bytes).unwrap();
            // The input is not complete until the pipe closes: the content
            // runs to the end of it.
            std::thread::sleep(Duration::from_millis(300));
            f.write_all(&content).unwrap();
            done.store(true, Ordering::SeqCst);
        })
    };
    run(&cfg, 0, read.as_raw_fd()).unwrap();
    writer.join().unwrap();
    assert_eq!(*first_read_saw_done.lock().unwrap(), Some(true));
}

#[test]
fn a_ticket_that_ran_out_while_the_lock_was_waited_for_is_not_spent() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"x");
    let bytes = h.signed(&t);
    // Fine when verified; past its end by the time the lock is held.
    let mut cfg = h.cfg.clone();
    cfg.now = Some(clock_seq(&[NOW, t.expires]));
    assert_eq!(
        refused(h.call_with(&cfg, &bytes, b"x")),
        reason::TICKET_EXPIRED
    );
    assert_eq!(h.spent_entries(), 0);
    assert!(!h.root.join("srv/fw-write/a").exists());
    // The last second it is good is good under the lock too (on a host
    // whose clock floor the call above has not moved).
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"x");
    let bytes = h.signed(&t);
    let mut cfg = h.cfg.clone();
    cfg.now = Some(clock_seq(&[NOW, t.expires - 1]));
    h.call_with(&cfg, &bytes, b"x").unwrap();
    assert_eq!(h.read("srv/fw-write/a"), b"x");
}

// ---- the hard limit ----

#[test]
fn the_limits_of_a_call_are_below_its_alarm() {
    let c = Config::fixed();
    let sum = c.input_limit + c.lock_limit + c.mount_limit + Duration::from_secs(OTHER_SECS);
    assert!(sum <= Duration::from_secs(INSTALL_MAX_SECS), "{sum:?}");
    assert_eq!(INSTALL_MAX_SECS, 120);
}

#[test]
fn the_wrapper_waits_as_long_as_the_installer_lives() {
    let wrapper = include_str!("../exec_wrapper/install.rs");
    assert!(wrapper.contains(&format!(
        "pub const INSTALL_MAX_SECS: u64 = {INSTALL_MAX_SECS};"
    )));
}

/// The child of `the_alarm_ends_the_process`: it ignores and blocks SIGALRM
/// (and SIGTERM), as a caller may have left them, arms the limit and waits.
#[test]
#[ignore = "run by the_alarm_ends_the_process"]
fn alarm_child() {
    // SAFETY: plain calls with constant arguments; the set is a local.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGALRM);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::signal(libc::SIGALRM, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    arm_deadline(1).unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn the_alarm_ends_the_process() {
    use std::os::unix::process::ExitStatusExt;
    let began = Instant::now();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "alarm_child", "--nocapture"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if began.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            panic!("the alarm did not end the process");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.signal(), Some(libc::SIGALRM));
}

// ---- files that are not files ----

fn mkfifo(path: &Path) {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
}

#[test]
fn a_fifo_in_place_of_the_conf_is_not_waited_for() {
    let h = host();
    let conf = h.root.join("etc/ferrowarden-exec/install.conf");
    std::fs::remove_file(&conf).unwrap();
    mkfifo(&conf);
    let t = h.ticket("/srv/fw-write/a", b"x");
    let began = Instant::now();
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::HOST_NOT_PREPARED
    );
    assert!(began.elapsed() < Duration::from_secs(5));
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn a_fifo_in_place_of_an_account_file_is_not_waited_for() {
    for file in ["etc/group", "etc/passwd", "etc/subgid", "etc/subuid"] {
        let h = host();
        let path = h.root.join(file);
        let _ = std::fs::remove_file(&path);
        mkfifo(&path);
        let mut t = h.ticket("/srv/fw-write-group/a", b"x");
        t.group = Some("fwsvc".into());
        let began = Instant::now();
        assert_eq!(
            refused(h.call(&h.signed(&t), b"x")),
            reason::HOST_NOT_PREPARED,
            "{file}"
        );
        assert!(began.elapsed() < Duration::from_secs(5), "{file}");
        assert_eq!(h.spent_entries(), 0);
    }
}

// ---- live processes that hold the group ----

fn group_ticket(h: &Host) -> Vec<u8> {
    let mut t = h.ticket("/srv/fw-write-group/a", b"x");
    t.group = Some("fwsvc".into());
    h.signed(&t)
}

/// A process with one task, the leader (its tid is its pid).
fn make_proc(h: &Host, pid: &str, status: Option<&str>) {
    make_task(h, pid, pid, status);
}

fn make_task(h: &Host, pid: &str, tid: &str, status: Option<&str>) {
    let dir = h.root.join("proc").join(pid).join("task").join(tid);
    std::fs::create_dir_all(&dir).unwrap();
    if let Some(text) = status {
        std::fs::write(dir.join("status"), text).unwrap();
    }
}

fn status_text(uid: u32, gid: u32, groups: &str) -> String {
    format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\n")
}

#[test]
fn a_live_process_of_a_run_user_that_holds_the_group_refuses_the_install() {
    let svc = svc_gid();
    // fwwrite is uid 2002 in the made-up passwd.
    for (what, text) in [
        (
            "a supplementary group",
            status_text(2002, 1, &svc.to_string()),
        ),
        ("a gid", status_text(2002, svc, "")),
    ] {
        let h = host();
        make_proc(&h, "100", Some(&status_text(1000, 1, ""))); // not a run user's
        make_proc(&h, "200", Some(&text));
        assert_eq!(
            refused(h.call(&group_ticket(&h), b"x")),
            reason::GROUP_REFUSED,
            "{what}"
        );
        assert_eq!(h.spent_entries(), 0);
        assert!(!h.root.join("srv/fw-write-group/a").exists());
    }
}

#[test]
fn a_process_in_a_subuid_range_of_a_run_user_counts_too() {
    let h = host();
    std::fs::write(h.root.join("etc/subuid"), "fwwrite:300000:1000\n").unwrap();
    make_proc(
        &h,
        "7",
        Some(&status_text(300_500, 1, &svc_gid().to_string())),
    );
    assert_eq!(
        refused(h.call(&group_ticket(&h), b"x")),
        reason::GROUP_REFUSED
    );
    // Just outside the range, it does not.
    let h = host();
    std::fs::write(h.root.join("etc/subuid"), "fwwrite:300000:1000\n").unwrap();
    make_proc(
        &h,
        "7",
        Some(&status_text(301_000, 1, &svc_gid().to_string())),
    );
    h.call(&group_ticket(&h), b"x").unwrap();
}

#[test]
fn processes_that_are_gone_or_not_a_run_users_do_not_stop_a_group_install() {
    let h = host();
    make_proc(&h, "1", Some(&status_text(0, 0, "")));
    // A process directory that has no status any more.
    make_proc(&h, "2", None);
    // Entries of /proc that are not processes.
    std::fs::write(h.root.join("proc/cpuinfo"), "x").unwrap();
    std::fs::create_dir_all(h.root.join("proc/self")).unwrap();
    // Someone who is not a run user, with the group.
    make_proc(
        &h,
        "3",
        Some(&status_text(1000, svc_gid(), &svc_gid().to_string())),
    );
    h.call(&group_ticket(&h), b"x").unwrap();
    assert_eq!(h.read("srv/fw-write-group/a"), b"x");
}

#[test]
fn a_status_that_cannot_be_read_or_no_proc_refuses_a_group_install() {
    let h = host();
    make_proc(&h, "9", Some("garbage\n"));
    assert_eq!(
        refused(h.call(&group_ticket(&h), b"x")),
        reason::HOST_NOT_PREPARED
    );
    // A status that is not a file.
    let h = host();
    mkdir(&h.root.join("proc/9/task/9/status"), 0o755);
    assert_eq!(
        refused(h.call(&group_ticket(&h), b"x")),
        reason::HOST_NOT_PREPARED
    );
    // No /proc at all.
    let h = host();
    let mut cfg = h.cfg.clone();
    cfg.proc_root = "/nowhere".into();
    assert_eq!(
        refused(h.call_with(&cfg, &group_ticket(&h), b"x")),
        reason::HOST_NOT_PREPARED
    );
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn processes_are_not_looked_at_for_a_group_without_a_group() {
    // No group, no group scan: a run user's process that holds a gid does not
    // matter to a file made root's alone.
    let h = host();
    make_proc(
        &h,
        "7",
        Some(&status_text(2002, svc_gid(), &svc_gid().to_string())),
    );
    let t = h.ticket("/srv/fw-write/a", b"x");
    h.call(&h.signed(&t), b"x").unwrap();
}

#[test]
fn a_thread_that_is_not_the_leader_holds_the_group_too() {
    let h = host();
    make_proc(&h, "100", Some(&status_text(1000, 1, "")));
    make_task(
        &h,
        "100",
        "101",
        Some(&status_text(2002, 1, &svc_gid().to_string())),
    );
    assert_eq!(
        refused(h.call(&group_ticket(&h), b"x")),
        reason::GROUP_REFUSED
    );
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn a_status_with_a_name_that_is_not_utf8_is_read() {
    let h = host();
    let dir = h.root.join("proc/5/task/5");
    std::fs::create_dir_all(&dir).unwrap();
    let mut text = b"Name:\tx\xff\xfe\n".to_vec();
    text.extend_from_slice(status_text(2002, 1, &svc_gid().to_string()).as_bytes());
    std::fs::write(dir.join("status"), text).unwrap();
    assert_eq!(
        refused(h.call(&group_ticket(&h), b"x")),
        reason::GROUP_REFUSED
    );
}

// ---- the group is checked again under the lock ----

fn hooked(h: &Host, hook: impl Fn() + Send + Sync + 'static) -> Config {
    let mut cfg = h.cfg.clone();
    cfg.after_lock = Some(Arc::new(hook));
    cfg
}

#[test]
fn a_process_that_takes_the_group_while_the_lock_is_waited_for_refuses() {
    let h = host();
    let root = h.root.clone();
    let svc = svc_gid();
    let cfg = hooked(&h, move || {
        let dir = root.join("proc/300/task/300");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("status"), status_text(2002, 1, &svc.to_string())).unwrap();
    });
    assert_eq!(
        refused(h.call_with(&cfg, &group_ticket(&h), b"x")),
        reason::GROUP_REFUSED
    );
    assert_eq!(h.spent_entries(), 0);
    assert!(!h.root.join("srv/fw-write-group/a").exists());
}

#[test]
fn a_run_user_put_in_the_group_while_the_lock_is_waited_for_refuses() {
    let h = host();
    let root = h.root.clone();
    let svc = svc_gid();
    let cfg = hooked(&h, move || {
        std::fs::write(
            root.join("etc/group"),
            format!("root:x:0:\nfwwrite:x:{RUN_GID}:\nfwsvc:x:{svc}:fwwrite\n"),
        )
        .unwrap();
    });
    assert_eq!(
        refused(h.call_with(&cfg, &group_ticket(&h), b"x")),
        reason::GROUP_REFUSED
    );
    assert_eq!(h.spent_entries(), 0);
}

#[test]
fn a_group_renumbered_while_the_lock_is_waited_for_refuses() {
    let h = host();
    let root = h.root.clone();
    let svc = svc_gid();
    let cfg = hooked(&h, move || {
        std::fs::write(
            root.join("etc/group"),
            format!("root:x:0:\nfwwrite:x:{RUN_GID}:\nfwsvc:x:{}:\n", svc + 1),
        )
        .unwrap();
    });
    assert_eq!(
        refused(h.call_with(&cfg, &group_ticket(&h), b"x")),
        reason::GROUP_REFUSED
    );
    assert_eq!(h.spent_entries(), 0);
    // An unchanged host goes through, hook or no hook.
    let h = host();
    let cfg = hooked(&h, || {});
    h.call_with(&cfg, &group_ticket(&h), b"x").unwrap();
}

#[test]
fn the_account_files_going_bad_under_the_lock_is_not_prepared() {
    let h = host();
    let root = h.root.clone();
    let cfg = hooked(&h, move || {
        std::fs::write(root.join("etc/group"), "garbage\n").unwrap();
    });
    assert_eq!(
        refused(h.call_with(&cfg, &group_ticket(&h), b"x")),
        reason::HOST_NOT_PREPARED
    );
    assert_eq!(h.spent_entries(), 0);
}

// ---- the clock floor ----

fn tickets_at(h: &Host, path: &str, content: &[u8], now: u64) -> (Ticket, Vec<u8>) {
    let mut t = h.ticket(path, content);
    t.not_before = now - 5;
    t.expires = now + 300;
    let bytes = h.signed(&t);
    (t, bytes)
}

fn at(h: &Host, now: u64) -> Config {
    let mut cfg = h.cfg.clone();
    cfg.now = Some(clock_at(now));
    cfg
}

#[test]
fn a_clock_stepped_back_does_not_revive_a_pruned_ticket() {
    let h = host();
    let (old, old_bytes) = tickets_at(&h, "/srv/fw-write/a", b"first", NOW);
    h.call_with(&at(&h, NOW), &old_bytes, b"first").unwrap();
    assert_eq!(h.spent_entries(), 1);
    // Much later, another call prunes the first ticket's entry.
    let later = old.expires + spent::KEEP_AFTER_EXPIRY + 100;
    let (_, later_bytes) = tickets_at(&h, "/srv/fw-write/b", b"second", later);
    h.call_with(&at(&h, later), &later_bytes, b"second")
        .unwrap();
    assert_eq!(h.spent_entries(), 1);
    assert_eq!(
        h.read("var/lib/ferrowarden-install/clock"),
        format!("{later}\n").into_bytes()
    );
    // The clock goes back: the old ticket verifies against it, and its entry
    // is gone, but the floor says it is over.
    std::fs::write(h.root.join("srv/fw-write/a"), b"changed").unwrap();
    assert_eq!(
        refused(h.call_with(&at(&h, NOW), &old_bytes, b"first")),
        reason::TICKET_EXPIRED
    );
    assert_eq!(h.read("srv/fw-write/a"), b"changed");
    assert_eq!(h.spent_entries(), 1);
    // And the floor did not go back with it.
    assert_eq!(
        h.read("var/lib/ferrowarden-install/clock"),
        format!("{later}\n").into_bytes()
    );
}

#[test]
fn the_floor_is_made_and_kept_and_the_plain_clock_decides_before_the_lock() {
    let h = host();
    let clock = h.root.join("var/lib/ferrowarden-install/clock");
    assert!(!clock.exists());
    let (_, bytes) = tickets_at(&h, "/srv/fw-write/a", b"x", NOW);
    h.call_with(&at(&h, NOW), &bytes, b"x").unwrap();
    assert_eq!(
        std::fs::read(&clock).unwrap(),
        format!("{NOW}\n").into_bytes()
    );
    assert_eq!(
        std::fs::metadata(&clock).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    // A refusal before the lock leaves the floor alone.
    let (_, early) = tickets_at(&h, "/srv/fw-write/b", b"y", NOW + 1000);
    assert_eq!(
        refused(h.call_with(&at(&h, NOW), &early, b"y")),
        "ticket_not_yet_valid"
    );
    assert_eq!(
        std::fs::read(&clock).unwrap(),
        format!("{NOW}\n").into_bytes()
    );
    // No temporary file is left in the state directory: only `spent`, the
    // record directory and the clock.
    let names: Vec<_> = std::fs::read_dir(h.root.join("var/lib/ferrowarden-install"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
}

#[test]
fn a_floor_that_cannot_be_trusted_is_not_prepared() {
    for (what, text) in [("garbled", "soon\n"), ("no newline", "12"), ("empty", "")] {
        let h = host();
        let clock = h.root.join("var/lib/ferrowarden-install/clock");
        std::fs::write(&clock, text).unwrap();
        set_mode(&clock, 0o600);
        let (_, bytes) = tickets_at(&h, "/srv/fw-write/a", b"x", NOW);
        assert_eq!(
            refused(h.call(&bytes, b"x")),
            reason::HOST_NOT_PREPARED,
            "{what}"
        );
        assert_eq!(h.spent_entries(), 0, "{what}");
        assert!(!h.root.join("srv/fw-write/a").exists(), "{what}");
    }
    // Readable by others, or a link.
    let h = host();
    let clock = h.root.join("var/lib/ferrowarden-install/clock");
    std::fs::write(&clock, "5\n").unwrap();
    set_mode(&clock, 0o644);
    let (_, bytes) = tickets_at(&h, "/srv/fw-write/a", b"x", NOW);
    assert_eq!(refused(h.call(&bytes, b"x")), reason::HOST_NOT_PREPARED);
    let h = host();
    let clock = h.root.join("var/lib/ferrowarden-install/clock");
    std::fs::write(h.root.join("elsewhere"), "5\n").unwrap();
    std::os::unix::fs::symlink(h.root.join("elsewhere"), &clock).unwrap();
    let (_, bytes) = tickets_at(&h, "/srv/fw-write/a", b"x", NOW);
    assert_eq!(refused(h.call(&bytes, b"x")), reason::HOST_NOT_PREPARED);
}

// ---- runtime sockets anywhere ----

fn net_unix_with(h: &Host, paths: &[&Path]) {
    let mut text = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    for (i, p) in paths.iter().enumerate() {
        text += &format!(
            "0000000000000000: 00000002 00000000 00010000 0001 01 {} {}\n",
            100 + i,
            p.display()
        );
    }
    std::fs::write(h.root.join("proc/net/unix"), text).unwrap();
}

#[test]
fn a_runtime_in_a_place_off_the_fixed_list_is_asked_too() {
    use std::io::Read;
    let h = host();
    mkdir(&h.root.join("custom"), 0o755);
    let sock = h.root.join("custom/docker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        while let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            if conn.read(&mut buf).unwrap_or(0) > 0 {
                let _ = conn.write_all(docker_reply(&["/srv"]).as_bytes());
            }
        }
    });
    // Named by the kernel's table, not by the configuration.
    net_unix_with(&h, &[&sock]);
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_IN_CONTAINER_MOUNT
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn a_table_of_sockets_that_cannot_be_read_stops_the_write() {
    let h = host();
    std::fs::remove_file(h.root.join("proc/net/unix")).unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
    assert!(!h.root.join("srv/fw-write/a").exists());
    // And one that does not parse.
    let h = host();
    std::fs::write(h.root.join("proc/net/unix"), "nonsense\n").unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
}

// ---- sockets the daemons name, and runtimes declared to run behind Docker ----

fn make_daemon(h: &Host, pid: &str, comm: &str, args: &[&str]) {
    let dir = h.root.join("proc").join(pid);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
    let mut line = Vec::new();
    for a in std::iter::once(&comm).chain(args) {
        line.extend_from_slice(a.as_bytes());
        line.push(0);
    }
    std::fs::write(dir.join("cmdline"), line).unwrap();
}

/// A Docker API on a socket with this name, answering every request with
/// `reply` for ever (a detached thread).
fn docker_on(path: &Path, reply: String) {
    use std::io::Read;
    let listener = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        while let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            if conn.read(&mut buf).unwrap_or(0) > 0 {
                let _ = conn.write_all(reply.as_bytes());
            }
        }
    });
}

#[test]
fn a_socket_a_running_dockerd_names_is_asked_whatever_its_file_name() {
    let h = host();
    mkdir(&h.root.join("custom"), 0o755);
    let sock = h.root.join("custom/engine.sock");
    docker_on(&sock, docker_reply(&["/srv"]));
    make_daemon(
        &h,
        "50",
        "dockerd",
        &["-H", &format!("unix://{}", sock.display())],
    );
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_IN_CONTAINER_MOUNT
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
    assert_eq!(h.spent_entries(), 1);
}

#[test]
fn a_socket_a_podman_service_names_and_one_in_daemon_json_are_asked() {
    let h = host();
    mkdir(&h.root.join("custom"), 0o755);
    let sock = h.root.join("custom/pod.sock");
    docker_on(&sock, docker_reply(&["/srv/fw-write"]));
    make_daemon(
        &h,
        "51",
        "podman",
        &["system", "service", &format!("unix://{}", sock.display())],
    );
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_IN_CONTAINER_MOUNT
    );
    // From the default daemon.json, with nobody running.
    let h = host();
    mkdir(&h.root.join("custom"), 0o755);
    let sock = h.root.join("custom/engine.sock");
    docker_on(&sock, docker_reply(&["/srv"]));
    std::fs::write(
        h.root.join("etc/docker/daemon.json"),
        format!(r#"{{"hosts": ["unix://{}"]}}"#, sock.display()),
    )
    .unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_IN_CONTAINER_MOUNT
    );
}

#[test]
fn a_daemon_socket_that_cannot_be_asked_is_unknown() {
    // A running daemon names a socket that is not there.
    let h = host();
    let sock = h.root.join("nowhere.sock");
    make_daemon(
        &h,
        "52",
        "dockerd",
        &["-H", &format!("unix://{}", sock.display())],
    );
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
    // A TCP host, on the command line and in the file.
    let h = host();
    make_daemon(&h, "52", "dockerd", &["-H", "tcp://0.0.0.0:2375"]);
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
    let h = host();
    std::fs::write(
        h.root.join("etc/docker/daemon.json"),
        r#"{"hosts": ["tcp://0.0.0.0:2375"]}"#,
    )
    .unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn an_fd_host_is_found_through_the_daemons_descriptors() {
    let h = host();
    mkdir(&h.root.join("custom"), 0o755);
    let sock = h.root.join("custom/activated.sock");
    docker_on(&sock, docker_reply(&["/srv"]));
    make_daemon(&h, "53", "dockerd", &["-H", "fd://"]);
    mkdir(&h.root.join("proc/53/fd"), 0o755);
    std::os::unix::fs::symlink("socket:[4242]", h.root.join("proc/53/fd/3")).unwrap();
    let mut text = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    text += &format!(
        "0000000000000000: 00000002 00000000 00010000 0001 01 4242 {}\n",
        sock.display()
    );
    std::fs::write(h.root.join("proc/net/unix"), text).unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_IN_CONTAINER_MOUNT
    );
    // Its sockets are nowhere in the table: unknown.
    let h = host();
    make_daemon(&h, "53", "dockerd", &["-H", "fd://"]);
    mkdir(&h.root.join("proc/53/fd"), 0o755);
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::MOUNTS_UNKNOWN);
}

/// A host with a Docker-API socket that finds nothing, and a containerd
/// socket, in its fixed list.
fn host_with_containerd(conf_extra: &str) -> (Host, Config) {
    let h = host();
    let docker = h.root.join("docker.sock");
    docker_on(&docker, docker_reply(&["/srv/other"]));
    let containerd = h.root.join("containerd.sock");
    std::mem::forget(UnixListener::bind(&containerd).unwrap());
    let mut cfg = h.cfg.clone();
    cfg.sockets = vec![
        mounts::Socket {
            path: containerd.clone(),
            api: mounts::Api::Grpc,
        },
        mounts::Socket {
            path: docker,
            api: mounts::Api::Docker,
        },
    ];
    h.set_conf(&format!(
        "target {TARGET} {PORT}\nallow /srv/fw-write\n{}",
        conf_extra.replace("{containerd}", &containerd.display().to_string())
    ));
    (h, cfg)
}

#[test]
fn a_runtime_declared_to_run_behind_docker_does_not_stop_the_write() {
    let (h, cfg) = host_with_containerd("runtime-via-docker {containerd}\n");
    let t = h.ticket("/srv/fw-write/a", b"x");
    h.call_with(&cfg, &h.signed(&t), b"x").unwrap();
    assert_eq!(h.read("srv/fw-write/a"), b"x");
}

#[test]
fn without_the_line_the_same_runtime_stops_the_write() {
    let (h, cfg) = host_with_containerd("");
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call_with(&cfg, &h.signed(&t), b"x")),
        reason::MOUNTS_UNKNOWN
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn the_line_without_a_docker_runtime_asked_stops_the_write() {
    let (h, mut cfg) = host_with_containerd("runtime-via-docker {containerd}\n");
    cfg.sockets.truncate(1);
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call_with(&cfg, &h.signed(&t), b"x")),
        reason::MOUNTS_UNKNOWN
    );
}

#[test]
fn a_bad_runtime_via_docker_line_is_not_prepared() {
    let h = host();
    h.set_conf(&format!(
        "target {TARGET} {PORT}\nallow /srv/fw-write\nruntime-via-docker relative.sock\n"
    ));
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::HOST_NOT_PREPARED
    );
}

// ---- the record of what was written (`written`) ----

impl Host {
    /// The record directory as a reader (the compose helper) opens it.
    fn written(&self) -> OwnedFd {
        fsx::Fs::new(self.root.clone(), euid())
            .open_private_dir(&self.cfg.written_dir, false)
            .unwrap()
    }

    fn written_path(&self) -> PathBuf {
        self.root.join("var/lib/ferrowarden-install/written")
    }

    fn sha(content: &[u8]) -> [u8; 48] {
        Sha384::digest(content).into()
    }
}

#[test]
fn an_install_leaves_a_record_made_with_the_directory() {
    let h = host();
    assert!(!h.written_path().exists());
    let content = b"setting = 1\n";
    let t = h.ticket("/srv/fw-write/app.conf", content);
    h.call(&h.signed(&t), content).unwrap();
    let mode = std::fs::metadata(h.written_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);
    let w = written::lookup(&h.written(), "/srv/fw-write/app.conf")
        .unwrap()
        .unwrap();
    assert_eq!(w.path, "/srv/fw-write/app.conf");
    assert_eq!(w.target, TARGET);
    assert_eq!(w.port, PORT);
    assert_eq!(w.sha384, Host::sha(content));
    assert_eq!(written::all(&h.written()).unwrap(), vec![w]);
    let file = h
        .written_path()
        .join(written::name_of("/srv/fw-write/app.conf"));
    assert_eq!(
        std::fs::metadata(file).unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

#[test]
fn an_existing_record_directory_is_used_as_it_is() {
    let h = host();
    mkdir(&h.written_path(), 0o700);
    let t = h.ticket("/srv/fw-write/a", b"x");
    h.call(&h.signed(&t), b"x").unwrap();
    assert_eq!(written::all(&h.written()).unwrap().len(), 1);
}

#[test]
fn installing_again_replaces_the_record() {
    let h = host();
    let t = h.ticket("/srv/fw-write/a", b"one");
    h.call(&h.signed(&t), b"one").unwrap();
    let t = h.ticket("/srv/fw-write/a", b"two, longer");
    h.call(&h.signed(&t), b"two, longer").unwrap();
    let all = written::all(&h.written()).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].sha384, Host::sha(b"two, longer"));
    assert_eq!(h.read("srv/fw-write/a"), b"two, longer");
    // A second path has a record of its own.
    let t = h.ticket("/srv/fw-write/b", b"other");
    h.call(&h.signed(&t), b"other").unwrap();
    assert_eq!(written::all(&h.written()).unwrap().len(), 2);
}

#[test]
fn a_failing_destination_leaves_the_old_file_and_a_record_that_does_not_match_it() {
    let h = host();
    let old = b"old content";
    std::fs::write(h.root.join("srv/fw-write/a"), old).unwrap();
    // A second link makes the destination one the installer refuses to replace.
    std::fs::hard_link(h.root.join("srv/fw-write/a"), h.root.join("srv/fw-write/b")).unwrap();
    let new = b"new content";
    let t = h.ticket("/srv/fw-write/a", new);
    assert_eq!(
        refused(h.call(&h.signed(&t), new)),
        reason::DESTINATION_UNSAFE
    );
    assert_eq!(h.read("srv/fw-write/a"), old);
    let w = written::lookup(&h.written(), "/srv/fw-write/a")
        .unwrap()
        .unwrap();
    // The record is ahead of the file: it says what was about to be put there.
    assert_eq!(w.sha384, Host::sha(new));
    assert_ne!(w.sha384, Host::sha(&h.read("srv/fw-write/a")));
}

#[test]
fn a_missing_parent_leaves_a_record_and_no_file() {
    let h = host();
    let t = h.ticket("/srv/fw-write/no/such/dir/f", b"x");
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::NO_PARENT);
    assert!(!h.root.join("srv/fw-write/no").exists());
    let w = written::lookup(&h.written(), "/srv/fw-write/no/such/dir/f")
        .unwrap()
        .unwrap();
    assert_eq!(w.sha384, Host::sha(b"x"));
}

#[test]
fn refusals_before_the_write_leave_no_record() {
    let h = host();
    // Content that is not the ticket's, a path no `allow` covers, the wrong target.
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"y")),
        reason::CONTENT_MISMATCH
    );
    let t = h.ticket("/srv/elsewhere/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::PATH_NOT_ALLOWED
    );
    let mut t = h.ticket("/srv/fw-write/a", b"x");
    t.target = "other".into();
    assert_eq!(refused(h.call(&h.signed(&t), b"x")), reason::WRONG_TARGET);
    assert!(!h.written_path().exists());
}

#[test]
fn a_record_that_cannot_be_written_refuses_and_leaves_the_file() {
    let h = host();
    std::fs::write(h.root.join("srv/fw-write/a"), b"old").unwrap();
    // A directory in the record's place: the rename onto it fails.
    mkdir(&h.written_path(), 0o700);
    std::fs::create_dir(h.written_path().join(written::name_of("/srv/fw-write/a"))).unwrap();
    let t = h.ticket("/srv/fw-write/a", b"new");
    assert_eq!(refused(h.call(&h.signed(&t), b"new")), reason::WRITE_FAILED);
    assert_eq!(h.read("srv/fw-write/a"), b"old");
    // No temporary file stays behind.
    let names: Vec<_> = std::fs::read_dir(h.written_path()).unwrap().collect();
    assert_eq!(names.len(), 1);
}

#[test]
fn an_unsafe_record_directory_is_host_not_prepared_and_the_file_is_untouched() {
    for mode in [0o755, 0o750, 0o770, 0o777, 0o701] {
        let h = host();
        std::fs::write(h.root.join("srv/fw-write/a"), b"old").unwrap();
        mkdir(&h.written_path(), mode);
        let t = h.ticket("/srv/fw-write/a", b"new");
        assert_eq!(
            refused(h.call(&h.signed(&t), b"new")),
            reason::HOST_NOT_PREPARED,
            "{mode:o}"
        );
        assert_eq!(h.read("srv/fw-write/a"), b"old");
        assert_eq!(std::fs::read_dir(h.written_path()).unwrap().count(), 0);
    }
}

#[test]
fn a_record_directory_that_is_a_link_or_a_file_is_host_not_prepared() {
    let h = host();
    mkdir(&h.root.join("elsewhere"), 0o700);
    std::os::unix::fs::symlink(h.root.join("elsewhere"), h.written_path()).unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::HOST_NOT_PREPARED
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
    assert_eq!(
        std::fs::read_dir(h.root.join("elsewhere")).unwrap().count(),
        0
    );

    let h = host();
    std::fs::write(h.written_path(), b"").unwrap();
    let t = h.ticket("/srv/fw-write/a", b"x");
    assert_eq!(
        refused(h.call(&h.signed(&t), b"x")),
        reason::HOST_NOT_PREPARED
    );
    assert!(!h.root.join("srv/fw-write/a").exists());
}

#[test]
fn the_installed_file_still_has_the_record_of_its_own_content() {
    // What the compose helper asks: the file as it is now has the record's hash.
    let h = host();
    let content = b"some file content";
    let t = h.ticket("/srv/fw-write/a", content);
    h.call(&h.signed(&t), content).unwrap();
    let w = written::lookup(&h.written(), "/srv/fw-write/a")
        .unwrap()
        .unwrap();
    assert_eq!(w.sha384, Host::sha(&h.read("srv/fw-write/a")));
    // A change by anyone afterwards is no longer "written by Ferrowarden".
    std::fs::write(h.root.join("srv/fw-write/a"), b"edited").unwrap();
    assert_ne!(w.sha384, Host::sha(&h.read("srv/fw-write/a")));
}
