//! The unix sockets the host's Docker and Podman daemons are told to serve,
//! beyond the fixed list and the names in `/proc/net/unix` (see
//! [`super::mounts`]): a daemon can listen on a socket with any name.
//!
//! What is read: the default `daemon.json` (`hosts`); the command line of
//! every running `dockerd` (`-H`, `--host`, and the `hosts` of a
//! `--config-file` it names, which the daemon reads in its place); and the
//! arguments of every running `podman system service` (`unix://...`). The
//! parsing is the wrapper's (`src/exec_wrapper/sockets.rs`).
//!
//! * A `unix://` host is a socket to ask. One a running process names must be
//!   there (`must_exist`); one only `daemon.json` names may be absent (no
//!   daemon runs it now, as with a fixed socket that is not there).
//! * `fd://` is a socket handed over by systemd. The running `dockerd`'s own
//!   descriptors say which: the listening, path-bound unix sockets among them
//!   (their inodes looked up in `/proc/net/unix`). None found is "unknown".
//! * Any program can call itself `dockerd` and have any command line, so a
//!   `--config-file` is opened only for a daemon of the host: one whose every
//!   uid is root's and that is in this program's mount namespace, where the
//!   path means the same file. Of any other process (a rootless daemon, one in
//!   a container, a program that only has the name) it is "unknown", and the
//!   file is not touched.
//! * `tcp://` and anything else that is not a unix socket cannot be asked
//!   here, and neither can a configuration file that cannot be read: "unknown".
//! * Whose daemons count is the caller's to say ([`Counts`]), by the uids of
//!   the process. For a file only root can read, only root's do: another
//!   user's containers cannot read it, as [`super::mounts`] passes over a
//!   socket another user serves, so another user cannot make every such
//!   write "unknown" with a process of that name. A run user's never count
//!   for `ferrowarden-read`: what its containers can reach, it can reach.
//!
//! A rootless daemon's own `daemon.json` (in its user's home) is not read;
//! its command line is.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::fsx::{numbered, Fs, WalkError};
use super::reason;
use crate::sockets::{
    daemon_json_hosts, endpoint, parse_net_unix_where, podman_service, scan_dockerd_args,
    DockerdArg, Endpoint, JsonHosts, NET_UNIX_MAX_LINES,
};
use crate::unix_http::Incomplete;

/// The most bytes of one `cmdline` or configuration file read.
const FILE_MAX: usize = 1024 * 1024;
/// The most bytes of one `comm` read (the kernel keeps 16).
const COMM_MAX: usize = 4096;
/// The most descriptors of one process looked at.
const FD_MAX: usize = 100_000;

/// A unix socket a daemon is told to serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Declared {
    pub path: PathBuf,
    /// A running process names it: it not being there is "unknown".
    pub must_exist: bool,
}

#[derive(Default)]
struct Found(Vec<Declared>);

impl Found {
    fn add(&mut self, path: PathBuf, must_exist: bool) {
        match self.0.iter_mut().find(|d| d.path == path) {
            Some(d) => d.must_exist |= must_exist,
            None => self.0.push(Declared { path, must_exist }),
        }
    }
}

/// The endpoints of a `hosts` list. A list that is not a list, a host that is
/// not a string and one that is not a unix socket or `fd://` cannot be judged.
fn json_endpoints(data: &[u8]) -> Result<Vec<Endpoint>, Incomplete> {
    match daemon_json_hosts(data)? {
        JsonHosts::Absent => Ok(Vec::new()),
        JsonHosts::NotAList => Err(Incomplete),
        JsonHosts::List(hosts) => hosts
            .iter()
            .map(|h| match h.as_deref().map(|h| endpoint(h.as_bytes())) {
                Some(Endpoint::Other) | None => Err(Incomplete),
                Some(e) => Ok(e),
            })
            .collect(),
    }
}

fn args_of(cmdline: &[u8]) -> Vec<&[u8]> {
    let mut args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
    // The line ends with a NUL, which leaves one empty piece.
    if args.last().is_some_and(|a| a.is_empty()) {
        args.pop();
    }
    args
}

/// Whether a daemon whose process has these uids (real, effective, saved and
/// file system) counts.
pub(super) type Counts<'a> = dyn Fn(&[u32; 4]) -> bool + 'a;

/// The real, effective, saved and file system uid of the process of the
/// `/proc` directory `dir`; `None` when it has ended. What cannot be read or
/// understood is an error.
pub(crate) fn uids_of(fs: &Fs, dir: &Path) -> Result<Option<[u32; 4]>, Incomplete> {
    let Some(status) = fs
        .read_plain(&dir.join("status"), FILE_MAX)
        .map_err(|_| Incomplete)?
    else {
        return Ok(None);
    };
    // The line has only ASCII, whatever the name of the process is.
    let uids = status
        .split(|b| *b == b'\n')
        .find_map(|l| l.strip_prefix(b"Uid:"))
        .and_then(|v| std::str::from_utf8(v).ok())
        .ok_or(Incomplete)?;
    let uids: Vec<u32> = uids
        .split_whitespace()
        .map(|u| u.parse().map_err(|_| Incomplete))
        .collect::<Result<_, _>>()?;
    uids.try_into().map(Some).map_err(|_| Incomplete)
}

/// Whether the process of the `/proc` directory `dir` is a daemon of the host
/// itself (see the module comment). What cannot be read is an error: without
/// root, another user's namespaces cannot.
fn is_of_the_host(fs: &Fs, proc_root: &Path, dir: &Path) -> Result<bool, Incomplete> {
    let uids = uids_of(fs, dir)?.ok_or(Incomplete)?;
    if uids.iter().any(|u| *u != fs.trusted_uid()) {
        return Ok(false);
    }
    let namespace = |dir: &Path| {
        fs.read_link_plain(&dir.join("ns/mnt"))
            .map_err(|_| Incomplete)?
            .ok_or(Incomplete)
    };
    Ok(namespace(dir)? == namespace(&proc_root.join("self"))?)
}

/// Every unix socket the daemons that count name. `net_unix` is the text of
/// `/proc/net/unix`. Anything that cannot be read or judged is "unknown".
pub(super) fn find(
    fs: &Fs,
    proc_root: &Path,
    daemon_json: &Path,
    net_unix: &[u8],
    max_entries: usize,
    counts: &Counts<'_>,
) -> Result<Vec<Declared>, &'static str> {
    let unknown = reason::MOUNTS_UNKNOWN;
    let mut out = Found::default();

    // The default configuration file.
    let mut default_fd = false;
    match fs.read_config(daemon_json, FILE_MAX) {
        Ok(None) => {}
        Ok(Some(data)) => {
            for e in json_endpoints(&data).map_err(|_| unknown)? {
                match e {
                    Endpoint::Unix(p) => out.add(p, false),
                    Endpoint::Fd => default_fd = true,
                    Endpoint::Other => return Err(unknown),
                }
            }
        }
        Err(_) => return Err(unknown),
    }

    // The running daemons.
    let mut with_fd: Vec<String> = Vec::new();
    for name in fs.list_plain(proc_root, max_entries).map_err(|_| unknown)? {
        let Some(pid) = numbered(&name) else { continue };
        let dir = proc_root.join(pid);
        let comm = match fs.read_plain(&dir.join("comm"), COMM_MAX) {
            Ok(Some(c)) => c,
            // Ended since the listing.
            Ok(None) => continue,
            Err(_) => return Err(unknown),
        };
        let comm = comm.strip_suffix(b"\n").unwrap_or(&comm);
        if comm != b"dockerd" && comm != b"podman" {
            continue;
        }
        // One whose uids cannot be read now (it has ended, most likely) is
        // judged as one that counts: what is read of it next says.
        match uids_of(fs, &dir) {
            Ok(Some(uids)) if !counts(&uids) => continue,
            Ok(_) => {}
            Err(_) => return Err(unknown),
        }
        let cmdline = match fs.read_plain(&dir.join("cmdline"), FILE_MAX) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(_) => return Err(unknown),
        };
        let args = args_of(&cmdline);
        if comm == b"podman" {
            if podman_service(&args) {
                for a in &args {
                    if a.starts_with(b"tcp:") {
                        return Err(unknown);
                    }
                    if a.starts_with(b"unix:") {
                        match endpoint(a) {
                            Endpoint::Unix(p) => out.add(p, true),
                            _ => return Err(unknown),
                        }
                    }
                }
            }
            continue;
        }
        let (mut hosts_given, mut config_named, mut fd) = (false, false, false);
        scan_dockerd_args(&args, &mut |arg| {
            match arg {
                DockerdArg::Host(h) => {
                    hosts_given = true;
                    match endpoint(h) {
                        Endpoint::Unix(p) => out.add(p, true),
                        Endpoint::Fd => fd = true,
                        Endpoint::Other => return Err(Incomplete),
                    }
                }
                DockerdArg::ConfigFile(c) => {
                    config_named = true;
                    if c.first() != Some(&b'/') || !is_of_the_host(fs, proc_root, &dir)? {
                        return Err(Incomplete);
                    }
                    let path = Path::new(std::ffi::OsStr::new(
                        std::str::from_utf8(c).map_err(|_| Incomplete)?,
                    ));
                    // The daemon read its hosts from it: it must be there.
                    let data = fs
                        .read_config(path, FILE_MAX)
                        .map_err(|_| Incomplete)?
                        .ok_or(Incomplete)?;
                    for e in json_endpoints(&data)? {
                        match e {
                            Endpoint::Unix(p) => out.add(p, true),
                            Endpoint::Fd => fd = true,
                            Endpoint::Other => return Err(Incomplete),
                        }
                    }
                }
            }
            Ok(true)
        })
        .map_err(|_| unknown)?;
        // No host on the command line and no named file: the default file's.
        if !hosts_given && !config_named && default_fd {
            fd = true;
        }
        if fd {
            with_fd.push(pid.to_owned());
        }
    }

    // The sockets handed over to a daemon: its listening unix sockets.
    for pid in with_fd {
        let dir = proc_root.join(&pid).join("fd");
        let entries = match fs.list_plain(&dir, FD_MAX) {
            Ok(e) => e,
            Err(WalkError::Missing) => continue,
            Err(_) => return Err(unknown),
        };
        let mut inodes: HashSet<u64> = HashSet::new();
        for entry in entries {
            let target = match fs.read_link_plain(&dir.join(&entry)) {
                Ok(Some(t)) => t,
                Ok(None) => continue,
                Err(_) => return Err(unknown),
            };
            let inode = target
                .to_str()
                .and_then(|t| t.strip_prefix("socket:["))
                .and_then(|t| t.strip_suffix(']'))
                .and_then(|t| t.parse::<u64>().ok());
            if let Some(i) = inode {
                inodes.insert(i);
            }
        }
        let listening =
            parse_net_unix_where(net_unix, NET_UNIX_MAX_LINES, &|i, _| inodes.contains(&i))
                .map_err(|_| unknown)?;
        if listening.is_empty() {
            return Err(unknown);
        }
        for (_, p) in listening {
            out.add(p, true);
        }
    }
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    struct Tree {
        _d: tempfile::TempDir,
        root: PathBuf,
        fs: Fs,
    }

    fn tree() -> Tree {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::create_dir_all(root.join("etc/docker")).unwrap();
        // SAFETY: no arguments, cannot fail.
        let uid = unsafe { libc::geteuid() };
        let fs = Fs::new(root.clone(), uid);
        Tree { _d: d, root, fs }
    }

    impl Tree {
        fn process(&self, pid: &str, comm: &str, args: &[&str]) {
            let dir = self.root.join("proc").join(pid);
            std::fs::create_dir_all(dir.join("fd")).unwrap();
            std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
            let mut line = Vec::new();
            for a in std::iter::once(&comm).chain(args) {
                line.extend_from_slice(a.as_bytes());
                line.push(0);
            }
            std::fs::write(dir.join("cmdline"), line).unwrap();
            // A daemon of the host: the trusted user's, in the mount
            // namespace of this program.
            self.identity(pid, [self.fs.trusted_uid(); 4], "mnt:[1]");
            if pid != "self" {
                self.process("self", "ferrowarden-ins", &[]);
            }
        }

        fn identity(&self, pid: &str, uids: [u32; 4], namespace: &str) {
            let dir = self.root.join("proc").join(pid);
            let [real, effective, saved, file] = uids;
            let status = format!("Name:\tx\nUid:\t{real}\t{effective}\t{saved}\t{file}\nGid:\t0\n");
            std::fs::write(dir.join("status"), status).unwrap();
            std::fs::create_dir_all(dir.join("ns")).unwrap();
            let link = dir.join("ns/mnt");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(namespace, link).unwrap();
        }

        fn json(&self, text: &str) {
            std::fs::write(self.root.join("etc/docker/daemon.json"), text).unwrap();
        }

        fn find(&self, table: &str) -> Result<Vec<Declared>, &'static str> {
            find(
                &self.fs,
                Path::new("/proc"),
                Path::new("/etc/docker/daemon.json"),
                table.as_bytes(),
                1000,
                &|_| true,
            )
        }
    }

    const HEADER: &str = "Num       RefCount Protocol Flags    Type St Inode Path\n";

    fn paths(r: Result<Vec<Declared>, &'static str>) -> Vec<(String, bool)> {
        let mut v: Vec<_> = r
            .unwrap()
            .into_iter()
            .map(|d| (d.path.to_string_lossy().into_owned(), d.must_exist))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn nothing_declared_is_nothing() {
        let t = tree();
        assert_eq!(paths(t.find(HEADER)), []);
        t.process("5", "bash", &["-H", "tcp://0.0.0.0:2375"]);
        assert_eq!(paths(t.find(HEADER)), []);
    }

    #[test]
    fn dockerd_command_line_hosts_are_collected_in_every_spelling() {
        let t = tree();
        t.process(
            "10",
            "dockerd",
            &[
                "-H",
                "unix:///a/one.sock",
                "--host",
                "unix:///a/two.sock",
                "--host=unix:///a/three.sock",
                "-Hunix:///a/four.sock",
                "-H=unix:///a/five.sock",
                "--debug",
            ],
        );
        let got = paths(t.find(HEADER));
        let names: Vec<&str> = got.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            names,
            [
                "/a/five.sock",
                "/a/four.sock",
                "/a/one.sock",
                "/a/three.sock",
                "/a/two.sock"
            ]
        );
        assert!(got.iter().all(|(_, must)| *must));
    }

    #[test]
    fn podman_service_unix_arguments_are_collected() {
        let t = tree();
        t.process("11", "podman", &["system", "service", "unix:///b/p.sock"]);
        assert_eq!(paths(t.find(HEADER)), [("/b/p.sock".to_owned(), true)]);
        // Not the service: its arguments mean nothing here.
        let t = tree();
        t.process("11", "podman", &["run", "unix:///b/p.sock"]);
        assert_eq!(paths(t.find(HEADER)), []);
        // A TCP listener cannot be asked.
        let t = tree();
        t.process("11", "podman", &["system", "service", "tcp:0.0.0.0:8080"]);
        assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN));
        // A `unix:` that is not an absolute path.
        let t = tree();
        t.process("11", "podman", &["system", "service", "unix://rel.sock"]);
        assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN));
    }

    #[test]
    fn daemon_json_hosts_are_collected_and_need_not_exist() {
        let t = tree();
        t.json(r#"{"hosts": ["unix:///c/d.sock"], "debug": true}"#);
        assert_eq!(paths(t.find(HEADER)), [("/c/d.sock".to_owned(), false)]);
        t.json(r#"{"debug": true}"#);
        assert_eq!(paths(t.find(HEADER)), []);
        // A running daemon naming the same socket makes it required.
        t.json(r#"{"hosts": ["unix:///c/d.sock"]}"#);
        t.process("12", "dockerd", &["-H", "unix:///c/d.sock"]);
        assert_eq!(paths(t.find(HEADER)), [("/c/d.sock".to_owned(), true)]);
    }

    #[test]
    fn a_host_that_is_not_a_unix_socket_is_unknown() {
        for bad in [
            r#"{"hosts": ["tcp://0.0.0.0:2375"]}"#,
            r#"{"hosts": ["unix:///ok.sock", "tcp://127.0.0.1:2375"]}"#,
            r#"{"hosts": ["unix://relative.sock"]}"#,
            r#"{"hosts": "unix:///x.sock"}"#,
            r#"{"hosts": [1]}"#,
            "not json",
            "[]",
        ] {
            let t = tree();
            t.json(bad);
            assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN), "{bad}");
        }
        for bad in [
            &["-H", "tcp://0.0.0.0:2375"][..],
            &["--host=tcp://127.0.0.1:2375"],
            &["-H"],
            &["-H", "unix://rel.sock"],
            &["--config-file", "relative.json"],
            &["--config-file=/missing.json"],
        ] {
            let t = tree();
            t.process("13", "dockerd", bad);
            assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN), "{bad:?}");
        }
    }

    #[test]
    fn a_config_file_a_daemon_names_is_read() {
        let t = tree();
        std::fs::write(
            t.root.join("etc/other.json"),
            r#"{"hosts": ["unix:///e/f.sock"]}"#,
        )
        .unwrap();
        t.process("14", "dockerd", &["--config-file", "/etc/other.json"]);
        assert_eq!(paths(t.find(HEADER)), [("/e/f.sock".to_owned(), true)]);
        std::fs::write(t.root.join("etc/other.json"), r#"{"hosts": ["tcp://x:1"]}"#).unwrap();
        assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN));
    }

    /// Another user's process that calls itself `dockerd` and names a host
    /// that cannot be asked does not count where the caller says that user's
    /// do not: it cannot stop every write. Root's always counts.
    #[test]
    fn whose_daemons_count_is_the_callers_to_say() {
        let t = tree();
        let own = t.fs.trusted_uid();
        let other = own + 1;
        t.process("15", "dockerd", &["-H", "tcp://0.0.0.0:2375"]);
        t.process("16", "podman", &["system", "service", "tcp:0.0.0.0:8080"]);
        // Root's: any of its uids is root's.
        let only_ours = |uids: &[u32; 4]| uids.contains(&own);
        let find = |counts: &Counts<'_>| {
            find(
                &t.fs,
                Path::new("/proc"),
                Path::new("/etc/docker/daemon.json"),
                HEADER.as_bytes(),
                1000,
                counts,
            )
        };
        assert_eq!(find(&only_ours), Err(reason::MOUNTS_UNKNOWN));
        t.identity("15", [other; 4], "mnt:[1]");
        assert_eq!(find(&only_ours), Err(reason::MOUNTS_UNKNOWN));
        t.identity("16", [other; 4], "mnt:[1]");
        assert_eq!(find(&only_ours), Ok(Vec::new()));
        assert_eq!(find(&|_| true), Err(reason::MOUNTS_UNKNOWN));
        // Set-user-ID: one uid is root's, so it is not someone else's alone.
        t.identity("16", [other, own, own, own], "mnt:[1]");
        assert_eq!(find(&only_ours), Err(reason::MOUNTS_UNKNOWN));
    }

    /// The file would say where the daemon listens; that it is "unknown"
    /// shows that it was not read.
    #[test]
    fn a_config_file_is_opened_only_for_a_daemon_of_the_host() {
        let t = tree();
        std::fs::write(
            t.root.join("etc/other.json"),
            r#"{"hosts": ["unix:///e/f.sock"]}"#,
        )
        .unwrap();
        t.process("14", "dockerd", &["--config-file", "/etc/other.json"]);
        let own = t.fs.trusted_uid();
        let other = own + 1;
        let read = [("/e/f.sock".to_owned(), true)];
        for (uids, namespace, ours) in [
            ([own; 4], "mnt:[1]", true),
            // Someone else's, and a set-user-ID program someone else started.
            ([other; 4], "mnt:[1]", false),
            ([other, own, own, own], "mnt:[1]", false),
            // In a container.
            ([own; 4], "mnt:[2]", false),
        ] {
            t.identity("14", uids, namespace);
            match ours {
                true => assert_eq!(paths(t.find(HEADER)), read),
                false => assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN)),
            }
        }
        // What cannot be told is no daemon of the host.
        for gone in ["14/status", "14/ns/mnt", "self/ns/mnt"] {
            t.identity("14", [own; 4], "mnt:[1]");
            t.identity("self", [own; 4], "mnt:[1]");
            assert_eq!(paths(t.find(HEADER)), read);
            std::fs::remove_file(t.root.join("proc").join(gone)).unwrap();
            assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN), "{gone}");
        }
    }

    fn table_line(inode: u64, path: &str) -> String {
        format!("0000000000000000: 00000002 00000000 00010000 0001 01 {inode} {path}\n")
    }

    #[test]
    fn fd_hosts_are_found_through_the_daemons_own_descriptors() {
        let t = tree();
        t.process("20", "dockerd", &["-H", "fd://"]);
        // Descriptors: a listening unix socket (inode 777), something that
        // is not a socket, and a socket not in the table (a TCP one).
        let fd = t.root.join("proc/20/fd");
        std::os::unix::fs::symlink("socket:[777]", fd.join("3")).unwrap();
        std::os::unix::fs::symlink("socket:[888]", fd.join("4")).unwrap();
        std::os::unix::fs::symlink("/dev/null", fd.join("0")).unwrap();
        let table = format!(
            "{HEADER}{}{}",
            table_line(777, "/run/custom/dd.sock"),
            table_line(999, "/run/other.sock")
        );
        assert_eq!(
            paths(t.find(&table)),
            [("/run/custom/dd.sock".to_owned(), true)]
        );
        // No listening socket among them: unknown.
        assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN));
    }

    #[test]
    fn an_fd_host_in_the_default_file_counts_only_without_command_line_hosts() {
        let t = tree();
        t.json(r#"{"hosts": ["fd://"]}"#);
        t.process("21", "dockerd", &[]);
        let fd = t.root.join("proc/21/fd");
        std::os::unix::fs::symlink("socket:[5]", fd.join("3")).unwrap();
        let table = format!("{HEADER}{}", table_line(5, "/run/docker.sock"));
        assert_eq!(
            paths(t.find(&table)),
            [("/run/docker.sock".to_owned(), true)]
        );
        // With a host of its own on the line, the file's is not the daemon's.
        let t = tree();
        t.json(r#"{"hosts": ["fd://"]}"#);
        t.process("21", "dockerd", &["-H", "unix:///z.sock"]);
        assert_eq!(paths(t.find(HEADER)), [("/z.sock".to_owned(), true)]);
        // No daemon running: nothing to look through, nothing unknown.
        let t = tree();
        t.json(r#"{"hosts": ["fd://"]}"#);
        assert_eq!(paths(t.find(HEADER)), []);
    }

    #[test]
    fn processes_that_end_and_unreadable_scans_are_handled() {
        let t = tree();
        // No comm: the process ended.
        std::fs::create_dir_all(t.root.join("proc/30")).unwrap();
        assert_eq!(paths(t.find(HEADER)), []);
        // A dockerd that ended between comm and cmdline.
        let t = tree();
        t.process("31", "dockerd", &["-H", "unix:///g.sock"]);
        std::fs::remove_file(t.root.join("proc/31/cmdline")).unwrap();
        assert_eq!(paths(t.find(HEADER)), []);
        // No /proc to scan.
        let t = tree();
        std::fs::remove_dir_all(t.root.join("proc")).unwrap();
        assert_eq!(t.find(HEADER), Err(reason::MOUNTS_UNKNOWN));
    }
}
