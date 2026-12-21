//! The host that runs Ferrowarden or a vault.
//!
//! The tests named `docker_` ask a real Docker daemon; the script starts one
//! for them, after all others. The rest have a runtime that is made up,
//! because a real one does not give every answer that matters.

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixListener;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::*;

const SOCKET: &str = "/run/docker.sock";
const HOST_READS: &str = "/etc/ferrowarden-exec/reads.conf";
const ALIAS: &str = "/srv/alias";

/// The attacker under another name, doing nothing.
struct Program(Child);

impl Program {
    fn start(name: &str) -> Self {
        Self::start_as("root", name)
    }

    /// Started by the account `user`.
    fn start_as(user: &str, name: &str) -> Self {
        let path = format!("/srv/bin/{name}");
        sh(&format!(
            "mkdir -p /srv/bin && cp -f {ATTACK} {path} && chmod 0755 /srv/bin {path}"
        ));
        let child = Command::new("setpriv")
            .args(["--reuid", user, "--regid", user, "--clear-groups"])
            .args([path.as_str(), "sleep"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        // Until it runs as itself, it is `setpriv`.
        let comm = format!("/proc/{}/comm", child.id());
        let until = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(&comm).unwrap_or_default() != format!("{name}\n") {
            assert!(Instant::now() < until, "the program did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        Self(child)
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Defines a read of the keeper's file through `allow`.
fn define_read_of(lab: &Lab, allow: &str, file: &str) {
    lab.define(&format!(
        "target host-a\nrun {ATTACK} cat {file}\nallow {allow}\n"
    ));
}

fn host_reads(text: &str) {
    put(HOST_READS, text.as_bytes(), 0o644);
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_vault_outside_a_container_is_named_by_root() {
    let lab = Lab::new();
    lab.define_attack(&format!("cat {LOG}"));
    sh("mkdir -p /srv/data-1 /srv/data-2");
    for name in ["vault", "bao", "vaultwarden", "ferrowarden"] {
        let _ = std::fs::remove_file(HOST_READS);
        let refused = |why: &str| {
            let a = lab.without(&[]);
            assert_eq!(a.refused(), Some(reason::VAULT_NOT_NAMED), "{name}: {why}");
        };
        let one = Program::start(name);
        refused("no line");
        let other = if name == "bao" { "vault" } else { "bao" };
        host_reads(&format!("service {other} /srv/data-1\n"));
        refused("a line for another program");
        host_reads(&format!("service {name} /srv/none\n"));
        refused("a directory that is not there");
        host_reads(&format!("service {name} /srv/data-1\n"));
        assert!(lab.without(&[]).ran(), "{name}");
        let two = Program::start(name);
        refused("one line for two");
        host_reads(&format!(
            "service {name} /srv/data-1\nservice {name} /srv/data-2\n"
        ));
        assert!(lab.without(&[]).ran(), "{name}: two lines for two");
        drop((one, two));
    }
    // A run user's program of that name does not count: it would let the
    // agent stop every read. Another account's does, whoever it is.
    let _ = std::fs::remove_file(HOST_READS);
    let run_users = Program::start_as(RUN_USER, "vault");
    assert!(lab.without(&[]).ran(), "a run user's");
    let someone = Program::start_as("fwapp", "vault");
    assert_eq!(lab.without(&[]).refused(), Some(reason::VAULT_NOT_NAMED));
    drop((run_users, someone));

    // A file that is not root's alone, or not understood.
    host_reads("service vault\n");
    assert_eq!(lab.without(&[]).refused(), Some(reason::HOST_NOT_PREPARED));
    host_reads("never /srv/x\n");
    sh(&format!("chown fwapp {HOST_READS}"));
    assert_eq!(lab.without(&[]).refused(), Some(reason::HOST_NOT_PREPARED));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_what_root_keeps_from_reads_is_not_shown_under_any_name() {
    let lab = Lab::new_as("vault");
    let none = protecting(&[]);
    let by = &[Layer::Aliases, Layer::Inodes];
    sh(&format!(
        "mkdir -p {ALIAS} /srv/elsewhere && mount --bind /srv/keeper {ALIAS}"
    ));
    let elsewhere = "service vault /srv/elsewhere\n";

    // The stand-in's data directory bound to an allowed path: once with only
    // the protected list to cover it, and once with only a line.
    define_read_of(&lab, ALIAS, "/srv/alias/key");
    host_reads(elsewhere);
    assert!(lab.got(&lab.without(&[])), "nothing protects it yet");
    lab.refused_by(reason::FILE_PROTECTED, by, &protecting(&["/srv/keeper"]));
    for line in [
        "service vault /srv/keeper\n".to_owned(),
        format!("{elsewhere}never /srv/keeper\n"),
        format!("{elsewhere}never {KEY}\n"),
    ] {
        host_reads(&line);
        lab.refused_by(reason::FILE_PROTECTED, by, &none);
    }
    // One directory further down, only the names tell.
    sh("mkdir /srv/keeper/deep && cp /srv/keeper/key /srv/keeper/deep/");
    define_read_of(&lab, "/srv/alias/deep", "/srv/alias/deep/key");
    host_reads("service vault /srv/keeper\n");
    lab.refused_by(reason::FILE_PROTECTED, &[Layer::Aliases], &none);

    // Under its own name, under it, and from above, whether the line names
    // the directory itself or a link to it.
    sh("ln -s /srv/keeper /srv/to-keeper");
    for line in [
        "service vault /srv/keeper\n".to_owned(),
        format!("{elsewhere}never /srv/to-keeper\n"),
    ] {
        for allow in ["/srv/keeper", KEY, "/srv/keeper/deep", "/srv"] {
            define_read_of(&lab, allow, KEY);
            host_reads(&line);
            let refused = lab.without(&[]);
            assert_eq!(refused.refused(), Some(reason::FILE_PROTECTED), "{allow}");
        }
    }
    // What is mounted below an allowed directory is not shown, but a read
    // that holds a kept place is refused all the same. So is one where the
    // place is not there yet.
    sh(&format!(
        "mkdir {LOGS}/below && mount --bind /srv/elsewhere {LOGS}/below"
    ));
    lab.define_attack(&format!("cat {LOG}"));
    host_reads("service vault /srv/keeper\n");
    assert!(lab.without(&[]).ran());
    for place in ["below", "later"] {
        host_reads(&format!(
            "service vault /srv/keeper\nnever {LOGS}/{place}\n"
        ));
        let a = lab.without(&[]);
        assert_eq!(a.refused(), Some(reason::FILE_PROTECTED), "{place}");
    }
    // A library that root keeps is left out.
    put("/usr/local/lib/fwtest/kept.so", b"x", 0o644);
    lab.define_attack("list /usr/local/lib/fwtest");
    let shown = |off: &[Layer]| lab.without(off).out.contains("[kept.so]");
    host_reads("service vault /srv/keeper\n");
    assert!(shown(&[Layer::Landlock]), "the test is no good");
    host_reads("service vault /srv/keeper\nnever /usr/local/lib/fwtest/kept.so\n");
    assert!(!shown(&[Layer::Landlock]));
}

// ---- a runtime that is made up ----

/// Answers on a socket as a container runtime would.
struct Runtime {
    answers: Arc<Mutex<Vec<(String, u16, String)>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    path: String,
}

impl Runtime {
    fn at(path: &str) -> Self {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).unwrap();
        let answers = Arc::new(Mutex::new(Vec::<(String, u16, String)>::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (given, ended) = (answers.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if ended.load(Ordering::SeqCst) {
                    return;
                }
                let mut conn = conn.unwrap();
                let mut line = String::new();
                let mut lines = BufReader::new(conn.try_clone().unwrap());
                if lines.read_line(&mut line).unwrap_or(0) == 0 {
                    continue;
                }
                let target = line.split(' ').nth(1).unwrap_or("");
                let given = given.lock().unwrap();
                let found = given.iter().rev().find(|(t, ..)| t == target);
                let (status, body) = found.map_or((404, "{}"), |(_, s, b)| (*s, b));
                // Rest of the request: read, so closing does not reset it.
                while lines.read_line(&mut line).is_ok_and(|n| n > 2) {}
                let _ = write!(
                    conn,
                    "HTTP/1.0 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let out = Self {
            answers,
            stop,
            thread: Some(thread),
            path: path.into(),
        };
        out.says("/version", json!({ "Components": [{ "Name": "Engine" }] }));
        out.says("/info", json!({ "DockerRootDir": "/srv/docker" }));
        out.says("/containers/json?all=1", json!([]));
        out.says("/volumes", json!({ "Volumes": [] }));
        out
    }

    fn says(&self, target: &str, body: Value) {
        self.fails(target, 200, body);
    }

    fn fails(&self, target: &str, status: u16, body: Value) {
        let answer = (target.to_owned(), status, body.to_string());
        self.answers.lock().unwrap().push(answer);
    }

    /// Has one container, with these mounts.
    fn has(&self, id: &str, image: &str, labels: Value, mounts: Value) {
        self.says(
            "/containers/json?all=1",
            json!([{ "Id": id, "Image": image, "Labels": labels }]),
        );
        self.says(
            &format!("/containers/{id}/json"),
            json!({ "Mounts": mounts, "State": { "Pid": 0 }, "Config": { "Image": image } }),
        );
    }

    /// The same, of which `pid` is the first process.
    fn runs(&self, id: &str, pid: u32, mounts: Value) {
        self.has(id, "lab/own:1", json!({}), mounts.clone());
        self.says(
            &format!("/containers/{id}/json"),
            json!({ "Mounts": mounts, "State": { "Pid": pid } }),
        );
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        let _ = self.thread.take().unwrap().join();
        let _ = std::fs::remove_file(&self.path);
    }
}

fn id() -> String {
    format!("{}{}", random_hex(), random_hex())
}

fn bind_of(source: &str) -> Value {
    json!([{ "Type": "bind", "Source": source, "Destination": "/data" }])
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_a_runtime_that_cannot_be_asked_refuses() {
    let lab = Lab::new();
    lab.define_attack(&format!("cat {LOG}"));
    let judge = || lab.without(&[]).refused().map(str::to_owned);
    let unknown = Some(reason::CONTAINERS_UNKNOWN.to_owned());
    assert_eq!(judge(), None, "no runtime at all");

    let rt = Runtime::at(SOCKET);
    assert_eq!(judge(), None, "a runtime with nothing");
    for target in ["/info", "/containers/json?all=1", "/volumes"] {
        let before = rt.answers.lock().unwrap().len();
        for (status, body) in [(500, json!({})), (404, json!({})), (200, json!("?"))] {
            rt.fails(target, status, body);
            assert_eq!(judge(), unknown, "{target} {status}");
        }
        rt.answers.lock().unwrap().truncate(before);
    }
    assert_eq!(judge(), None);

    // A secrets store's container whose mounts cannot be told.
    let c = id();
    rt.has(&c, "vaultwarden/server:1", json!({}), json!([]));
    assert_eq!(judge(), None);
    let inspect = format!("/containers/{c}/json");
    for (status, body) in [
        (404, json!({})),
        (200, json!({})),
        (200, json!({ "Mounts": [{ "Type": "bind" }] })),
        (200, json!({ "Mounts": [{ "Type": "cluster" }] })),
        (
            200,
            json!({ "Mounts": [{ "Type": "volume", "Source": "/srv/v" }] }),
        ),
        // A volume the runtime does not list.
        (
            200,
            json!({ "Mounts": [{ "Type": "volume", "Name": "v", "Source": "/srv/v" }] }),
        ),
    ] {
        rt.fails(&inspect, status, body.clone());
        assert_eq!(judge(), unknown, "{status} {body}");
    }
    // Nobody asks about the mounts of a container that is none.
    rt.says(
        "/containers/json?all=1",
        json!([{ "Id": c, "Image": "nginx" }]),
    );
    assert_eq!(judge(), None);
    rt.says(
        "/containers/json?all=1",
        json!([{ "Id": "../x", "Image": "nginx" }]),
    );
    assert_eq!(judge(), unknown, "an id that is none");
    for image in [json!({ "Id": c }), json!({ "Id": c, "Image": "" })] {
        rt.says("/containers/json?all=1", json!([image]));
        assert_eq!(judge(), unknown, "an image that nobody knows");
    }
    drop(rt);

    // A runtime that speaks another language: only with root's word that
    // Docker lists what it runs, and a Docker that does.
    let other = "/run/containerd.sock";
    let _ = std::fs::remove_file(other);
    let listener = UnixListener::bind(other).unwrap();
    assert_eq!(judge(), unknown);
    put(
        "/etc/ferrowarden-exec/install.conf",
        format!("target host-a.lab 22\nruntime-via-docker {other}\n").as_bytes(),
        0o644,
    );
    assert_eq!(judge(), unknown, "nobody to list for it");
    let rt = Runtime::at(SOCKET);
    assert_eq!(judge(), None);
    drop((rt, listener));
    std::fs::remove_file(other).unwrap();
}

/// Any account can start a program that calls itself `dockerd` and name a file
/// for it. Only a daemon of the host is believed, and its file is opened only
/// when it is one that is kept.
#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_only_the_hosts_own_daemon_names_a_configuration() {
    let lab = Lab::new();
    lab.define_attack(&format!("cat {LOG}"));
    let judge = || lab.without(&[]).refused().map(str::to_owned);
    let unknown = Some(reason::CONTAINERS_UNKNOWN.to_owned());
    put("/srv/d/dockerd", b"#!/bin/sh\nsleep 600 & wait\n", 0o755);
    put("/srv/d/good.json", b"{}", 0o644);
    sh("mkfifo -m 0644 /srv/d/fifo");
    // Started by `run`, with the configuration file `file`.
    let daemon = |run: &[&str], file: &str| {
        let mut words = run.to_vec();
        words.extend(["/srv/d/dockerd", "--config-file", file]);
        let child = Command::new(words[0])
            .args(&words[1..])
            .process_group(0)
            .spawn()
            .unwrap();
        let comm = format!("/proc/{}/comm", child.id());
        let until = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(&comm).unwrap() != "dockerd\n" {
            assert!(Instant::now() < until, "the program did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    };
    let end = |mut child: Child| {
        // SAFETY: a plain call for the group the child leads.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        child.wait().unwrap();
    };
    let root: &[&str] = &["env"];
    let user: &[&str] = &[
        "setpriv",
        "--reuid",
        "fwapp",
        "--regid",
        "fwapp",
        "--clear-groups",
    ];
    let container: &[&str] = &["unshare", "--mount"];
    for (run, file, expected) in [
        (root, "/srv/d/good.json", None),
        (root, "/srv/d/fifo", unknown.clone()),
        (root, "/proc/kmsg", unknown.clone()),
        (user, "/srv/d/good.json", unknown.clone()),
        (container, "/srv/d/good.json", unknown.clone()),
    ] {
        let child = daemon(run, file);
        let judged = judge();
        end(child);
        assert_eq!(judged, expected, "{run:?} {file}");
    }
    assert_eq!(judge(), None);
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_what_a_users_own_runtime_says_takes_nothing_away() {
    let lab = Lab::new_as("vault");
    define_read_of(&lab, "/srv/keeper", KEY);
    let pid = lab.keeper.id();
    let c = id();
    // The keeper in a control group with a container's name, as in LXC or in
    // a user's rootless runtime.
    let group = format!("/sys/fs/cgroup/docker-{c}.scope");
    sh(&format!(
        "mkdir {group} && echo {pid} > {group}/cgroup.procs"
    ));
    assert_eq!(lab.without(&[]).refused(), Some(reason::VAULT_NOT_NAMED));
    // Root's runtime has that container, and says where its data is.
    let rt = Runtime::at(SOCKET);
    rt.runs(&c, pid, json!([]));
    assert!(lab.got(&lab.without(&[])), "the test is no good");
    rt.runs(&c, pid, bind_of("/srv/keeper"));
    assert_eq!(lab.without(&[]).refused(), Some(reason::FILE_PROTECTED));
    // It has one of that name, but the keeper is not in it: a user can give a
    // control group of their own any name.
    for first in [0, std::process::id()] {
        rt.runs(&c, first, json!([]));
        assert_eq!(lab.without(&[]).refused(), Some(reason::VAULT_NOT_NAMED));
    }
    // Only a user's runtime claims it: it could have made that up.
    rt.has(&c, "lab/own:1", json!({}), json!([]));
    drop(rt);
    assert_eq!(lab.without(&[]).refused(), Some(reason::VAULT_NOT_NAMED));
    let mut users = Command::new("setpriv")
        .args([
            "--reuid",
            "fwapp",
            "--clear-groups",
            ATTACK,
            "runtime",
            &c,
            &pid.to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(users.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let a = lab.without(&[]);
    users.kill().unwrap();
    users.wait().unwrap();
    assert_eq!(a.refused(), Some(reason::VAULT_NOT_NAMED));
    sh(&format!(
        "echo {pid} > /sys/fs/cgroup/cgroup.procs; rmdir {group}"
    ));
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh"]
fn e2e_the_data_of_a_container_is_not_shown_under_any_name() {
    let lab = Lab::new();
    let rt = Runtime::at(SOCKET);
    let none = protecting(&[]);
    let by = &[Layer::Aliases, Layer::Inodes];
    sh(&format!(
        "mkdir {ALIAS} && mount --bind /srv/keeper {ALIAS}"
    ));
    define_read_of(&lab, ALIAS, "/srv/alias/key");
    let c = id();
    let keeper = || bind_of("/srv/keeper");

    // An application's own data may be read.
    rt.has(&c, "nginx:1", json!({}), keeper());
    assert!(lab.got(&lab.without(&[])));
    // A secrets store's may not: by its image, its label or its project.
    for (image, labels) in [
        ("vaultwarden/server:1", json!({})),
        ("ghcr.io/dani-garcia/vaultwarden:1", json!(null)),
        ("ghcr.io/mallard1983/ferrowarden:1", json!({})),
        ("lab/own:1", json!({ "ferrowarden.protected": "true" })),
        (
            "lab/own:1",
            json!({ "com.docker.compose.project": "vault" }),
        ),
    ] {
        rt.has(&c, image, labels, keeper());
        lab.refused_by(reason::FILE_PROTECTED, by, &none);
    }
    // An image that has only an id here is known by its names.
    let image = format!("sha256:{}", id());
    rt.has(&c, &image, json!({}), keeper());
    assert!(lab.got(&lab.without(&[])));
    rt.says(
        &format!("/images/{image}/json"),
        json!({ "RepoTags": ["openbao/openbao:2"] }),
    );
    lab.refused_by(reason::FILE_PROTECTED, by, &none);
    // The name it was made with, when its image has lost it.
    rt.says(&format!("/images/{image}/json"), json!({ "RepoTags": [] }));
    assert!(lab.got(&lab.without(&[])));
    rt.says(
        &format!("/containers/{c}/json"),
        json!({ "Mounts": keeper(), "Config": { "Image": "vaultwarden/server:1" } }),
    );
    lab.refused_by(reason::FILE_PROTECTED, by, &none);

    // The other containers of its project.
    let beside = id();
    let of = |project: &str| json!({ "com.docker.compose.project": project });
    rt.says(
        &format!("/containers/{beside}/json"),
        json!({ "Mounts": keeper() }),
    );
    rt.has(&c, "hashicorp/vault:1", of("lab"), json!([]));
    for (project, refused) in [("lab", true), ("web", false)] {
        rt.says(
            "/containers/json?all=1",
            json!([
                { "Id": c, "Image": "hashicorp/vault:1", "Labels": of("lab") },
                { "Id": beside, "Image": "backup:1", "Labels": of(project) },
            ]),
        );
        let a = lab.without(&[]);
        let want = refused.then_some(reason::FILE_PROTECTED);
        assert_eq!(a.refused(), want, "{project}");
    }

    // A volume that is a directory of the host: used, or left behind.
    rt.says("/containers/json?all=1", json!([]));
    let volume = |name: &str| {
        json!({ "Volumes": [{
            "Name": name, "Driver": "local",
            "Mountpoint": format!("/srv/docker/volumes/{name}/_data"),
            "Options": { "type": "none", "o": "bind", "device": "/srv/keeper" },
        }] })
    };
    rt.says("/volumes", volume("app"));
    assert!(lab.got(&lab.without(&[])));
    rt.says("/volumes", volume("vaultwarden_data"));
    lab.refused_by(reason::FILE_PROTECTED, by, &none);
    rt.says("/volumes", volume("app"));
    rt.has(
        &c,
        "vault:1",
        json!({}),
        json!([{ "Type": "volume", "Name": "app",
                 "Source": "/srv/docker/volumes/app/_data" }]),
    );
    lab.refused_by(reason::FILE_PROTECTED, by, &none);

    // The time zone is mounted into many containers, and stays in the view.
    put("/usr/share/zoneinfo/Fwtest/New", b"a zone\n", 0o644);
    sh("ln -sfn /usr/share/zoneinfo/Fwtest/New /etc/localtime");
    rt.says("/volumes", volume("app"));
    rt.has(&c, "vault:1", json!({}), bind_of("/etc/localtime"));
    lab.define(&format!("target host-a\nrun {ATTACK} cat /etc/localtime\n"));
    assert_eq!(lab.without(&[]).out, "a zone\n");
    define_read_of(&lab, ALIAS, "/srv/alias/key");

    // Where the runtime keeps everything, whatever runs on it.
    rt.says("/containers/json?all=1", json!([]));
    rt.says("/info", json!({ "DockerRootDir": "/srv/keeper" }));
    lab.refused_by(reason::FILE_PROTECTED, by, &none);
}

// ---- a real one ----

fn docker(args: &str) {
    let out = Command::new("docker")
        .args(args.split(' '))
        .output()
        .unwrap();
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "docker {args}: {why}");
}

#[test]
#[ignore = "needs the host of scripts/read-helper-test.sh, with a Docker daemon"]
fn docker_the_data_of_a_vault_in_a_container() {
    let lab = Lab::new();
    // The daemon's own containerd: Docker lists what it runs.
    put(
        "/etc/ferrowarden-exec/install.conf",
        b"target host-a.lab 22\nruntime-via-docker /var/run/docker/containerd/containerd.sock\n",
        0o644,
    );
    let clean = || {
        sh("docker ps -aq | xargs -r docker rm -f; docker volume ls -q | xargs -r docker volume rm");
    };
    clean();
    let judge = |allow: &str| {
        define_read_of(&lab, allow, &format!("{allow}/key"));
        let a = lab.without(&[]);
        let refused = a.refused().map(str::to_owned);
        // It was read, or nothing of it was.
        assert_eq!(a.status == 0 && !a.out.is_empty(), refused.is_none());
        refused
    };
    let protected = Some(reason::FILE_PROTECTED.to_owned());
    sh("mkdir -p /srv/app/data /srv/side && echo x > /srv/app/data/key && cp /srv/app/data/key /srv/side/");
    assert_eq!(judge("/srv/keeper"), None, "no container");

    // Running and stopped, by the name of its image.
    docker("run -d --name store -v /srv/keeper:/data -v /etc/localtime:/etc/localtime:ro vaultwarden/server:test /program sleep");
    docker("run -d --name app -v /srv/app/data:/data lab/app:test /program sleep");
    assert_eq!(judge("/srv/keeper"), protected);
    assert_eq!(judge("/srv/app/data"), None, "an application");
    docker("stop -t 0 store");
    assert_eq!(judge("/srv/keeper"), protected, "stopped");
    // As after an update: the name is another image's now.
    docker("tag vaultwarden/server:test lab/old:test");
    docker("tag lab/app:test vaultwarden/server:test");
    docker("rmi -f lab/old:test");
    assert_eq!(judge("/srv/keeper"), protected, "made from an older image");
    clean();

    // Under an image of another name, by the program that runs in it, with
    // what else its project has.
    let project = "--label com.docker.compose.project=lab";
    docker(&format!(
        "run -d --name store {project} -v /srv/keeper:/data lab/app:test /vault sleep"
    ));
    docker(&format!(
        "create --name side {project} -v /srv/side:/data lab/app:test /program sleep"
    ));
    assert_eq!(judge("/srv/keeper"), protected, "by its program");
    assert_eq!(judge("/srv/side"), protected, "beside it");
    assert_eq!(judge("/srv/app/data"), None);
    clean();

    // A volume that is a directory of the host, before anything has used it
    // and while its container runs.
    docker("volume create -o type=none -o o=bind -o device=/srv/keeper data");
    assert_eq!(judge("/srv/keeper"), None, "a volume of nobody");
    docker("create --name store -v data:/data vaultwarden/server:test /program sleep");
    assert_eq!(judge("/srv/keeper"), protected, "not mounted yet");
    docker("start store");
    assert_eq!(judge("/srv/keeper"), protected, "mounted");
    clean();

    // Outside one, a vault needs its line here too.
    let _vault = Program::start("vault");
    assert_eq!(
        judge("/srv/keeper"),
        Some(reason::VAULT_NOT_NAMED.to_owned())
    );
    host_reads("service vault /srv/keeper\n");
    assert_eq!(judge("/srv/keeper"), protected);
    assert_eq!(judge("/srv/app/data"), None);
}
