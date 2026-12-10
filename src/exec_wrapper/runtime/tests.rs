use super::*;

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::thread;

const SHORT: Duration = Duration::from_secs(5);

fn my_uid() -> u32 {
    crate::exec_wrapper::sys::getuid()
}

// ---------------------------------------------------------------------------
// Fake Docker API
// ---------------------------------------------------------------------------

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn chunked(body: &str, size: usize) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for piece in body.as_bytes().chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        out.extend_from_slice(piece);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn status(code: u16) -> Vec<u8> {
    format!("HTTP/1.0 {code} X\r\nContent-Length: 2\r\n\r\n{{}}").into_bytes()
}

/// Answers each request with the canned response for its path, or a 404, then
/// closes. The thread lives until the process ends.
fn serve(sock: &Path, routes: Vec<(&str, Vec<u8>)>) {
    let routes: Arc<HashMap<String, Vec<u8>>> =
        Arc::new(routes.into_iter().map(|(p, r)| (p.to_owned(), r)).collect());
    let listener = UnixListener::bind(sock).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let routes = Arc::clone(&routes);
            thread::spawn(move || {
                let mut req = Vec::new();
                let mut buf = [0u8; 512];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&req);
                let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                let resp = routes.get(&path).cloned().unwrap_or_else(|| status(404));
                let _ = conn.write_all(&resp);
            });
        }
    });
}

/// Accepts connections and never answers.
fn serve_silent(sock: &Path) {
    let listener = UnixListener::bind(sock).unwrap();
    thread::spawn(move || {
        let mut held = Vec::new();
        for conn in listener.incoming().flatten() {
            held.push(conn);
        }
    });
}

fn docker(path: PathBuf) -> Runtime {
    Runtime {
        path,
        owner: Owner::Own,
        api: Api::Docker,
        peer: my_uid(),
    }
}

/// Runs `holds_protected` against a fake API with these two list answers
/// (plus extra routes).
fn holds(containers: &str, volumes: &str, extra: Vec<(&str, Vec<u8>)>) -> Result<bool, Incomplete> {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let mut routes = vec![
        ("/containers/json?all=1", chunked(containers, 7)),
        ("/volumes", ok(volumes)),
    ];
    routes.extend(extra);
    serve(&sock, routes);
    holds_protected(&docker(sock), SHORT)
}

const NO_VOLUMES: &str = r#"{"Volumes":[],"Warnings":null}"#;

fn container(image: &str, labels: &str) -> String {
    format!(r#"[{{"Id":"abc","Image":"{image}","ImageID":"sha256:{ID}","Labels":{labels}}}]"#)
}

const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn nothing_protected() {
    let c = r#"[{"Id":"a","Image":"postgres:16","Labels":{"x":"y"}},{"Id":"b","Image":"nginx","Labels":null}]"#;
    let v = r#"{"Volumes":[{"Name":"pgdata","Labels":null},{"Name":"data","Labels":{"a":"b"}}]}"#;
    assert_eq!(holds(c, v, vec![]), Ok(false));
}

#[test]
fn empty_and_null_lists_hold_nothing() {
    assert_eq!(holds("[]", r#"{"Volumes":null}"#, vec![]), Ok(false));
    assert_eq!(holds("null", r#"{"Volumes":[]}"#, vec![]), Ok(false));
}

#[test]
fn a_volume_answer_without_its_member_is_incomplete() {
    // Docker and Podman send `"Volumes": null` for none: a body without the
    // member does not say there are none.
    assert_eq!(holds("[]", "{}", vec![]), Err(Incomplete));
    assert_eq!(holds("[]", r#"{"Warnings":null}"#, vec![]), Err(Incomplete));
    assert_eq!(holds("[]", "[]", vec![]), Err(Incomplete));
}

#[test]
fn a_listener_served_by_another_uid_than_the_one_judged_is_incomplete() {
    // The socket was replaced between `reachable` and the listing: the
    // listing is not taken from a listener whose owner was never judged.
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(
        &sock,
        vec![
            ("/containers/json?all=1", ok("[]")),
            ("/volumes", ok(NO_VOLUMES)),
        ],
    );
    let mut rt = docker(sock);
    assert_eq!(holds_protected(&rt, SHORT), Ok(false));
    rt.peer = my_uid().wrapping_add(1);
    assert_eq!(holds_protected(&rt, SHORT), Err(Incomplete));
}

#[test]
fn a_fifo_where_a_file_is_expected_is_not_waited_on() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("daemon.json");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo on a valid C string.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let started = std::time::Instant::now();
    assert!(read_capped(&fifo, 1024).is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn every_pinned_image_is_protected_through_the_api() {
    for image in [
        "vaultwarden/server:1.36.0",
        "quay.io/openbao/openbao:2",
        "hashicorp/vault",
        "vault:1.13",
        "ghcr.io/mallard1983/ferrowarden:0.4.0",
    ] {
        assert_eq!(
            holds(&container(image, "null"), NO_VOLUMES, vec![]),
            Ok(true),
            "{image}"
        );
    }
}

#[test]
fn protected_images_are_pinned() {
    assert_eq!(
        PROTECTED_IMAGES,
        &[
            "vaultwarden/server",
            "openbao/openbao",
            "hashicorp/vault",
            "library/vault",
            "*/ferrowarden",
        ]
    );
}

#[test]
fn image_matching_examples() {
    for yes in [
        "vaultwarden/server:1.36.0",
        "docker.io/vaultwarden/server@sha256:abc",
        "quay.io/openbao/openbao:2",
        "ghcr.io/mallard1983/ferrowarden:0.4.0",
        "localhost:5000/ferrowarden",
        "vault:1.13",
        "hashicorp/vault",
        "ferrowarden",
        "Vaultwarden/Server",
        "registry.example.com:5000/team/ferrowarden:x@sha256:00",
        "library/vault",
    ] {
        assert!(is_protected_image(yes), "{yes}");
    }
    for no in [
        "myvaultwarden/server",
        "ferrowarden-exec-test/thing",
        "vaultwardenish/server",
        "vaultwarden/server-extra",
        "hashicorp/vaultish",
        "postgres:16",
        "ghcr.io/other/ferrowarden-ui",
        "",
    ] {
        assert!(!is_protected_image(no), "{no}");
    }
}

#[test]
fn normaliser_steps() {
    assert_eq!(normalise_image("vault:1.13"), "library/vault");
    assert_eq!(
        normalise_image("localhost:5000/ferrowarden"),
        "library/ferrowarden"
    );
    assert_eq!(
        normalise_image("docker.io/vaultwarden/server@sha256:abc"),
        "vaultwarden/server"
    );
    assert_eq!(normalise_image("a/b:1"), "a/b");
    assert_eq!(normalise_image("reg.io:443/a/b:1"), "a/b");
    assert_eq!(normalise_image("reg.io/x"), "library/x");
}

#[test]
fn protected_by_label() {
    assert_eq!(
        holds(
            &container("alpine", r#"{"ferrowarden.protected":"true"}"#),
            NO_VOLUMES,
            vec![]
        ),
        Ok(true)
    );
    assert_eq!(
        holds(
            &container("alpine", r#"{"ferrowarden.protected":"false"}"#),
            NO_VOLUMES,
            vec![]
        ),
        Ok(false)
    );
}

#[test]
fn compose_sibling_of_a_protected_container() {
    let c = r#"[
        {"Image":"alpine","Labels":{"com.docker.compose.project":"stack"}},
        {"Image":"vaultwarden/server:1","Labels":{"com.docker.compose.project":"stack"}}
    ]"#;
    let v =
        r#"{"Volumes":[{"Name":"stack_data","Labels":{"com.docker.compose.project":"stack"}}]}"#;
    assert_eq!(holds(c, v, vec![]), Ok(true));
    // A project with nothing protected in it is not protected.
    let c = r#"[{"Image":"alpine","Labels":{"com.docker.compose.project":"stack"}}]"#;
    assert_eq!(holds(c, v, vec![]), Ok(false));
}

#[test]
fn volume_by_label() {
    let v = r#"{"Volumes":[{"Name":"x","Labels":{"ferrowarden.protected":"true"}}]}"#;
    assert_eq!(holds("[]", v, vec![]), Ok(true));
    let v = r#"{"Volumes":[{"Name":"x","Labels":{"ferrowarden.protected":"no"}}]}"#;
    assert_eq!(holds("[]", v, vec![]), Ok(false));
}

#[test]
fn volume_name_patterns() {
    for yes in [
        "ferrowarden",
        "ferrowarden_data",
        "vaultwarden",
        "vaultwarden-data",
        "openbao",
        "openbao_file",
        "vault",
        "vault-data",
        "my-vault",
        "my_vault",
    ] {
        assert!(volume_name_protected(yes), "{yes}");
        let v = format!(r#"{{"Volumes":[{{"Name":"{yes}","Labels":null}}]}}"#);
        assert_eq!(holds("[]", &v, vec![]), Ok(true), "{yes}");
    }
    for no in [
        "",
        "data",
        "vaulted",
        "vaultx",
        "my-vault2",
        "xferrowarden",
        "pg_data",
    ] {
        assert!(!volume_name_protected(no), "{no}");
    }
}

#[test]
fn image_id_is_resolved_through_the_images_api() {
    let id_image = format!("sha256:{ID}");
    let c = container(&id_image, "null");
    let path = format!("/images/sha256:{ID}/json");

    let tags = ok(r#"{"RepoTags":["vaultwarden/server:1.36"],"RepoDigests":null}"#);
    assert_eq!(holds(&c, NO_VOLUMES, vec![(&path, tags)]), Ok(true));

    let digests = ok(r#"{"RepoTags":null,"RepoDigests":["hashicorp/vault@sha256:00"]}"#);
    assert_eq!(holds(&c, NO_VOLUMES, vec![(&path, digests)]), Ok(true));

    let other = ok(r#"{"RepoTags":["postgres:16"],"RepoDigests":["postgres@sha256:00"]}"#);
    assert_eq!(holds(&c, NO_VOLUMES, vec![(&path, other)]), Ok(false));

    let nulls = ok(r#"{"RepoTags":null,"RepoDigests":null}"#);
    assert_eq!(holds(&c, NO_VOLUMES, vec![(&path, nulls)]), Ok(false));

    // The image is gone (404, the fake's default): only labels decide.
    assert_eq!(holds(&c, NO_VOLUMES, vec![]), Ok(false));
    let labelled = container(&id_image, r#"{"ferrowarden.protected":"true"}"#);
    assert_eq!(holds(&labelled, NO_VOLUMES, vec![]), Ok(true));
}

#[test]
fn bare_hex_image_uses_the_image_id_field() {
    let c = format!(r#"[{{"Image":"0123456789ab","ImageID":"sha256:{ID}","Labels":null}}]"#);
    let path = format!("/images/sha256:{ID}/json");
    let tags = ok(r#"{"RepoTags":["openbao/openbao:2"]}"#);
    assert_eq!(holds(&c, NO_VOLUMES, vec![(&path, tags)]), Ok(true));
}

#[test]
fn image_id_with_a_bad_image_id_field_falls_back_to_the_image() {
    // An ImageID that is not id-shaped never goes into a request path.
    let c = r#"[{"Image":"0123456789ab","ImageID":"../../x","Labels":null}]"#;
    let tags = ok(r#"{"RepoTags":["openbao/openbao:2"]}"#);
    assert_eq!(
        holds(c, NO_VOLUMES, vec![("/images/0123456789ab/json", tags)]),
        Ok(true)
    );
}

#[test]
fn image_lookup_error_is_incomplete() {
    let c = container(&format!("sha256:{ID}"), "null");
    let path = format!("/images/sha256:{ID}/json");
    assert_eq!(
        holds(&c, NO_VOLUMES, vec![(&path, status(500))]),
        Err(Incomplete)
    );
}

#[test]
fn non_200_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(&sock, vec![("/containers/json?all=1", status(500))]);
    assert_eq!(holds_protected(&docker(sock), SHORT), Err(Incomplete));

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(
        &sock,
        vec![
            ("/containers/json?all=1", ok("[]")),
            ("/volumes", status(403)),
        ],
    );
    assert_eq!(holds_protected(&docker(sock), SHORT), Err(Incomplete));

    // Not an HTTP status line at all.
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(
        &sock,
        vec![("/containers/json?all=1", b"SSH-2.0-nope\r\n\r\n".to_vec())],
    );
    assert_eq!(holds_protected(&docker(sock), SHORT), Err(Incomplete));
}

#[test]
fn truncated_body_is_incomplete() {
    // Content-Length says more than arrived.
    let short = b"HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\n[]".to_vec();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(&sock, vec![("/containers/json?all=1", short)]);
    assert_eq!(holds_protected(&docker(sock), SHORT), Err(Incomplete));

    // Chunked body without its closing chunk.
    let mut cut = chunked("[]", 1);
    cut.truncate(cut.len() - 5);
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(&sock, vec![("/containers/json?all=1", cut)]);
    assert_eq!(holds_protected(&docker(sock), SHORT), Err(Incomplete));

    // Headers that never end.
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve(
        &sock,
        vec![(
            "/containers/json?all=1",
            b"HTTP/1.0 200 OK\r\nX: y".to_vec(),
        )],
    );
    assert_eq!(holds_protected(&docker(sock), SHORT), Err(Incomplete));
}

#[test]
fn body_that_is_not_json_is_incomplete() {
    assert_eq!(holds("{not json", NO_VOLUMES, vec![]), Err(Incomplete));
    assert_eq!(holds("[]", "nope", vec![]), Err(Incomplete));
}

#[test]
fn response_over_the_cap_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let padding = " ".repeat(4000);
    serve(
        &sock,
        vec![
            ("/containers/json?all=1", ok(&format!("[{padding}]"))),
            ("/volumes", ok(NO_VOLUMES)),
        ],
    );
    let rt = docker(sock);
    let deadline = Instant::now() + SHORT;
    assert_eq!(holds_protected_with(&rt, deadline, 1000), Err(Incomplete));
    assert_eq!(holds_protected_with(&rt, deadline, 100_000), Ok(false));
}

#[test]
fn chunked_body_over_the_cap_is_incomplete() {
    let body = chunked(&format!("[{}]", " ".repeat(300)), 50);
    // The raw bytes fit under the cap but the decoded body, plus framing,
    // is checked against it too.
    assert!(decode_chunked(b"5\r\n[    \r\n0\r\n\r\n", 4).is_err());
    assert!(parse_response(&body, 10).is_err());
}

#[test]
fn server_that_never_answers_hits_the_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    serve_silent(&sock);
    let start = Instant::now();
    assert_eq!(
        holds_protected(&docker(sock), Duration::from_millis(300)),
        Err(Incomplete)
    );
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[test]
fn server_that_drips_bytes_still_hits_the_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buf = [0u8; 512];
                let _ = conn.read(&mut buf);
                for _ in 0..100 {
                    if conn.write_all(b" ").is_err() {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            });
        }
    });
    let start = Instant::now();
    assert_eq!(
        holds_protected(&docker(sock), Duration::from_millis(400)),
        Err(Incomplete)
    );
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[test]
fn unlistable_and_vanished_runtimes_are_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("containerd.sock");
    serve(&sock, vec![]);
    let rt = Runtime {
        path: sock,
        owner: Owner::Own,
        api: Api::Unlistable,
        peer: my_uid(),
    };
    assert_eq!(holds_protected(&rt, SHORT), Err(Incomplete));
    // A socket that was reachable a moment ago and is gone.
    let gone = docker(dir.path().join("gone.sock"));
    assert_eq!(holds_protected(&gone, SHORT), Err(Incomplete));
}

#[test]
fn chunk_decoder() {
    assert_eq!(
        decode_chunked(b"3\r\nabc\r\n0\r\n\r\n", 100),
        Ok(b"abc".to_vec())
    );
    assert_eq!(
        decode_chunked(b"3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: x\r\n\r\n", 100),
        Ok(b"abcde".to_vec())
    );
    assert_eq!(decode_chunked(b"0\r\n\r\n", 100), Ok(Vec::new()));
    for bad in [
        &b""[..],
        b"3\r\nabc\r\n",
        b"3\r\nabc0\r\n\r\n",
        b"zz\r\nabc\r\n0\r\n\r\n",
        b"\r\n0\r\n\r\n",
        b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n",
        b"3\r\nabc\r\n0\r\n",
    ] {
        assert!(decode_chunked(bad, 100).is_err(), "{bad:?}");
    }
}

#[test]
fn response_parser() {
    let r = parse_response(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}",
        100,
    )
    .unwrap();
    assert_eq!((r.status, r.body.as_slice()), (404, &b"{}"[..]));
    // No length, no chunking: the body runs to EOF.
    let r = parse_response(b"HTTP/1.0 200 OK\r\n\r\n[1]", 100).unwrap();
    assert_eq!(r.body, b"[1]");
    for bad in [
        &b"HTTP/2 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nbroken header\r\n\r\n",
    ] {
        assert!(parse_response(bad, 100).is_err(), "{bad:?}");
    }
}

// ---------------------------------------------------------------------------
// reachable
// ---------------------------------------------------------------------------

fn net_unix_file(dir: &Path, lines: &[String]) -> PathBuf {
    let path = dir.join("net_unix");
    let mut text = String::from("Num       RefCount Protocol Flags    Type St Inode Path\n");
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    fs::write(&path, text).unwrap();
    path
}

fn nu_line(flags: &str, kind: &str, path: &str) -> String {
    format!("0000000000000000: 00000002 00000000 {flags} {kind} 01 12345 {path}")
}

#[test]
fn candidates_fill_in_the_uid() {
    let c = candidates(1234);
    assert_eq!(c.len(), SOCKET_CANDIDATES.len());
    assert!(c.contains(&PathBuf::from("/run/user/1234/docker.sock")));
    assert!(c.contains(&PathBuf::from("/run/docker.sock")));
    assert!(c.iter().all(|p| !p.to_string_lossy().contains("{uid}")));
}

#[test]
fn listening_socket_of_ours_is_own_and_docker() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let _l = UnixListener::bind(&sock).unwrap();
    let nu = net_unix_file(dir.path(), &[]);
    let got = reachable(my_uid(), std::slice::from_ref(&sock), &nu, SHORT).unwrap();
    assert_eq!(
        got,
        vec![Runtime {
            path: sock,
            owner: Owner::Own,
            api: Api::Docker,
            peer: my_uid(),
        }]
    );
}

#[test]
fn owner_other_when_the_uid_differs() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("crio.sock");
    let _l = UnixListener::bind(&sock).unwrap();
    let nu = net_unix_file(dir.path(), &[]);
    let got = reachable(
        my_uid().wrapping_add(1),
        std::slice::from_ref(&sock),
        &nu,
        SHORT,
    )
    .unwrap();
    assert_eq!(
        got,
        vec![Runtime {
            path: sock,
            owner: Owner::Other,
            api: Api::Unlistable,
            peer: my_uid(),
        }]
    );
}

#[test]
fn api_follows_the_file_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    let mut listeners = Vec::new();
    for name in [
        "podman.sock",
        "containerd.sock",
        "buildkitd.sock",
        "other.sock",
    ] {
        let p = dir.path().join(name);
        listeners.push(UnixListener::bind(&p).unwrap());
        paths.push(p);
    }
    let nu = net_unix_file(dir.path(), &[]);
    let got = reachable(my_uid(), &paths, &nu, SHORT).unwrap();
    let apis: Vec<Api> = got.iter().map(|r| r.api).collect();
    assert_eq!(
        apis,
        vec![
            Api::Docker,
            Api::Unlistable,
            Api::Unlistable,
            Api::Unlistable
        ]
    );
}

#[test]
fn unreachable_paths_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.sock");
    let under_file = dir.path().join("file").join("docker.sock");
    let regular = dir.path().join("docker.sock");
    fs::write(dir.path().join("file"), b"x").unwrap();
    fs::write(&regular, b"x").unwrap();
    // A socket file nobody listens on any more.
    let stale = dir.path().join("podman.sock");
    drop(UnixListener::bind(&stale).unwrap());
    let nu = net_unix_file(dir.path(), &[]);
    let got = reachable(my_uid(), &[missing, under_file, regular, stale], &nu, SHORT).unwrap();
    assert!(got.is_empty());
}

#[test]
fn socket_without_permission_is_skipped() {
    if my_uid() == 0 {
        // root ignores the mode; the tests are run as an ordinary user.
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let _l = UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o000)).unwrap();
    let nu = net_unix_file(dir.path(), &[]);
    let got = reachable(my_uid(), &[sock], &nu, SHORT).unwrap();
    assert!(got.is_empty());
}

#[test]
fn path_too_long_for_sun_path_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let long = dir.path().join("x".repeat(120));
    let nu = net_unix_file(dir.path(), &[]);
    assert_eq!(reachable(my_uid(), &[long], &nu, SHORT), Err(Incomplete));
}

#[test]
fn candidates_are_deduplicated() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("docker.sock");
    let _l = UnixListener::bind(&sock).unwrap();
    let nu = net_unix_file(
        dir.path(),
        &[nu_line("00010000", "0001", sock.to_str().unwrap())],
    );
    let got = reachable(my_uid(), &[sock.clone(), sock.clone()], &nu, SHORT).unwrap();
    assert_eq!(got.len(), 1);
}

#[test]
fn net_unix_adds_listening_runtime_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let listening = dir.path().join("docker.sock");
    let _l1 = UnixListener::bind(&listening).unwrap();
    // Alive, but the file says it is not listening: not added.
    let other_flags = dir.path().join("podman.sock");
    let _l2 = UnixListener::bind(&other_flags).unwrap();
    // A name that is not a runtime's: not added.
    let other_name = dir.path().join("app.sock");
    let _l3 = UnixListener::bind(&other_name).unwrap();
    let nu = net_unix_file(
        dir.path(),
        &[
            nu_line("00010000", "0001", listening.to_str().unwrap()),
            nu_line("00000000", "0001", other_flags.to_str().unwrap()),
            nu_line("00010000", "0002", other_flags.to_str().unwrap()),
            nu_line("00010000", "0001", other_name.to_str().unwrap()),
            nu_line("00010000", "0001", "@/abstract/docker.sock"),
            "0000000000000000: 00000002 00000000 00010000 0001 01 12345".to_owned(),
        ],
    );
    let got = reachable(my_uid(), &[], &nu, SHORT).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].path, listening);
    assert_eq!(got[0].owner, Owner::Own);
}

#[test]
fn net_unix_path_with_spaces_is_kept_whole() {
    let dir = tempfile::tempdir().unwrap();
    let spaced = dir.path().join("a b");
    fs::create_dir(&spaced).unwrap();
    let sock = spaced.join("docker.sock");
    let _l = UnixListener::bind(&sock).unwrap();
    let nu = net_unix_file(
        dir.path(),
        &[nu_line("00010000", "0001", sock.to_str().unwrap())],
    );
    let got = reachable(my_uid(), &[], &nu, SHORT).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].path, sock);
}

#[test]
fn malformed_net_unix_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let write = |text: &str| {
        let p = dir.path().join("nu");
        fs::write(&p, text).unwrap();
        p
    };
    let header = "Num       RefCount Protocol Flags    Type St Inode Path\n";
    for bad in [
        "garbage\n".to_owned(),
        String::new(),
        format!("{header}too few fields\n"),
        format!("{header}0: 00000002 00000000 ZZZZ 0001 01 1 /run/docker.sock\n"),
        format!("{header}0: 00000002 00000000 00010000 xx 01 1 /run/docker.sock\n"),
        // A listening runtime socket with a relative path.
        format!("{header}0: 00000002 00000000 00010000 0001 01 1 run/docker.sock\n"),
    ] {
        let p = write(&bad);
        assert_eq!(
            reachable(my_uid(), &[], &p, SHORT),
            Err(Incomplete),
            "{bad:?}"
        );
    }
    // Missing file.
    assert_eq!(
        reachable(my_uid(), &[], &dir.path().join("absent"), SHORT),
        Err(Incomplete)
    );
}

#[test]
fn net_unix_bounds() {
    let header = b"Num       RefCount Protocol Flags    Type St Inode Path\n";
    let line = b"0: 00000002 00000000 00000000 0001 01 1\n";
    let mut data = header.to_vec();
    for _ in 0..5 {
        data.extend_from_slice(line);
    }
    assert!(parse_net_unix(&data, 5).is_ok());
    assert_eq!(parse_net_unix(&data, 4), Err(Incomplete));

    // Over the byte cap.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("big");
    let f = fs::File::create(&p).unwrap();
    f.set_len(NET_UNIX_MAX_BYTES as u64 + 1).unwrap();
    assert_eq!(reachable(my_uid(), &[], &p, SHORT), Err(Incomplete));
}

// ---------------------------------------------------------------------------
// daemons_local_only
// ---------------------------------------------------------------------------

fn add_proc(root: &Path, pid: u32, comm: &str, args: &[&str]) {
    let dir = root.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
    let mut cmdline = Vec::new();
    for a in args {
        cmdline.extend_from_slice(a.as_bytes());
        cmdline.push(0);
    }
    fs::write(dir.join("cmdline"), cmdline).unwrap();
}

fn local_only(setup: impl FnOnce(&Path), daemon_json: Option<&str>) -> Result<bool, Incomplete> {
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root).unwrap();
    // pid 1 shows in any `/proc` that shows other users' processes.
    add_proc(&proc_root, 1, "init", &["/sbin/init"]);
    setup(&proc_root);
    let dj = dir.path().join("daemon.json");
    if let Some(text) = daemon_json {
        fs::write(&dj, text).unwrap();
    }
    daemons_local_only(&proc_root, &dj, &[local_docker_socket_unit(dir.path())])
}

/// A unit directory with the `docker.socket` Docker ships: one unix socket.
fn local_docker_socket_unit(dir: &Path) -> PathBuf {
    let units = dir.join("units");
    fs::create_dir_all(&units).unwrap();
    fs::write(
        units.join("docker.socket"),
        "[Unit]\nDescription=Docker Socket for the API\n\n[Socket]\nListenStream=/run/docker.sock\nSocketMode=0660\nSocketUser=root\nSocketGroup=docker\n",
    )
    .unwrap();
    units
}

#[test]
fn unix_and_fd_hosts_pass() {
    let r = local_only(
        |p| {
            add_proc(
                p,
                10,
                "dockerd",
                &["/usr/bin/dockerd", "-H", "fd://", "--containerd=/x"],
            );
            add_proc(
                p,
                11,
                "dockerd",
                &["dockerd", "--host=unix:///run/a.sock", "-Hunix:///b"],
            );
            add_proc(p, 12, "dockerd", &["dockerd", "-H=fd://"]);
            add_proc(
                p,
                13,
                "podman",
                &["podman", "system", "service", "--time=0"],
            );
            add_proc(p, 14, "bash", &["bash", "-H", "tcp://x"]);
            fs::create_dir(p.join("self")).unwrap();
        },
        Some(r#"{"hosts":["unix:///var/run/docker.sock","fd://"],"debug":true}"#),
    );
    assert_eq!(r, Ok(true));
}

#[test]
fn nothing_running_and_no_daemon_json_passes() {
    assert_eq!(local_only(|_| {}, None), Ok(true));
    assert_eq!(local_only(|_| {}, Some("{}")), Ok(true));
}

#[test]
fn tcp_in_daemon_json_fails() {
    for dj in [
        r#"{"hosts":["tcp://0.0.0.0:2375"]}"#,
        r#"{"hosts":["unix:///a","tcp://127.0.0.1:2375"]}"#,
        r#"{"hosts":["ssh://x"]}"#,
        r#"{"hosts":"unix:///a"}"#,
        r#"{"hosts":[1]}"#,
        r#"{"hosts":null}"#,
    ] {
        assert_eq!(local_only(|_| {}, Some(dj)), Ok(false), "{dj}");
    }
}

#[test]
fn tcp_on_a_dockerd_command_line_fails() {
    for args in [
        &["dockerd", "-H", "tcp://0.0.0.0:2375"][..],
        &["dockerd", "-H", "fd://", "-H", "tcp://0.0.0.0:2375"],
        &["dockerd", "--host", "tcp://x:1"],
        &["dockerd", "--host=tcp://x:1"],
        &["dockerd", "-Htcp://x:1"],
        &["dockerd", "-H=tcp://x:1"],
        &["dockerd", "-H", "0.0.0.0:2375"],
    ] {
        assert_eq!(
            local_only(|p| add_proc(p, 5, "dockerd", args), None),
            Ok(false),
            "{args:?}"
        );
    }
}

#[test]
fn dockerd_flag_without_a_value_is_incomplete() {
    assert_eq!(
        local_only(|p| add_proc(p, 5, "dockerd", &["dockerd", "-H"]), None),
        Err(Incomplete)
    );
}

#[test]
fn tcp_on_a_podman_service_command_line_fails() {
    assert_eq!(
        local_only(
            |p| add_proc(
                p,
                5,
                "podman",
                &["podman", "system", "service", "tcp:0.0.0.0:8080"]
            ),
            None
        ),
        Ok(false)
    );
    assert_eq!(
        local_only(
            |p| add_proc(
                p,
                5,
                "podman",
                &[
                    "podman",
                    "--log-level=debug",
                    "system",
                    "service",
                    "--time",
                    "0",
                    "tcp://[::]:1"
                ]
            ),
            None
        ),
        Ok(false)
    );
    // Not the service subcommand: no listener to worry about.
    assert_eq!(
        local_only(
            |p| add_proc(p, 5, "podman", &["podman", "run", "tcp:thing"]),
            None
        ),
        Ok(true)
    );
}

#[test]
fn missing_daemon_json_passes_and_bad_ones_are_incomplete() {
    assert_eq!(local_only(|_| {}, None), Ok(true));
    for bad in ["{not json", "", "[]", "\"x\"", "42"] {
        assert_eq!(local_only(|_| {}, Some(bad)), Err(Incomplete), "{bad:?}");
    }
}

#[test]
fn unreadable_or_oversize_daemon_json_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root).unwrap();
    add_proc(&proc_root, 1, "init", &["/sbin/init"]);
    // A directory where the file should be: read fails with EISDIR.
    let dj = dir.path().join("daemon.json");
    fs::create_dir(&dj).unwrap();
    assert_eq!(daemons_local_only(&proc_root, &dj, &[]), Err(Incomplete));

    let big = dir.path().join("big.json");
    let f = fs::File::create(&big).unwrap();
    f.set_len(DAEMON_JSON_MAX as u64 + 1).unwrap();
    assert_eq!(daemons_local_only(&proc_root, &big, &[]), Err(Incomplete));
}

#[test]
fn vanished_processes_are_skipped_but_other_errors_are_not() {
    // No `comm`: the process went away between listing and reading.
    assert_eq!(
        local_only(|p| fs::create_dir_all(p.join("77")).unwrap(), None),
        Ok(true)
    );
    // `comm` says dockerd but `cmdline` is gone.
    assert_eq!(
        local_only(
            |p| {
                add_proc(p, 78, "dockerd", &[]);
                fs::remove_file(p.join("78").join("cmdline")).unwrap();
            },
            None
        ),
        Ok(true)
    );
    // `cmdline` fails some other way (here: it is a directory).
    assert_eq!(
        local_only(
            |p| {
                add_proc(p, 79, "dockerd", &[]);
                fs::remove_file(p.join("79").join("cmdline")).unwrap();
                fs::create_dir(p.join("79").join("cmdline")).unwrap();
            },
            None
        ),
        Err(Incomplete)
    );
    // A missing proc root cannot be judged.
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        daemons_local_only(&dir.path().join("none"), &dir.path().join("dj"), &[]),
        Err(Incomplete)
    );
}

#[test]
fn oversize_cmdline_is_incomplete() {
    assert_eq!(
        local_only(
            |p| {
                add_proc(p, 5, "dockerd", &[]);
                let f = fs::File::create(p.join("5").join("cmdline")).unwrap();
                f.set_len(CMDLINE_MAX as u64 + 1).unwrap();
            },
            None
        ),
        Err(Incomplete)
    );
}

#[test]
fn a_proc_that_hides_other_users_processes_is_incomplete() {
    // `hidepid=invisible`: pid 1 (root's) is not listed, and neither would
    // a root `dockerd` be.
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root).unwrap();
    add_proc(&proc_root, 4242, "bash", &["-bash"]);
    assert_eq!(
        daemons_local_only(&proc_root, &dir.path().join("dj"), &[]),
        Err(Incomplete)
    );
}

#[test]
fn a_daemon_config_file_on_the_command_line_is_read_too() {
    let dir = tempfile::tempdir().unwrap();
    let tcp = dir.path().join("tcp.json");
    fs::write(&tcp, r#"{"hosts":["tcp://0.0.0.0:2375"]}"#).unwrap();
    let unix = dir.path().join("unix.json");
    fs::write(&unix, r#"{"hosts":["unix:///run/docker.sock"]}"#).unwrap();
    let (tcp, unix) = (tcp.to_str().unwrap(), unix.to_str().unwrap());
    let with = |args: Vec<String>| {
        local_only(
            |p| {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                add_proc(p, 9, "dockerd", &args);
            },
            None,
        )
    };
    let dockerd = |rest: &[&str]| {
        let mut v = vec!["/usr/bin/dockerd".to_string()];
        v.extend(rest.iter().map(|s| s.to_string()));
        v
    };
    assert_eq!(with(dockerd(&["--config-file", tcp])), Ok(false));
    assert_eq!(with(dockerd(&[&format!("--config-file={tcp}")])), Ok(false));
    assert_eq!(with(dockerd(&["--config-file", unix])), Ok(true));
    // A missing file: the daemon read its hosts from it, and they cannot be
    // seen now (the default file may be missing; a named one may not).
    assert_eq!(
        with(dockerd(&["--config-file", "/nonexistent/x.json"])),
        Err(Incomplete)
    );
    // Relative, or with no value: not ours to resolve.
    assert_eq!(with(dockerd(&["--config-file", "d.json"])), Err(Incomplete));
    assert_eq!(with(dockerd(&["--config-file"])), Err(Incomplete));
}

/// `daemons_local_only` on a `/proc` with pid 1 and, when `dockerd_fd`, a
/// `dockerd -H fd://`, against these unit directories.
fn with_units(dockerd_fd: bool, units: &[PathBuf]) -> Result<bool, Incomplete> {
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root).unwrap();
    add_proc(&proc_root, 1, "init", &["/sbin/init"]);
    if dockerd_fd {
        add_proc(
            &proc_root,
            7,
            "dockerd",
            &["/usr/bin/dockerd", "-H", "fd://"],
        );
    }
    daemons_local_only(&proc_root, &dir.path().join("dj"), units)
}

#[test]
fn a_socket_unit_that_listens_on_tcp_is_not_local() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, unit: &str, text: &str| {
        let d = dir.path().join(name);
        fs::create_dir_all(&d).unwrap();
        let file = d.join(unit);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
        d
    };
    // The shipped unit: fine, with the daemon or without it.
    let shipped = local_docker_socket_unit(dir.path());
    assert_eq!(with_units(true, std::slice::from_ref(&shipped)), Ok(true));
    assert_eq!(with_units(false, std::slice::from_ref(&shipped)), Ok(true));
    // `fd://` with no unit to say what it was handed: cannot be judged.
    assert_eq!(with_units(true, &[]), Err(Incomplete));
    assert_eq!(with_units(false, &[]), Ok(true));
    // A TCP listener in the unit, in any form; systemd listens whether or
    // not the daemon runs.
    for value in ["2375", "0.0.0.0:2375", "[::]:2375", "vsock:2:2375"] {
        let d = write(
            &format!("tcp-{}", value.replace([':', '[', ']', '.'], "_")),
            "docker.socket",
            &format!("[Socket]\nListenStream=/run/docker.sock\nListenStream={value}\n"),
        );
        assert_eq!(
            with_units(true, std::slice::from_ref(&d)),
            Ok(false),
            "{value}"
        );
        assert_eq!(
            with_units(false, std::slice::from_ref(&d)),
            Ok(false),
            "{value}"
        );
    }
    // ... or added by a drop-in in another directory.
    let drop_in = write(
        "drop",
        "docker.socket.d/tcp.conf",
        "[Socket]\nListenStream=\nListenStream=127.0.0.1:2375\n",
    );
    assert_eq!(with_units(true, &[shipped.clone(), drop_in]), Ok(false));
    // Podman's socket unit is held to the same.
    let podman = write("pod", "podman.socket", "[Socket]\nListenStream=8080\n");
    assert_eq!(with_units(false, &[podman]), Ok(false));
    let podman = write(
        "pod2",
        "podman.socket",
        "[Socket]\nListenStream=%t/podman/podman.sock\n",
    );
    assert_eq!(with_units(false, &[podman]), Ok(true));
    // A masked unit (a link to /dev/null) holds nothing: a daemon told
    // `fd://` with only that has no listeners that can be judged.
    let masked = dir.path().join("masked");
    fs::create_dir_all(&masked).unwrap();
    std::os::unix::fs::symlink("/dev/null", masked.join("docker.socket")).unwrap();
    assert_eq!(
        with_units(true, std::slice::from_ref(&masked)),
        Err(Incomplete)
    );
    assert_eq!(with_units(true, &[masked, shipped]), Ok(true));
}

/// A unit directory under `root` named `name` with these files.
fn unit_dir(root: &Path, name: &str, files: &[(&str, &str)]) -> PathBuf {
    let d = root.join(name);
    for (file, text) in files {
        let p = d.join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    d
}

#[test]
fn any_socket_unit_that_serves_a_runtime_is_judged() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let shipped = local_docker_socket_unit(root);
    // Another socket unit handing docker.service a TCP listener.
    let extra = unit_dir(
        root,
        "extra",
        &[(
            "docker-tcp.socket",
            "[Socket]\nListenStream=0.0.0.0:2375\nService=docker.service\n",
        )],
    );
    assert_eq!(with_units(true, &[shipped.clone(), extra]), Ok(false));
    // One whose own service runs dockerd (or podman).
    for program in [
        "/usr/bin/dockerd -H fd://",
        "-/usr/bin/podman system service",
    ] {
        let d = unit_dir(
            root,
            &format!("own-{}", program.len()),
            &[
                ("api.socket", "[Socket]\nListenStream=2375\n"),
                ("api.service", &format!("[Service]\nExecStart={program}\n")),
            ],
        );
        assert_eq!(
            with_units(false, &[shipped.clone(), d]),
            Ok(false),
            "{program}"
        );
    }
    // A template service (`Accept=yes`) is found as `<name>@.service`.
    let d = unit_dir(
        root,
        "tpl",
        &[
            ("dapi.socket", "[Socket]\nListenStream=2375\nAccept=yes\n"),
            ("dapi@.service", "[Service]\nExecStart=/usr/bin/dockerd\n"),
        ],
    );
    assert_eq!(with_units(false, &[d]), Ok(false));
    // A socket unit of another service (ssh on port 22) is not judged.
    let ssh = unit_dir(
        root,
        "ssh",
        &[
            ("ssh.socket", "[Socket]\nListenStream=22\nAccept=no\n"),
            ("ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n"),
        ],
    );
    assert_eq!(with_units(true, &[shipped.clone(), ssh]), Ok(true));
    // `fd://` with only other services' socket units: cannot be judged.
    let ssh_only = unit_dir(
        root,
        "ssh2",
        &[("ssh.socket", "[Socket]\nListenStream=22\n")],
    );
    assert_eq!(with_units(true, &[ssh_only]), Err(Incomplete));
}

#[test]
fn every_drop_in_and_unit_directory_counts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let shipped = local_docker_socket_unit(root);
    // A type-wide drop-in applies to every socket unit.
    let typewide = unit_dir(
        root,
        "typewide",
        &[(
            "socket.d/tcp.conf",
            "[Socket]\nListenStream=\nListenStream=127.0.0.1:2375\n",
        )],
    );
    assert_eq!(with_units(false, &[shipped.clone(), typewide]), Ok(false));
    // So does a prefix drop-in of a name with dashes.
    let prefix = unit_dir(
        root,
        "prefix",
        &[
            (
                "docker-api.socket",
                "[Socket]\nListenStream=/run/d.sock\nService=docker.service\n",
            ),
            ("docker-.socket.d/tcp.conf", "[Socket]\nListenStream=2375\n"),
        ],
    );
    assert_eq!(with_units(false, &[shipped.clone(), prefix]), Ok(false));
    // A generated unit counts as one in /etc does.
    let generated = unit_dir(
        root,
        "generator",
        &[("podman.socket", "[Socket]\nListenStream=127.0.0.1:8080\n")],
    );
    assert_eq!(with_units(false, &[generated, shipped.clone()]), Ok(false));
    // A value continued on the next line cannot be read.
    let cont = unit_dir(
        root,
        "cont",
        &[(
            "docker.socket.d/x.conf",
            "[Socket]\nListenStream=/run/a \\\n  2375\n",
        )],
    );
    assert_eq!(with_units(false, &[shipped, cont]), Err(Incomplete));
    // The real list holds the generator and control directories.
    for d in [
        "/run/systemd/generator",
        "/run/systemd/generator.early",
        "/run/systemd/generator.late",
        "/run/systemd/transient",
        "/etc/systemd/system.control",
    ] {
        assert!(SYSTEMD_UNIT_DIRS.contains(&d), "{d}");
    }
}
