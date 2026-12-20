use super::super::store_names::{normalise_image, PROTECTED_IMAGES};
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
            "dani-garcia/vaultwarden",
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
        "ghcr.io/dani-garcia/vaultwarden:1",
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
fn a_project_named_like_a_secrets_store_is_protected_without_a_container() {
    // `vault_data` matches no name pattern; its project does.
    for project in ["vault", "vaultwarden", "my-vault", "ferrowarden"] {
        let v = format!(
            r#"{{"Volumes":[{{"Name":"data","Labels":{{"com.docker.compose.project":"{project}"}}}}]}}"#
        );
        assert_eq!(holds("[]", &v, vec![]), Ok(true), "{project}");
        let c = format!(
            r#"[{{"Image":"alpine","Labels":{{"com.docker.compose.project":"{project}"}}}}]"#
        );
        assert_eq!(holds(&c, NO_VOLUMES, vec![]), Ok(true), "{project}");
    }
    let v = r#"{"Volumes":[{"Name":"data","Labels":{"com.docker.compose.project":"vaulted"}}]}"#;
    assert_eq!(holds("[]", v, vec![]), Ok(false));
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
fn chunk_decoder_ends_with_the_blank_line_and_nothing_after_it() {
    // Trailers, then the blank line that ends the input.
    assert_eq!(
        decode_chunked(b"1\r\na\r\n0\r\nA: 1\r\nB: 2\r\n\r\n", 100),
        Ok(b"a".to_vec())
    );
    // Bytes after the terminator, with or without trailers.
    for bad in [
        &b"1\r\na\r\n0\r\n\r\nx"[..],
        b"1\r\na\r\n0\r\n\r\n\r\n",
        b"1\r\na\r\n0\r\nA: 1\r\n\r\nx",
        b"1\r\na\r\n0\r\nA: 1\r\n\r\n0\r\n\r\n",
        // A trailer line that is not finished, or no blank line after them.
        b"1\r\na\r\n0\r\nA: 1",
        b"1\r\na\r\n0\r\nA: 1\r\n",
        b"1\r\na\r\n0\r\nA: 1\r\nB: 2\r\n",
    ] {
        assert!(decode_chunked(bad, 100).is_err(), "{bad:?}");
    }
    // Trailers longer than is read are refused too.
    let mut long = b"1\r\na\r\n0\r\n".to_vec();
    for _ in 0..2000 {
        long.extend_from_slice(b"X-Trailer: 12345678\r\n");
    }
    long.extend_from_slice(b"\r\n");
    assert!(decode_chunked(&long, 100).is_err());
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

/// Makes a stream socket file at `path` that never listens, so a connect to
/// it is refused whoever holds the socket.
fn bind_without_listening(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: a zeroed sockaddr_un is valid; the path is copied in only if it
    // fits with its NUL, and the descriptor is closed before returning.
    unsafe {
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        assert!(
            bytes.len() < addr.sun_path.len(),
            "path too long for a socket"
        );
        for (dst, src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = *src as libc::c_char;
        }
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket");
        let rc = libc::bind(
            fd,
            std::ptr::addr_of!(addr).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        libc::close(fd);
        assert_eq!(rc, 0, "bind");
    }
}

#[test]
fn unreachable_paths_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nope.sock");
    let under_file = dir.path().join("file").join("docker.sock");
    let regular = dir.path().join("docker.sock");
    fs::write(dir.path().join("file"), b"x").unwrap();
    fs::write(&regular, b"x").unwrap();
    // A socket file nobody listens on: bound, never listening. (A listener
    // that is bound and dropped is not enough while other tests run: one that
    // forks in between hands the listening socket to its child, which keeps
    // it open, and a connect then succeeds.)
    let stale = dir.path().join("podman.sock");
    bind_without_listening(&stale);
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
    daemons_local_only(
        &proc_root,
        &dj,
        &fake_systemd(dir.path(), SHIPPED, &[sshd()]),
        &|| false,
    )
}

/// What `systemctl show` says on a host with Docker's shipped units.
const SHIPPED: &str = "Id=docker.socket\nListen=/run/docker.sock (Stream)\nTriggers=docker.service\n\nId=ssh.socket\nListen=[::]:22 (Stream)\nTriggers=ssh.service\n";

/// What `busctl --json=short get-property ... ExecStart` says for a service
/// that runs `program` with `argv`.
fn exec_start(program: &str, argv: &[&str]) -> String {
    serde_json::json!({
        "type": "a(sasbttttuii)",
        "data": [[program, argv, false, 0, 0, 0, 0, 0, 0, 0]],
    })
    .to_string()
}

fn sshd() -> (&'static str, String) {
    ("ssh.service", exec_start("/usr/sbin/sshd", &["sshd", "-D"]))
}

/// A host booted with systemd whose `systemctl` answers with `sockets` and
/// whose `busctl` answers each of `services` (unit name, JSON) and fails
/// for any other. Both are scripts under `dir/systemd`; they find their
/// answers next to themselves (from `$0`), and record their environment
/// and arguments there.
/// Writes an executable script at `path` without this process ever holding
/// it open for writing. A write descriptor of this process is inherited by
/// any child another test forks before it is closed, and while that child
/// has not reached its own `execve`, running the script fails with
/// `ETXTBSY`. `cp`, a process of its own, writes the script instead: no
/// other child of this process can inherit its descriptor.
fn write_script(path: &Path, text: &str) {
    let src = path.with_extension("text");
    fs::write(&src, text).unwrap();
    let status = std::process::Command::new("/bin/cp")
        .arg(&src)
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
    fs::remove_file(&src).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn fake_systemd(dir: &Path, sockets: &str, services: &[(&str, String)]) -> Systemd {
    let root = dir.join("systemd");
    fs::create_dir_all(root.join("booted")).unwrap();
    fs::create_dir_all(root.join("units")).unwrap();
    fs::write(root.join("sockets"), sockets).unwrap();
    for (name, json) in services {
        let label = unit_object_path(name);
        let label = label.rsplit('/').next().unwrap();
        fs::write(root.join("units").join(label), json).unwrap();
    }
    let write = |name: &str, body: &str| {
        let p = root.join(name);
        write_script(&p, &format!("#!/bin/sh\nd=$(dirname -- \"$0\")\nenv > \"$d/env-$(basename -- \"$0\")\"\necho \"$@\" >> \"$d/args\"\n{body}"));
        p
    };
    let systemctl = write("systemctl", "cat \"$d/sockets\"\n");
    // $5 is the object path; its last component names the answer.
    let busctl = write("busctl", "cat \"$d/units/${5##*/}\" 2>/dev/null\n");
    Systemd {
        booted: root.join("booted"),
        systemctl: vec![root.join("missing-systemctl"), systemctl],
        busctl: vec![busctl],
        timeout: SHORT,
    }
}

fn not_booted() -> Systemd {
    Systemd {
        booted: PathBuf::from("/nonexistent/booted"),
        systemctl: Vec::new(),
        busctl: Vec::new(),
        timeout: SHORT,
    }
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
    assert_eq!(
        daemons_local_only(&proc_root, &dj, &not_booted(), &|| false),
        Err(Incomplete)
    );

    let big = dir.path().join("big.json");
    let f = fs::File::create(&big).unwrap();
    f.set_len(DAEMON_JSON_MAX as u64 + 1).unwrap();
    assert_eq!(
        daemons_local_only(&proc_root, &big, &not_booted(), &|| false),
        Err(Incomplete)
    );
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
        daemons_local_only(
            &dir.path().join("none"),
            &dir.path().join("dj"),
            &not_booted(),
            &|| false,
        ),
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
        daemons_local_only(&proc_root, &dir.path().join("dj"), &not_booted(), &|| false),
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

#[test]
fn the_default_daemon_json_counts_even_when_running_daemons_name_another() {
    // A dockerd started later, by socket activation or by hand, reads the
    // default file: a TCP host in it fails whatever the running ones read.
    let dir = tempfile::tempdir().unwrap();
    let unix = dir.path().join("unix.json");
    fs::write(&unix, r#"{"hosts":["unix:///run/docker.sock"]}"#).unwrap();
    let unix = unix.to_str().unwrap();
    assert_eq!(
        local_only(
            |p| add_proc(p, 9, "dockerd", &["dockerd", "--config-file", unix]),
            Some(r#"{"hosts":["tcp://0.0.0.0:2375"]}"#)
        ),
        Ok(false)
    );
}

/// Gives `/proc` entry `pid` a `status` with real uid `uid` and, when
/// `environ` is `Some`, that environment (NUL-separated `K=V`s); `None`
/// makes it unreadable, as another user's is.
fn add_identity(root: &Path, pid: u32, uid: u32, environ: Option<&[&str]>) {
    let dir = root.join(pid.to_string());
    fs::write(
        dir.join("status"),
        format!("Name:\tdockerd\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    match environ {
        Some(vars) => {
            let mut e = Vec::new();
            for v in vars {
                e.extend_from_slice(v.as_bytes());
                e.push(0);
            }
            fs::write(dir.join("environ"), e).unwrap();
        }
        // Not a regular file: cannot be read, whoever runs the tests.
        None => fs::create_dir(dir.join("environ")).unwrap(),
    }
}

#[test]
fn a_rootless_dockerd_is_judged_by_its_own_daemon_json() {
    let dir = tempfile::tempdir().unwrap();
    let xdg = dir.path().join("xdg");
    let home = dir.path().join("home");
    fs::create_dir_all(xdg.join("docker")).unwrap();
    fs::create_dir_all(home.join(".config/docker")).unwrap();
    let tcp = r#"{"hosts":["tcp://0.0.0.0:2376"]}"#;
    let unix = r#"{"hosts":["unix:///run/user/1000/docker.sock"]}"#;
    let xdg_var = format!("XDG_CONFIG_HOME={}", xdg.display());
    let home_var = format!("HOME={}", home.display());
    let rootless = "ROOTLESSKIT_STATE_DIR=/run/user/1000/dockerd-rootlesskit";
    let run = |uid: u32, args: &[&str], environ: Option<&[&str]>| {
        local_only(
            |p| {
                add_proc(p, 9, "dockerd", args);
                add_identity(p, 9, uid, environ);
            },
            None,
        )
    };
    let dockerd = &["dockerd"][..];

    // $XDG_CONFIG_HOME/docker/daemon.json, missing, local or TCP.
    let env = [rootless, xdg_var.as_str(), home_var.as_str()];
    assert_eq!(run(1000, dockerd, Some(&env)), Ok(true));
    fs::write(xdg.join("docker/daemon.json"), unix).unwrap();
    assert_eq!(run(1000, dockerd, Some(&env)), Ok(true));
    fs::write(xdg.join("docker/daemon.json"), tcp).unwrap();
    assert_eq!(run(1000, dockerd, Some(&env)), Ok(false));
    // A --config-file takes its place.
    let named = dir.path().join("named.json");
    fs::write(&named, unix).unwrap();
    let with_named = ["dockerd", "--config-file", named.to_str().unwrap()];
    assert_eq!(run(1000, &with_named, Some(&env)), Ok(true));

    // $HOME/.config without XDG_CONFIG_HOME (or with it empty).
    fs::write(home.join(".config/docker/daemon.json"), tcp).unwrap();
    assert_eq!(
        run(1000, dockerd, Some(&[rootless, home_var.as_str()])),
        Ok(false)
    );
    assert_eq!(
        run(
            1000,
            dockerd,
            Some(&[rootless, "XDG_CONFIG_HOME=", home_var.as_str()])
        ),
        Ok(false)
    );

    // Not under RootlessKit, or root: the system file, judged on its own.
    assert_eq!(run(1000, dockerd, Some(&[xdg_var.as_str()])), Ok(true));
    assert_eq!(run(0, dockerd, None), Ok(true));

    // Another user's environment cannot be read; nor can a configuration
    // that has no absolute place.
    assert_eq!(run(1000, dockerd, None), Err(Incomplete));
    assert_eq!(run(1000, dockerd, Some(&[rootless])), Err(Incomplete));
    assert_eq!(
        run(1000, dockerd, Some(&[rootless, "XDG_CONFIG_HOME=rel"])),
        Err(Incomplete)
    );
}

/// `daemons_local_only` on a `/proc` with pid 1 and, when `dockerd_fd`, a
/// `dockerd -H fd://`, with this systemd.
fn with_systemd(dockerd_fd: bool, systemd: &Systemd) -> Result<bool, Incomplete> {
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
    daemons_local_only(&proc_root, &dir.path().join("dj"), systemd, &|| false)
}

fn judge(dockerd_fd: bool, sockets: &str, services: &[(&str, String)]) -> Result<bool, Incomplete> {
    let dir = tempfile::tempdir().unwrap();
    with_systemd(dockerd_fd, &fake_systemd(dir.path(), sockets, services))
}

#[test]
fn the_shipped_socket_units_are_local_and_other_services_are_not_judged() {
    // ssh.socket on port 22 is not a runtime's.
    assert_eq!(judge(true, SHIPPED, &[sshd()]), Ok(true));
    assert_eq!(judge(false, SHIPPED, &[sshd()]), Ok(true));
}

#[test]
fn a_runtime_socket_that_listens_beyond_a_local_socket_is_not_local() {
    for listen in [
        "[::]:2375 (Stream)",
        "0.0.0.0:2375 (Stream)",
        "vsock:2:2375 (Stream)",
        "route 0 (Netlink)",
    ] {
        let sockets = format!("Id=docker.socket\nListen=/run/docker.sock (Stream)\nListen={listen}\nTriggers=docker.service\n");
        assert_eq!(judge(true, &sockets, &[]), Ok(false), "{listen}");
        assert_eq!(judge(false, &sockets, &[]), Ok(false), "{listen}");
    }
    // Abstract sockets, FIFOs and special files are local.
    let sockets = "Id=docker.socket\nListen=@docker (Stream)\nListen=/run/x (FIFO)\nTriggers=docker.service\n";
    assert_eq!(judge(true, sockets, &[]), Ok(true));
    // A runtime socket whose listeners are not reported cannot be judged.
    let sockets = "Id=docker.socket\nTriggers=docker.service\n";
    assert_eq!(judge(false, sockets, &[]), Err(Incomplete));
}

#[test]
fn a_socket_of_any_name_whose_service_runs_a_runtime_is_judged() {
    // Another socket unit (an instance, say) starting docker.service.
    let sockets = format!(
        "{SHIPPED}\nId=api@blue.socket\nListen=[::]:2375 (Stream)\nTriggers=docker.service\n"
    );
    assert_eq!(judge(true, &sockets, &[sshd()]), Ok(false));
    // One whose own service runs dockerd or podman, as systemd resolved it:
    // the path comes whole from JSON, spaces, ` ;` and all.
    for path in [
        "/usr/bin/dockerd",
        "/opt/my dir/podman",
        "/opt/a ;b/dockerd",
    ] {
        let sockets = "Id=api.socket\nListen=[::]:2375 (Stream)\nTriggers=api.service\n";
        let services = [("api.service", exec_start(path, &["x"]))];
        assert_eq!(judge(false, sockets, &services), Ok(false), "{path}");
    }
    // An argument with a line break in another service's command changes
    // nothing: it is a JSON string, not a line of output.
    let services = [
        sshd(),
        (
            "api.service",
            exec_start("/usr/bin/socat", &["socat", "a\nb=c"]),
        ),
    ];
    let sockets =
        format!("{SHIPPED}\nId=api.socket\nListen=[::]:8080 (Stream)\nTriggers=api.service\n");
    assert_eq!(judge(true, &sockets, &services), Ok(true));
    // An `Accept=yes` socket names no service: an instance of its template
    // is asked about.
    let sockets = "Id=dapi.socket\nListen=[::]:2375 (Stream)\n";
    let probe = "dapi@ferrowarden-exec-check.service";
    assert_eq!(
        judge(
            false,
            sockets,
            &[(probe, exec_start("/usr/bin/dockerd", &["dockerd"]))]
        ),
        Ok(false)
    );
    assert_eq!(
        judge(
            false,
            sockets,
            &[(probe, exec_start("/usr/sbin/sshd", &["sshd", "-i"]))]
        ),
        Ok(true)
    );
    // An entry with no program, or another type, cannot be classified.
    let sockets = "Id=api.socket\nListen=[::]:2375 (Stream)\nTriggers=api.service\n";
    for bad in [
        r#"{"type":"a(sasbttttuii)","data":[[]]}"#,
        r#"{"type":"a(sasbttttuii)","data":[[7]]}"#,
        r#"{"type":"s","data":"x"}"#,
        "not json",
    ] {
        assert_eq!(
            judge(false, sockets, &[("api.service", bad.to_owned())]),
            Err(Incomplete),
            "{bad}"
        );
    }
    // A service systemd does not answer for: cannot be classified either.
    assert_eq!(judge(false, sockets, &[]), Err(Incomplete));
}

#[test]
fn fd_with_no_runtime_socket_or_no_systemd_cannot_be_judged() {
    let ssh_only = "Id=ssh.socket\nListen=[::]:22 (Stream)\nTriggers=ssh.service\n";
    assert_eq!(judge(true, ssh_only, &[sshd()]), Err(Incomplete));
    assert_eq!(judge(false, ssh_only, &[sshd()]), Ok(true));
    assert_eq!(judge(true, "", &[]), Err(Incomplete));
    assert_eq!(judge(false, "", &[]), Ok(true));
    assert_eq!(with_systemd(true, &not_booted()), Err(Incomplete));
    assert_eq!(with_systemd(false, &not_booted()), Ok(true));
}

#[test]
fn a_tool_that_fails_is_slow_or_is_missing_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let mut systemd = fake_systemd(dir.path(), SHIPPED, &[sshd()]);
    let script = systemd.systemctl[1].clone();
    // Missing on a host booted with systemd.
    let missing = Systemd {
        systemctl: Vec::new(),
        ..systemd.clone()
    };
    assert_eq!(with_systemd(false, &missing), Err(Incomplete));
    let missing = Systemd {
        busctl: Vec::new(),
        ..systemd.clone()
    };
    assert_eq!(with_systemd(false, &missing), Err(Incomplete));
    // Fails (no system bus, say).
    write_script(&script, "#!/bin/sh\nexit 1\n");
    assert_eq!(with_systemd(false, &systemd), Err(Incomplete));
    // Prints what is not `key=value`.
    write_script(&script, "#!/bin/sh\necho garbage\n");
    assert_eq!(with_systemd(false, &systemd), Err(Incomplete));
    systemd.timeout = Duration::from_millis(300);
    // Does not answer in time.
    write_script(&script, "#!/bin/sh\nexec sleep 10\n");
    let started = std::time::Instant::now();
    assert_eq!(with_systemd(false, &systemd), Err(Incomplete));
    assert!(started.elapsed() < Duration::from_secs(5));
    // Exits, but leaves a child holding its output open.
    write_script(&script, "#!/bin/sh\nsleep 10 &\nexit 0\n");
    let started = std::time::Instant::now();
    assert_eq!(with_systemd(false, &systemd), Err(Incomplete));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn one_deadline_bounds_the_whole_scan() {
    // Three services each answer in 0.4 s; the scan has 0.6 s in all, so
    // it runs out before the third, though no one call took that long.
    let dir = tempfile::tempdir().unwrap();
    let sockets = "Id=a.socket\nListen=[::]:1 (Stream)\nTriggers=a.service\n\nId=b.socket\nListen=[::]:2 (Stream)\nTriggers=b.service\n\nId=c.socket\nListen=[::]:3 (Stream)\nTriggers=c.service\n";
    let ssh = exec_start("/usr/sbin/sshd", &["sshd"]);
    let mut systemd = fake_systemd(
        dir.path(),
        sockets,
        &[
            ("a.service", ssh.clone()),
            ("b.service", ssh.clone()),
            ("c.service", ssh),
        ],
    );
    let busctl = systemd.busctl[0].clone();
    let body = fs::read_to_string(&busctl).unwrap();
    fs::write(&busctl, body.replace("cat ", "sleep 0.4\ncat ")).unwrap();
    systemd.timeout = Duration::from_millis(600);
    let started = std::time::Instant::now();
    assert_eq!(with_systemd(false, &systemd), Err(Incomplete));
    assert!(
        started.elapsed() < Duration::from_millis(1100),
        "{:?}",
        started.elapsed()
    );
    // With time enough, the same scan completes.
    systemd.timeout = Duration::from_secs(5);
    assert_eq!(with_systemd(false, &systemd), Ok(true));
}

#[test]
fn a_caller_that_hangs_up_stops_the_scan() {
    // systemctl would take 10 s and the scan may take 5; the caller hangs
    // up after 0.2 s, and the scan stops there.
    let dir = tempfile::tempdir().unwrap();
    let systemd = fake_systemd(dir.path(), SHIPPED, &[sshd()]);
    write_script(&systemd.systemctl[1], "#!/bin/sh\nexec sleep 10\n");
    let proc_root = dir.path().join("proc");
    fs::create_dir(&proc_root).unwrap();
    add_proc(&proc_root, 1, "init", &["/sbin/init"]);
    let started = std::time::Instant::now();
    let gone = || started.elapsed() > Duration::from_millis(200);
    assert_eq!(
        daemons_local_only(&proc_root, &dir.path().join("dj"), &systemd, &gone),
        Err(Incomplete)
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );

    // The same while it waits for output a descendant holds open after
    // systemctl itself has exited.
    write_script(&systemd.systemctl[1], "#!/bin/sh\nsleep 10 &\nexit 0\n");
    let started = std::time::Instant::now();
    let gone = || started.elapsed() > Duration::from_millis(200);
    assert_eq!(
        daemons_local_only(&proc_root, &dir.path().join("dj"), &systemd, &gone),
        Err(Incomplete)
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_tools_get_no_environment_of_the_run_users() {
    let dir = tempfile::tempdir().unwrap();
    let systemd = fake_systemd(dir.path(), SHIPPED, &[sshd()]);
    // Every child of this process inherits it unless its environment is
    // cleared; nothing else here reads it.
    std::env::set_var("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/not-the-bus");
    assert_eq!(with_systemd(false, &systemd), Ok(true));
    // Each tool records its own environment.
    for tool in ["systemctl", "busctl"] {
        let env = fs::read_to_string(dir.path().join(format!("systemd/env-{tool}"))).unwrap();
        assert!(!env.contains("DBUS_SYSTEM_BUS_ADDRESS"), "{tool}: {env}");
        assert!(env.contains("LC_ALL=C"), "{tool}: {env}");
    }
    let args = fs::read_to_string(dir.path().join("systemd/args")).unwrap();
    assert!(
        args.contains("show --no-pager --property=Id,Listen,Triggers -- *.socket"),
        "{args}"
    );
    assert!(
        args.contains("--system --json=short get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/ssh_2eservice org.freedesktop.systemd1.Service ExecStart"),
        "{args}"
    );
}

#[test]
fn unit_names_become_object_paths_as_systemd_writes_them() {
    assert_eq!(
        unit_object_path("docker.service"),
        "/org/freedesktop/systemd1/unit/docker_2eservice"
    );
    assert_eq!(
        unit_object_path("a-b@c.service"),
        "/org/freedesktop/systemd1/unit/a_2db_40c_2eservice"
    );
    assert_eq!(
        unit_object_path("1x.service"),
        "/org/freedesktop/systemd1/unit/_31x_2eservice"
    );
}
