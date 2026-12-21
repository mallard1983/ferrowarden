//! The container gate (#97, layer 1): what it refuses, what it lets through,
//! and the lists it is built from.

use super::*;
use crate::ssh::rules::{match_rule, Refusal, Rule, RuleSpec};
use crate::ssh::targets::{Source, Target, TargetSpec};
use crate::tls::Profile;
use russh::keys::{Algorithm, PrivateKey};

/// An argv from a line cut at white space.
fn words(line: &str) -> Vec<String> {
    line.split_whitespace().map(String::from).collect()
}

fn names() -> ProtectedNames {
    ProtectedNames::fixed()
}

fn refuses(line: &str) -> bool {
    check_request(&words(line), &names()).is_err()
}

#[track_caller]
fn assert_refused(line: &str) {
    assert!(refuses(line), "should be refused: {line}");
}

#[track_caller]
fn assert_passes(line: &str) {
    assert!(!refuses(line), "should pass: {line}");
}

fn spec(allow: &str) -> RuleSpec {
    RuleSpec {
        allow: allow.into(),
        kind: None,
        stdin: false,
        profile: None,
        reads: None,
        prepare: Vec::new(),
        bind_file: None,
        makes_bind_file: None,
        windows: Vec::new(),
    }
}

fn target(allows: &[&str]) -> Target {
    let pin = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let spec = TargetSpec {
        name: "t".into(),
        host: "t.lab".into(),
        port: 22,
        user: "agent".into(),
        key: "t_ssh".into(),
        host_keys: vec![pin.public_key().to_openssh().unwrap()],
        profile: None,
        rules: allows.iter().map(|a| spec(a)).collect(),
        protected_paths: Vec::new(),
        write_paths: Vec::new(),
        profiles: Default::default(),
    };
    Target::from_spec(&spec, Profile::Compatible, Source::Api, None).unwrap()
}

/// Every way to name a runtime and reach its verbs, as the words before the
/// verb.
const FORMS: &[&str] = &[
    "docker",
    "/usr/bin/docker",
    "docker container",
    "docker compose",
    "podman",
    "podman container",
    "nerdctl",
    "nerdctl container",
    "nerdctl compose",
    "docker-compose",
    "podman-compose",
];

// ── The lists are pinned ──────────────────────────────────────────────────────

#[test]
fn the_lists_are_pinned() {
    assert_eq!(
        RUNTIMES,
        [
            "docker",
            "podman",
            "nerdctl",
            "podman-compose",
            "docker-compose"
        ]
    );
    assert_eq!(GROUP_VERBS, ["compose", "container", "service"]);
    assert_eq!(SHELL_VERBS, ["unshare", "runlabel"]);
    assert_eq!(
        ENTER_VERBS,
        ["exec", "attach", "cp", "export", "commit", "debug"]
    );
    assert_eq!(CREATE_VERBS, ["run", "create"]);
    assert_eq!(
        NAMESPACE_OPTIONS,
        ["pid", "ipc", "network", "net", "uts", "userns"]
    );
    assert_eq!(
        PROTECTED_WORDS,
        ["ferrowarden", "vaultwarden", "openbao", "bao", "vault"]
    );
}

// ── Every verb, every runtime ─────────────────────────────────────────────────

#[test]
fn every_enter_verb_of_every_runtime_form_refuses_a_protected_container() {
    for form in FORMS {
        for verb in ENTER_VERBS {
            let line = if *verb == "cp" {
                format!("{form} {verb} ferrowarden:/data/x /tmp/x")
            } else {
                format!("{form} {verb} ferrowarden sh")
            };
            assert_refused(&line);
            // Options of the verb before the container.
            if *verb == "exec" {
                assert_refused(&format!("{form} {verb} -it -u root -e A=b ferrowarden sh"));
                assert_refused(&format!("{form} {verb} -uroot -w /x ferrowarden sh"));
            }
            // And a benign container is not touched.
            let benign = if *verb == "cp" {
                format!("{form} {verb} web:/data/x /tmp/x")
            } else {
                format!("{form} {verb} web sh")
            };
            assert_passes(&benign);
        }
    }
}

#[test]
fn global_options_in_any_order_and_form_are_skipped() {
    for line in [
        "docker -H tcp://x:2375 --context c exec ferrowarden sh",
        "docker --context c -H tcp://x:2375 exec ferrowarden sh",
        "docker --host=tcp://x:2375 --config=/c --log-level=debug exec ferrowarden sh",
        "docker -Htcp://x:2375 exec ferrowarden sh",
        "docker -H=tcp://x:2375 exec ferrowarden sh",
        "docker -D --tls --tlsverify --tlscacert /a --tlscert /b --tlskey /c exec ferrowarden",
        "docker -l debug -c ctx exec ferrowarden",
        "docker -H x compose -f a.yml -p proj --profile p exec ferrowarden sh",
        "docker --context c compose --project-directory /d --env-file=/e exec ferrowarden",
        "docker compose --ansi never --parallel 2 --progress plain cp ferrowarden:/x /y",
        "docker -H x container exec ferrowarden sh",
        "podman --connection c --url u --identity /k --root /r --runroot /rr exec ferrowarden",
        "podman --remote --log-level=debug container exec ferrowarden",
        "podman -c c exec ferrowarden",
        "nerdctl -n k8s.io -a /run/x.sock --namespace=n exec ferrowarden",
        "nerdctl --debug-full --insecure-registry compose -f x exec ferrowarden",
        "docker-compose -f a.yml -p p --env-file e exec ferrowarden sh",
        "podman-compose -f a.yml --podman-path /p -t 1podfw exec ferrowarden sh",
        "podman-compose --in-pod false exec ferrowarden sh",
    ] {
        assert_refused(line);
        // The same line for a container that is not protected passes.
        assert_passes(&line.replace("ferrowarden", "web"));
    }
}

#[test]
fn an_unknown_option_before_the_verb_refuses_the_request() {
    for line in [
        "docker --whatever ps",
        "docker --whatever exec web ls",
        "docker -Z ps",
        "docker -H x --unknown value exec web",
        "docker compose --unknown x exec web ls",
        "podman --nope exec web",
        "nerdctl --nope container exec web",
        "docker-compose --nope ps",
        "docker --",
        // A value-taking option the table misses could swallow the verb.
        "docker --newopt exec ferrowarden",
    ] {
        assert_refused(line);
    }
    // No verb at all, or only known options: nothing to refuse.
    for line in [
        "docker",
        "docker --version",
        "docker -v",
        "docker --help",
        "podman --remote ps",
    ] {
        assert_passes(line);
    }
}

#[test]
fn an_unknown_option_before_the_container_refuses_an_enter_verb() {
    for line in [
        "docker exec --nope web ls",
        "docker exec -Z web ls",
        "docker attach --nope web",
        "docker cp --nope web:/x /y",
        "docker export --nope web",
        "docker commit --nope web img",
        "docker debug --nope web",
        "podman exec --latest ls",
        "podman exec -l ls",
        "docker compose exec --nope web ls",
    ] {
        assert_refused(line);
    }
    // After the container, the words are the command's own.
    assert_passes("docker exec web ls --nope -Z");
    assert_passes("docker exec -it web sh -c echo");
    // `--` ends the options.
    assert_refused("docker exec -it -- ferrowarden sh");
    assert_passes("docker exec -it -- web sh");
}

// ── Names ─────────────────────────────────────────────────────────────────────

#[test]
fn protected_names_are_found_in_every_spelling() {
    for name in [
        "ferrowarden",
        "FERROWARDEN",
        "Ferrowarden",
        "/ferrowarden",
        "vaultwarden",
        "VaultWarden",
        "openbao",
        "bao",
        "vault",
        "stack-vaultwarden-1",
        "stack_ferrowarden_1",
        "ferrowarden-kv-1",
        "myvault",
        "vault-ui",
        "my.openbao.svc",
        // The services and volumes of the shipped compose files.
        "traefik",
        "stack-traefik-1",
        "internal-certs",
        "kv-server",
        "mock-api",
        "notify-sink",
        "internal-pki",
        "kv-seed-prep",
        "proj_internal-ca-public",
    ] {
        assert!(names().is_protected(name), "{name}");
        assert_refused(&format!("docker exec {name} sh"));
        assert_refused(&format!("docker compose exec {name} sh"));
    }
    for name in [
        "web",
        "db",
        "app-1",
        "grafana",
        "traefiker",
        "nginx",
        "my-api",
        "kv",
        "seed",
    ] {
        assert!(!names().is_protected(name), "{name}");
        assert_passes(&format!("docker exec {name} sh"));
    }
}

#[test]
fn the_vault_endpoint_host_is_protected() {
    let names = ProtectedNames::from_urls([
        "https://pw.example.com:8443/x",
        "https://secrets.internal:8200",
    ]);
    for name in [
        "pw",
        "PW.example.com",
        "stack-pw-1",
        "secrets",
        "secrets.internal",
    ] {
        assert!(names.is_protected(name), "{name}");
        assert!(
            check_request(&words(&format!("docker exec {name} sh")), &names).is_err(),
            "{name}"
        );
    }
    for name in ["pwn", "web", "example", "internal"] {
        assert!(!names.is_protected(name), "{name}");
    }
    // Addresses, `localhost` and what is not a URL add nothing.
    let none = ProtectedNames::from_urls([
        "https://127.0.0.1:8443",
        "http://[::1]:8200",
        "https://localhost",
        "https://192.168.1.5",
        "",
        "not a url",
    ]);
    assert_eq!(none, ProtectedNames::fixed());
    assert!(!none.is_protected("127"));
    assert!(!none.is_protected("localhost"));
    // The default test endpoint, `https://vaultwarden`, is a fixed word too.
    assert!(ProtectedNames::from_urls(["https://vaultwarden"]).is_protected("vaultwarden"));
}

// ── cp ────────────────────────────────────────────────────────────────────────

#[test]
fn cp_checks_both_operands_and_only_container_parts() {
    for line in [
        "docker cp ferrowarden:/data/x /tmp/x",
        "docker cp /tmp/x ferrowarden:/data/x",
        "docker cp -a /tmp/x ferrowarden:/data/x",
        "docker cp /tmp/x -L ferrowarden:/data/x",
        "docker cp -- /tmp/x ferrowarden:/data/x",
        "docker cp web:/x vaultwarden:/y",
        "docker compose cp ferrowarden:/x /tmp/y",
        "docker compose cp --index 2 /tmp/y vaultwarden:/x",
        "docker container cp ferrowarden:/x -",
    ] {
        assert_refused(line);
    }
    for line in [
        "docker cp web:/x /tmp/x",
        "docker cp /tmp/x web:/x",
        // A local path that holds a protected word is not a container.
        "docker cp web:/x /srv/ferrowarden/x",
        "docker cp /srv/vault/x web:/x",
        "docker cp web:/ferrowarden/x /tmp/x",
        "docker cp - web:/x",
    ] {
        assert_passes(line);
    }
}

// ── run and create ────────────────────────────────────────────────────────────

#[test]
fn run_and_create_may_not_share_a_protected_container_or_volume() {
    for form in [
        "docker",
        "docker container",
        "podman",
        "nerdctl",
        "podman container",
    ] {
        for verb in CREATE_VERBS {
            for tail in [
                "--volumes-from ferrowarden alpine sh",
                "--volumes-from=ferrowarden:ro alpine sh",
                "-d --rm --volumes-from vaultwarden alpine",
                "-v ferrowarden-keys:/d alpine",
                "-v=ferrowarden-keys:/d alpine",
                "-vferrowarden-keys:/d alpine",
                "-itv ferrowarden-keys:/d alpine",
                "-it -v vaultwarden-data:/d:ro alpine",
                "--volume ferrowarden-keys:/d alpine",
                "--volume=vaultwarden-data:/d alpine",
                "-v /srv/ferrowarden/keys:/d alpine",
                "--mount type=volume,source=ferrowarden-keys,target=/d alpine",
                "--mount=type=volume,src=vaultwarden-data,dst=/d alpine",
                "--mount type=bind,source=/srv/vaultwarden,target=/d alpine",
                "--mount target=/d,SOURCE=ferrowarden-keys alpine",
                "--pid container:ferrowarden alpine",
                "--pid=container:ferrowarden alpine",
                "--ipc container:vaultwarden alpine",
                "--network container:ferrowarden alpine",
                "--network=container:openbao alpine",
                "--net container:vault alpine",
                "--uts container:ferrowarden alpine",
                "--userns=container:ferrowarden alpine",
                // After the image, hidden behind other words.
                "-e A=b --name n --volumes-from ferrowarden alpine ls",
                "alpine ls --volumes-from ferrowarden",
            ] {
                assert_refused(&format!("{form} {verb} {tail}"));
            }
        }
    }
    for line in [
        "docker run -v data:/d alpine",
        "docker run -itv data:/d alpine sh",
        "docker run --rm --volumes-from web alpine",
        "docker run --mount type=volume,source=data,target=/d alpine",
        "docker run --network host alpine",
        "docker run --network=container:web alpine",
        "docker run --pid container:web alpine",
        "docker run --pid host alpine",
        "docker run -v /var/run/x:/x -p 80:80 -e A=b alpine",
        "docker create --name web -v data:/d alpine",
        "docker run -v /data alpine",
        "docker run alpine ls /",
    ] {
        assert_passes(line);
    }
}

#[test]
fn a_swarm_service_a_pod_and_podman_unshare_are_read_too() {
    for line in [
        "docker service create --mount type=volume,source=ferrowarden-keys,target=/d alpine",
        "docker service create --name web --mount=src=vaultwarden-data,dst=/d alpine",
        "docker service create -e A=b alpine ls --mount source=ferrowarden-keys,target=/d",
        "docker service update --mount-add type=volume,source=ferrowarden-keys,target=/d web",
        "docker service update --mount-add=src=vaultwarden-data,dst=/d web",
        "docker -H unix:///x service create --mount source=vault,target=/d alpine",
        "podman run --pod ferrowarden alpine sh",
        "podman run --pod=vaultwarden-pod alpine sh",
        "podman create --pod new:vault alpine",
        "podman container run --pod ferrowarden alpine",
        "podman unshare cat /home/u/.local/share/containers/x",
        "podman unshare",
        "podman --root /x unshare ls",
        "podman runlabel install img",
        "podman container runlabel run img",
    ] {
        assert_refused(line);
    }
    for line in [
        "docker service create --mount type=volume,source=data,target=/d alpine",
        "docker service update --mount-add src=data,dst=/d web",
        "docker service ls",
        "docker service logs web",
        "podman run --pod web alpine sh",
    ] {
        assert_passes(line);
    }
}

#[test]
fn compose_run_refuses_a_protected_service_and_its_options() {
    for line in [
        "docker compose run ferrowarden sh",
        "docker compose run --rm -e A=b -u root --no-deps ferrowarden sh",
        "docker compose run -v ferrowarden-keys:/d web sh",
        "docker compose run --volume=vaultwarden-data:/d web sh",
        "docker compose -f x.yml run --rm --entrypoint sh vaultwarden",
        "docker-compose run -T vaultwarden sh",
        "podman-compose run --rm vaultwarden sh",
        "nerdctl compose run ferrowarden",
        "docker compose run --nope web sh",
    ] {
        assert_refused(line);
    }
    for line in [
        "docker compose run web sh",
        "docker compose run --rm -e A=b -u root web sh",
        "docker compose run -v data:/d web sh",
        "docker compose up -d",
        "docker compose ps",
        "docker compose logs ferrowarden",
    ] {
        assert_passes(line);
    }
}

// ── nsenter ───────────────────────────────────────────────────────────────────

#[test]
fn nsenter_with_a_target_is_refused_in_every_form() {
    for line in [
        "nsenter -t 1234 -m sh",
        "nsenter -t1234 -m sh",
        "nsenter -m -t 1234 sh",
        "nsenter -mt 1234 sh",
        "nsenter --target 1234 sh",
        "nsenter --target=1234 --mount sh",
        "nsenter --targe=1234 sh",
        "nsenter --t=1234 sh",
        "/usr/bin/nsenter -a -t 1 sh",
        "nsenter -S 0 -t 1 sh",
    ] {
        assert_refused(line);
    }
    // Without a target the gate says nothing (the hard-coded list refuses
    // `nsenter` as a program that runs programs).
    assert_passes("nsenter --help");
    assert_passes("nsenter -- sh -t");
}

// ── Other programs ────────────────────────────────────────────────────────────

#[test]
fn benign_commands_pass() {
    for line in [
        "docker ps",
        "docker ps -a --format {{.Names}}",
        "docker logs web",
        "docker logs --tail 50 ferrowarden",
        "docker inspect web",
        "docker exec web ls",
        "docker exec -it web sh",
        "docker run -v data:/d alpine",
        "docker run --rm alpine echo hi",
        "docker compose up -d",
        "docker compose ps",
        "docker compose -f a.yml exec web ls",
        "docker compose logs web",
        "docker container ls",
        "docker image ls",
        "docker volume ls",
        "podman ps",
        "podman exec web ls",
        "nerdctl ps",
        "ls -l /srv",
        "cat /etc/hostname",
        "git log",
        "echo docker exec ferrowarden",
        "kubectl get pods",
        "terraform plan",
    ] {
        assert_passes(line);
    }
}

// ── Rules, when saved ─────────────────────────────────────────────────────────

#[test]
fn a_rule_that_names_a_protected_container_is_refused_when_saved() {
    for allow in [
        "docker exec ferrowarden **",
        "docker exec -it vaultwarden sh",
        "docker -H x exec ferrowarden **",
        "docker compose exec vaultwarden **",
        "docker cp ferrowarden:/x *",
        "docker cp * vaultwarden:/x",
        "docker run --volumes-from ferrowarden **",
        "docker run -v ferrowarden-keys:/d **",
        "docker run --pid container:vaultwarden **",
        "docker compose run ferrowarden **",
        "podman container exec openbao **",
        "nsenter -t 1 **",
        "nsenter --target=1 -m",
    ] {
        let err = Rule::compile(&spec(allow)).expect_err(allow);
        assert!(err.contains("never allows"), "{allow}: {err}");
        assert!(
            !err.contains("ferrowarden") && !err.contains("vaultwarden"),
            "{err}"
        );
    }
    // A wildcard where the name would be is allowed: the request is checked.
    // (`exec`, `attach`, `debug` and `cp` are refused for every container by
    // the hard-coded list, so no rule that allows them can be saved at all.)
    for allow in [
        "docker run **",
        "docker run --volumes-from * alpine",
        "docker compose run * **",
        "docker export *",
        "docker logs ferrowarden",
        "docker ps",
    ] {
        Rule::compile(&spec(allow)).unwrap_or_else(|e| panic!("{allow}: {e}"));
    }
}

#[test]
fn the_reason_is_fixed_text_that_holds_nothing_of_a_request() {
    let err = Rule::compile(&spec("docker exec ferrowarden **")).unwrap_err();
    assert!(err.contains("protected container"), "{err}");
    assert!(!PROTECTED.contains("{"));
    assert_eq!(
        check_request(&words("docker exec ferrowarden"), &names()),
        Err(PROTECTED)
    );
}

// ── As match_rule decides ─────────────────────────────────────────────────────

#[test]
fn the_gate_comes_first_whatever_the_rules_say() {
    let t = target(&["docker **", "cat **"]);
    let fixed = ProtectedNames::fixed();
    for line in [
        "docker exec ferrowarden sh",
        "docker compose exec vaultwarden sh",
        "docker run --volumes-from ferrowarden alpine",
        "docker cp ferrowarden:/x /tmp/x",
        // Also refused by the hard-coded list: the gate is the answer.
        "nsenter -t 1 -m sh",
    ] {
        assert_eq!(
            match_rule(&t, &words(line), false, &fixed).unwrap_err(),
            Refusal::ProtectedContainer,
            "{line}"
        );
        // With stdin too.
        assert_eq!(
            match_rule(&t, &words(line), true, &fixed).unwrap_err(),
            Refusal::ProtectedContainer,
            "{line}"
        );
    }
    // A benign one reaches the rules.
    assert!(match_rule(&t, &words("docker logs web"), false, &fixed).is_ok());
    assert!(match_rule(&t, &words("docker run -v data:/d alpine"), false, &fixed).is_ok());
    // `exec` on a container that is not protected is still the hard-coded
    // list's: no rule can run a command inside any container.
    assert!(matches!(
        match_rule(&t, &words("docker exec web ls"), false, &fixed),
        Err(Refusal::Forbidden(_))
    ));
    assert!(match_rule(&t, &words("docker ps"), false, &fixed).is_ok());
    // No rule is still no rule, and the hard-coded list still applies.
    assert_eq!(
        match_rule(&target(&["ls"]), &words("docker logs web"), false, &fixed).unwrap_err(),
        Refusal::NoRule
    );
    assert!(matches!(
        match_rule(&t, &words("kubectl exec web ls"), false, &fixed).unwrap_err(),
        Refusal::Forbidden(_)
    ));
    // The vault host from the configuration reaches match_rule.
    let host = ProtectedNames::from_urls(["https://pw.example.com"]);
    assert_eq!(
        match_rule(
            &t,
            &words("docker run --volumes-from pw alpine"),
            false,
            &host
        )
        .unwrap_err(),
        Refusal::ProtectedContainer
    );
    assert!(match_rule(
        &t,
        &words("docker run --volumes-from pw alpine"),
        false,
        &fixed
    )
    .is_ok());
}

// ── The deployment's own names ────────────────────────────────────────────────

/// The services, `container_name`s and named volumes of a compose file.
fn compose_names(text: &str) -> Vec<String> {
    let doc: serde_norway::Value = serde_norway::from_str(text).expect("a compose file");
    let mut found = Vec::new();
    for section in ["services", "volumes"] {
        let Some(map) = doc.get(section).and_then(|v| v.as_mapping()) else {
            continue;
        };
        for (name, body) in map {
            found.push(name.as_str().expect("a name").to_string());
            if let Some(container) = body.get("container_name").and_then(|c| c.as_str()) {
                found.push(container.to_string());
            }
        }
    }
    found
}

#[test]
fn every_name_in_the_shipped_compose_files_is_protected() {
    let files = [
        (
            "docker-compose.yml",
            include_str!("../../../../docker-compose.yml"),
        ),
        (
            "docker-compose.test.yml",
            include_str!("../../../../docker-compose.test.yml"),
        ),
        (
            "docker-compose.test-tls.yml",
            include_str!("../../../../docker-compose.test-tls.yml"),
        ),
    ];
    for (file, text) in files {
        let found = compose_names(text);
        assert!(!found.is_empty(), "{file} has no names");
        for name in found {
            assert!(
                DEPLOYMENT_NAMES.contains(&name.as_str()),
                "{file}: `{name}` is not in DEPLOYMENT_NAMES (src/ssh/rules/containers.rs): add it"
            );
            assert!(names().is_protected(&name), "{file}: {name}");
            assert!(
                names().is_protected(&format!("proj-{name}-1")),
                "{file}: {name}"
            );
        }
    }
}

#[test]
fn the_services_and_volumes_that_hold_the_secrets_are_labelled() {
    // The label that marks them for the runtime's own listing and for the
    // wrapper on the host (#98).
    let has_label = |body: &serde_norway::Value| {
        body.get("labels")
            .and_then(|l| l.get("ferrowarden.protected"))
            .and_then(|v| v.as_str())
            == Some("true")
    };
    for (file, text) in [
        (
            "docker-compose.yml",
            include_str!("../../../../docker-compose.yml"),
        ),
        (
            "docker-compose.test.yml",
            include_str!("../../../../docker-compose.test.yml"),
        ),
        (
            "docker-compose.test-tls.yml",
            include_str!("../../../../docker-compose.test-tls.yml"),
        ),
        (
            "examples/kv/docker-compose.yml",
            include_str!("../../../../examples/kv/docker-compose.yml"),
        ),
    ] {
        let doc: serde_norway::Value = serde_norway::from_str(text).unwrap();
        let mut labelled = 0;
        let services = doc.get("services").and_then(|s| s.as_mapping());
        for (name, body) in services.into_iter().flatten() {
            let name = name.as_str().unwrap();
            if name.starts_with("ferrowarden") || name == "vaultwarden" || name == "kv-server" {
                assert!(has_label(body), "{file}: service {name} lacks the label");
                labelled += 1;
            }
        }
        let volumes = doc.get("volumes").and_then(|s| s.as_mapping());
        for (name, body) in volumes.into_iter().flatten() {
            let name = name.as_str().unwrap();
            if name.starts_with("ferrowarden")
                || name.starts_with("vaultwarden-") && name != "vaultwarden-tls"
                || name == "kv-server-data"
            {
                assert!(has_label(body), "{file}: volume {name} lacks the label");
                labelled += 1;
            }
        }
        assert!(labelled > 0, "{file}: nothing is labelled");
    }
}

#[test]
fn a_whole_word_match_is_found_after_an_overlapping_one_that_is_not() {
    // `match_indices` would give only the first `a-a` of `xa-a-a`, which is
    // not whole; the one that starts two characters later is.
    assert!(has_whole("xa-a-a", "a-a"));
    assert!(has_whole("stack-a-a-1", "a-a"));
    assert!(!has_whole("xa-a-ax", "a-a"));
    assert!(has_whole("stack-traefik-1", "traefik"));
    assert!(!has_whole("traefiker", "traefik"));
    assert!(!has_whole("anything", ""));
    // A configured host that overlaps itself is still found.
    let names = ProtectedNames::from_urls(["https://a-a.example"]);
    assert!(names.is_protected("xa-a-a"));
    assert_eq!(
        check_request(&words("docker run --volumes-from xa-a-a alpine"), &names),
        Err(PROTECTED)
    );
}

#[test]
fn a_mount_is_read_as_the_runtime_reads_its_csv() {
    for line in [
        "docker run --mount type=volume,\"source=ferrowarden-keys\",target=/x alpine",
        "docker run --mount \"src=vaultwarden-data\" alpine",
        "docker run --mount \"type=volume\",\"source=openbao\",\"target=/x\" alpine",
        "docker run --mount type=volume,\"source=ferrowarden-keys\"\"\",target=/x alpine",
        // What the reader refuses is refused here too.
        "docker run --mount type=volume,so\"urce=x alpine",
        "docker run --mount \"source=x alpine",
        "docker run --mount \"source=x\"y alpine",
    ] {
        assert_refused(line);
    }
    for line in [
        "docker run --mount type=volume,source=data,target=/x alpine",
        "docker run --mount \"type=bind\",\"source=/srv/app\",target=/app alpine",
        "docker run --mount type=volume,\"source=a,b\",target=/x alpine",
    ] {
        assert_passes(line);
    }
}

#[test]
fn a_compose_project_named_like_something_protected_is_refused() {
    for form in [
        "docker compose",
        "nerdctl compose",
        "docker-compose",
        "podman-compose",
    ] {
        for opt in [
            "-p vaultwarden",
            "-pvaultwarden",
            "--project-name vault",
            "--project-name=openbao",
            "-f a.yml -p my-vault",
            "--verbose -p ferrowarden",
        ] {
            assert_refused(&format!("{form} {opt} run web"));
            assert_refused(&format!("{form} {opt} ps"));
        }
        assert_passes(&format!("{form} -p app run web"));
        assert_passes(&format!("{form} --project-name=app up -d"));
        // `-f`'s value is not a project name.
        assert_passes(&format!("{form} -f vault.yml -p app ps"));
    }
    // `docker-compose -vp NAME`: `-v` is a boolean letter before it.
    assert_refused("docker-compose -vp vault ps");
}
