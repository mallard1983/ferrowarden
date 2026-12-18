//! Targets: every refusal, the file, the lock, and the two sources. All keys
//! are made at run time.

use super::*;
use crate::ssh::rules::RuleSpec;

use russh::keys::ssh_key::private::RsaKeypair;
use russh::keys::{Algorithm, EcdsaCurve, PrivateKey};

// ── Keys and specs ────────────────────────────────────────────────────────────

fn generate(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), algorithm).unwrap()
}

fn ed25519() -> PublicKey {
    generate(Algorithm::Ed25519).public_key().clone()
}

fn p384() -> PublicKey {
    generate(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    })
    .public_key()
    .clone()
}

fn mldsa87() -> PublicKey {
    generate(Algorithm::MlDsa87P384).public_key().clone()
}

fn rsa2048() -> PublicKey {
    PrivateKey::from(RsaKeypair::random(&mut rand::rng(), 2048).unwrap())
        .public_key()
        .clone()
}

/// A pin as an operator pastes it: the key and a comment.
fn line(key: &PublicKey) -> String {
    format!("{} root@lab", key.to_openssh().unwrap())
}

fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

fn spec(name: &str, host: &str, user: &str, pin: &PublicKey) -> TargetSpec {
    TargetSpec {
        name: name.to_string(),
        host: host.to_string(),
        port: 22,
        user: user.to_string(),
        key: "docker1_ssh".to_string(),
        host_keys: vec![line(pin)],
        profile: None,
        rules: vec![],
        protected_paths: vec![],
        write_paths: Vec::new(),
        profiles: Default::default(),
    }
}

fn make(spec: &TargetSpec, class: Profile) -> Result<Target, String> {
    Target::from_spec(spec, class, Source::Api, None)
}

fn refused(spec: &TargetSpec, class: Profile) -> String {
    make(spec, class).expect_err("the spec should be refused")
}

fn memory_store(class: Profile) -> TargetStore {
    TargetStore::new(None, class, &[])
}

fn file_store(dir: &tempfile::TempDir) -> TargetStore {
    TargetStore::new(
        Some(dir.path().join("ssh_targets.json")),
        Profile::Compatible,
        &[],
    )
}

fn patch_of(f: impl FnOnce(&mut TargetPatch)) -> TargetPatch {
    let mut patch = TargetPatch::default();
    f(&mut patch);
    patch
}

// ── Names, hosts, users, key items ────────────────────────────────────────────

#[test]
fn names_follow_the_rule_of_approver_names() {
    for good in ["a", "docker1-ro", "Lab_2.x", &"x".repeat(64)] {
        assert!(valid_name(good), "{good}");
    }
    for bad in [
        "",
        " ",
        "a b",
        "a/b",
        "a:b",
        "é",
        "a\nb",
        "..",
        &"x".repeat(65),
    ] {
        assert!(!valid_name(bad), "{bad:?}");
    }
    assert_eq!(name_for_event("docker1"), "docker1");
    assert_eq!(name_for_event("a b\n"), "invalid");
    let key = ed25519();
    assert!(refused(&spec("a b", "h.lab", "agent", &key), Profile::Compatible).contains("name"));
}

#[test]
fn hosts_are_stored_in_one_form() {
    let key = ed25519();
    for (given, stored) in [
        ("Docker1.Lab", "docker1.lab"),
        ("docker1.lab.", "docker1.lab"),
        ("localhost", "localhost"),
        ("10.0.0.5", "10.0.0.5"),
        ("127.0.0.1", "127.0.0.1"),
        ("[::1]", "::1"),
        ("fd00::5", "fd00::5"),
        // Every spelling of an address is stored as the parser prints it.
        ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
        ("[2001:DB8::1]", "2001:db8::1"),
        ("a-b.c1", "a-b.c1"),
    ] {
        let t = make(&spec("t", given, "agent", &key), Profile::Compatible).unwrap();
        assert_eq!(t.host, stored, "{given}");
    }
}

#[test]
fn what_is_not_a_host_is_refused() {
    let key = ed25519();
    let long_label = format!("{}.lab", "x".repeat(64));
    let long_name = vec!["x".repeat(60); 5].join(".");
    for bad in [
        "",
        " ",
        " docker1",
        "docker1 ",
        "a b",
        "docker1:22",
        "agent@docker1",
        "docker1/x",
        "ex_ample.lab",
        "-a.lab",
        "a-.lab",
        "a..lab",
        ".lab",
        "docker1\n",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "1.2.3.4.5",
        "10.0.0",
        "é.lab",
        &long_label,
        &long_name,
    ] {
        let why = refused(&spec("t", bad, "agent", &key), Profile::Compatible);
        assert!(why.contains("host"), "{bad:?}: {why}");
    }
}

#[test]
fn a_port_is_1_to_65535_and_22_by_default() {
    let key = ed25519();
    let mut s = spec("t", "h.lab", "agent", &key);
    s.port = 0;
    assert!(refused(&s, Profile::Compatible).contains("port"));
    s.port = 65535;
    assert_eq!(make(&s, Profile::Compatible).unwrap().port, 65535);
    let parsed: TargetSpec = serde_json::from_value(serde_json::json!({
        "name": "t", "host": "h.lab", "user": "agent", "key": "k",
        "host_keys": [line(&key)],
    }))
    .unwrap();
    assert_eq!(parsed.port, DEFAULT_PORT);
    assert_eq!(parsed.profile, None);
}

#[test]
fn a_user_is_a_plain_login_name_and_never_root() {
    let key = ed25519();
    for good in ["agent", "agent-ro", "_svc", "a.b", "A1", &"u".repeat(32)] {
        assert!(
            make(&spec("t", "h.lab", good, &key), Profile::Compatible).is_ok(),
            "{good}"
        );
    }
    for bad in [
        "",
        "1agent",
        "-a",
        "a b",
        "a:b",
        "a@b",
        "a/b",
        "é",
        "a\n",
        &"u".repeat(33),
    ] {
        let why = refused(&spec("t", "h.lab", bad, &key), Profile::Compatible);
        assert!(why.contains("user"), "{bad:?}: {why}");
    }
    for root in ["root", "Root", "ROOT"] {
        let why = refused(&spec("t", "h.lab", root, &key), Profile::Compatible);
        assert!(why.contains("never logs in as root"), "{root}: {why}");
    }
}

#[test]
fn the_key_item_is_a_visible_name() {
    let key = ed25519();
    for good in ["docker1_ssh", "Docker1 SSH key", &"k".repeat(128)] {
        let mut s = spec("t", "h.lab", "agent", &key);
        s.key = good.to_string();
        assert!(make(&s, Profile::Compatible).is_ok(), "{good}");
    }
    for bad in ["", " k", "k ", "k\n", "k\u{0}", &"k".repeat(129)] {
        let mut s = spec("t", "h.lab", "agent", &key);
        s.key = bad.to_string();
        assert!(refused(&s, Profile::Compatible).contains("key"), "{bad:?}");
    }
}

// ── Pins ──────────────────────────────────────────────────────────────────────

#[test]
fn a_pin_is_parsed_and_its_comment_dropped() {
    let key = ed25519();
    let t = make(&spec("t", "h.lab", "agent", &key), Profile::Compatible).unwrap();
    assert_eq!(t.pins, vec![key.clone()]);
    assert_eq!(t.host_key_lines(), vec![key.to_openssh().unwrap()]);
    assert!(!t.host_key_lines()[0].contains("root@lab"));
    assert_eq!(t.fingerprints(), vec![fingerprint(&key)]);
    assert!(t.fingerprints()[0].starts_with("SHA256:"));
}

#[test]
fn bad_pin_text_is_refused_without_being_repeated() {
    let key = ed25519();
    let private = generate(Algorithm::Ed25519)
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let private_body = private.lines().nth(1).unwrap().to_string();
    let multi = format!(
        "{}\n{}",
        key.to_openssh().unwrap(),
        key.to_openssh().unwrap()
    );
    for bad in [
        "".to_string(),
        "ssh-ed25519".to_string(),
        "ssh-ed25519 notbase64!!".to_string(),
        "ssh-ed25519 AAAA".to_string(),
        "docker1 ssh-ed25519 AAAA".to_string(),
        format!("host {}", key.to_openssh().unwrap()),
        "x".repeat(MAX_PIN_LEN + 1),
        multi,
        private,
    ] {
        let mut s = spec("t", "h.lab", "agent", &key);
        s.host_keys = vec![bad];
        let why = refused(&s, Profile::Compatible);
        assert!(
            why.contains("host_keys[0] is not an OpenSSH public key line"),
            "{why}"
        );
        // Nothing of the text comes back: it may have been a private key.
        assert!(!why.contains(&private_body), "{why}");
    }
}

#[test]
fn at_least_one_pin_and_not_more_than_the_limit_and_no_repeats() {
    let key = ed25519();
    let mut s = spec("t", "h.lab", "agent", &key);
    s.host_keys = vec![];
    assert!(refused(&s, Profile::Compatible).contains("at least one"));

    s.host_keys = (0..=MAX_PINS).map(|_| line(&ed25519())).collect();
    assert!(refused(&s, Profile::Compatible).contains("more than"));
    s.host_keys.truncate(MAX_PINS);
    assert_eq!(make(&s, Profile::Compatible).unwrap().pins.len(), MAX_PINS);

    // The same key twice, once with a comment and once without.
    s.host_keys = vec![line(&key), key.to_openssh().unwrap()];
    let why = refused(&s, Profile::Compatible);
    assert!(
        why.contains("repeats") && why.contains(&fingerprint(&key)),
        "{why}"
    );
}

#[test]
fn more_than_one_pin_of_different_types_is_kept_in_order() {
    let (a, b) = (ed25519(), p384());
    let mut s = spec("t", "h.lab", "agent", &a);
    s.host_keys = vec![line(&a), line(&b)];
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.pins, vec![a, b]);
}

// ── Profiles ──────────────────────────────────────────────────────────────────

#[test]
fn strictness_runs_compatible_cnsa1_cnsa2() {
    use Profile::*;
    assert!(strictness(Compatible) < strictness(Cnsa1));
    assert!(strictness(Cnsa1) < strictness(Cnsa2));
    for class in [Compatible, Cnsa1, Cnsa2] {
        assert_eq!(effective_profile(class, None), class);
        for own in [Compatible, Cnsa1, Cnsa2] {
            let want = if strictness(own) > strictness(class) {
                own
            } else {
                class
            };
            assert_eq!(effective_profile(class, Some(own)), want);
        }
    }
}

#[test]
fn a_profile_lower_than_the_class_is_refused() {
    let key = p384();
    for (class, own) in [
        (Profile::Cnsa1, Profile::Compatible),
        (Profile::Cnsa2, Profile::Compatible),
        (Profile::Cnsa2, Profile::Cnsa1),
    ] {
        let mut s = spec("t", "h.lab", "agent", &key);
        s.profile = Some(own);
        let why = refused(&s, class);
        assert!(
            why.contains(own.name()) && why.contains(class.name()) && why.contains("lower"),
            "{why}"
        );
    }
}

#[test]
fn the_same_or_a_stricter_profile_is_accepted_and_the_effective_one_is_the_stricter() {
    let key = p384();
    let mut s = spec("t", "h.lab", "agent", &key);
    s.profile = Some(Profile::Cnsa1);
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.profile, Some(Profile::Cnsa1));
    assert_eq!(t.effective_profile(Profile::Compatible), Profile::Cnsa1);
    // Equal to the class is fine, and stays as written.
    let t = make(&s, Profile::Cnsa1).unwrap();
    assert_eq!(t.effective_profile(Profile::Cnsa1), Profile::Cnsa1);
    // No profile of its own: the class's.
    let t = make(&spec("t", "h.lab", "agent", &key), Profile::Cnsa1).unwrap();
    assert_eq!(t.profile, None);
    assert_eq!(t.effective_profile(Profile::Cnsa1), Profile::Cnsa1);
}

#[test]
fn a_pin_the_effective_profile_does_not_allow_is_refused_with_its_fingerprint() {
    // cnsa1 allows ECDSA P-384 and RSA of 3072 or 4096 bits.
    let weak_rsa = rsa2048();
    let why = refused(&spec("t", "h.lab", "agent", &weak_rsa), Profile::Cnsa1);
    assert!(
        why.contains(&fingerprint(&weak_rsa)) && why.contains("cnsa1") && why.contains("2048"),
        "{why}"
    );
    // The same key is fine under compatible.
    assert!(make(&spec("t", "h.lab", "agent", &weak_rsa), Profile::Compatible).is_ok());

    // cnsa1 refuses Ed25519.
    let ed = ed25519();
    let why = refused(&spec("t", "h.lab", "agent", &ed), Profile::Cnsa1);
    assert!(
        why.contains(&fingerprint(&ed)) && why.contains("cnsa1"),
        "{why}"
    );

    // cnsa2 refuses Ed25519 and P-384, and takes ML-DSA-87.
    let why = refused(&spec("t", "h.lab", "agent", &ed), Profile::Cnsa2);
    assert!(
        why.contains(&fingerprint(&ed)) && why.contains("cnsa2"),
        "{why}"
    );
    let ec = p384();
    let why = refused(&spec("t", "h.lab", "agent", &ec), Profile::Cnsa2);
    assert!(
        why.contains(&fingerprint(&ec)) && why.contains("cnsa2"),
        "{why}"
    );
    assert!(make(&spec("t", "h.lab", "agent", &mldsa87()), Profile::Cnsa2).is_ok());
    assert!(make(&spec("t", "h.lab", "agent", &p384()), Profile::Cnsa1).is_ok());
}

#[test]
fn the_targets_own_profile_applies_to_its_pins() {
    // The class is compatible, so Ed25519 passes there; asking for cnsa1 for
    // this one target makes the pin fail.
    let ed = ed25519();
    let mut s = spec("t", "h.lab", "agent", &ed);
    s.profile = Some(Profile::Cnsa1);
    let why = refused(&s, Profile::Compatible);
    assert!(
        why.contains(&fingerprint(&ed)) && why.contains("cnsa1"),
        "{why}"
    );
    s.profile = Some(Profile::Cnsa2);
    s.host_keys = vec![line(&p384())];
    assert!(refused(&s, Profile::Compatible).contains("cnsa2"));
    s.host_keys = vec![line(&mldsa87())];
    assert!(make(&s, Profile::Compatible).is_ok());
}

// ── Clashes ───────────────────────────────────────────────────────────────────

#[test]
fn a_second_target_with_the_same_name_or_host_and_user_is_refused() {
    let store = memory_store(Profile::Compatible);
    let key = ed25519();
    store
        .create(
            &spec("docker1-ro", "docker1.lab", "agent-ro", &key),
            Utc::now(),
        )
        .unwrap();

    // The same name, in any case, on another host.
    for name in ["docker1-ro", "DOCKER1-RO"] {
        let e = store
            .create(&spec(name, "docker2.lab", "agent-ro", &key), Utc::now())
            .unwrap_err();
        assert!(
            matches!(&e, StoreError::Exists(m) if m.contains("docker1-ro")),
            "{e:?}"
        );
    }
    // The same host and user under another name; the host in any case, the
    // port not mattering.
    for host in ["docker1.lab", "DOCKER1.LAB", "docker1.lab."] {
        let mut s = spec("other", host, "agent-ro", &key);
        s.port = 2222;
        let e = store.create(&s, Utc::now()).unwrap_err();
        assert!(
            matches!(&e, StoreError::Exists(m) if m.contains("docker1-ro") && m.contains("one target")),
            "{host}: {e:?}"
        );
    }
    // Another user on that host, or the same user on another host, is fine.
    store
        .create(
            &spec("docker1-rw", "docker1.lab", "agent-rw", &key),
            Utc::now(),
        )
        .unwrap();
    store
        .create(
            &spec("docker2-ro", "docker2.lab", "agent-ro", &key),
            Utc::now(),
        )
        .unwrap();
    assert_eq!(store.list().unwrap().len(), 3);
}

// ── The store in memory ───────────────────────────────────────────────────────

#[test]
fn create_list_get_update_delete() {
    let store = memory_store(Profile::Compatible);
    let (a, b) = (ed25519(), p384());
    let now = Utc::now();
    let made = store
        .create(&spec("zeta", "z.lab", "agent", &a), now)
        .unwrap();
    store
        .create(&spec("alpha", "a.lab", "agent", &b), now)
        .unwrap();
    assert_eq!(made.source, Source::Api);
    assert_eq!(made.created_at, Some(now));

    let names: Vec<_> = store.list().unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(names, ["alpha", "zeta"], "listed by name");
    assert_eq!(store.get("zeta").unwrap().host, "z.lab");
    assert_eq!(store.get("nope"), Err(StoreError::NotFound));

    let patch = patch_of(|p| {
        p.host = Some("Z2.lab".into());
        p.port = Some(2200);
        p.key = Some("other_item".into());
        p.host_keys = Some(vec![line(&b)]);
        p.profile = Some(Some(Profile::Cnsa1));
    });
    let (before, after) = store.update("zeta", &patch).unwrap();
    assert_eq!((before.host.as_str(), before.port), ("z.lab", 22));
    assert_eq!((after.host.as_str(), after.port), ("z2.lab", 2200));
    assert_eq!(after.user, "agent");
    assert_eq!(after.created_at, Some(now), "the date of creation stays");
    assert_eq!(
        before.changed_fields(&after),
        ["host", "port", "key", "host_keys", "profile"]
    );
    assert_eq!(store.get("zeta").unwrap(), after);

    // A change to a target's own profile can remove it again.
    let (_, after) = store
        .update("zeta", &patch_of(|p| p.profile = Some(None)))
        .unwrap();
    assert_eq!(after.profile, None);

    let gone = store.delete("zeta").unwrap();
    assert_eq!(gone.name, "zeta");
    assert_eq!(store.delete("zeta"), Err(StoreError::NotFound));
    assert_eq!(store.update("zeta", &patch), Err(StoreError::NotFound));
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn a_change_is_checked_as_a_new_target_is() {
    let store = memory_store(Profile::Compatible);
    let (a, b) = (ed25519(), ed25519());
    store
        .create(&spec("one", "one.lab", "agent", &a), Utc::now())
        .unwrap();
    store
        .create(&spec("two", "two.lab", "agent", &b), Utc::now())
        .unwrap();
    let before = store.list().unwrap();

    let refusals = [
        (patch_of(|p| p.user = Some("root".into())), "root"),
        (patch_of(|p| p.host = Some("bad host".into())), "host"),
        (patch_of(|p| p.port = Some(0)), "port"),
        (patch_of(|p| p.host_keys = Some(vec![])), "at least one"),
        (
            patch_of(|p| p.host_keys = Some(vec!["x".into()])),
            "host_keys[0]",
        ),
        (patch_of(|p| p.key = Some(String::new())), "key"),
        (
            patch_of(|p| p.profile = Some(Some(Profile::Cnsa1))),
            "cnsa1",
        ),
    ];
    for (patch, word) in refusals {
        let e = store.update("one", &patch).unwrap_err();
        assert!(
            matches!(&e, StoreError::Invalid(m) if m.contains(word)),
            "{word}: {e:?}"
        );
    }
    // Onto the host and user of another target.
    let e = store
        .update("one", &patch_of(|p| p.host = Some("TWO.lab".into())))
        .unwrap_err();
    assert!(matches!(e, StoreError::Exists(_)), "{e:?}");
    // The same values again are not a clash with itself.
    store
        .update("one", &patch_of(|p| p.host = Some("one.lab".into())))
        .unwrap();
    assert_eq!(store.list().unwrap(), before, "nothing was changed");
}

#[test]
fn an_empty_patch_is_empty() {
    assert!(TargetPatch::default().is_empty());
    assert!(!patch_of(|p| p.profile = Some(None)).is_empty());
}

#[test]
fn the_store_is_full_at_the_limit() {
    let store = memory_store(Profile::Compatible);
    let key = ed25519();
    for i in 0..MAX_TARGETS {
        store
            .create(
                &spec(&format!("t{i}"), &format!("h{i}.lab"), "agent", &key),
                Utc::now(),
            )
            .unwrap();
    }
    assert_eq!(
        store.create(&spec("one-more", "more.lab", "agent", &key), Utc::now()),
        Err(StoreError::Full)
    );
}

// ── The file ──────────────────────────────────────────────────────────────────

#[test]
fn the_default_file_is_beside_the_key_file() {
    assert_eq!(store_path(None, None), None);
    assert_eq!(
        store_path(None, Some(Path::new("/data/agent_keys.json"))),
        Some(PathBuf::from("/data/ssh_targets.json"))
    );
    assert_eq!(
        store_path(None, Some(Path::new("agent_keys.json"))),
        Some(PathBuf::from("./ssh_targets.json"))
    );
    assert_eq!(
        store_path(
            Some(Path::new("/x/t.json")),
            Some(Path::new("/data/k.json"))
        ),
        Some(PathBuf::from("/x/t.json"))
    );
}

#[test]
fn targets_survive_a_restart_with_nothing_lost() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (ed25519(), p384());
    let made_a;
    let made_b;
    {
        let store = file_store(&dir);
        made_a = store
            .create(&spec("a", "a.lab", "agent", &a), Utc::now())
            .unwrap();
        let mut s = spec("b", "b.lab", "agent", &b);
        s.port = 2222;
        s.profile = Some(Profile::Cnsa1);
        s.host_keys.push(line(&p384()));
        made_b = store.create(&s, Utc::now()).unwrap();
    }
    let again = file_store(&dir);
    assert_eq!(again.check(), Ok(()));
    let all = again.list().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0], made_a);
    assert_eq!(all[1], made_b);
    assert_eq!(all[1].port, 2222);
    assert_eq!(all[1].profile, Some(Profile::Cnsa1));

    // The file holds what a person can read and nothing else: a JSON array
    // whose pins have no comment.
    let text = std::fs::read_to_string(dir.path().join("ssh_targets.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value.as_array().unwrap().len(), 2);
    assert!(!text.contains("root@lab"));
    assert_eq!(value[0]["host_keys"][0], a.to_openssh().unwrap());
    assert!(
        value[0].get("profile").is_none(),
        "an unset profile is not written"
    );
}

#[cfg(unix)]
#[test]
fn the_file_is_private_and_nothing_else_is_left_beside_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    store
        .create(&spec("a", "a.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    store.delete("a").unwrap();
    store
        .create(&spec("a", "a.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    let mode = std::fs::metadata(dir.path().join("ssh_targets.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    // The store and its lock: the temporary file of each save was renamed
    // over the store.
    assert_eq!(names, ["ssh_targets.json", "ssh_targets.json.lock"]);
}

#[test]
fn a_refused_call_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let path = dir.path().join("ssh_targets.json");
    let key = ed25519();
    store
        .create(&spec("a", "a.lab", "agent", &key), Utc::now())
        .unwrap();
    let written = std::fs::read(&path).unwrap();

    assert!(store
        .create(&spec("a", "a2.lab", "agent", &key), Utc::now())
        .is_err());
    assert!(store
        .create(&spec("b", "b.lab", "root", &key), Utc::now())
        .is_err());
    assert!(store.update("a", &patch_of(|p| p.port = Some(0))).is_err());
    assert!(store
        .update("nope", &patch_of(|p| p.port = Some(9)))
        .is_err());
    assert!(store.delete("nope").is_err());
    assert_eq!(std::fs::read(&path).unwrap(), written);
    // Only the store and its lock are there: no half-written file.
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn a_missing_file_is_an_empty_store_and_an_unreadable_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    assert_eq!(store.check(), Ok(()));
    assert_eq!(store.list().unwrap(), vec![]);

    // A directory where the file should be: not "empty", an error.
    let broken = TargetStore::new(Some(dir.path().to_path_buf()), Profile::Compatible, &[]);
    assert!(broken.check().is_err());
    assert!(matches!(broken.list(), Err(StoreError::Unavailable(_))));
}

#[cfg(unix)]
#[test]
fn a_file_other_users_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    store
        .create(&spec("a", "a.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    let path = dir.path().join("ssh_targets.json");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    let e = store.check().unwrap_err();
    assert!(e.contains("chmod 600"), "{e}");
    // Readable by others is fine: nothing secret is in it.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(store.check(), Ok(()));
}

fn write_file(dir: &tempfile::TempDir, text: &str) {
    let path = dir.path().join("ssh_targets.json");
    std::fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_fifo_at_the_path_is_refused_and_does_not_block() {
    // A FIFO with no writer never opens for a plain read, and the store reads
    // its file under a lock: it must be refused at once instead.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh_targets.json");
    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let store = file_store(&dir);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(store.check());
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the store blocked on a FIFO");
    let e = result.unwrap_err();
    assert!(e.contains("not a regular file"), "{e}");
}

#[test]
fn the_targets_of_both_sources_together_stay_within_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let key = ed25519();
    let pin = key.to_openssh().unwrap();
    let all: Vec<serde_json::Value> = (0..MAX_TARGETS)
        .map(|i| {
            entry(
                &format!("t{i}"),
                &format!("h{i}.lab"),
                "agent",
                std::slice::from_ref(&pin),
            )
        })
        .collect();
    write_file(&dir, &serde_json::Value::Array(all).to_string());
    let seed = spec("seed", "seed.lab", "agent", &key);
    let store = TargetStore::new(
        Some(dir.path().join("ssh_targets.json")),
        Profile::Compatible,
        &[seed],
    );
    let e = store.check().unwrap_err();
    assert!(e.contains("more than the store allows"), "{e}");
    assert!(store.list().is_err());
    // Exactly at the limit is fine.
    let mut all: Vec<serde_json::Value> = (0..MAX_TARGETS - 1)
        .map(|i| {
            entry(
                &format!("t{i}"),
                &format!("h{i}.lab"),
                "agent",
                std::slice::from_ref(&pin),
            )
        })
        .collect();
    write_file(
        &dir,
        &serde_json::Value::Array(std::mem::take(&mut all)).to_string(),
    );
    assert_eq!(store.check(), Ok(()));
    assert_eq!(store.list().unwrap().len(), MAX_TARGETS);
}

fn entry(name: &str, host: &str, user: &str, pins: &[String]) -> serde_json::Value {
    serde_json::json!({
        "name": name, "host": host, "port": 22, "user": user, "key": "k",
        "host_keys": pins, "created_at": "2026-12-01T00:00:00Z",
    })
}

#[test]
fn the_file_is_read_as_strictly_as_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    let mut extra = entry("a", "a.lab", "agent", std::slice::from_ref(&pin));
    extra["extra"] = serde_json::json!(1);
    let one = entry("a", "a.lab", "agent", std::slice::from_ref(&pin)).to_string();
    let duplicate = one.replacen("\"name\":\"a\"", "\"name\":\"a\",\"name\":\"b\"", 1);
    for (what, text) in [
        ("an unknown field", serde_json::json!([extra]).to_string()),
        ("a duplicate key", format!("[{duplicate}]")),
        ("not an array", one.clone()),
        ("trailing data", format!("[{one}] x")),
        ("an empty file", String::new()),
    ] {
        write_file(&dir, &text);
        let e = store.check().unwrap_err();
        assert!(e.contains("targets file"), "{what}: {e}");
        assert!(
            matches!(store.list(), Err(StoreError::Unavailable(_))),
            "{what}"
        );
    }
}

#[test]
fn an_entry_that_fails_the_checks_stops_the_store_and_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    let pins = std::slice::from_ref(&pin);
    let good = entry("good", "g.lab", "agent", pins);
    for (why, bad) in [
        ("root", entry("bad", "b.lab", "root", pins)),
        ("host", entry("bad", "b b", "agent", pins)),
        (
            "host_keys[0]",
            entry("bad", "b.lab", "agent", &["junk".to_string()]),
        ),
        ("at least one", entry("bad", "b.lab", "agent", &[])),
        ("exists already", entry("GOOD", "b.lab", "agent", pins)),
        ("one target", entry("bad", "G.lab", "agent", pins)),
    ] {
        write_file(&dir, &serde_json::json!([good, bad]).to_string());
        let e = store.check().unwrap_err();
        assert!(
            e.contains("target bad") || e.contains("target GOOD"),
            "{why}: {e}"
        );
        assert!(e.contains(why), "{why}: {e}");
        // Nothing can be created over a file that does not pass.
        let made = store.create(&spec("new", "n.lab", "agent", &ed25519()), Utc::now());
        assert!(matches!(made, Err(StoreError::Unavailable(_))), "{why}");
    }
    // A name that could not be put in an event is not.
    write_file(
        &dir,
        &serde_json::json!([entry("bad name\n", "b.lab", "agent", pins)]).to_string(),
    );
    let e = store.check().unwrap_err();
    assert!(
        e.contains("target invalid") && !e.contains("bad name"),
        "{e}"
    );
}

#[test]
fn raising_the_class_profile_makes_old_pins_fail_at_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh_targets.json");
    let ed = ed25519();
    let rsa = rsa2048();
    {
        let store = TargetStore::new(Some(path.clone()), Profile::Compatible, &[]);
        store
            .create(&spec("ed", "ed.lab", "agent", &ed), Utc::now())
            .unwrap();
    }
    // Under cnsa1 an Ed25519 pin is not a key the profile allows.
    let strict = TargetStore::new(Some(path.clone()), Profile::Cnsa1, &[]);
    let e = strict.check().unwrap_err();
    assert!(
        e.contains(&fingerprint(&ed)) && e.contains("cnsa1") && e.contains("target ed"),
        "{e}"
    );
    // And RSA of 2048 bits, which `compatible` allows.
    std::fs::remove_file(&path).unwrap();
    {
        let store = TargetStore::new(Some(path.clone()), Profile::Compatible, &[]);
        store
            .create(&spec("rsa", "rsa.lab", "agent", &rsa), Utc::now())
            .unwrap();
    }
    let e = TargetStore::new(Some(path), Profile::Cnsa1, &[])
        .check()
        .unwrap_err();
    assert!(e.contains(&fingerprint(&rsa)) && e.contains("2048"), "{e}");
}

#[test]
fn a_hand_edited_file_is_read_in_the_stored_form() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let key = ed25519();
    write_file(
        &dir,
        &serde_json::json!([entry("a", "A.Lab.", "agent", &[line(&key)])]).to_string(),
    );
    let t = store.get("a").unwrap();
    assert_eq!(t.host, "a.lab");
    assert_eq!(t.pins, vec![key]);
    // The next save writes the normalised form.
    store
        .create(&spec("b", "b.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    let text = std::fs::read_to_string(dir.path().join("ssh_targets.json")).unwrap();
    assert!(text.contains("\"a.lab\"") && !text.contains("root@lab"));
}

#[test]
fn two_stores_on_one_file_see_each_others_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (one, two) = (file_store(&dir), file_store(&dir));
    one.create(&spec("a", "a.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    assert_eq!(two.get("a").unwrap().host, "a.lab");
    // The file is the truth, so a clash with a target the other store made is
    // seen.
    let e = two
        .create(&spec("b", "a.lab", "agent", &ed25519()), Utc::now())
        .unwrap_err();
    assert!(matches!(e, StoreError::Exists(_)), "{e:?}");
    two.delete("a").unwrap();
    assert_eq!(one.list().unwrap(), vec![]);
}

#[test]
fn writers_that_run_together_do_not_lose_each_others_targets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh_targets.json");
    let key = ed25519();
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let path = path.clone();
            let key = key.clone();
            std::thread::spawn(move || {
                // A store of its own each, as separate processes would have:
                // only the file lock keeps them apart.
                let store = TargetStore::new(Some(path), Profile::Compatible, &[]);
                for j in 0..5 {
                    store
                        .create(
                            &spec(
                                &format!("t{i}-{j}"),
                                &format!("h{i}-{j}.lab"),
                                "agent",
                                &key,
                            ),
                            Utc::now(),
                        )
                        .unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let store = TargetStore::new(Some(path), Profile::Compatible, &[]);
    assert_eq!(store.list().unwrap().len(), 40);
}

#[cfg(unix)]
#[test]
fn a_path_that_is_a_symlink_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.json");
    std::fs::write(&real, "[]").unwrap();
    let link = dir.path().join("ssh_targets.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let store = TargetStore::new(Some(link), Profile::Compatible, &[]);
    assert!(store.check().is_err());
}

// ── The configuration file's targets ──────────────────────────────────────────

fn seeded(class: Profile, specs: &[TargetSpec]) -> TargetStore {
    TargetStore::new(None, class, specs)
}

#[test]
fn configuration_targets_are_listed_with_their_source_and_cannot_be_changed() {
    let (a, b) = (ed25519(), ed25519());
    let store = seeded(
        Profile::Compatible,
        &[spec("from-toml", "toml.lab", "agent", &a)],
    );
    assert_eq!(store.check(), Ok(()));
    store
        .create(&spec("from-api", "api.lab", "agent", &b), Utc::now())
        .unwrap();

    let all = store.list().unwrap();
    assert_eq!(
        all.iter()
            .map(|t| (t.name.as_str(), t.source))
            .collect::<Vec<_>>(),
        [("from-api", Source::Api), ("from-toml", Source::Config)]
    );
    assert_eq!(store.get("from-toml").unwrap().created_at, None);

    let patch = patch_of(|p| p.port = Some(2222));
    assert_eq!(store.update("from-toml", &patch), Err(StoreError::ReadOnly));
    assert_eq!(store.delete("from-toml"), Err(StoreError::ReadOnly));
    assert_eq!(store.get("from-toml").unwrap().port, 22);
    // The API's own can be.
    store.update("from-api", &patch).unwrap();
    store.delete("from-api").unwrap();
}

#[test]
fn a_target_made_by_the_api_cannot_clash_with_a_configuration_target() {
    let key = ed25519();
    let store = seeded(
        Profile::Compatible,
        &[spec("one", "one.lab", "agent", &key)],
    );
    let e = store
        .create(&spec("ONE", "other.lab", "agent", &key), Utc::now())
        .unwrap_err();
    assert!(matches!(e, StoreError::Exists(_)), "{e:?}");
    let e = store
        .create(&spec("two", "One.lab", "agent", &key), Utc::now())
        .unwrap_err();
    assert!(matches!(e, StoreError::Exists(_)), "{e:?}");
    // A change cannot move an API target onto a configuration target's host
    // and user.
    store
        .create(&spec("api", "api.lab", "agent", &key), Utc::now())
        .unwrap();
    let e = store
        .update("api", &patch_of(|p| p.host = Some("one.lab".into())))
        .unwrap_err();
    assert!(matches!(e, StoreError::Exists(_)), "{e:?}");
}

#[test]
fn a_clash_between_the_file_and_the_configuration_stops_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let key = ed25519();
    {
        let store = file_store(&dir);
        store
            .create(&spec("shared", "a.lab", "agent", &key), Utc::now())
            .unwrap();
        store
            .create(&spec("api-only", "b.lab", "agent", &key), Utc::now())
            .unwrap();
    }
    let path = dir.path().join("ssh_targets.json");
    // The same name in the configuration file.
    let by_name = TargetStore::new(
        Some(path.clone()),
        Profile::Compatible,
        &[spec("Shared", "c.lab", "agent", &key)],
    );
    let e = by_name.check().unwrap_err();
    assert!(
        e.contains("target shared") && e.contains("exists already"),
        "{e}"
    );
    // The same host and user.
    let by_host = TargetStore::new(
        Some(path),
        Profile::Compatible,
        &[spec("fresh", "B.lab", "agent", &key)],
    );
    let e = by_host.check().unwrap_err();
    assert!(e.contains("target api-only") && e.contains("fresh"), "{e}");
}

#[test]
fn configuration_targets_are_checked_like_any_other_and_named_by_position() {
    let key = ed25519();
    let good = spec("good", "g.lab", "agent", &key);
    let cases = [
        (
            spec("bad", "b.lab", "root", &key),
            "ssh.targets[1] (bad)",
            "root",
        ),
        (
            spec("bad", "b b", "agent", &key),
            "ssh.targets[1] (bad)",
            "host",
        ),
        (
            spec("good", "other.lab", "agent", &key),
            "ssh.targets[1] (good)",
            "exists already",
        ),
        (
            spec("bad", "G.lab", "agent", &key),
            "ssh.targets[1] (bad)",
            "one target",
        ),
        (
            spec("b d", "b.lab", "agent", &key),
            "ssh.targets[1]:",
            "name",
        ),
    ];
    for (bad, label, why) in cases {
        let e = check_seeds(&[good.clone(), bad], Profile::Compatible).unwrap_err();
        assert!(e.contains(label) && e.contains(why), "{e}");
    }
    // The class applies to them too.
    let e = check_seeds(std::slice::from_ref(&good), Profile::Cnsa2).unwrap_err();
    assert!(
        e.contains("ssh.targets[0] (good)") && e.contains("cnsa2"),
        "{e}"
    );
    // A store with seeds that fail refuses every use and says why.
    let store = seeded(Profile::Cnsa2, &[good]);
    assert!(store.check().unwrap_err().contains("cnsa2"));
    assert!(matches!(store.list(), Err(StoreError::Unavailable(_))));
    assert!(matches!(
        store.create(&spec("n", "n.lab", "agent", &mldsa87()), Utc::now()),
        Err(StoreError::Unavailable(_))
    ));
}

#[test]
fn the_specs_of_the_configuration_file_are_strict() {
    let ok = serde_json::json!({
        "name": "t", "host": "h", "user": "u", "key": "k", "host_keys": ["x"],
    });
    assert!(serde_json::from_value::<TargetSpec>(ok.clone()).is_ok());
    for (field, value) in [
        ("extra", serde_json::json!(1)),
        ("profile", serde_json::Value::Null),
        ("port", serde_json::json!("22")),
        ("port", serde_json::json!(70000)),
        ("profile", serde_json::json!("strict")),
    ] {
        let mut v = ok.clone();
        v[field] = value;
        assert!(serde_json::from_value::<TargetSpec>(v).is_err(), "{field}");
    }
    for missing in ["name", "host", "user", "key", "host_keys"] {
        let mut v = ok.clone();
        v.as_object_mut().unwrap().remove(missing);
        assert!(
            serde_json::from_value::<TargetSpec>(v).is_err(),
            "{missing}"
        );
    }
}

#[tokio::test]
async fn the_blocking_helper_runs_the_call() {
    let store = std::sync::Arc::new(memory_store(Profile::Compatible));
    let key = ed25519();
    let made = blocking(&store, move |s| {
        s.create(&spec("a", "a.lab", "agent", &key), Utc::now())
    })
    .await
    .unwrap();
    assert_eq!(made.name, "a");
    assert_eq!(
        blocking(&store, |s| s.get("b")).await,
        Err(StoreError::NotFound)
    );
}

#[test]
fn a_store_with_no_file_makes_nothing_until_a_change_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    // The directory of the file is not there either: a deployment with no
    // targets must not need to be able to make it, to start or to be asked.
    let place = dir.path().join("not_yet");
    let path = place.join("ssh_targets.json");
    let store = TargetStore::new(Some(path.clone()), Profile::Compatible, &[]);
    assert_eq!(store.check(), Ok(()));
    assert_eq!(store.list().unwrap(), Vec::new());
    assert_eq!(store.get("a").unwrap_err(), StoreError::NotFound);
    assert!(!place.exists(), "a read made the directory or a file in it");
    // Nor does a change that is refused: an unknown target, or a target that
    // cannot be saved.
    assert_eq!(store.delete("a").unwrap_err(), StoreError::NotFound);
    assert_eq!(
        store
            .update("a", &patch_of(|p| p.port = Some(2222)))
            .unwrap_err(),
        StoreError::NotFound
    );
    assert!(matches!(
        store
            .create(&spec("a", "", "agent", &ed25519()), Utc::now())
            .unwrap_err(),
        StoreError::Invalid(_)
    ));
    assert!(
        !place.exists(),
        "a refused change made the directory or a file in it"
    );

    store
        .create(&spec("a", "a.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    assert!(path.exists());
    assert!(place.join("ssh_targets.json.lock").exists());
    assert_eq!(store.get("a").unwrap().name, "a");
}

// The store's lock is held across the awaits on purpose: that is the stall.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn calls_beyond_the_bound_are_refused_quickly_and_not_queued() {
    let dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(
        file_store(&dir).with_call_limit(2, std::time::Duration::from_millis(100)),
    );
    // Hold the store's own lock, as a stalled file would: every call that
    // starts now waits on it.
    let held = store.local.lock().unwrap();
    let waiting: Vec<_> = (0..2)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { blocking(&store, |s| s.list()).await })
        })
        .collect();
    // Let both take their places.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let began = std::time::Instant::now();
    let refused = blocking(&store, |s| s.get("a")).await;
    assert_eq!(refused.unwrap_err(), StoreError::Busy);
    assert!(began.elapsed() < std::time::Duration::from_secs(2));
    let api = crate::api::ssh_targets::api_error(StoreError::Busy);
    assert_eq!(
        api.status_code(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(api.create_code(), Some("ssh_targets_busy"));

    // Released, the two that were in go through, and a new call is served.
    drop(held);
    for w in waiting {
        assert!(w.await.unwrap().is_ok());
    }
    assert_eq!(
        blocking(&store, |s| s.get("a")).await.unwrap_err(),
        StoreError::NotFound
    );
}

// The store's lock is held across the awaits on purpose: that is the stall.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn agent_calls_that_fill_their_places_leave_the_admin_ones_free() {
    let dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(
        file_store(&dir).with_call_limit(2, std::time::Duration::from_millis(100)),
    );
    // Both agent places are held by calls that cannot finish.
    let stall = store.local.lock().unwrap();
    let agents: Vec<_> = (0..2)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { blocking(&store, |s| s.get("a")).await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        blocking(&store, |s| s.get("a")).await.unwrap_err(),
        StoreError::Busy
    );
    // The admin API still has its own places: its call is let in (and then
    // waits on the lock like the others, so it is released with them).
    let admin = {
        let store = store.clone();
        tokio::spawn(async move { blocking_admin(&store, |s| s.list()).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!admin.is_finished(), "refused as busy instead of let in");
    drop(stall);
    assert!(admin.await.unwrap().is_ok());
    for a in agents {
        let _ = a.await;
    }
    // And with nothing stalled an admin delete is served at once.
    assert_eq!(
        blocking_admin(&store, |s| s.delete("zz"))
            .await
            .unwrap_err(),
        StoreError::NotFound
    );
}

fn cli(store: &TargetStore, args: &[&str]) -> (i32, String) {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let mut err = Vec::new();
    let code = run_cli_with(&args, store, &mut err);
    (code, String::from_utf8(err).unwrap())
}

#[test]
fn a_target_a_raised_profile_refuses_is_found_by_check_and_removed_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ssh_targets.json");
    let before = file_store(&dir);
    before
        .create(&spec("old", "old.lab", "agent", &ed25519()), Utc::now())
        .unwrap();
    before
        .create(&spec("kept", "kept.lab", "agent", &p384()), Utc::now())
        .unwrap();
    assert_eq!(cli(&before, &["check"]).0, 0);

    // `[crypto] ssh` raised to cnsa1: the Ed25519 pin no longer passes. The
    // store refuses everything, the API's delete included, so the server
    // cannot start and cannot be used to repair it.
    let seed = spec("seeded", "seed.lab", "agent", &p384());
    let after = TargetStore::new(Some(path.clone()), Profile::Cnsa1, &[seed]);
    let (code, said) = cli(&after, &["check"]);
    assert_eq!(code, 1);
    assert!(said.contains("target old"), "{said}");
    assert!(matches!(
        after.delete("old"),
        Err(StoreError::Unavailable(_))
    ));

    // The offline command removes it without checking the rest, refuses a
    // name only the configuration file has and one nobody has, and the store
    // passes again with the other target kept as it was.
    assert_eq!(cli(&after, &["remove", "seeded"]).0, 1);
    assert_eq!(cli(&after, &["remove", "nobody"]).0, 1);
    let (code, said) = cli(&after, &["remove", "old"]);
    assert_eq!(code, 0, "{said}");
    let (code, said) = cli(&after, &["check"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("cnsa1"), "{said}");
    let names: Vec<String> = after.list().unwrap().into_iter().map(|t| t.name).collect();
    assert_eq!(names, ["kept", "seeded"]);
    assert_eq!(cli(&after, &["remove"]).0, 2);
}

#[test]
fn remove_is_refused_while_a_server_holds_the_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("agent_keys.json");
    // What a running server holds until it exits.
    let server = crate::keys::lock(&keys).unwrap();
    let e = server_stopped(Some(&keys)).unwrap_err();
    assert!(e.contains("Ferrowarden is running"), "{e}");
    drop(server);
    let held = server_stopped(Some(&keys)).unwrap();
    // And while the command holds it, a server cannot start.
    assert!(crate::keys::lock(&keys).is_err());
    drop(held);
    assert!(server_stopped(None).unwrap_err().contains("keys_file"));
}

// ── Rules and protected paths ─────────────────────────────────────────────────

fn rule_spec(allow: &str) -> RuleSpec {
    RuleSpec {
        allow: allow.to_string(),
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

fn with_rules(allows: &[&str], protected: &[&str]) -> TargetSpec {
    let mut s = spec("t", "t.lab", "agent", &ed25519());
    s.rules = allows.iter().map(|a| rule_spec(a)).collect();
    s.protected_paths = protected.iter().map(|p| p.to_string()).collect();
    s
}

#[test]
fn a_target_has_no_rules_and_no_protected_paths_unless_given() {
    let t = make(
        &spec("t", "t.lab", "agent", &ed25519()),
        Profile::Compatible,
    )
    .unwrap();
    assert!(t.rules.is_empty() && t.protected.is_empty());
    assert!(t.rule_specs().is_empty() && t.protected_path_lines().is_empty());
}

#[test]
fn rules_and_protected_paths_are_compiled_and_kept_as_written() {
    let mut s = with_rules(
        &["ls **", "terraform -chdir=/srv/iac plan"],
        &["/opt/stacks/*/.env", "/srv/**/secrets/**"],
    );
    s.rules[0].kind = Some(crate::ssh::rules::Kind::Read);
    s.rules[0].reads = Some(vec!["/srv".to_string()]);
    s.rules[1].stdin = true;
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.rules.len(), 2);
    assert_eq!(t.rules[0].allow, "ls **");
    assert_eq!(t.rules[0].kind, crate::ssh::rules::Kind::Read);
    assert_eq!(
        t.rules[1].kind,
        crate::ssh::rules::Kind::Write,
        "the default"
    );
    assert_eq!(
        t.protected_path_lines(),
        ["/opt/stacks/*/.env", "/srv/**/secrets/**"]
    );
    // `to_spec` writes the kind out, and compiling that again gives the same
    // target.
    let again = make(&t.to_spec(), Profile::Compatible).unwrap();
    assert_eq!(again, t);
    assert_eq!(
        t.to_spec().rules[1].kind,
        Some(crate::ssh::rules::Kind::Write)
    );
}

#[test]
fn a_bad_rule_or_pattern_is_refused_naming_the_entry_and_never_a_request() {
    for (s, why) in [
        (
            with_rules(&["ls", "ls;id"], &[]),
            "rules[1]: rules are argv, not shell",
        ),
        (with_rules(&["", "ls"], &[]), "rules[0]"),
        (
            with_rules(&["sudo ls"], &[]),
            "rules[0]: this rule would allow a command Ferrowarden never allows",
        ),
        (with_rules(&["sh -c id"], &[]), "rules[0]"),
        (with_rules(&["find / -delete"], &[]), "find"),
        (
            with_rules(&["ls"], &["/ok", "relative"]),
            "protected_paths[1]: a pattern must be an absolute path",
        ),
        (with_rules(&["ls"], &["/a/../b"]), "protected_paths[0]"),
        (with_rules(&["ls"], &["/"]), "whole file system"),
    ] {
        let e = refused(&s, Profile::Compatible);
        assert!(e.contains(why), "{why}: {e}");
    }
    let many: Vec<String> = (0..=256).map(|_| "ls".to_string()).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(refused(&with_rules(&many, &[]), Profile::Compatible).contains("more than 256"));
    let many: Vec<String> = (0..=256).map(|i| format!("/p{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(refused(&with_rules(&[], &many), Profile::Compatible).contains("more than 256"));
}

#[test]
fn rules_and_protected_paths_are_part_of_the_version_and_the_changed_fields() {
    let base = with_rules(&["ls"], &["/a"]);
    // The same target (same pin) with other rules and paths.
    let like = |allows: &[&str], protected: &[&str]| {
        let mut s = base.clone();
        s.rules = allows.iter().map(|a| rule_spec(a)).collect();
        s.protected_paths = protected.iter().map(|p| p.to_string()).collect();
        s
    };
    let t = make(&base, Profile::Compatible).unwrap();
    assert_eq!(
        t.version(),
        make(&base, Profile::Compatible).unwrap().version()
    );
    let mut kind = base.clone();
    kind.rules[0].kind = Some(crate::ssh::rules::Kind::Read);
    kind.rules[0].reads = Some(vec!["/srv".to_string()]);
    let mut stdin = base.clone();
    stdin.rules[0].stdin = true;
    for other in [
        like(&["ls", "cat"], &["/a"]),
        like(&["cat"], &["/a"]),
        like(&["ls"], &["/b"]),
        like(&["ls"], &[]),
        kind,
        stdin,
    ] {
        let o = make(&other, Profile::Compatible).unwrap();
        assert_ne!(o.version(), t.version());
        assert!(!t.changed_fields(&o).is_empty());
    }
    let o = make(&like(&["cat"], &["/a"]), Profile::Compatible).unwrap();
    assert_eq!(t.changed_fields(&o), ["rules"]);
    let o = make(&like(&["ls"], &["/b"]), Profile::Compatible).unwrap();
    assert_eq!(t.changed_fields(&o), ["protected_paths"]);
}

#[test]
fn a_patch_replaces_the_whole_list_and_an_empty_list_removes_them() {
    let store = memory_store(Profile::Compatible);
    let mut s = with_rules(&["ls", "cat"], &["/a", "/b"]);
    s.name = "t".into();
    store.create(&s, Utc::now()).unwrap();
    let (before, after) = store
        .update(
            "t",
            &patch_of(|p| {
                p.rules = Some(vec![rule_spec("df -h")]);
                p.protected_paths = Some(vec!["/c".into()]);
            }),
        )
        .unwrap();
    assert_eq!(before.changed_fields(&after), ["rules", "protected_paths"]);
    assert_eq!(after.rule_specs().len(), 1);
    assert_eq!(after.rules[0].allow, "df -h");
    assert_eq!(after.protected_path_lines(), ["/c"]);
    assert_eq!(store.get("t").unwrap(), after);
    // Another field leaves them alone.
    let (_, kept) = store
        .update("t", &patch_of(|p| p.port = Some(2200)))
        .unwrap();
    assert_eq!(kept.rules, after.rules);
    // A refused list changes nothing.
    let bad = store.update("t", &patch_of(|p| p.rules = Some(vec![rule_spec("env x")])));
    assert!(matches!(bad, Err(StoreError::Invalid(why)) if why.contains("rules[0]")));
    assert_eq!(store.get("t").unwrap().rules, after.rules);
    let (_, none) = store
        .update(
            "t",
            &patch_of(|p| {
                p.rules = Some(vec![]);
                p.protected_paths = Some(vec![]);
            }),
        )
        .unwrap();
    assert!(none.rules.is_empty() && none.protected.is_empty());
    assert!(!patch_of(|p| p.rules = Some(vec![])).is_empty());
}

#[test]
fn rules_survive_a_restart_and_the_file_omits_what_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let made;
    {
        let store = file_store(&dir);
        let mut s = with_rules(&["ls **", "cat /etc/hostname"], &["/opt/stacks/*/.env"]);
        s.rules[0].kind = Some(crate::ssh::rules::Kind::Read);
        s.rules[0].reads = Some(vec!["/srv".to_string()]);
        s.rules[1].stdin = true;
        made = store.create(&s, Utc::now()).unwrap();
        store
            .create(&spec("plain", "p.lab", "agent", &ed25519()), Utc::now())
            .unwrap();
    }
    let again = file_store(&dir);
    assert_eq!(again.check(), Ok(()));
    let all = again.list().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all.iter().find(|t| t.name == "t"), Some(&made));
    let text = std::fs::read_to_string(dir.path().join("ssh_targets.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let (with, without) = if value[0]["name"] == "t" {
        (0, 1)
    } else {
        (1, 0)
    };
    assert_eq!(
        value[with]["rules"],
        serde_json::json!([
            { "allow": "ls **", "kind": "read", "reads": ["/srv"] },
            { "allow": "cat /etc/hostname", "kind": "write", "stdin": true },
        ])
    );
    assert_eq!(
        value[with]["protected_paths"],
        serde_json::json!(["/opt/stacks/*/.env"])
    );
    assert!(value[without].get("rules").is_none());
    assert!(value[without].get("protected_paths").is_none());
}

#[test]
fn a_file_written_before_rules_existed_still_loads_with_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    write_file(
        &dir,
        &serde_json::json!([entry("old", "o.lab", "agent", std::slice::from_ref(&pin))])
            .to_string(),
    );
    let t = store.get("old").unwrap();
    assert!(t.rules.is_empty() && t.protected.is_empty());
}

#[test]
fn a_rule_in_the_file_that_fails_the_checks_stops_the_store_and_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    for (why, rules, paths) in [
        (
            "rules[0]",
            serde_json::json!([{ "allow": "ls |" }]),
            serde_json::json!([]),
        ),
        (
            "protected_paths[0]",
            serde_json::json!([]),
            serde_json::json!(["not/absolute"]),
        ),
    ] {
        let mut e = entry("bad", "b.lab", "agent", std::slice::from_ref(&pin));
        e["rules"] = rules;
        e["protected_paths"] = paths;
        write_file(&dir, &serde_json::json!([e]).to_string());
        let err = store.check().unwrap_err();
        assert!(
            err.contains("target bad") && err.contains(why),
            "{why}: {err}"
        );
    }
    // An unknown member of a rule is an error, as in a request.
    let mut e = entry("bad", "b.lab", "agent", std::slice::from_ref(&pin));
    e["rules"] = serde_json::json!([{ "allow": "ls", "colour": "red" }]);
    write_file(&dir, &serde_json::json!([e]).to_string());
    assert!(store.check().is_err());
}

#[test]
fn configuration_targets_carry_their_rules() {
    let mut s = with_rules(&["ls **"], &["/opt/x"]);
    s.name = "cfg".into();
    let store = seeded(Profile::Compatible, &[s]);
    let t = store.get("cfg").unwrap();
    assert_eq!(t.source, Source::Config);
    assert_eq!(t.rules[0].allow, "ls **");
    assert_eq!(t.protected_path_lines(), ["/opt/x"]);
    let mut bad = with_rules(&["bash -c id"], &[]);
    bad.name = "cfg".into();
    bad.rules = vec![rule_spec("ls |")];
    let e = check_seeds(&[bad], Profile::Compatible).unwrap_err();
    assert!(e.starts_with("ssh.targets[0] (cfg): rules[0]"), "{e}");
}

/// A lookup compiles only the named target's policy, and that target comes
/// back with its rules and protected paths in full; a listing still has
/// every target's.
#[test]
fn a_lookup_returns_the_named_target_with_its_policy() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let now = Utc::now();
    let mut one = with_rules(&["ls **"], &["/srv/app/.env"]);
    one.name = "one".into();
    one.host = "one.lab".into();
    let mut two = with_rules(&["df -h", "uptime"], &["/srv/b/**"]);
    two.name = "two".into();
    two.host = "two.lab".into();
    store.create(&one, now).unwrap();
    store.create(&two, now).unwrap();
    let got = store.get("two").unwrap();
    assert_eq!(got.rules.len(), 2);
    assert_eq!(got.protected.len(), 1);
    assert_eq!(got, store.list().unwrap().remove(1));
    let got = store.get("one").unwrap();
    assert_eq!(got.rules.len(), 1);
    assert_eq!(got.protected.len(), 1);
}

/// A target's policy is bounded by its size as an event writes it, escaping
/// and rule members included: rules made of quotes, which double when
/// escaped, reach the limit with far fewer raw bytes.
#[test]
fn a_target_policy_is_bounded_by_its_json() {
    let quoted = format!("ls '{}'", "\"".repeat(43));
    let mut fits = 0;
    for n in 1..=crate::ssh::rules::MAX_RULES {
        let mut s = with_rules(&vec![quoted.as_str(); n], &[]);
        for r in &mut s.rules {
            r.stdin = true;
        }
        match make(&s, Profile::Compatible) {
            Ok(_) => fits = n,
            Err(e) => {
                assert!(e.contains("more than a target may"), "{e}");
                break;
            }
        }
    }
    assert!(fits > 0 && fits < crate::ssh::rules::MAX_RULES, "{fits}");
    // 48 raw bytes a rule, so far below MAX_POLICY_BYTES of raw text.
    assert!(fits * 48 < MAX_POLICY_BYTES, "{fits}");
}

/// A target without profiles is measured as before profiles existed: the
/// empty map costs nothing, so a policy exactly at the limit, which an
/// earlier build accepted, still starts.
#[test]
fn a_target_without_profiles_keeps_the_whole_budget() {
    let rules: Vec<Rule> = Vec::new();
    let empty = BTreeMap::new();
    let measure = |paths: &[String]| {
        serde_json::to_vec(&serde_json::json!({ "rules": [], "protected_paths": paths }))
            .unwrap()
            .len()
    };
    // Paths of up to 4000 bytes that bring the policy to exactly the limit.
    let mut paths: Vec<String> = (0..6)
        .map(|i| format!("/{i}{}", "a".repeat(3990)))
        .collect();
    paths.push("/z".to_string());
    let short = MAX_POLICY_BYTES - measure(&paths);
    paths.last_mut().unwrap().push_str(&"z".repeat(short));
    assert_eq!(measure(&paths), MAX_POLICY_BYTES);
    assert_eq!(
        policy_json_len(&rules, &paths, &empty, &[]),
        MAX_POLICY_BYTES
    );

    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let at_limit = with_rules(&[], &refs);
    assert!(at_limit.profiles.is_empty());
    make(&at_limit, Profile::Compatible).expect("a policy at the limit is accepted");
    // One byte more is refused.
    let mut over = at_limit.clone();
    over.protected_paths.last_mut().unwrap().push('z');
    let e = make(&over, Profile::Compatible).unwrap_err();
    assert!(e.contains("more than a target may"), "{e}");
}

// ── Profiles ──────────────────────────────────────────────────────────────────

fn profile_spec(env: &[(&str, &str)], cwd: Option<&str>) -> ProfileSpec {
    ProfileSpec {
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        cwd: cwd.map(String::from),
        ..ProfileSpec::default()
    }
}

/// A target with profiles `read` and `write`, and rules that name them.
fn with_profiles() -> TargetSpec {
    let mut s = with_rules(
        &["terraform plan", "terraform apply", "uptime"],
        &["/srv/secrets"],
    );
    s.profiles = BTreeMap::from([
        (
            "read".to_string(),
            profile_spec(&[("VAULT_TOKEN", "{{vault:vault_ro}}")], Some("/srv/iac")),
        ),
        ("write".to_string(), profile_spec(&[("TF_LOG", "x")], None)),
    ]);
    s.rules[0].profile = Some("read".into());
    s.rules[1].profile = Some("write".into());
    s
}

#[test]
fn a_target_has_no_profiles_unless_given_and_a_rule_may_have_none() {
    let t = make(&with_rules(&["ls"], &[]), Profile::Compatible).unwrap();
    assert!(t.profiles.is_empty() && t.profile_specs().is_empty());
    assert_eq!(t.rules[0].profile, None);
    // A profile that no rule names is allowed.
    let mut s = with_rules(&["ls"], &[]);
    s.profiles
        .insert("unused".into(), profile_spec(&[("A", "b")], None));
    assert!(make(&s, Profile::Compatible).is_ok());
}

#[test]
fn profiles_are_compiled_and_kept_as_written() {
    let t = make(&with_profiles(), Profile::Compatible).unwrap();
    assert_eq!(t.rules[0].profile.as_deref(), Some("read"));
    assert_eq!(t.rules[2].profile, None);
    assert_eq!(
        t.profiles["read"].placeholders()[0].item,
        "vault_ro",
        "the placeholders are read when the target is made"
    );
    // `to_spec` and compiling again give the same target.
    assert_eq!(make(&t.to_spec(), Profile::Compatible).unwrap(), t);
    assert_eq!(t.to_spec().profiles, with_profiles().profiles);
    assert_eq!(t.to_spec().rules[0].profile.as_deref(), Some("read"));
}

#[test]
fn a_rule_must_name_a_profile_of_its_own_target() {
    let mut s = with_profiles();
    s.rules[2].profile = Some("nope".into());
    let e = refused(&s, Profile::Compatible);
    assert!(
        e.contains("rules[2]: profile nope is not a profile of target t"),
        "{e}"
    );
    // The names are compared as they are written.
    let mut s = with_profiles();
    s.rules[0].profile = Some("READ".into());
    assert!(refused(&s, Profile::Compatible).contains("rules[0]"));
    // And a name that cannot be one is refused as a rule's.
    let mut s = with_profiles();
    s.rules[0].profile = Some("a b".into());
    assert!(refused(&s, Profile::Compatible).contains("rules[0]: profile is the name"));
    // A target with no profiles refuses a rule that names one.
    let mut s = with_rules(&["ls"], &[]);
    s.rules[0].profile = Some("read".into());
    assert!(refused(&s, Profile::Compatible).contains("rules[0]"));
}

#[test]
fn a_profile_error_names_the_target_the_profile_and_why_and_no_value() {
    let secret = crate::test_values::random_secret();
    let mut s = with_profiles();
    s.profiles
        .insert("bad".into(), profile_spec(&[("LD_PRELOAD", &secret)], None));
    let e = refused(&s, Profile::Compatible);
    assert!(
        e.contains("profile bad of target t") && e.contains("LD_PRELOAD"),
        "{e}"
    );
    assert!(!e.contains(&secret), "{e}");
    // A cwd under the target's protected paths.
    let mut s = with_profiles();
    s.profiles
        .insert("bad".into(), profile_spec(&[], Some("/srv/secrets/x")));
    let e = refused(&s, Profile::Compatible);
    assert!(
        e.contains("profile bad of target t") && e.contains("protected path"),
        "{e}"
    );
    // Through the store, the same error reaches the caller as Invalid.
    let store = memory_store(Profile::Compatible);
    assert!(matches!(
        store.create(&s, Utc::now()),
        Err(StoreError::Invalid(why)) if why.contains("profile bad")
    ));
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn profiles_are_part_of_the_version_and_the_changed_fields() {
    let base = with_profiles();
    let t = make(&base, Profile::Compatible).unwrap();
    assert_eq!(
        t.version(),
        make(&base, Profile::Compatible).unwrap().version()
    );
    let variants: Vec<TargetSpec> = {
        let mut v = Vec::new();
        let mut s = base.clone();
        s.profiles.get_mut("read").unwrap().cwd = Some("/srv/other".into());
        v.push(s);
        let mut s = base.clone();
        s.profiles
            .get_mut("read")
            .unwrap()
            .env
            .insert("EXTRA".into(), "1".into());
        v.push(s);
        let mut s = base.clone();
        s.profiles
            .get_mut("write")
            .unwrap()
            .pin_env
            .unset
            .push("X".into());
        v.push(s);
        let mut s = base.clone();
        s.profiles
            .get_mut("write")
            .unwrap()
            .pin_env
            .set
            .insert("Y".into(), "z".into());
        v.push(s);
        let mut s = base.clone();
        s.profiles.insert("third".into(), ProfileSpec::default());
        v.push(s);
        let mut s = base.clone();
        s.profiles
            .get_mut("read")
            .unwrap()
            .env
            .insert("VAULT_TOKEN".into(), "{{vault:vault_rw}}".into());
        v.push(s);
        v
    };
    for other in variants {
        let o = make(&other, Profile::Compatible).unwrap();
        assert_ne!(o.version(), t.version());
        assert_eq!(t.changed_fields(&o), ["profiles"]);
    }
    // A rule's profile is a change of the rules.
    let mut s = base.clone();
    s.rules[2].profile = Some("read".into());
    let o = make(&s, Profile::Compatible).unwrap();
    assert_ne!(o.version(), t.version());
    assert_eq!(t.changed_fields(&o), ["rules"]);
    // Writing the same thing again is no change.
    assert!(t
        .changed_fields(&make(&t.to_spec(), Profile::Compatible).unwrap())
        .is_empty());
}

#[test]
fn a_patch_replaces_the_whole_map_of_profiles() {
    let store = memory_store(Profile::Compatible);
    store.create(&with_profiles(), Utc::now()).unwrap();
    // The rules still name `read` and `write`: a map without them is refused.
    let bad = store.update(
        "t",
        &patch_of(|p| {
            p.profiles = Some(BTreeMap::from([(
                "other".to_string(),
                ProfileSpec::default(),
            )]))
        }),
    );
    assert!(matches!(bad, Err(StoreError::Invalid(why)) if why.contains("rules[0]")));
    assert_eq!(store.get("t").unwrap().profiles.len(), 2);

    let (before, after) = store
        .update(
            "t",
            &patch_of(|p| {
                p.profiles = Some(BTreeMap::from([
                    ("read".to_string(), profile_spec(&[("A", "b")], None)),
                    ("write".to_string(), ProfileSpec::default()),
                    ("new".to_string(), ProfileSpec::default()),
                ]))
            }),
        )
        .unwrap();
    assert_eq!(before.changed_fields(&after), ["profiles"]);
    assert_eq!(after.profiles.len(), 3);
    assert_eq!(
        after.profiles["read"].to_spec(),
        profile_spec(&[("A", "b")], None),
        "replaced, not merged"
    );
    // Another field leaves them alone.
    let (_, kept) = store
        .update("t", &patch_of(|p| p.port = Some(2200)))
        .unwrap();
    assert_eq!(kept.profiles, after.profiles);
    // Rules and profiles may be changed together.
    let (_, none) = store
        .update(
            "t",
            &patch_of(|p| {
                p.profiles = Some(BTreeMap::new());
                p.rules = Some(vec![rule_spec("uptime")]);
            }),
        )
        .unwrap();
    assert!(none.profiles.is_empty());
    assert!(!patch_of(|p| p.profiles = Some(BTreeMap::new())).is_empty());
}

#[test]
fn profiles_survive_a_restart_and_the_file_omits_what_is_empty() {
    let dir = tempfile::tempdir().unwrap();
    let made;
    {
        let store = file_store(&dir);
        made = store.create(&with_profiles(), Utc::now()).unwrap();
        store
            .create(&spec("plain", "p.lab", "agent", &ed25519()), Utc::now())
            .unwrap();
    }
    let again = file_store(&dir);
    assert_eq!(again.check(), Ok(()));
    let all = again.list().unwrap();
    assert_eq!(all.iter().find(|t| t.name == "t"), Some(&made));
    assert_eq!(made.version(), again.get("t").unwrap().version());
    let text = std::fs::read_to_string(dir.path().join("ssh_targets.json")).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let (with, without) = if value[0]["name"] == "t" {
        (0, 1)
    } else {
        (1, 0)
    };
    assert_eq!(
        value[with]["profiles"]["read"],
        serde_json::json!({ "env": { "VAULT_TOKEN": "{{vault:vault_ro}}" }, "cwd": "/srv/iac" })
    );
    assert_eq!(
        value[with]["profiles"]["write"],
        serde_json::json!({ "env": { "TF_LOG": "x" } })
    );
    assert_eq!(value[with]["rules"][0]["profile"], "read");
    assert!(value[without].get("profiles").is_none());
}

#[test]
fn a_file_written_before_profiles_existed_still_loads_with_none() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    let mut e = entry("old", "o.lab", "agent", std::slice::from_ref(&pin));
    e["rules"] = serde_json::json!([{ "allow": "ls", "kind": "read", "reads": ["/srv"] }]);
    write_file(&dir, &serde_json::json!([e]).to_string());
    let t = store.get("old").unwrap();
    assert!(t.profiles.is_empty());
    assert_eq!(t.rules[0].profile, None);
}

#[test]
fn a_profile_in_the_file_that_fails_the_checks_stops_the_store_and_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    for (why, profiles, rules) in [
        (
            "profile p of target bad",
            serde_json::json!({ "p": { "env": { "1BAD": "x" } } }),
            serde_json::json!([]),
        ),
        (
            "profile p of target bad",
            serde_json::json!({ "p": { "cwd": "../x" } }),
            serde_json::json!([]),
        ),
        (
            "rules[0]: profile q is not a profile",
            serde_json::json!({ "p": {} }),
            serde_json::json!([{ "allow": "ls", "profile": "q" }]),
        ),
    ] {
        let mut e = entry("bad", "b.lab", "agent", std::slice::from_ref(&pin));
        e["profiles"] = profiles;
        e["rules"] = rules;
        write_file(&dir, &serde_json::json!([e]).to_string());
        let err = store.check().unwrap_err();
        assert!(
            err.contains("target bad") && err.contains(why),
            "{why}: {err}"
        );
    }
    // An unknown member of a profile is an error, as in a request.
    let mut e = entry("bad", "b.lab", "agent", std::slice::from_ref(&pin));
    e["profiles"] = serde_json::json!({ "p": { "colour": "red" } });
    write_file(&dir, &serde_json::json!([e]).to_string());
    assert!(store.check().is_err());
}

#[test]
fn configuration_targets_carry_their_profiles() {
    let mut s = with_profiles();
    s.name = "cfg".into();
    let store = seeded(Profile::Compatible, &[s]);
    let t = store.get("cfg").unwrap();
    assert_eq!(t.source, Source::Config);
    assert_eq!(t.profiles.len(), 2);
    assert_eq!(t.rules[0].profile.as_deref(), Some("read"));
    let mut bad = with_profiles();
    bad.name = "cfg".into();
    bad.profiles
        .insert("bad".into(), profile_spec(&[("1BAD", "/x")], None));
    let e = check_seeds(&[bad], Profile::Compatible).unwrap_err();
    assert!(
        e.starts_with("ssh.targets[0] (cfg): profile bad of target cfg"),
        "{e}"
    );
}

/// A lookup compiles the named target's profiles in full, a listing every
/// target's.
#[test]
fn a_lookup_returns_the_named_target_with_its_profiles() {
    let store = memory_store(Profile::Compatible);
    let now = Utc::now();
    let mut one = with_profiles();
    one.name = "one".into();
    one.host = "one.lab".into();
    let mut two = with_profiles();
    two.name = "two".into();
    two.host = "two.lab".into();
    store.create(&one, now).unwrap();
    store.create(&two, now).unwrap();
    let got = store.get("two").unwrap();
    assert_eq!(got.profiles.len(), 2);
    assert_eq!(got, store.list().unwrap().remove(1));
    assert_eq!(store.get("one").unwrap().profiles.len(), 2);
}

/// Profiles count toward the policy bound, as an event writes them: values of
/// quotes double when escaped.
#[test]
fn a_target_policy_with_profiles_is_bounded_by_its_json() {
    let mut s = with_rules(&["ls"], &["/a"]);
    let quotes = "\"".repeat(1000);
    let mut fits = 0;
    for n in 1..=profiles::MAX_NAMES {
        let env: Vec<(String, &str)> = (0..n).map(|i| (format!("V{i}"), quotes.as_str())).collect();
        let env_refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        s.profiles = BTreeMap::from([("p".to_string(), profile_spec(&env_refs, None))]);
        match make(&s, Profile::Compatible) {
            Ok(_) => fits = n,
            Err(e) => {
                assert!(
                    e.contains("rules, protected_paths, profiles and write_paths take")
                        && e.contains("more than a target may"),
                    "{e}"
                );
                break;
            }
        }
    }
    // 2,000 bytes a variable as JSON: the bound is reached well before 64.
    assert!(fits > 0 && fits < profiles::MAX_NAMES, "{fits}");
    assert!(fits * 1000 < MAX_POLICY_BYTES, "{fits}");
}

// ── A policy this build refuses loads disabled ────────────────────────────────

/// A rule the fixed lists refuse, and one only the container gate does.
const FIXED_REFUSED: [&str; 2] = ["bash -c **", "docker run --volumes-from ferrowarden **"];

fn target_with_rules_as_stored(allows: &[&str]) -> serde_json::Value {
    let pin = ed25519().to_openssh().unwrap();
    let mut e = entry("old", "old.lab", "agent", std::slice::from_ref(&pin));
    e["rules"] = allows
        .iter()
        .map(|a| serde_json::json!({ "allow": a }))
        .collect();
    e
}

#[test]
fn a_rule_the_fixed_lists_refuse_loads_disabled_with_the_sentence_a_save_gives() {
    for allow in FIXED_REFUSED {
        let s = with_rules(&["ls", allow], &[]);
        let saved = refused(&s, Profile::Compatible);
        let t = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap();
        let why = t.disabled.as_deref().expect("the target is disabled");
        // The sentence names the entry and is what a save says of it.
        assert!(
            why.starts_with("rules[1]: this rule would allow a command Ferrowarden never allows:")
        );
        assert_eq!(why, saved, "{allow}");
        // The policy is kept as written.
        assert_eq!(t.rules.len(), 2);
        assert_eq!(t.rules[1].allow, allow);
    }
    // A target with nothing refused is not disabled.
    let ok = Target::from_spec_for_load(
        &with_rules(&["ls **"], &[]),
        Profile::Compatible,
        Source::Api,
        None,
    )
    .unwrap();
    assert_eq!(ok.disabled, None);
    // The first refused entry is the one named.
    let two = with_rules(&["sudo ls", "bash -c id"], &[]);
    let t = Target::from_spec_for_load(&two, Profile::Compatible, Source::Api, None).unwrap();
    assert!(t.disabled.unwrap().starts_with("rules[0]:"));
}

#[test]
fn every_other_rule_error_still_fails_a_load() {
    for (allow, why) in [
        ("ls |", "rules[0]"),
        ("ls {{vault:x}}", "may not hold `{{`"),
        ("", "rules[0]"),
    ] {
        let s = with_rules(&[allow], &[]);
        let e = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None)
            .expect_err(allow);
        assert!(e.contains(why), "{allow}: {e}");
    }
    // A bad profile name in a rule, an unknown profile, too many rules.
    let mut s = with_rules(&["ls"], &[]);
    s.rules[0].profile = Some("no such".into());
    assert!(Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).is_err());
    s.rules[0].profile = Some("missing".into());
    let e = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap_err();
    assert!(e.contains("is not a profile of target"), "{e}");
    let mut many = with_rules(&[], &[]);
    many.rules = (0..=rules::MAX_RULES).map(|_| rule_spec("ls")).collect();
    assert!(Target::from_spec_for_load(&many, Profile::Compatible, Source::Api, None).is_err());
    // A refused rule does not excuse a bad pin or host.
    let mut s = with_rules(&["bash -c id"], &[]);
    s.host = "bad host".into();
    assert!(Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).is_err());
}

#[test]
fn a_profile_with_a_refused_variable_loads_disabled() {
    for (place, spec) in [
        ("env", profile_spec(&[("LD_PRELOAD", "/x")], None)),
        ("pin_env.set", {
            let mut p = ProfileSpec::default();
            p.pin_env.set.insert("PATH".into(), "/x".into());
            p
        }),
    ] {
        let mut s = with_rules(&["ls"], &[]);
        s.profiles = BTreeMap::from([("p".to_string(), spec)]);
        let saved = refused(&s, Profile::Compatible);
        assert!(saved.contains(&format!("profile p of target t: {place} may not set")));
        let t = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap();
        let why = t.disabled.as_deref().unwrap();
        assert!(
            why.starts_with(&format!("profile p: {place} may not set")),
            "{why}"
        );
        // Kept as written, and the name is not repeated beyond the variable.
        assert_eq!(t.profiles.len(), 1);
    }
    // Removing a refused variable is still fine, and a bad shape still fails.
    let mut s = with_rules(&["ls"], &[]);
    let mut p = ProfileSpec::default();
    p.pin_env.unset.push("LD_PRELOAD".into());
    s.profiles = BTreeMap::from([("p".to_string(), p)]);
    let t = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap();
    assert_eq!(t.disabled, None);
    s.profiles = BTreeMap::from([("p".to_string(), profile_spec(&[("1BAD", "x")], None))]);
    assert!(Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).is_err());
    s.profiles = BTreeMap::from([("p".to_string(), profile_spec(&[("A", "x")], Some("rel")))]);
    assert!(Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).is_err());
}

#[test]
fn a_rule_refusal_comes_before_a_profile_one_in_the_sentence() {
    let mut s = with_rules(&["bash -c id"], &[]);
    s.profiles = BTreeMap::from([("p".to_string(), profile_spec(&[("PATH", "/x")], None))]);
    let t = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap();
    assert!(t.disabled.unwrap().starts_with("rules[0]:"));
}

#[test]
fn a_store_whose_file_holds_a_refused_rule_starts_and_the_other_targets_work() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    let pin = ed25519().to_openssh().unwrap();
    let mut good = entry("good", "good.lab", "agent", std::slice::from_ref(&pin));
    good["rules"] = serde_json::json!([{ "allow": "ls **" }]);
    let docker = target_with_rules_as_stored(&["uptime", FIXED_REFUSED[1]]);
    let mut shell = entry("shell", "shell.lab", "agent", std::slice::from_ref(&pin));
    shell["rules"] = serde_json::json!([{ "allow": FIXED_REFUSED[0] }]);
    write_file(&dir, &serde_json::json!([good, docker, shell]).to_string());

    // The start's check passes.
    store.check().unwrap();
    let all = store.list().unwrap();
    assert_eq!(all.len(), 3);
    let by = |n: &str| all.iter().find(|t| t.name == n).unwrap();
    assert_eq!(by("good").disabled, None);
    assert!(by("old")
        .disabled
        .as_deref()
        .unwrap()
        .starts_with("rules[1]:"));
    assert!(by("shell")
        .disabled
        .as_deref()
        .unwrap()
        .starts_with("rules[0]:"));
    // A lookup finds the same, and the other targets work as before.
    assert!(store.get("old").unwrap().disabled.is_some());
    let good = store.get("good").unwrap();
    assert_eq!(good.disabled, None);
    assert_eq!(good.rules[0].allow, "ls **");
    // The refused rule is still there as written.
    assert_eq!(store.get("old").unwrap().rules[1].allow, FIXED_REFUSED[1]);
    // Disabled is not in the version: it is the same however it was loaded.
    let mut again = store.get("old").unwrap();
    let version = again.version();
    again.disabled = None;
    assert_eq!(again.version(), version);

    // Any other error in the file still stops the store.
    let mut bad = entry("bad", "bad.lab", "agent", std::slice::from_ref(&pin));
    bad["rules"] = serde_json::json!([{ "allow": "ls |" }]);
    write_file(
        &dir,
        &serde_json::json!([target_with_rules_as_stored(&[FIXED_REFUSED[0]]), bad]).to_string(),
    );
    let err = store.check().unwrap_err();
    assert!(
        err.contains("target bad") && err.contains("rules[0]"),
        "{err}"
    );
}

#[test]
fn a_disabled_target_can_be_deleted_and_updated_only_by_replacing_what_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = file_store(&dir);
    write_file(
        &dir,
        &serde_json::json!([target_with_rules_as_stored(&["uptime", FIXED_REFUSED[0]])])
            .to_string(),
    );
    assert!(store.get("old").unwrap().disabled.is_some());

    // A change that leaves the refused rule is refused, and says why.
    let err = store
        .update("old", &patch_of(|p| p.user = Some("other".into())))
        .unwrap_err();
    match err {
        StoreError::Invalid(why) => assert!(
            why.contains("rules[1]") && why.contains("never allows"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }
    assert!(store.get("old").unwrap().disabled.is_some());

    // One that replaces the rules clears it, and saves.
    let (before, after) = store
        .update(
            "old",
            &patch_of(|p| p.rules = Some(vec![rule_spec("uptime"), rule_spec("ls **")])),
        )
        .unwrap();
    assert!(before.disabled.is_some());
    assert_eq!(after.disabled, None);
    assert_eq!(after.revision, before.revision + 1);
    assert_eq!(store.get("old").unwrap().disabled, None);
    assert_eq!(store.get("old").unwrap().rules.len(), 2);

    // A target that is disabled can be deleted, with the others untouched.
    let pin = ed25519().to_openssh().unwrap();
    let mut other = entry("other", "other.lab", "agent", std::slice::from_ref(&pin));
    other["rules"] = serde_json::json!([{ "allow": "ls" }]);
    write_file(
        &dir,
        &serde_json::json!([target_with_rules_as_stored(&[FIXED_REFUSED[1]]), other]).to_string(),
    );
    let gone = store.delete("old").unwrap();
    assert!(gone.disabled.is_some());
    assert_eq!(store.list().unwrap().len(), 1);
    // The refused target kept its policy through a change of another one.
    write_file(
        &dir,
        &serde_json::json!([
            target_with_rules_as_stored(&[FIXED_REFUSED[1]]),
            entry("other", "other.lab", "agent", std::slice::from_ref(&pin))
        ])
        .to_string(),
    );
    store
        .update("other", &patch_of(|p| p.user = Some("someone".into())))
        .unwrap();
    assert_eq!(store.get("old").unwrap().rules[0].allow, FIXED_REFUSED[1]);
    assert!(store.get("old").unwrap().disabled.is_some());
}

#[test]
fn a_create_with_a_refused_rule_or_profile_is_still_refused() {
    let store = memory_store(Profile::Compatible);
    for s in [
        with_rules(&["docker run --volumes-from ferrowarden **"], &[]),
        with_rules(&["bash -c **"], &[]),
        {
            let mut s = with_rules(&["ls"], &[]);
            s.profiles =
                BTreeMap::from([("p".to_string(), profile_spec(&[("LD_PRELOAD", "x")], None))]);
            s
        },
    ] {
        assert!(matches!(
            store.create(&s, Utc::now()),
            Err(StoreError::Invalid(_))
        ));
    }
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn configuration_targets_with_a_refused_rule_load_disabled_and_other_errors_still_fail() {
    let mut refused_rule = with_rules(&["ls", "sudo ls"], &[]);
    refused_rule.name = "cfg".into();
    let seeds = check_seeds(std::slice::from_ref(&refused_rule), Profile::Compatible).unwrap();
    assert!(seeds[0]
        .disabled
        .as_deref()
        .unwrap()
        .starts_with("rules[1]:"));
    let store = seeded(Profile::Compatible, &[refused_rule.clone()]);
    store.check().unwrap();
    assert!(store.get("cfg").unwrap().disabled.is_some());
    // A refused profile variable too.
    let mut profile = with_rules(&["ls"], &[]);
    profile.name = "cfg".into();
    profile.profiles =
        BTreeMap::from([("p".to_string(), profile_spec(&[("LD_PRELOAD", "x")], None))]);
    assert!(check_seeds(&[profile], Profile::Compatible).unwrap()[0]
        .disabled
        .is_some());
    // Another error in the same entry is still one, and names it.
    let mut bad = with_rules(&["sudo ls", "ls |"], &[]);
    bad.name = "cfg".into();
    let e = check_seeds(&[bad], Profile::Compatible).unwrap_err();
    assert!(e.starts_with("ssh.targets[0] (cfg): rules[1]"), "{e}");
}

// ── A read rule needs something its run reads (#98 part 2b) ───────────────────

const NEEDS_READS: &str =
    "a read rule needs reads, or a profile with a cwd: it is what the run's reads check covers";

fn read_rule_spec(allow: &str, reads: Option<&[&str]>, profile: Option<&str>) -> RuleSpec {
    RuleSpec {
        kind: Some(rules::Kind::Read),
        reads: reads.map(|r| r.iter().map(|p| p.to_string()).collect()),
        profile: profile.map(String::from),
        ..rule_spec(allow)
    }
}

fn with_read_profiles(rule: RuleSpec, profiles: &[(&str, Option<&str>)]) -> TargetSpec {
    let mut s = with_rules(&[], &[]);
    s.rules = vec![rule];
    s.profiles = profiles
        .iter()
        .map(|(name, cwd)| {
            (
                name.to_string(),
                ProfileSpec {
                    cwd: cwd.map(String::from),
                    ..ProfileSpec::default()
                },
            )
        })
        .collect();
    s
}

#[test]
fn a_read_rule_needs_reads_or_a_profile_with_a_cwd() {
    // Neither: no profile.
    let s = with_read_profiles(read_rule_spec("ls", None, None), &[]);
    assert_eq!(
        refused(&s, Profile::Compatible),
        format!("rules[0]: {NEEDS_READS}")
    );
    // A profile with no cwd.
    let s = with_read_profiles(read_rule_spec("ls", None, Some("p")), &[("p", None)]);
    assert_eq!(
        refused(&s, Profile::Compatible),
        format!("rules[0]: {NEEDS_READS}")
    );
    // Reads, with or without a profile.
    let s = with_read_profiles(read_rule_spec("ls", Some(&["/srv"]), None), &[]);
    make(&s, Profile::Compatible).unwrap();
    let s = with_read_profiles(
        read_rule_spec("ls", Some(&["/srv"]), Some("p")),
        &[("p", None)],
    );
    make(&s, Profile::Compatible).unwrap();
    // A profile with a cwd.
    let s = with_read_profiles(
        read_rule_spec("ls", None, Some("p")),
        &[("p", Some("/srv/iac"))],
    );
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.rules[0].reads, None);
    // The entry is the one named.
    let mut s = with_read_profiles(read_rule_spec("ls", Some(&["/srv"]), None), &[]);
    s.rules.push(read_rule_spec("pwd", None, None));
    assert_eq!(
        refused(&s, Profile::Compatible),
        format!("rules[1]: {NEEDS_READS}")
    );
    // A write rule needs neither.
    make(&with_rules(&["ls"], &[]), Profile::Compatible).unwrap();
}

#[test]
fn a_load_refuses_a_read_rule_with_nothing_to_check_as_it_refuses_a_missing_profile() {
    let s = with_read_profiles(read_rule_spec("ls", None, None), &[]);
    let e = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap_err();
    assert_eq!(e, format!("rules[0]: {NEEDS_READS}"));
    // As a stored file: the entry fails, the others stand.
    let dir = tempfile::tempdir().unwrap();
    let pin = ed25519().to_openssh().unwrap();
    let mut e = entry("old", "o.lab", "agent", std::slice::from_ref(&pin));
    e["rules"] = serde_json::json!([{ "allow": "ls", "kind": "read" }]);
    write_file(&dir, &serde_json::json!([e]).to_string());
    assert!(file_store(&dir).get("old").is_err());
}

#[test]
fn reads_and_prepare_are_kept_with_the_target_and_counted_in_its_policy() {
    let mut rule = read_rule_spec("terraform plan", Some(&["/srv/iac"]), None);
    rule.prepare = vec!["terraform init -get=false -plugin-dir=/p".into()];
    let s = with_read_profiles(rule.clone(), &[]);
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.rule_specs(), vec![rule]);
    assert!(t.rules[0].prepare[0].may_connect);
    // A change of either is a change of the rules.
    let mut other = s.clone();
    other.rules[0].reads = Some(vec!["/srv/other".into()]);
    let t2 = make(&other, Profile::Compatible).unwrap();
    assert_ne!(t.rule_specs(), t2.rule_specs());
}

// ── Plan files (#99) ──────────────────────────────────────────────────────────

fn with_plan_rule(allow: &str, bind: Option<&str>, makes: Option<&str>) -> TargetSpec {
    let mut s = with_rules(&[], &["/secret"]);
    s.rules = vec![RuleSpec {
        bind_file: bind.map(String::from),
        makes_bind_file: makes.map(String::from),
        ..rule_spec(allow)
    }];
    s
}

#[test]
fn the_plan_files_of_a_rule_are_part_of_the_version() {
    // One pin for all of them, so that only the rule differs.
    let base = with_plan_rule("tf apply /p/x", None, None);
    let with = |bind: Option<&str>, makes: Option<&str>, allow: &str| {
        let mut s = base.clone();
        s.rules[0].allow = allow.to_string();
        s.rules[0].bind_file = bind.map(String::from);
        s.rules[0].makes_bind_file = makes.map(String::from);
        make(&s, Profile::Compatible).unwrap()
    };
    let none = make(&base, Profile::Compatible).unwrap();
    let bind = with(Some("/p/x"), None, "tf apply /p/x");
    let makes = with(None, Some("/p/x"), "tf apply /p/x");
    let other_path = with(Some("/p/y"), None, "tf apply /p/y");
    assert_eq!(bind.rules[0].bind_file.as_deref(), Some("/p/x"));
    assert_eq!(bind.rule_specs()[0].bind_file.as_deref(), Some("/p/x"));
    assert_ne!(none.version(), bind.version());
    assert_ne!(none.version(), makes.version());
    assert_ne!(bind.version(), makes.version());
    assert_ne!(bind.version(), other_path.version());
    assert_eq!(none.changed_fields(&bind), ["rules"]);
    assert_eq!(none.changed_fields(&makes), ["rules"]);
}

#[test]
fn a_plan_file_under_a_protected_path_refuses_the_rule_or_disables_a_loaded_target() {
    for path in ["/secret", "/secret/x.tfplan"] {
        for (bind, makes) in [(Some(path), None), (None, Some(path))] {
            let s = with_plan_rule(&format!("tf apply {path}"), bind, makes);
            let e = make(&s, Profile::Compatible).unwrap_err();
            assert!(
                e.starts_with("rules[0]: its plan file is a protected path"),
                "{e}"
            );
            assert!(!e.contains("/secret"), "the path is not echoed: {e}");
            let t = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap();
            assert!(t
                .disabled
                .as_deref()
                .unwrap()
                .starts_with("rules[0]: its plan file is a protected path"));
        }
    }
    // Another path is fine.
    make(
        &with_plan_rule("tf apply /plans/x", Some("/plans/x"), None),
        Profile::Compatible,
    )
    .unwrap();
}

// ── Run windows (#100) ────────────────────────────────────────────────────────

#[test]
fn windows_of_a_rule_and_a_profile_are_checked_when_the_target_is_saved() {
    // A good set is kept as written and compiled.
    let mut s = with_profiles();
    s.rules[2].windows = vec!["Mon-Fri 02:00-05:00".into(), "Sat,Sun 00:00-06:00".into()];
    s.profiles.get_mut("read").unwrap().windows = vec!["22:00-02:00".into()];
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.rule_specs()[2].windows, s.rules[2].windows);
    assert!(!t.rules[2].window_set.is_empty());
    assert!(t.rules[0].window_set.is_empty());
    assert!(!t.profiles["read"].windows().is_empty());
    assert!(t.profiles["write"].windows().is_empty());

    // A rule's bad entry is refused, naming the rule and the entry.
    for bad in [
        "",
        "soon",
        "24:00-05:00",
        "Mon-Fri",
        "02:00-05:00 Mon",
        "Funday 01:00-02:00",
    ] {
        let mut s = with_profiles();
        s.rules[1].windows = vec![bad.to_string()];
        let e = refused(&s, Profile::Compatible);
        assert!(e.starts_with("rules[1]: windows"), "{bad:?}: {e}");
    }
    // A profile's: naming the profile.
    let mut s = with_profiles();
    s.profiles.get_mut("write").unwrap().windows = vec!["nonsense".into()];
    let e = refused(&s, Profile::Compatible);
    assert!(e.contains("write") && e.contains("windows"), "{e}");
    // At most 16 entries, in a rule and in a profile.
    let mut s = with_profiles();
    s.rules[0].windows = vec!["01:00-02:00".to_string(); 17];
    assert!(refused(&s, Profile::Compatible).contains("16"));
    let mut s = with_profiles();
    s.profiles.get_mut("read").unwrap().windows = vec!["01:00-02:00".to_string(); 17];
    assert!(refused(&s, Profile::Compatible).contains("16"));
    let mut s = with_profiles();
    s.rules[0].windows = vec!["01:00-02:00".to_string(); 16];
    make(&s, Profile::Compatible).unwrap();
    // A loaded target is checked as a saved one: windows are not one of the
    // fixed lists of a build, so a bad set is an error, not a disabled target.
    let mut s = with_profiles();
    s.rules[0].windows = vec!["soon".into()];
    let e = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap_err();
    assert!(e.starts_with("rules[0]: windows"), "{e}");
}

#[test]
fn windows_are_part_of_the_version_only_when_there_are_some() {
    let base = with_profiles();
    let plain = make(&base, Profile::Compatible).unwrap();
    // An empty set changes nothing, in the version and in what is written.
    let mut same = base.clone();
    same.rules[0].windows = Vec::new();
    same.profiles.get_mut("read").unwrap().windows = Vec::new();
    assert_eq!(
        make(&same, Profile::Compatible).unwrap().version(),
        plain.version()
    );
    let json = serde_json::to_string(&plain.rule_specs()).unwrap();
    assert!(!json.contains("windows"), "{json}");
    let json = serde_json::to_string(&plain.profile_specs()).unwrap();
    assert!(!json.contains("windows"), "{json}");
    // A set on a rule changes the version and the rules; so does one on a
    // profile, and another set is another version.
    let mut on_rule = base.clone();
    on_rule.rules[0].windows = vec!["Mon-Fri 02:00-05:00".into()];
    let r = make(&on_rule, Profile::Compatible).unwrap();
    assert_ne!(r.version(), plain.version());
    assert_eq!(plain.changed_fields(&r), ["rules"]);
    let mut other = on_rule.clone();
    other.rules[0].windows = vec!["Mon-Fri 02:00-06:00".into()];
    assert_ne!(
        make(&other, Profile::Compatible).unwrap().version(),
        r.version()
    );
    let mut on_profile = base.clone();
    on_profile.profiles.get_mut("read").unwrap().windows = vec!["02:00-05:00".into()];
    let p = make(&on_profile, Profile::Compatible).unwrap();
    assert_ne!(p.version(), plain.version());
    assert_eq!(plain.changed_fields(&p), ["profiles"]);
    // It survives the round trip through JSON, as the store keeps it.
    let back: Vec<RuleSpec> =
        serde_json::from_str(&serde_json::to_string(&r.rule_specs()).unwrap()).unwrap();
    assert_eq!(back[0].windows, on_rule.rules[0].windows);
}

// ── Redaction rules of a profile (#101) ───────────────────────────────────────

fn redact(json_fields: &[&str], patterns: &[&str]) -> crate::redact::RedactSpec {
    crate::redact::RedactSpec {
        json_fields: json_fields.iter().map(ToString::to_string).collect(),
        patterns: patterns.iter().map(ToString::to_string).collect(),
    }
}

#[test]
fn redact_rules_of_a_profile_are_checked_when_the_target_is_saved() {
    let mut s = with_profiles();
    s.profiles.get_mut("read").unwrap().redact = redact(&["apiKey"], &["ghp_[A-Za-z0-9]{36}"]);
    let t = make(&s, Profile::Compatible).unwrap();
    assert_eq!(t.profiles["read"].redact().rule_count(), 2);
    assert!(t.profiles["write"].redact().is_empty());
    assert_eq!(t.profile_specs()["read"].redact, s.profiles["read"].redact);

    let long = "a".repeat(257);
    let many: Vec<&str> = vec!["x"; 17];
    for (bad, why) in [
        (redact(&[""], &[]), "empty"),
        (redact(&[], &[""]), "empty"),
        (redact(&[], &["("]), "regular expression"),
        (redact(&[], &[long.as_str()]), "256"),
        (redact(&many, &[]), "17"),
        (redact(&[], &["(?:[a-z]{1000}){1000}"]), "size"),
        (redact(&[], &["a*"]), "empty text"),
    ] {
        let mut s = with_profiles();
        s.profiles.get_mut("write").unwrap().redact = bad;
        let e = refused(&s, Profile::Compatible);
        assert!(
            e.contains("write") && e.contains("redact") && e.contains(why),
            "{why}: {e}"
        );
    }
    // Sixteen are fine.
    let sixteen: Vec<&str> = vec!["x"; 16];
    let mut s = with_profiles();
    s.profiles.get_mut("read").unwrap().redact = redact(&sixteen, &[]);
    make(&s, Profile::Compatible).unwrap();
    // A loaded target is checked as a saved one, not disabled.
    let mut s = with_profiles();
    s.profiles.get_mut("read").unwrap().redact = redact(&[], &["("]);
    let e = Target::from_spec_for_load(&s, Profile::Compatible, Source::Api, None).unwrap_err();
    assert!(e.contains("redact"), "{e}");
}

#[test]
fn redact_is_part_of_the_version_only_when_there_are_some() {
    let base = with_profiles();
    let plain = make(&base, Profile::Compatible).unwrap();
    // An empty set changes nothing, in the version and in what is written.
    let mut same = base.clone();
    same.profiles.get_mut("read").unwrap().redact = redact(&[], &[]);
    assert_eq!(
        make(&same, Profile::Compatible).unwrap().version(),
        plain.version()
    );
    let json = serde_json::to_string(&plain.profile_specs()).unwrap();
    assert!(!json.contains("redact"), "{json}");
    // Some: another version, and the profiles are what changed.
    let mut on = base.clone();
    on.profiles.get_mut("read").unwrap().redact = redact(&["apiKey"], &[]);
    let r = make(&on, Profile::Compatible).unwrap();
    assert_ne!(r.version(), plain.version());
    assert_eq!(plain.changed_fields(&r), ["profiles"]);
    // Another rule is another version, and so is the same rule in the other
    // list.
    for other in [redact(&["token"], &[]), redact(&[], &["apiKey"])] {
        let mut o = base.clone();
        o.profiles.get_mut("read").unwrap().redact = other;
        assert_ne!(
            make(&o, Profile::Compatible).unwrap().version(),
            r.version()
        );
    }
    // It survives the round trip through JSON, as the store keeps it.
    let json = serde_json::to_string(&r.profile_specs()).unwrap();
    assert!(
        json.contains(r#""redact":{"json_fields":["apiKey"]}"#),
        "{json}"
    );
    let back: BTreeMap<String, ProfileSpec> = serde_json::from_str(&json).unwrap();
    assert_eq!(back["read"].redact, on.profiles["read"].redact);
}

#[test]
fn redact_in_a_targets_json_is_read_with_its_two_lists_and_no_other_member() {
    let ok: ProfileSpec =
        serde_json::from_str(r#"{"redact":{"json_fields":["apiKey"],"patterns":["tok_[a-z]+"]}}"#)
            .unwrap();
    assert_eq!(ok.redact, redact(&["apiKey"], &["tok_[a-z]+"]));
    assert!(serde_json::from_str::<ProfileSpec>(r#"{"redact":{"fields":["a"]}}"#).is_err());
    assert!(serde_json::from_str::<ProfileSpec>(r#"{"redact":["a"]}"#).is_err());
}

#[test]
fn only_a_patch_that_empties_rules_and_write_paths_counts_as_taking_access_away() {
    // Emptying the rules alone can enable a target a refused rule disabled,
    // with its write paths.
    let empty_rules = TargetPatch {
        rules: Some(vec![]),
        ..TargetPatch::default()
    };
    assert!(!empty_rules.only_empties_access());
    let both = TargetPatch {
        rules: Some(vec![]),
        write_paths: Some(vec![]),
        ..TargetPatch::default()
    };
    assert!(both.only_empties_access());
    // A shorter list that is not empty may let a looser rule apply.
    let one_rule = TargetPatch {
        rules: Some(vec![rule_spec("uptime")]),
        ..TargetPatch::default()
    };
    assert!(!one_rule.only_empties_access());
    // Anything else changed with it may give access.
    let and_host = TargetPatch {
        rules: Some(vec![]),
        write_paths: Some(vec![]),
        host: Some("other.example".to_string()),
        ..TargetPatch::default()
    };
    assert!(!and_host.only_empties_access());
    assert!(!TargetPatch::default().only_empties_access());
}

#[test]
fn the_longest_host_is_the_one_every_ticket_can_carry() {
    let key = ed25519();
    let longest = format!("{0}.{0}.{0}.{1}", "x".repeat(63), "x".repeat(61));
    assert_eq!(longest.len(), crate::ssh::ticket::MAX_HOST);
    let t = make(&spec("t", &longest, "agent", &key), Profile::Compatible).unwrap();
    assert_eq!(t.host, longest);
    let over = format!("{0}.{0}.{0}.{1}", "x".repeat(63), "x".repeat(62));
    assert_eq!(over.len(), crate::ssh::ticket::MAX_HOST + 1);
    assert!(refused(&spec("t", &over, "agent", &key), Profile::Compatible).contains("host"));
}
