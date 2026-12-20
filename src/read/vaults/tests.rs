use super::*;

#[test]
fn what_root_says_about_the_host() {
    let conf = HostReads::parse(
        "# a comment\n\nservice vault /srv/vault\n  service vault /srv/vault-2\n\
         service ferrowarden /var/lib/ferrowarden\nnever /srv/keys\nnever /srv/keys/old\n",
    )
    .unwrap();
    assert_eq!(conf.services.len(), 3);
    assert_eq!(conf.never, ["/srv/keys", "/srv/keys/old"]);
    assert_eq!(HostReads::parse("").unwrap(), HostReads::default());
    for bad in [
        "service vault",
        "service vault srv",
        "service vault /srv/a b",
        "service nginx /srv/nginx",
        "service Vault /srv/vault",
        "service vault /srv/../vault",
        // One directory stands for one service, under any program.
        "service vault /srv/vault\nservice vault /srv/vault",
        "service vault /srv/vault\nservice bao /srv/vault",
        "service vault /srv/vault\nservice vault /srv/vault/data",
        "service vault /srv/vault/data\nservice vault /srv/vault",
        "never",
        "never srv",
        "never /srv/a\nnever /srv/a",
        "never /srv/a # why",
        "allow /srv/a",
    ] {
        assert_eq!(HostReads::parse(bad), Err(()), "{bad}");
    }
}

#[test]
fn a_directory_is_counted_when_it_is_there() {
    let tmp = tempfile::tempdir().unwrap();
    let top = std::fs::canonicalize(tmp.path()).unwrap();
    let top = top.to_str().unwrap();
    for dir in ["a", "b"] {
        std::fs::create_dir(format!("{top}/{dir}")).unwrap();
    }
    std::fs::write(format!("{top}/file"), "").unwrap();
    std::os::unix::fs::symlink(format!("{top}/a"), format!("{top}/link")).unwrap();
    // The directory c is a mount of a/in, and d of something in no other.
    for dir in ["a/in", "c", "c/deep", "d"] {
        std::fs::create_dir(format!("{top}/{dir}")).unwrap();
    }
    let mounts = Mounts::parse(
        format!(
            "1 0 8:1 / / rw - ext4 x rw\n2 1 8:1 {top}/a/in {top}/c rw - ext4 x rw\n\
             3 1 8:2 / {top}/d rw - ext4 y rw\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let named = |dirs: &[&str]| {
        let text: String = dirs
            .iter()
            .map(|d| format!("service vault {top}/{d}\n"))
            .collect();
        HostReads::parse(&text).unwrap().named("vault", &mounts)
    };
    assert_eq!(named(&["a"]), Ok(1));
    assert_eq!(named(&["a", "b"]), Ok(2));
    assert_eq!(named(&["a", "missing", "file"]), Ok(1));
    // A link can lead elsewhere the next moment.
    assert_eq!(named(&["link"]), Ok(0));
    assert_eq!(named(&["link/in"]), Ok(0));
    // A part of another line's directory, mounted under another name.
    assert_eq!(named(&["a", "c"]), Ok(1));
    assert_eq!(named(&["c/deep", "a"]), Ok(1));
    assert_eq!(named(&["a", "d"]), Ok(2));
    let one = HostReads::parse(&format!("service vault {top}/a")).unwrap();
    assert_eq!(one.named("bao", &mounts), Ok(0));
}

#[test]
fn one_directory_under_two_names_is_counted_once() {
    // Two names for it are a bind mount. The inode tells, as it does here.
    let tmp = tempfile::tempdir().unwrap();
    let top = std::fs::canonicalize(tmp.path()).unwrap();
    let top = top.to_str().unwrap();
    std::fs::create_dir(format!("{top}/a")).unwrap();
    let a = || ("vault".to_owned(), format!("{top}/a"));
    let twice = HostReads {
        services: vec![a(), a()],
        never: Vec::new(),
    };
    assert_eq!(twice.named("vault", &root_mount()), Ok(1));
}

#[test]
fn a_place_keeps_where_its_link_led() {
    let tmp = tempfile::tempdir().unwrap();
    let top = std::fs::canonicalize(tmp.path()).unwrap();
    let top = top.to_str().unwrap();
    std::fs::create_dir(format!("{top}/real")).unwrap();
    std::os::unix::fs::symlink(format!("{top}/real"), format!("{top}/link")).unwrap();
    let mounts = Mounts::parse(
        format!(
            "1 0 8:1 / / rw - ext4 x rw\n2 1 8:2 / {top}/real rw - ext4 y rw\n\
             3 1 8:2 / /srv/mirror rw - ext4 y rw\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let got = with_other_names(vec![format!("{top}/link")], &mounts).unwrap();
    for name in [format!("{top}/real"), "/srv/mirror".to_owned()] {
        assert!(got.contains(&name));
    }
}

/// One file system and nothing else.
fn root_mount() -> Mounts {
    Mounts::parse(b"1 0 8:1 / / rw - ext4 x rw\n").unwrap()
}

#[test]
fn a_service_needs_a_line_and_what_it_started_does_not() {
    let tmp = tempfile::tempdir().unwrap();
    let top = std::fs::canonicalize(tmp.path()).unwrap();
    let one = HostReads::parse(&format!("service vault {}", top.display())).unwrap();
    let process = |pid: u32, program: &'static str| Running {
        pid,
        program,
        cgroup: String::new(),
    };
    // 10 started 11, which is another program, and that started 12. 20 is
    // init's.
    let parent = |pid: u32| {
        Ok(match pid {
            12 => Some(11),
            11 => Some(10),
            10 | 20 => Some(1),
            1 => Some(0),
            _ => None,
        })
    };
    let judge =
        |conf: &HostReads, running: &[Running]| all_named(running, conf, &root_mount(), &parent);
    let no = Err(Refusal(reason::VAULT_NOT_NAMED));
    let (a, below, b) = (
        process(10, "vault"),
        process(12, "vault"),
        process(20, "vault"),
    );
    assert_eq!(judge(&one, &[a.clone(), below.clone()]), Ok(()));
    assert_eq!(judge(&one, &[a.clone(), b.clone()]), no);
    assert_eq!(judge(&HostReads::default(), std::slice::from_ref(&a)), no);
    assert_eq!(judge(&HostReads::default(), &[]), Ok(()));
    // A line for one program does not stand for another.
    assert_eq!(judge(&one, &[process(20, "bao")]), no);
    // One whose parent has gone is counted by itself.
    assert_eq!(judge(&one, &[a, process(30, "vault")]), no);
    // A walk that goes round ends.
    let round = |pid: u32| Ok(Some(if pid == 40 { 41 } else { 40 }));
    assert_eq!(
        all_named(&[process(40, "vault")], &one, &root_mount(), &round),
        Ok(())
    );
}

#[test]
fn where_a_volume_is() {
    let mounts = Mounts::parse(
        b"1 0 8:1 / / rw - ext4 x rw\n2 1 0:50 / /d/volumes/nas/_data rw - nfs4 x rw\n",
    )
    .unwrap();
    let places = |json: serde_json::Value| {
        let mut out = Vec::new();
        let volume: Volume = serde_json::from_value(json).unwrap();
        volume.places(&mounts, &mut out).map(|()| out)
    };
    let volume = |name: &str, driver: &str, options: serde_json::Value| {
        serde_json::json!({
            "Name": name, "Driver": driver, "Options": options,
            "Mountpoint": format!("/d/volumes/{name}/_data"),
        })
    };
    let none = serde_json::Value::Null;
    let at = |name: &str| format!("/d/volumes/{name}/_data");
    assert_eq!(
        places(volume("a", "local", none.clone())),
        Ok(vec![at("a")])
    );
    let bind = serde_json::json!({ "type": "none", "o": "bind", "device": "/srv/data" });
    assert_eq!(
        places(volume("a", "local", bind)),
        Ok(vec![at("a"), "/srv/data".into()])
    );
    let tmpfs = serde_json::json!({ "type": "tmpfs", "device": "tmpfs" });
    assert_eq!(places(volume("a", "local", tmpfs)), Ok(vec![at("a")]));
    // Another file system is known while it is mounted.
    let nfs = serde_json::json!({ "type": "nfs", "o": "addr=x", "device": ":/export" });
    assert_eq!(
        places(volume("nas", "local", nfs.clone())),
        Ok(vec![at("nas")])
    );
    assert_eq!(places(volume("a", "local", nfs)), Err(UNKNOWN));
    assert_eq!(
        places(volume("a", "some-plugin", none.clone())),
        Err(UNKNOWN)
    );
    assert_eq!(
        places(volume("nas", "some-plugin", none)),
        Ok(vec![at("nas")])
    );
    // A bind that does not say of what.
    let odd = serde_json::json!({ "o": "ro,bind" });
    assert_eq!(places(volume("a", "local", odd)), Err(UNKNOWN));
    let nowhere = serde_json::json!({ "Name": "a", "Driver": "local" });
    assert_eq!(places(nowhere), Err(UNKNOWN));
}

#[test]
fn a_place_keeps_the_names_it_had() {
    let mounts = Mounts::parse(
        b"1 0 8:1 / / rw - ext4 x rw\n2 1 0:50 / /d/nas rw - nfs4 x rw\n\
          3 1 0:50 / /srv/mirror rw - nfs4 x rw\n4 1 0:50 /sub /srv/part rw - nfs4 x rw\n\
          5 1 8:2 / /srv/a/disk rw - ext4 y rw\n6 1 8:2 /sub /srv/read rw - ext4 y rw\n\
          7 1 8:3 / /srv/other rw - ext4 z rw\n",
    )
    .unwrap();
    assert_eq!(
        with_other_names(vec!["/d/nas".into(), "/srv/a".into()], &mounts).unwrap(),
        [
            "/d/nas",
            "/srv/a",
            "/srv/a/disk",
            "/srv/mirror",
            "/srv/part",
            "/srv/read"
        ]
    );
}

#[test]
fn the_group_of_a_container() {
    let id = "0123456789abcdef".repeat(4);
    let own = format!("0::/system.slice/docker-{id}.scope");
    assert_eq!(group_of(&format!("{own}\n"), &id).as_ref(), Some(&own));
    // Groups the container made itself.
    let deep = format!("0::/system.slice/docker-{id}.scope/system.slice/vault.service\n");
    assert_eq!(group_of(&deep, &id).as_ref(), Some(&own));
    let old = format!("12:pids:/docker/{id}\n0::/\n");
    assert_eq!(group_of(&old, &id), Some(format!("12:pids:/docker/{id}")));
    // One a user made, of the same name.
    let made = format!("0::/user.slice/docker-{id}.scope\n");
    assert_ne!(group_of(&made, &id), Some(own));
    assert_eq!(group_of("0::/system.slice/vault.service\n", &id), None);
}

#[test]
fn an_answer_without_its_list_is_none() {
    assert!(serde_json::from_str::<Inspected>("{}").is_err());
    assert!(serde_json::from_str::<Volumes>("{}").is_err());
    let none: Inspected = serde_json::from_str(r#"{"Mounts":null}"#).unwrap();
    assert!(none.mounts.is_empty());
}

#[test]
fn the_time_zone_is_no_secret() {
    for yes in ["/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo/UTC"] {
        assert!(is_time_zone(yes), "{yes}");
    }
    for no in ["/etc", "/etc/localtime2", "/usr/share"] {
        assert!(!is_time_zone(no), "{no}");
    }
}
