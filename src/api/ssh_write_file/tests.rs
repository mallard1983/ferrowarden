//! The pure parts of `POST /v1/ssh/write-file`: the form of a path, a
//! template and a binding. The route is tested through the router in
//! `src/api/tests/ssh_write_file.rs`.

use super::*;

#[test]
fn a_path_is_absolute_literal_and_plain() {
    for (case, path) in [
        "/srv/app/.env",
        "/a",
        "/srv/with space/x",
        "/srv/ünï/x",
        "/srv/.fwinst-dir/f",
        "/srv/fwinst-x",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(check_path(path).is_ok(), "case {case}");
    }
    for (case, path) in [
        "",
        "/",
        "relative",
        "./a",
        "/a/",
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/a/*",
        "/a/**",
        "/a/b*",
        "/a\0b",
        "/a\nb",
        "/a\tb",
        "/srv/.fwinst-x",
        "/.fwinst-",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(check_path(path).is_err(), "case {case}");
    }
    assert!(check_path(&format!("/{}", "a".repeat(ticket::MAX_PATH))).is_err());
}

#[test]
fn a_template_is_not_empty_and_at_most_what_a_ticket_covers() {
    assert!(check_template("x").is_ok());
    assert!(check_template(&"x".repeat(ticket::MAX_CONTENT as usize)).is_ok());
    assert!(check_template("").is_err());
    assert!(check_template(&"x".repeat(ticket::MAX_CONTENT as usize + 1)).is_err());
}

#[test]
fn a_template_takes_vault_placeholders_only() {
    let got =
        template_placeholders("a={{vault:one}} b={{vault:two:username}} c={{vault:one}}").unwrap();
    assert_eq!(got.len(), 2);
    assert!(template_placeholders("no placeholders at all")
        .unwrap()
        .is_empty());
    assert!(template_placeholders("{{session:s}}").is_err());
    assert!(template_placeholders("{{vault:").is_err());
}

#[test]
fn a_binding_names_the_target_without_regard_to_case_or_a_trailing_slash() {
    let uris = |l: &[&str]| l.iter().map(|u| u.to_string()).collect::<Vec<_>>();
    assert!(bound_to(&uris(&["ssh://docker1"]), "docker1"));
    assert!(bound_to(&uris(&["https://x", "SSH://Docker1/"]), "docker1"));
    assert!(bound_to(&uris(&[" ssh://docker1 "]), "DOCKER1"));
    // Another target, a prefix of the name, a host and not a name, another
    // scheme, and none at all.
    assert!(!bound_to(&uris(&["ssh://docker10"]), "docker1"));
    assert!(!bound_to(&uris(&["ssh://docker"]), "docker1"));
    assert!(!bound_to(&uris(&["ssh://docker1/path"]), "docker1"));
    assert!(!bound_to(&uris(&["https://docker1"]), "docker1"));
    assert!(!bound_to(&uris(&["docker1"]), "docker1"));
    assert!(!bound_to(&[], "docker1"));
}
