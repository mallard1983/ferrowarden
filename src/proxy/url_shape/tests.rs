use super::*;

fn sent(url: &str) -> Url {
    Url::parse(url).unwrap()
}

#[test]
fn the_display_is_the_parsed_url_with_placeholders_as_written() {
    let m = Marked::parse(r"https://api.example.com\admin\{{vault:x}}?k={{vault:t}}#f").unwrap();
    assert_eq!(m.path(), "/admin/{{vault:x}}");
    assert_eq!(
        m.display(),
        "https://api.example.com/admin/{{vault:x}}?k={{vault:t}}#f"
    );
    let m = Marked::parse("https://{{vault:u}}:{{vault:p}}@h.example.com:8443/a/../b").unwrap();
    assert_eq!(
        m.display(),
        "https://{{vault:u}}:{{vault:p}}@h.example.com:8443/b"
    );
    // A quoted name with a space: the parser would encode it, the marker
    // keeps it as written.
    let m = Marked::parse("https://h.example.com/{{vault:'x y'}}/p").unwrap();
    assert_eq!(m.path(), "/{{vault:'x y'}}/p");
}

#[test]
fn the_host_is_never_rewritten() {
    // The parser lower-cases the host; a marker-like host label must stay
    // what the request goes to.
    let m = Marked::parse("https://FWPH0FWPH.example/{{vault:x}}").unwrap();
    assert_eq!(m.display(), "https://fwph0fwph.example/{{vault:x}}");
    let m = Marked::parse("https://fwph0fwph.example/fwph0fwph/{{vault:x}}").unwrap();
    assert_eq!(
        m.display(),
        "https://fwph0fwph.example/fwph0fwph/{{vault:x}}"
    );
}

#[test]
fn encoded_braces_do_not_pass_for_a_placeholder() {
    let m = Marked::parse("https://h.example.com/%7B%7Bvault:x%7D%7D?q=%7B%7B").unwrap();
    assert!(!m.display().contains("{{"), "{}", m.display());
}

#[test]
fn a_malformed_placeholder_still_shows_the_parsed_path() {
    let m = Marked::parse(r"https://h.example.com/a\..\{{vault:}}").unwrap();
    assert!(m.path().starts_with('/'), "{}", m.path());
    assert!(!m.path().contains(".."), "{}", m.path());
}

#[test]
fn many_placeholders_are_restored_in_one_pass() {
    let many: String = (0..2000)
        .map(|i| format!("/{{{{vault:n{}}}}}", i % 7))
        .collect();
    let m = Marked::parse(&format!("https://h.example.com{many}")).unwrap();
    assert_eq!(m.path(), many);
}

#[test]
fn a_value_that_fills_its_segment_keeps_the_shape() {
    let m =
        Marked::parse("https://h.example.com/safe/{{vault:x}}/../delete?k={{vault:t}}").unwrap();
    assert!(m.same_shape(&sent("https://h.example.com/safe/admin/../delete?k=a&b=c")));
    let m = Marked::parse("https://h.example.com/bot{{vault:t}}/send").unwrap();
    assert!(m.same_shape(&sent("https://h.example.com/bot123:abc/send")));
}

#[test]
fn a_value_that_changes_the_path_is_refused() {
    let m = Marked::parse("https://h.example.com/safe/{{vault:x}}/../delete").unwrap();
    // Shown as /safe/delete; a `/` in the value would send /safe/admin/delete.
    assert_eq!(m.path(), "/safe/delete");
    assert!(!m.same_shape(&sent("https://h.example.com/safe/admin/op/../delete")));
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}/b").unwrap();
    for value in ["..", ".", "%2e%2e", "x/y", r"x\y"] {
        let url = format!("https://h.example.com/a/{value}/b");
        assert!(!m.same_shape(&sent(&url)), "{value}");
    }
    // Two dots made of a value and the text around it.
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}./b").unwrap();
    assert!(!m.same_shape(&sent("https://h.example.com/a/../b")));
}

#[test]
fn a_value_that_empties_its_segment_is_refused() {
    // A `.` at the end of the path is resolved to an empty last segment.
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}").unwrap();
    assert_eq!(sent("https://h.example.com/a/.").path(), "/a/");
    assert!(!m.same_shape(&sent("https://h.example.com/a/.")));
    assert!(!m.same_shape(&sent("https://h.example.com/a/%2e")));
    assert!(!m.same_shape(&sent("https://h.example.com/a/")));
    assert!(m.same_shape(&sent("https://h.example.com/a/tok")));
}

#[test]
fn a_value_with_an_encoded_separator_is_refused() {
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}/b").unwrap();
    for value in ["x%2Fy", "x%2fy", "x%5Cy", "x%5cy"] {
        let url = format!("https://h.example.com/a/{value}/b");
        assert!(!m.same_shape(&sent(&url)), "{value}");
    }
    // One made of the value and the text after the placeholder.
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}2F/b").unwrap();
    assert!(!m.same_shape(&sent("https://h.example.com/a/x%2F/b")));
    // One the agent wrote itself is shown and stays allowed.
    let m = Marked::parse("https://h.example.com/a/%2F{{vault:x}}/b").unwrap();
    assert!(m.same_shape(&sent("https://h.example.com/a/%2Ftok/b")));
    assert!(!m.same_shape(&sent("https://h.example.com/a/%2Ftok%2F/b")));
}

#[test]
fn a_value_cannot_move_text_out_of_the_path() {
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}").unwrap();
    assert!(!m.same_shape(&sent("https://h.example.com/a/q?z")));
    assert!(!m.same_shape(&sent("https://h.example.com/a/q#z")));
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}?k=v").unwrap();
    assert!(!m.same_shape(&sent("https://h.example.com/a/q?z?k=v")));
    assert!(m.same_shape(&sent("https://h.example.com/a/q?k=v")));
}

#[test]
fn the_stem_stays_short_whatever_the_url_holds() {
    // A URL built to make a stem that grows one letter per collision long.
    let mut url = String::from("https://h.example.com/fwph");
    url.push_str(&"q".repeat(50_000));
    url.push_str(&"/{{vault:x}}".repeat(1_000));
    let m = Marked::parse(&url).unwrap();
    assert!(m.stem.len() <= 8, "{}", m.stem.len());
    assert!(m.path().ends_with("/{{vault:x}}"));
    // Every stem of four letters after the prefix taken still finds one.
    let all: String = (0..26u8)
        .flat_map(|a| {
            (0..26u8).map(move |b| format!("fwph{}{}-", (b'a' + a) as char, (b'a' + b) as char))
        })
        .collect();
    let stem = free_stem(&all);
    assert!(!all.contains(&stem), "{stem}");
    assert!(stem.len() <= 8, "{stem}");
}

#[test]
fn the_placeholders_in_the_path_are_known() {
    let m = Marked::parse(
        "https://{{vault:u}}@h.example.com/a/{{vault:p}}/b?q={{vault:q}}#{{vault:f}}",
    )
    .unwrap();
    let rules = m.forbidden_in_values();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0], ("{{vault:p}}", PATH_FORBIDDEN));
    assert_eq!(rules[1], ("{{vault:q}}", QUERY_FORBIDDEN));
    // A placeholder that a `..` removes from the path still counts as in it.
    let m = Marked::parse("https://h.example.com/a/{{vault:x}}/..?k={{vault:y}}").unwrap();
    assert_eq!(
        m.forbidden_in_values(),
        vec![
            ("{{vault:x}}", PATH_FORBIDDEN),
            ("{{vault:y}}", QUERY_FORBIDDEN)
        ]
    );
}

#[test]
fn a_tab_or_line_break_is_not_parsed() {
    for url in [
        "https://h.example.com/a\t/{{vault:x}}",
        "https://h.example.com/a\n?b",
        "https://h.example.com/a\r",
    ] {
        assert!(Marked::parse(url).is_none(), "{url:?}");
    }
}
