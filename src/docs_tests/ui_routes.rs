//! The "Routes" table of `docs/admin-ui.md` lists every path the admin UI
//! router serves, with its methods, and nothing else. The API has the same
//! check against `docs/openapi.yaml`; the UI has no route table in code, so
//! this one reads the router's source.

use std::collections::BTreeMap;

const ROUTER: &str = include_str!("../ui/mod.rs");
const ADMIN_UI: &str = include_str!("../../docs/admin-ui.md");

/// Path -> sorted methods, from the `.route("path", get(..).post(..))` calls
/// of `pub fn router`.
fn routed() -> BTreeMap<String, Vec<String>> {
    let body = ROUTER
        .split("pub fn router(")
        .nth(1)
        .expect("src/ui/mod.rs has pub fn router");
    let body = body.split(".fallback(").next().unwrap();
    let route = regex::Regex::new(r#"\.route\(\s*"([^"]+)""#).unwrap();
    let method = regex::Regex::new(r"\b(get|post|put|patch|delete)\(").unwrap();
    let starts: Vec<_> = route.captures_iter(body).collect();
    let mut out = BTreeMap::new();
    for (i, c) in starts.iter().enumerate() {
        let from = c.get(0).unwrap().end();
        let to = starts
            .get(i + 1)
            .map(|n| n.get(0).unwrap().start())
            .unwrap_or(body.len());
        let mut methods: Vec<String> = method
            .captures_iter(&body[from..to])
            .map(|m| m[1].to_uppercase())
            .collect();
        methods.sort();
        methods.dedup();
        out.insert(c[1].to_string(), methods);
    }
    out
}

/// Path -> sorted methods, from the rows of the "Routes" table. A row may
/// name several paths (`` `/` and `/ui` ``).
fn documented() -> BTreeMap<String, Vec<String>> {
    let text = ADMIN_UI.replace("\r\n", "\n");
    let section = text
        .split("\n## Routes\n")
        .nth(1)
        .expect("docs/admin-ui.md has a Routes section");
    let section = section.split("\n## ").next().unwrap();
    let code = regex::Regex::new(r"`([^`]+)`").unwrap();
    let mut out = BTreeMap::new();
    for row in section.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = row.split('|').map(str::trim).collect();
        let mut methods: Vec<String> = code
            .captures_iter(cells[2])
            .map(|m| m[1].to_string())
            .collect();
        methods.sort();
        for path in code.captures_iter(cells[1]) {
            out.insert(path[1].to_string(), methods.clone());
        }
    }
    out
}

#[test]
fn the_admin_ui_route_table_is_the_router() {
    let routed = routed();
    assert!(routed.len() > 25, "the scan found the routes: {routed:?}");
    assert_eq!(routed, documented());
}
