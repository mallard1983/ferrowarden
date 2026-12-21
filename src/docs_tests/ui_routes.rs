//! The "Routes" table of `docs/admin-ui.md` lists every path the admin UI
//! router serves, with its methods, and nothing else. The API has the same
//! check against `docs/openapi.yaml`; the UI has no route table in code, so
//! this one reads the router's source.

use std::collections::BTreeMap;

const ROUTER: &str = include_str!("../ui/mod.rs");
const ADMIN_UI: &str = include_str!("../../docs/admin-ui.md");
/// Where the redirecting routes' handlers are.
const APPROVAL_PAGES: &str = include_str!("../ui/approval_pages.rs");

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

/// The rows of the "Routes" table that say "Redirect to `TARGET`": path ->
/// target.
fn documented_redirects() -> BTreeMap<String, String> {
    let text = ADMIN_UI.replace("\r\n", "\n");
    let section = text.split("\n## Routes\n").nth(1).unwrap();
    let section = section.split("\n## ").next().unwrap();
    let row = regex::Regex::new(r"^\| `([^`]+)` \|[^|]*\| Redirect to `([^`]+)`").unwrap();
    section
        .lines()
        .filter_map(|l| row.captures(l))
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect()
}

/// The paths a handler of `approval_pages` redirects to, from its
/// `Reply::redirect(..)` calls, one per call (a target with a query
/// included), without their query.
fn redirects_of(handler: &str) -> Vec<String> {
    let body = APPROVAL_PAGES
        .split(&format!("pub async fn {handler}("))
        .nth(1)
        .unwrap_or_else(|| panic!("approval_pages has pub async fn {handler}"));
    let body = body.split("\npub ").next().unwrap();
    let target = regex::Regex::new(r#"Reply::redirect\(\s*(?:&format!\()?"([^"]+)""#).unwrap();
    target
        .captures_iter(body)
        .map(|c| c[1].split('?').next().unwrap_or_default().to_string())
        .collect()
}

/// A redirect the table names goes where the table says, on every branch of
/// its handler: each redirect that carries the path's `{id}` goes to the
/// documented target (with or without the link token), and one that does not
/// is the documented target or, for a path with an `{id}`, the list of
/// approvals (where an id that is not one is sent).
#[test]
fn the_redirects_in_the_route_table_go_where_the_handlers_send_them() {
    let redirects = documented_redirects();
    assert!(redirects.len() >= 2, "the scan found them: {redirects:?}");
    let handler =
        regex::Regex::new(r#"\.route\(\s*"([^"]+)",\s*get\(approval_pages::([a-z_]+)\)"#).unwrap();
    let handlers: BTreeMap<String, String> = handler
        .captures_iter(ROUTER)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect();
    for (path, target) in &redirects {
        let name = handlers
            .get(path)
            .unwrap_or_else(|| panic!("{path} is routed to an approval_pages handler"));
        let targets = redirects_of(name);
        assert!(
            targets.contains(target),
            "{path} is documented to redirect to {target}, but {name} redirects to {targets:?}"
        );
        for t in &targets {
            let allowed =
                t == target || (!t.contains('{') && path.contains("{id}") && t == "/ui/approvals");
            assert!(
                allowed,
                "{path} is documented to redirect to {target}, but a branch of {name} redirects to {t}"
            );
        }
    }
}
