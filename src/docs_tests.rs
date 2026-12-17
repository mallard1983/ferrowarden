//! The policy files of `examples/kv/policies/` are the `hcl` blocks of the
//! documentation, and nothing else: one source of truth, so a policy that is
//! changed in one place and not the other fails here.
//!
//! The test stack (`docker/kv-seed-prep.js`) reads the same blocks from the
//! documentation and applies them to a real OpenBao and HashiCorp Vault, so
//! the files are proven against real servers by the same suite.

/// The `hcl` blocks of a Markdown file, line endings as `\n`.
fn hcl_blocks(markdown: &str) -> Vec<String> {
    let text = markdown.replace("\r\n", "\n");
    let mut blocks = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("```hcl\n") {
        let body = &rest[start + "```hcl\n".len()..];
        let end = body.find("```").expect("an hcl block that is never closed");
        blocks.push(body[..end].to_string());
        rest = &body[end + 3..];
    }
    blocks
}

fn lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

const KV_BACKEND: &str = include_str!("../docs/kv-backend.md");
const ADMIN_UI: &str = include_str!("../docs/admin-ui.md");
const READ: &str = include_str!("../examples/kv/policies/ferrowarden-read.hcl");
const MANAGED: &str = include_str!("../examples/kv/policies/ferrowarden-managed.hcl");
const UI_ADMIN: &str = include_str!("../examples/kv/policies/ferrowarden-ui-admin.hcl");

#[test]
fn the_read_policy_file_is_the_documented_block() {
    let blocks = hcl_blocks(KV_BACKEND);
    assert_eq!(blocks.len(), 2, "docs/kv-backend.md has two hcl blocks");
    assert_eq!(
        lf(READ),
        blocks[0],
        "ferrowarden-read.hcl differs from docs/kv-backend.md"
    );
}

#[test]
fn the_managed_policy_file_is_the_read_block_with_the_write_section_added() {
    // The documentation says to add the second block to the first: the same
    // composition the test stack's setup writes as `ferrowarden-managed`.
    let blocks = hcl_blocks(KV_BACKEND);
    assert_eq!(blocks.len(), 2, "docs/kv-backend.md has two hcl blocks");
    assert_eq!(
        lf(MANAGED),
        format!("{}\n{}", blocks[0], blocks[1]),
        "ferrowarden-managed.hcl differs from docs/kv-backend.md"
    );
}

#[test]
fn the_ui_admin_policy_file_is_the_documented_block() {
    let blocks = hcl_blocks(ADMIN_UI);
    assert_eq!(blocks.len(), 1, "docs/admin-ui.md has one hcl block");
    assert_eq!(
        lf(UI_ADMIN),
        blocks[0],
        "ferrowarden-ui-admin.hcl differs from docs/admin-ui.md"
    );
}

#[test]
fn the_read_policy_grants_no_write() {
    // The file is what an operator applies as the read-only policy: a write
    // capability in it would be a mistake even if the documentation changed
    // with it.
    //
    // Each `capabilities` line with the path of its stanza. `update` is a
    // write on the store's own paths, and the read policy needs it only on
    // Ferrowarden's own `sys/` and `auth/` calls (capabilities-self,
    // renew-self): anywhere else it is refused too.
    let mut path = "";
    let mut granted: Vec<(&str, &str)> = Vec::new();
    for line in READ.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("path \"") {
            path = rest.split('"').next().unwrap_or("");
        } else if t.starts_with("capabilities") {
            granted.push((path, line));
        }
    }
    assert!(!granted.is_empty());
    assert!(
        granted.iter().all(|(p, _)| !p.is_empty()),
        "a grant outside a path"
    );
    for (path, line) in granted {
        let own_call = path.starts_with("sys/") || path.starts_with("auth/");
        let refused: &[&str] = if own_call {
            &["create", "patch", "delete", "sudo", "root"]
        } else {
            &["create", "update", "patch", "delete", "sudo", "root"]
        };
        for word in refused {
            assert!(
                !line.contains(&format!("\"{word}\"")),
                "{word} on {path}: {line}"
            );
        }
    }
}

mod cryptography;
mod events;
mod index;
mod inventory;
mod tls;
mod ui_routes;
