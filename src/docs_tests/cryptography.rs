//! The versions table of `docs/cryptography.md` names the crates that do the
//! cryptography and the versions in `Cargo.lock`. A table that says 0.9.4 when
//! the lock file says 0.10.0 would be a claim about the code that is no longer
//! true, so the two are compared here.
//!
//! Only the versions are compared: that the table lists the right crates for
//! the operations is a review (the release checklist in `docs/cicd.md`).

use std::collections::{BTreeMap, BTreeSet};

/// Every `name = "x"` / `version = "y"` pair of a `Cargo.lock`.
fn locked_versions(lock: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut name: Option<String> = None;
    for line in lock.replace("\r\n", "\n").lines() {
        if let Some(n) = line
            .strip_prefix("name = \"")
            .and_then(|r| r.strip_suffix('"'))
        {
            name = Some(n.to_string());
        } else if let Some(v) = line
            .strip_prefix("version = \"")
            .and_then(|r| r.strip_suffix('"'))
        {
            if let Some(n) = name.take() {
                out.entry(n).or_default().insert(v.to_string());
            }
        }
    }
    out
}

/// The `(crate, version)` rows of the table under `## Versions`.
fn documented_versions(markdown: &str) -> Vec<(String, String)> {
    let text = markdown.replace("\r\n", "\n");
    let Some(section) = text.split("\n## Versions\n").nth(1) else {
        return Vec::new();
    };
    section
        .lines()
        .take_while(|l| !l.starts_with("## "))
        .filter_map(|l| {
            let cells: Vec<&str> = l
                .trim()
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            let name = cells.first()?.strip_prefix('`')?.strip_suffix('`')?;
            let version = cells.get(1)?;
            version
                .chars()
                .next()
                .filter(char::is_ascii_digit)
                .map(|_| (name.to_string(), (*version).to_string()))
        })
        .collect()
}

#[test]
fn the_versions_table_of_the_cryptography_page_matches_cargo_lock() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
    let page = std::fs::read_to_string(root.join("docs/cryptography.md")).expect("page");
    let locked = locked_versions(&lock);
    let rows = documented_versions(&page);
    assert!(
        rows.len() >= 15,
        "found only {} rows in the versions table of docs/cryptography.md",
        rows.len()
    );
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(name, version)| !locked.get(name).is_some_and(|v| v.contains(version)))
        .map(|(name, version)| {
            let has = locked
                .get(name)
                .map_or("not in Cargo.lock".to_string(), |v| {
                    v.iter().cloned().collect::<Vec<_>>().join(", ")
                });
            format!("{name}: the page says {version}, Cargo.lock has {has}")
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "docs/cryptography.md (Versions) is out of date:\n  {}",
        wrong.join("\n  ")
    );
}

#[test]
fn the_table_and_the_lock_file_readers_work() {
    let lock = "[[package]]\nname = \"aes\"\nversion = \"0.9.4\"\n\n[[package]]\nname = \"rand\"\nversion = \"0.9.5\"\n\n[[package]]\nname = \"rand\"\nversion = \"0.10.4\"\n";
    let locked = locked_versions(lock);
    assert_eq!(locked["rand"].len(), 2);
    let page = "x\n\n## Versions\n\n| Crate | Version | Used for |\n|---|---|---|\n| `aes` | 0.9.4 | AES |\n| `rand` | 0.10.4 | RNG |\n\n## Next\n| `zzz` | 1.0.0 | no |\n";
    assert_eq!(
        documented_versions(page),
        [
            ("aes".to_string(), "0.9.4".to_string()),
            ("rand".to_string(), "0.10.4".to_string())
        ]
    );
}
