//! The versions table of `docs/cryptography.md` names the crates that do the
//! cryptography and the versions in `Cargo.lock`. A table that says 0.9.4 when
//! the lock file says 0.10.0 would be a claim about the code that is no longer
//! true, so the two are compared here.
//!
//! Only the versions are compared: that the table lists the right crates for
//! the operations is a review (the release checklist in `docs/cicd.md`).
//!
//! The table is the only place on the page that gives a crate's version. The
//! prose names crates without one, and a test fails when a crate of
//! `Cargo.lock` is followed by a version anywhere else on the page, so that a
//! version in the prose cannot go stale beside a table that is checked.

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

/// Places outside the `## Versions` section where a crate of the lock file is
/// followed by a version (`rand` 0.10.4, **rustls** (0.23.46)): `line: text`.
fn prose_versions(markdown: &str, locked: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let text = markdown.replace("\r\n", "\n");
    let version =
        regex::Regex::new(r"([A-Za-z0-9_-]+)[`*]*\s*\(?v?(\d+\.\d+\.\d+)").expect("regex");
    let mut out = Vec::new();
    let mut in_versions = false;
    for (n, line) in text.lines().enumerate() {
        if line.starts_with("## ") {
            in_versions = line == "## Versions";
        }
        if in_versions {
            continue;
        }
        for c in version.captures_iter(line) {
            if locked.contains_key(&c[1]) {
                out.push(format!("{}: {}", n + 1, &c[0]));
            }
        }
    }
    out
}

#[test]
fn the_cryptography_page_gives_crate_versions_only_in_its_table() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
    let page = std::fs::read_to_string(root.join("docs/cryptography.md")).expect("page");
    let found = prose_versions(&page, &locked_versions(&lock));
    assert!(
        found.is_empty(),
        "docs/cryptography.md gives crate versions outside its Versions table; name the crate \
         without a version (the table has it, and is checked against Cargo.lock):\n  {}",
        found.join("\n  ")
    );
}

#[test]
fn a_version_in_the_prose_is_found() {
    let locked = locked_versions(
        "[[package]]\nname = \"rand\"\nversion = \"0.10.5\"\n\n[[package]]\nname = \"rustls\"\nversion = \"0.23.49\"\n",
    );
    let page = "# P\n\nUses `rand` 0.10.4 and **rustls** (0.23.46).\nVaultwarden 1.37.5 is no crate; `rand` alone is fine.\n\n## Versions\n\n| `rand` | 0.10.5 | RNG |\n\n## After\n\n`rustls` 0.23.49\n";
    assert_eq!(
        prose_versions(page, &locked),
        [
            "3: rand` 0.10.4",
            "3: rustls** (0.23.46",
            "12: rustls` 0.23.49"
        ]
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

/// The cells of the rows of the table under `## At a glance`, header first.
fn glance_rows(markdown: &str) -> Vec<Vec<String>> {
    let text = markdown.replace("\r\n", "\n");
    let section = text
        .split("\n## At a glance\n")
        .nth(1)
        .expect("an At a glance section");
    section
        .lines()
        .take_while(|l| !l.starts_with("## "))
        .filter(|l| l.starts_with('|') && !l.starts_with("|---"))
        .map(|l| {
            // `\|` inside a cell is a literal bar, not a column.
            l.replace(r"\|", "\u{0}")
                .trim()
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().replace('\u{0}', "|"))
                .collect()
        })
        .collect()
}

/// #111: every use of cryptography says what it does, where it stands
/// against CNSA, and what would change it.
#[test]
fn every_row_of_the_cryptography_inventory_has_a_role_a_cnsa_status_and_a_path_forward() {
    const ROLES: &[&str] = &[
        "key establishment",
        "signature",
        "certificate",
        "symmetric",
        "mac",
        "hash",
        "kdf",
        "random",
    ];
    const STATUSES: &[&str] = &["cnsa 2.0", "cnsa 1.0", "not approved", "not applicable"];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs/cryptography.md")).expect("page");
    let rows = glance_rows(&page);
    let header = rows.first().expect("a header row");
    let column = |name: &str| {
        header
            .iter()
            .position(|c| c == name)
            .unwrap_or_else(|| panic!("no {name} column in {header:?}"))
    };
    let (role, status, path) = (
        column("Role"),
        column("CNSA status"),
        column("Path forward"),
    );
    assert!(rows.len() > 15, "only {} rows", rows.len() - 1);
    for row in &rows[1..] {
        assert_eq!(
            row.len(),
            header.len(),
            "a row with the wrong cells: {row:?}"
        );
        let name = &row[0];
        for r in row[role].split(',').map(|r| r.trim().to_lowercase()) {
            assert!(ROLES.contains(&r.as_str()), "{name}: unknown role {r:?}");
        }
        let s = row[status].to_lowercase();
        assert!(
            STATUSES.iter().any(|known| s.contains(known)),
            "{name}: no CNSA status in {:?}",
            row[status]
        );
        assert!(!row[path].is_empty(), "{name}: no path forward");
    }
}

/// #111: each item Ferrowarden cannot change yet is in the mitigation plan,
/// with what limits it meanwhile and what would change it.
#[test]
fn the_mitigation_plan_names_each_items_limit_and_trigger() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = std::fs::read_to_string(root.join("docs/cryptography.md"))
        .expect("page")
        .replace("\r\n", "\n");
    let plan = page
        .split("\n## CNSA status and the mitigation plan\n")
        .nth(1)
        .expect("a mitigation plan section");
    let plan = plan.split("\n## ").next().unwrap_or(plan);
    for item in [
        "Bitwarden's vault format",
        "TOTP",
        "Release signing",
        "The audit archive",
        "The KV store's TLS",
        "The SSH client",
    ] {
        let body = plan
            .split(&format!("\n### {item}\n"))
            .nth(1)
            .unwrap_or_else(|| panic!("no item {item:?} in the mitigation plan"));
        let body = body.split("\n### ").next().unwrap_or(body);
        for label in [
            "**Owner:**",
            "**Algorithm:**",
            "**Exposure and what limits it:**",
            "**Path forward:**",
            "**Trigger for change:**",
        ] {
            assert!(body.contains(label), "{item}: no {label}");
        }
    }
    // The references the plan is checked against.
    assert!(plan.contains("CSA_Immediate_Actions_Push_Toward_PQC.PDF"));
    assert!(plan.contains("[CNSS Policy 15](https://www.cnss.gov/"));
}
