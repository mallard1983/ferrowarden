//! `docs/data-inventory.md` lists everything Ferrowarden writes to the
//! filesystem. This test keeps that page and the code in step.
//!
//! * Every place in the production sources that writes to, creates, renames,
//!   removes or changes the mode of something on the filesystem must have a
//!   `// data-inventory: <id>` comment within the three lines above it. That
//!   includes the raw system calls of the root helpers (`libc::renameat`, an
//!   `openat` with `O_CREAT`, ...): see [`WRITE_CALLS`].
//! * Every id used in such a comment must appear in the "Inventory id" column
//!   of a table in `docs/data-inventory.md`.
//! * Every id in that column must be used by a comment in the code.
//!
//! How it works: each production source file is read, comments and the insides
//! of string and character literals are blanked (so a call that is only
//! mentioned in a comment or a string is not seen), items marked
//! `#[cfg(test)]` or `#[test]` are dropped (and the files of `#[cfg(test)]
//! mod x;` with them), and the rest is searched line by line for the calls in
//! [`WRITE_CALLS`] and for the project's own write helpers
//! ([`WRITE_HELPERS`]).
//!
//! What it cannot do:
//!
//! * It sees the text of the calls, not what they do. A write made by a
//!   dependency (the `tracing` writer, `reqwest`, `rustls`, `hyper`, `tokio`
//!   itself) is invisible to it. Those are listed by hand in the page's
//!   "Written by dependencies" section: none of them writes a file of its own.
//!   `std::io::stdout` and `stderr` (events, logs, command output) are not
//!   files and are not checked here either; the page covers them.
//! * A call that is renamed (`use std::fs::write as put`) or reached through a
//!   macro is not seen. Importing a writing function by its bare name is
//!   refused for that reason: call it as `fs::write(..)`.
//! * It does not know whether two tagged calls write the same file, or whether
//!   a row of the page says the right thing about its id. That is a human's
//!   review, which the release checklist asks for ([`docs/cicd.md`]).

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const TAG: &str = "data-inventory:";
const HOW_TO_FIX: &str = "a new file write needs a row in docs/data-inventory.md (in a table with an \
     \"Inventory id\" column) and a `// data-inventory: <id>` comment within the three lines above it";

/// Calls of the standard library (and tokio's mirror of it) that change the
/// filesystem, and the raw system calls the root helpers on SSH targets use
/// instead (through `libc`). Matched on the blanked text.
///
/// A raw `open` or `openat` is a write when its flags create, truncate or open
/// for writing, so the flag is what is matched (`O_CREAT`, `O_TRUNC`,
/// `O_TMPFILE`, `O_WRONLY`, `O_RDWR`, `O_APPEND`), wherever it is written: the
/// line with the flag needs the tag. An `openat` with `O_RDONLY` alone is a
/// read and is not matched. Not matched either: `libc::write` on a file
/// descriptor (the open that made it writable is), and mounts (`mount`,
/// `umount2`, `pivot_root`, `move_mount`), which change a mount namespace and
/// no file: the read helper makes them in a namespace only its call sees.
/// The root helpers' `open_private_dir(dir, true)` makes the directory when it
/// is missing and is matched; with `false` it only opens one.
const WRITE_CALLS: &str = r"(?x)
    \bfs::(?:write|rename|copy|create_dir|create_dir_all|remove_file|remove_dir|remove_dir_all
        |set_permissions|hard_link|symlink|soft_link|symlink_file|symlink_dir|set_times)\s*\(
  | \bFile::(?:create|create_new|options)\s*\(
  | \bOpenOptions::new\s*\(
  | \.\s*(?:set_permissions|set_len|set_modified|set_times|persist|persist_noclobber)\s*\(
  | \btempfile::
  | \bNamedTempFile\b
  | \blibc::(?:mkdir|mkdirat|mkfifo|mkfifoat|mknod|mknodat|rename|renameat|renameat2|unlink|unlinkat
        |rmdir|chmod|fchmod|fchmodat|chown|fchown|fchownat|lchown|link|linkat|symlink|symlinkat
        |truncate|ftruncate|setxattr|fsetxattr|lsetxattr|removexattr|fremovexattr|lremovexattr
        |creat|utimensat|futimens)\s*\(
  | \bSYS_(?:renameat2|fchmodat2)\b
  | \bO_(?:CREAT|TRUNC|TMPFILE|WRONLY|RDWR|APPEND)\b
  | \bopen_private_dir\s*\(.*,\s*true\s*\)
";

/// The project's own functions that write a file. Each call is a place where
/// a path is chosen, so each is tagged; the standard calls inside the helper
/// are tagged too.
const WRITE_HELPERS: &[&str] = &[
    "write_atomic",
    "write_private",
    "write_ca_pair",
    "publish_ca",
    "publish_server_pair",
    "remove_if_exists",
    "set_modes",
    "make_mount_point",
    // The root helpers' (`src/install/fsx.rs`): `Fs::install` writes a file
    // as root, `unlinkat` removes one.
    "install",
    "unlinkat",
];

/// Names that are writes when imported bare (`use std::fs::write;`).
const BARE_WRITE_NAMES: &[&str] = &[
    "write",
    "rename",
    "copy",
    "create_dir",
    "create_dir_all",
    "remove_file",
    "remove_dir",
    "remove_dir_all",
    "set_permissions",
    "hard_link",
    "symlink",
    "soft_link",
];

/// What one source file contains.
#[derive(Debug, Default)]
struct Scan {
    /// 1-based line numbers of the write calls, with what was found.
    hits: Vec<(usize, String)>,
    /// 1-based line numbers and ids of `// data-inventory:` comments.
    tags: Vec<(usize, Vec<String>)>,
    /// Problems with the tags themselves (an id that is not an id).
    malformed: Vec<(usize, String)>,
    /// Bare imports of a writing function: refused whether tagged or not,
    /// since the calls they allow cannot be seen.
    imports: Vec<(usize, String)>,
    /// Names of `#[cfg(test)] mod name;` declarations.
    test_mods: Vec<String>,
}

// ── Blanking comments and literals ───────────────────────────────────────────

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The source with the text of comments and the insides of string and
/// character literals replaced by spaces. Newlines stay, so line numbers do.
pub(super) fn blank(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let wipe = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |p| i + p);
                wipe(&mut out, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut depth = 1;
                let mut j = i + 2;
                while j < b.len() && depth > 0 {
                    if b[j] == b'/' && b.get(j + 1) == Some(&b'*') {
                        depth += 1;
                        j += 2;
                    } else if b[j] == b'*' && b.get(j + 1) == Some(&b'/') {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                wipe(&mut out, i, j);
                i = j;
            }
            // A raw string: r"..", r#".."#, br"..": the prefix is not part of
            // an identifier.
            b'r' if (i == 0
                || !is_ident(b[i - 1])
                || (b[i - 1] == b'b' && (i < 2 || !is_ident(b[i - 2]))))
                && raw_string_start(b, i).is_some() =>
            {
                let (hashes, body) = raw_string_start(b, i).expect("checked");
                let mut j = body;
                let end = loop {
                    if j >= b.len() {
                        break b.len();
                    }
                    if b[j] == b'"'
                        && b[j + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|&&c| c == b'#')
                            .count()
                            == hashes
                    {
                        break j;
                    }
                    j += 1;
                };
                wipe(&mut out, body, end);
                i = (end + 1 + hashes).min(b.len());
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let end = j.min(b.len());
                wipe(&mut out, i + 1, end);
                i = end + 1;
            }
            b'\'' => {
                // A character literal, or a lifetime or label (no closing quote).
                let rest = &src[i + 1..];
                let close = if rest.starts_with('\\') {
                    // Past the backslash and the character it escapes.
                    rest.get(2..)
                        .and_then(|r| r.find('\''))
                        .map(|p| i + 1 + 2 + p)
                        .filter(|&c| c - i <= 12)
                } else {
                    rest.chars()
                        .next()
                        .filter(|_| rest.chars().nth(1) == Some('\''))
                        .map(|c| i + 1 + c.len_utf8())
                };
                match close {
                    Some(end) => {
                        wipe(&mut out, i + 1, end);
                        i = end + 1;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).expect("blanking keeps UTF-8 valid: whole literals only")
}

/// If a raw string starts at `i` (the `r`): the number of `#` and the index
/// of the first byte of its body.
fn raw_string_start(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut j = i + 1;
    while b.get(j) == Some(&b'#') {
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j - i - 1, j + 1))
}

// ── Test-only items ──────────────────────────────────────────────────────────

/// For each line of the blanked source, whether it is inside an item marked
/// `#[cfg(test)]` or `#[test]`, and the names of `mod x;` declarations among
/// those items.
pub(super) fn test_lines(blanked: &str) -> (Vec<bool>, Vec<String>) {
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(blanked.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    let mut in_test = vec![false; line_starts.len()];
    let mut mods = Vec::new();
    let b = blanked.as_bytes();
    let line_of = |pos: usize| match line_starts.binary_search(&pos) {
        Ok(l) => l,
        Err(l) => l - 1,
    };
    let attr = Regex::new(r"#\[\s*(?:cfg\(\s*test\s*\)|test)\s*\]").expect("regex");
    let mod_decl = Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*$").expect("regex");
    let mut from = 0;
    while let Some(m) = attr.find_at(blanked, from) {
        let mut p = m.end();
        // Further attributes of the same item.
        loop {
            while p < b.len() && b[p].is_ascii_whitespace() {
                p += 1;
            }
            if b.get(p) == Some(&b'#') && b.get(p + 1) == Some(&b'[') {
                let mut depth = 0;
                while p < b.len() {
                    match b[p] {
                        b'[' => depth += 1,
                        b']' => {
                            depth -= 1;
                            if depth == 0 {
                                p += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    p += 1;
                }
            } else {
                break;
            }
        }
        // The item's header ends at `;` or `{` outside parentheses and brackets.
        let header_start = p;
        let mut depth = 0i32;
        while p < b.len() {
            match b[p] {
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b';' | b'{' if depth <= 0 => break,
                _ => {}
            }
            p += 1;
        }
        let mut end = p;
        if b.get(p) == Some(&b'{') {
            let mut depth = 0;
            while end < b.len() {
                match b[end] {
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                end += 1;
            }
        } else if let Some(c) = mod_decl.captures(&blanked[header_start..p]) {
            mods.push(c[1].to_string());
        }
        let end = end.min(b.len().saturating_sub(1));
        for flag in &mut in_test[line_of(m.start())..=line_of(end)] {
            *flag = true;
        }
        from = end.max(m.end());
    }
    (in_test, mods)
}

// ── Scanning one file ────────────────────────────────────────────────────────

fn scan(text: &str) -> Scan {
    let text = text.replace("\r\n", "\n");
    let blanked = blank(&text);
    let (in_test, test_mods) = test_lines(&blanked);
    let calls = Regex::new(WRITE_CALLS).expect("regex");
    let helpers = Regex::new(&format!(r"\b({})\s*\(", WRITE_HELPERS.join("|"))).expect("regex");
    let mut scan = Scan {
        test_mods,
        ..Scan::default()
    };
    let original: Vec<&str> = text.lines().collect();
    for (n, line) in blanked.lines().enumerate() {
        if in_test.get(n).copied().unwrap_or(false) {
            continue;
        }
        if line.trim().is_empty() {
            // A comment line (or nothing): is it a tag?
            if let Some(rest) = original
                .get(n)
                .and_then(|l| l.trim_start().strip_prefix("//"))
                .and_then(|l| l.trim_start().strip_prefix(TAG))
            {
                let mut ids = Vec::new();
                for id in rest.split(|c: char| c == ',' || c.is_whitespace()) {
                    if id.is_empty() {
                        continue;
                    }
                    let ok = id.starts_with(|c: char| c.is_ascii_lowercase())
                        && id
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
                    if ok {
                        ids.push(id.to_string());
                    } else {
                        scan.malformed.push((n + 1, id.to_string()));
                    }
                }
                if ids.is_empty() && scan.malformed.last().is_none_or(|(l, _)| *l != n + 1) {
                    scan.malformed.push((n + 1, "(no id)".to_string()));
                }
                scan.tags.push((n + 1, ids));
            }
            continue;
        }
        if let Some(m) = calls.find(line) {
            scan.hits.push((n + 1, m.as_str().trim().to_string()));
        }
        for m in helpers.captures_iter(line) {
            let whole = m.get(0).expect("whole match");
            // `fn write_atomic(` defines it: not a call.
            let before = line[..whole.start()].trim_end();
            if before.ends_with("fn") {
                continue;
            }
            scan.hits.push((n + 1, m[1].to_string()));
        }
    }
    // Bare imports of a writing function.
    let import = Regex::new(r"use\s+(?:std|tokio)::fs::(?:\{([^}]*)\}|(\w+))").expect("regex");
    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(blanked.match_indices('\n').map(|(i, _)| i + 1))
        .collect();
    for c in import.captures_iter(&blanked) {
        let pos = c.get(0).expect("whole").start();
        let line = line_starts.partition_point(|&s| s <= pos);
        if in_test.get(line - 1).copied().unwrap_or(false) {
            continue;
        }
        let names = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
        for name in names.split(',').map(str::trim) {
            let name = name.split_whitespace().next().unwrap_or("");
            if BARE_WRITE_NAMES.contains(&name) {
                scan.imports.push((line, name.to_string()));
            }
        }
    }
    scan.hits.sort();
    scan
}

/// The problems of one scanned file (`path` is for the messages).
fn problems(path: &str, scan: &Scan) -> Vec<String> {
    let mut out = Vec::new();
    for (line, id) in &scan.malformed {
        out.push(format!(
            "{path}:{line}: the data-inventory tag has `{id}`, which is not an id (lower case letters, digits and `-`, starting with a letter)"
        ));
    }
    for (line, name) in &scan.imports {
        out.push(format!(
            "{path}:{line}: `use ...fs::{name}` imports a writing function by its bare name, so its calls cannot be seen: import `fs` and call `fs::{name}(..)` (a tag does not make this acceptable)"
        ));
    }
    for (line, what) in &scan.hits {
        let tagged = scan
            .tags
            .iter()
            .any(|(t, ids)| !ids.is_empty() && *t < *line && line - t <= 3);
        if !tagged {
            out.push(format!(
                "{path}:{line}: `{what}` writes to the filesystem and has no `// data-inventory: <id>` comment within the 3 lines above it"
            ));
        }
    }
    for (line, ids) in &scan.tags {
        let used = scan.hits.iter().any(|(h, _)| *h > *line && h - line <= 3);
        if !used {
            out.push(format!(
                "{path}:{line}: the tag `{}` is not within 3 lines above a filesystem write (a stale tag, or the write moved)",
                ids.join(", ")
            ));
        }
    }
    out
}

// ── The page ─────────────────────────────────────────────────────────────────

/// The ids in the "Inventory id" column of the tables of a Markdown page: the
/// backticked words of that column's cells.
fn doc_ids(markdown: &str) -> BTreeSet<String> {
    let text = markdown.replace("\r\n", "\n");
    let mut ids = BTreeSet::new();
    let mut column: Option<usize> = None;
    for line in text.lines() {
        let t = line.trim();
        if !t.starts_with('|') {
            column = None;
            continue;
        }
        let cells: Vec<&str> = t.trim_matches('|').split('|').map(str::trim).collect();
        match column {
            None => {
                column = cells
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case("Inventory id"))
            }
            Some(col) => {
                if cells
                    .iter()
                    .all(|c| c.chars().all(|ch| matches!(ch, '-' | ':' | ' ')))
                {
                    continue;
                }
                if let Some(cell) = cells.get(col) {
                    let mut rest = *cell;
                    while let Some(open) = rest.find('`') {
                        let after = &rest[open + 1..];
                        let Some(close) = after.find('`') else { break };
                        ids.insert(after[..close].to_string());
                        rest = &after[close + 1..];
                    }
                }
            }
        }
    }
    ids
}

/// Compare the ids of the code with those of the page.
fn compare(used: &BTreeMap<String, Vec<String>>, documented: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    for (id, places) in used {
        if !documented.contains(id) {
            out.push(format!(
                "`{id}` is tagged in {} but has no row in docs/data-inventory.md",
                places.join(", ")
            ));
        }
    }
    for id in documented {
        if !used.contains_key(id) {
            out.push(format!(
                "docs/data-inventory.md has a row for `{id}`, but no `// data-inventory: {id}` comment is in the code (a stale row, or the write was removed)"
            ));
        }
    }
    out
}

// ── The sources ──────────────────────────────────────────────────────────────

pub(super) fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every source file that is not only for tests (a file or a directory named
/// by a `#[cfg(test)] mod x;` is left out), by path relative to the
/// repository, with its text (line endings as `\n`).
pub(super) fn production_sources(root: &Path) -> BTreeMap<String, String> {
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    let mut texts: BTreeMap<PathBuf, (String, Vec<String>)> = BTreeMap::new();
    for path in files {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
            .replace("\r\n", "\n");
        let (_, test_mods) = test_lines(&blank(&text));
        texts.insert(path, (text, test_mods));
    }
    // Files and directories that are test-only.
    let mut test_only: Vec<PathBuf> = Vec::new();
    for (path, (_, test_mods)) in &texts {
        // `a/b.rs` declares `mod x;` in `a/b/x.rs`; `a/mod.rs`, `main.rs` and
        // `lib.rs` declare it in their own directory.
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let dir = path.parent().expect("a file has a parent");
        let module_dir = if matches!(stem, "mod" | "main" | "lib") {
            dir.to_path_buf()
        } else {
            dir.join(stem)
        };
        for name in test_mods {
            test_only.push(module_dir.join(format!("{name}.rs")));
            test_only.push(module_dir.join(name));
        }
    }
    texts
        .into_iter()
        .filter(|(path, _)| !test_only.iter().any(|t| path == t || path.starts_with(t)))
        .map(|(path, (text, _))| {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            (rel, text)
        })
        .collect()
}

/// Scan every production source file.
fn production_scans(root: &Path) -> BTreeMap<String, Scan> {
    production_sources(root)
        .into_iter()
        .map(|(rel, text)| (rel, scan(&text)))
        .collect()
}

#[test]
fn every_filesystem_write_is_tagged_and_every_tag_is_in_the_page() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let scans = production_scans(root);
    assert!(
        scans.contains_key("src/keys.rs") && scans.contains_key("src/pki/mod.rs"),
        "the scan did not find the source files it expects: it is looking in the wrong place"
    );
    let mut errors = Vec::new();
    let mut used: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut hits = 0;
    for (path, s) in &scans {
        errors.extend(problems(path, s));
        hits += s.hits.len();
        for (line, ids) in &s.tags {
            for id in ids {
                used.entry(id.clone())
                    .or_default()
                    .push(format!("{path}:{line}"));
            }
        }
    }
    assert!(
        hits >= 20,
        "the scan found only {hits} filesystem writes: it has stopped seeing them"
    );
    let page = std::fs::read_to_string(root.join("docs/data-inventory.md"))
        .expect("docs/data-inventory.md exists");
    errors.extend(compare(&used, &doc_ids(&page)));
    assert!(
        errors.is_empty(),
        "docs/data-inventory.md and the code disagree ({HOW_TO_FIX}):\n  {}",
        errors.join("\n  ")
    );
}

// ── The scan itself ──────────────────────────────────────────────────────────

fn problems_of(code: &str) -> Vec<String> {
    problems("x.rs", &scan(code))
}

#[test]
fn an_untagged_write_is_found() {
    let found = problems_of("fn f() {\n    std::fs::write(p, d).unwrap();\n}\n");
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("x.rs:2") && found[0].contains("data-inventory"));
}

#[test]
fn a_tag_within_three_lines_above_covers_it() {
    let code = "fn f() {\n    // data-inventory: some-file\n    let a = 1;\n    let b = 2;\n    std::fs::write(p, d).unwrap();\n}\n";
    assert!(problems_of(code).is_empty(), "{:?}", problems_of(code));
    // Four lines above is too far, and the tag is then stale too.
    let far = "fn f() {\n    // data-inventory: some-file\n    let a = 1;\n    let b = 2;\n    let c = 3;\n    std::fs::write(p, d).unwrap();\n}\n";
    assert_eq!(problems_of(far).len(), 2, "{:?}", problems_of(far));
}

#[test]
fn the_write_calls_are_all_seen() {
    for call in [
        "std::fs::write(p, d)",
        "fs::rename(a, b)",
        "tokio::fs::create_dir_all(p).await",
        "fs::remove_file(p)",
        "fs::set_permissions(p, m)",
        "File::create(p)",
        "std::fs::File::create_new(p)",
        "std::fs::OpenOptions::new()",
        "file.set_permissions(m)",
        "file.set_len(0)",
        "tmp.persist(p)",
        "crate::keys::write_atomic(p, d)",
        "write_private(&tmp, data)",
        "remove_if_exists(&p)",
        "libc::renameat(d, a, d, b)",
        "unsafe { libc::fchmod(fd, 0o600) }",
        "libc::mkdirat(d, c, 0o700)",
        "libc::symlinkat(t, d, n)",
        "openat(d, n, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)",
        "fsx::openat(d, n, libc::O_RDWR, 0)",
        "fs.open_private_dir(&p, true)",
        "fs.install(&p, &c, gid, mode, &mut |_| Ok(()))",
        "unlinkat(d, &temp)",
    ] {
        let code = format!("fn f() {{\n    let _ = {call};\n}}\n");
        assert_eq!(problems_of(&code).len(), 1, "{call} was not seen");
    }
}

#[test]
fn reads_and_definitions_are_not_writes() {
    let code = "fn write_atomic(p: &Path) {}\npub fn set_modes(x: u8) {}\nfn f() {\n    let _ = std::fs::read(p);\n    let _ = std::fs::File::open(p);\n    let _ = std::fs::read_to_string(p);\n    let _ = std::fs::metadata(p);\n    let _ = my::fs::writer(p);\n    let _ = libc::openat(d, n, libc::O_RDONLY | libc::O_CLOEXEC);\n    let _ = fs.open_private_dir(&p, false);\n    let _ = libc::write(fd, b, n);\n}\n";
    assert!(problems_of(code).is_empty(), "{:?}", problems_of(code));
}

#[test]
fn comments_and_literals_are_not_calls() {
    let code = r##"
// std::fs::write(p, d)
/// fs::rename(a, b)
/* fs::remove_file(p) /* nested */ fs::remove_file(q) */
fn f() {
    let a = "std::fs::write(p, d)";
    let b = r#"fs::rename("a", "b")"#;
    let c = '"'; let d = "fs::copy(a, b)";
    let e = b"fs::copy";
}
"##;
    assert!(problems_of(code).is_empty(), "{:?}", problems_of(code));
    // A real call after a literal that holds a quote is still seen.
    let after = "fn f() {\n    let c = '\"';\n    fs::remove_file(p);\n}\n";
    assert_eq!(problems_of(after).len(), 1);
    let lifetimes = "fn f<'a>(x: &'a str) {\n    fs::remove_file(p);\n}\n";
    assert_eq!(problems_of(lifetimes).len(), 1);
}

#[test]
fn test_code_is_skipped() {
    let code = "fn f() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { std::fs::write(p, d).unwrap(); }\n}\n#[cfg(test)]\nfn helper(a: [u8; 4]) {\n    fs::remove_file(p);\n}\nfn after() {\n    fs::remove_file(p);\n}\n";
    let found = problems_of(code);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("x.rs:12"), "{found:?}");
    let s = scan("#[cfg(test)]\nmod tests;\n\n#[cfg(test)]\npub(crate) mod test_support;\n");
    assert_eq!(s.test_mods, ["tests", "test_support"]);
}

#[test]
fn a_bare_import_of_a_writing_function_is_refused() {
    assert_eq!(problems_of("use std::fs::{self, write};\n").len(), 1);
    assert_eq!(problems_of("use std::fs::rename;\n").len(), 1);
    assert!(problems_of("use std::fs::{self, File, OpenOptions, read};\n").is_empty());
    // A tag above it does not make it acceptable (and the tag is then stale).
    let tagged =
        "// data-inventory: agent-keys-file\nuse std::fs::write;\nfn save() { write(p, d); }\n";
    let found = problems_of(tagged);
    assert!(found.iter().any(|p| p.contains("bare name")), "{found:?}");
}

#[test]
fn a_stale_tag_and_a_bad_id_are_found() {
    assert_eq!(problems_of("// data-inventory: gone\nfn f() {}\n").len(), 1);
    assert_eq!(
        problems_of("// data-inventory: Not_An_Id\nfn f() { fs::remove_file(p); }\n").len(),
        2
    );
    // One tag line may name several ids.
    let code = "// data-inventory: a-file, b-file\nfn f() { fs::remove_file(p); }\n";
    assert!(problems_of(code).is_empty());
    assert_eq!(scan(code).tags[0].1, ["a-file", "b-file"]);
}

#[test]
fn the_page_and_the_code_are_compared_both_ways() {
    let page = "| Path | Inventory id |\n|---|---|\n| `/data/x` | `x-file`, `y-file` |\n\nNot a table: `z-file`\n\n| Other | Column |\n|---|---|\n| `w-file` | `v-file` |\n";
    let documented = doc_ids(page);
    assert_eq!(
        documented.iter().map(String::as_str).collect::<Vec<_>>(),
        ["x-file", "y-file"]
    );
    let mut used = BTreeMap::new();
    used.insert("x-file".to_string(), vec!["a.rs:1".to_string()]);
    used.insert("q-file".to_string(), vec!["b.rs:2".to_string()]);
    let found = compare(&used, &documented);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found
        .iter()
        .any(|f| f.contains("q-file") && f.contains("b.rs:2")));
    assert!(found
        .iter()
        .any(|f| f.contains("y-file") && f.contains("stale row")));
}
