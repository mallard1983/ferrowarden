//! `docs/README.md` is the index of the documentation. A page that is not in
//! it cannot be found by someone who reads the index, and a link in it that
//! points at nothing is worse. Both fail here.
//!
//! A page is linked when a link of the index names it, or names a directory
//! that holds it (a link such as `release-notes/` covers every release note, so
//! a new release does not need an edit). The links and images of every page of
//! `docs/`, of `README.md` and of `SECURITY.md` must resolve too; so must the
//! link from `README.md` to the index.

use regex::Regex;
use std::path::{Component, Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// `path` with `.` and `..` resolved by text (the files may not exist).
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            markdown_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
}

/// The targets of the inline links and the HTML images of a Markdown text that
/// point into the repository (no scheme, not a bare anchor), without their
/// `#anchor` or `?query`, as they are written. Links inside fenced code blocks are skipped.
fn local_links(markdown: &str) -> Vec<String> {
    let link =
        Regex::new(r"\]\(\s*<?((?:[^()\s<>]|\((?:[^()\s<>]|\([^()\s<>]*\))*\))+)>?(?:\s+[^)]*)?\)")
            .expect("regex");
    let image = Regex::new(r#"\b(src|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("regex");
    // "URL [descriptor]", separated by commas. A URL ends at a space or at a
    // comma before one, so it may hold commas.
    let candidate = Regex::new(r"([^\s,]\S*?)(?:,+(?:\s|$)|\s+[^,]*(?:,|$)|$)").expect("regex");
    let elsewhere = Regex::new(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:|#|//)").expect("regex");
    let mut out = Vec::new();
    let mut fenced = false;
    for line in markdown.replace("\r\n", "\n").lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let mut targets: Vec<&str> = link
            .captures_iter(line)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str())
            .collect();
        for c in image.captures_iter(line) {
            let value = c.get(2).or(c.get(3)).map_or("", |m| m.as_str());
            if &c[1] == "srcset" {
                targets.extend(
                    candidate
                        .captures_iter(value)
                        .filter_map(|c| c.get(1))
                        .map(|m| m.as_str()),
                );
            } else {
                targets.push(value.trim());
            }
        }
        for target in targets {
            if elsewhere.is_match(target) {
                continue;
            }
            let target = target.split(['#', '?']).next().unwrap_or("");
            if !target.is_empty() {
                let name = urlencoding::decode(target).unwrap_or(target.into());
                out.push(name.into_owned());
            }
        }
    }
    out
}

/// The links of `file` (relative to `base`) that name nothing that exists.
fn broken_links(file: &Path, base: &Path, markdown: &str) -> Vec<String> {
    local_links(markdown)
        .into_iter()
        .filter(|t| !normalize(&base.join(t)).exists())
        .map(|t| format!("{} links to {t}, which does not exist", file.display()))
        .collect()
}

#[test]
fn every_page_of_docs_is_linked_from_the_index_and_every_link_resolves() {
    let docs = root().join("docs");
    let index_path = docs.join("README.md");
    let index = std::fs::read_to_string(&index_path)
        .expect("docs/README.md exists: it is the index of the documentation");
    let targets: Vec<PathBuf> = local_links(&index)
        .into_iter()
        .map(|t| normalize(&docs.join(t)))
        .collect();

    let mut pages = Vec::new();
    markdown_files(&docs, &mut pages);
    assert!(
        pages.len() > 10,
        "found only {} Markdown files in docs/",
        pages.len()
    );
    let mut errors = broken_links(Path::new("docs/README.md"), &docs, &index);
    for page in &pages {
        let page = normalize(page);
        if page == normalize(&index_path) {
            continue;
        }
        let shown = page.strip_prefix(root()).unwrap_or(&page);
        let text = std::fs::read_to_string(&page).expect("a page of docs/ is readable");
        errors.extend(broken_links(
            shown,
            page.parent().expect("a directory"),
            &text,
        ));
        let linked = targets
            .iter()
            .any(|t| page == *t || (t.is_dir() && page.starts_with(t)));
        if !linked {
            errors.push(format!(
                "{} is not linked from docs/README.md: add a line for it, saying what question it answers",
                shown.display()
            ));
        }
    }
    assert!(
        errors.is_empty(),
        "the documentation index is out of date:\n  {}",
        errors.join("\n  ")
    );
}

#[test]
fn the_top_level_files_link_to_things_that_exist_and_readme_links_the_index() {
    let root = root();
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md");
    let security = std::fs::read_to_string(root.join("SECURITY.md")).expect("SECURITY.md");
    let mut errors = broken_links(Path::new("README.md"), &root, &readme);
    errors.extend(broken_links(Path::new("SECURITY.md"), &root, &security));
    assert!(
        local_links(&readme).iter().any(|t| t == "docs/README.md"),
        "README.md has no link to docs/README.md (the documentation index)"
    );
    assert!(
        errors.is_empty(),
        "broken links:\n  {}",
        errors.join("\n  ")
    );
}

#[test]
fn the_link_finder_reads_links_and_skips_the_rest() {
    let text = "[a](x.md) [b](https://e.com/y) [c](#top) [d](dir/z.md#sec) [e](../w.md \"title\")\n```\n[f](skipped.md)\n```\n![i](img/p.png)\n<img src=\"../b.png\" alt=\"\"> <img src=\"https://e.com/c.png\">\n<img srcset=\"d.png 1x, e,e.png 2x, g.png\" src='f.png'> [j](k(l).md) [m](n(o(p)).md) [q](r%20s.md#t)\n<img src=\"//e.com/u.png\"> <img src=\"data:image/png;base64,AA\">\n";
    assert_eq!(
        local_links(text),
        [
            "x.md",
            "dir/z.md",
            "../w.md",
            "img/p.png",
            "../b.png",
            "k(l).md",
            "n(o(p)).md",
            "r s.md",
            "d.png",
            "e,e.png",
            "g.png",
            "f.png"
        ]
    );
}
