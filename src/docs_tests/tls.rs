//! Every TLS client and server of Ferrowarden is set up in `src/tls.rs`, so
//! one backend (`aws-lc-rs`) and one rule per crypto profile apply to all of
//! them (docs/cryptography.md). A connection set up anywhere else would get
//! the library's defaults, quietly outside the profile the operator chose.
//!
//! This test reads the production sources (comments, string literals and test
//! code are blanked or dropped, like in the data inventory test) and fails on
//! any file other than `src/tls.rs` that builds a `reqwest` client (with no
//! crypto provider of its own, `reqwest` would fail at run time), a rustls
//! client or server configuration, a crypto provider, or an `axum-server`
//! configuration from PEM files, or that hands `reqwest` a TLS configuration.
//!
//! It sees the text of the calls, not what they do: a call renamed with
//! `use ... as` or reached through a macro is not seen.

use regex::Regex;
use std::path::Path;

use super::inventory::{blank, production_sources, test_lines};

/// The only file that may set up TLS.
const TLS_MODULE: &str = "src/tls.rs";

/// What only `src/tls.rs` may call. Matched on the blanked text.
const FORBIDDEN: &str = r"(?x)
    \bClient::builder\s*\(
  | \bClient::new\s*\(
  | \breqwest::get\s*\(
  | \bClientConfig::builder
  | \bServerConfig::builder
  | \bdefault_provider\s*\(
  | \bRustlsConfig::from_pem
  | \buse_preconfigured_tls\b
";

const HOW_TO_FIX: &str =
    "build the configuration with a function of `crate::tls` (add one there if \
     none fits), so the connection follows the configured crypto profile";

/// The lines of production code (not comments, strings or test items) of one
/// file that use something only `src/tls.rs` may use: 1-based line and match.
fn offences(text: &str) -> Vec<(usize, String)> {
    let blanked = blank(text);
    let (in_test, _) = test_lines(&blanked);
    let forbidden = Regex::new(FORBIDDEN).expect("regex");
    blanked
        .lines()
        .enumerate()
        .filter(|(n, _)| !in_test.get(*n).copied().unwrap_or(false))
        .filter_map(|(n, line)| {
            forbidden
                .find(line)
                .map(|m| (n + 1, m.as_str().trim().to_string()))
        })
        .collect()
}

#[test]
fn only_the_tls_module_sets_up_tls() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sources = production_sources(root);
    assert!(
        sources.contains_key(TLS_MODULE) && sources.contains_key("src/keys.rs"),
        "the scan did not find the source files it expects: it is looking in the wrong place"
    );
    let mut errors = Vec::new();
    for (path, text) in &sources {
        if path == TLS_MODULE {
            continue;
        }
        for (line, what) in offences(text) {
            errors.push(format!(
                "{path}:{line}: `{what}` sets up TLS outside {TLS_MODULE}"
            ));
        }
    }
    assert!(
        errors.is_empty(),
        "{HOW_TO_FIX}:\n  {}",
        errors.join("\n  ")
    );
    // The module itself makes these calls (a default provider, a client and a
    // server configuration each, a reqwest builder): the scan still sees them.
    assert!(
        offences(&sources[TLS_MODULE]).len() >= 5,
        "the scan no longer sees the calls in {TLS_MODULE}"
    );
}

#[test]
fn an_offending_line_is_found() {
    for code in [
        "fn f() {\n    let c = reqwest::Client::builder().build();\n}\n",
        "fn f() {\n    let c = rustls::ClientConfig::builder_with_provider(p);\n}\n",
        "fn f() {\n    let c = ServerConfig::builder();\n}\n",
        "fn f() {\n    let p = rustls::crypto::aws_lc_rs::default_provider();\n}\n",
        "async fn f() {\n    let c = RustlsConfig::from_pem_file(a, b).await;\n}\n",
        "fn f(b: B) {\n    b.use_preconfigured_tls(c)\n}\n",
        "fn f() {\n    let c = reqwest::Client::new();\n}\n",
        "async fn f() {\n    let r = reqwest::get(url).await;\n}\n",
    ] {
        let found = offences(code);
        assert_eq!(found.len(), 1, "{code}: {found:?}");
        assert_eq!(found[0].0, 2, "{code}");
    }
    // Other types named like a client are not reqwest's.
    for code in [
        "fn f() {\n    let c = FerroClient::new(&cfg);\n}\n",
        "fn f() {\n    let c = VwClient::new(ui, p);\n}\n",
    ] {
        assert!(offences(code).is_empty(), "{code}");
    }
}

#[test]
fn comments_strings_and_test_code_do_not_count() {
    let code = "\
// reqwest::Client::builder() is only mentioned
/// `RustlsConfig::from_pem_file` in a doc comment
fn f() {
    let s = \"default_provider(\";
    let r = r#\"ServerConfig::builder\"#;
}
#[cfg(test)]
mod tests {
    fn t() { let c = reqwest::Client::builder(); }
}
#[test]
fn single() {
    let c = ClientConfig::builder();
}
fn after() {
    let c = reqwest::Client::builder();
}
";
    let found = offences(code);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, 16);
}
