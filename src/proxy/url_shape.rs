//! The shape of a target URL with its placeholders standing in place.
//!
//! The forwarder substitutes values into the URL text and then parses it, and
//! the parser rewrites the text: a `\` is a `/`, `.` and `..` segments (also
//! `%2e` forms) are resolved, tabs and line breaks are dropped, some
//! characters are percent-encoded. Two things need the URL as the parser sees
//! it, before any value is known:
//!
//! - the approver, who must be shown the request as it will be sent;
//! - the forwarder, which must refuse a value that changes the path the
//!   approver was shown (a value with a `/` adds a segment, a `..` removes
//!   one).
//!
//! [`Marked`] parses the URL with each placeholder replaced by a marker of
//! lower-case letters and digits, which the parser leaves alone wherever a
//! placeholder may stand (never in the host, which the parser may rewrite).

use reqwest::Url;

use crate::proxy::placeholder::scan;

/// A URL parsed with its placeholders replaced by markers.
pub struct Marked {
    url: Url,
    /// The stem every marker starts and ends with. It occurs nowhere in the
    /// URL as written, in any case, so a marker matches only where one was
    /// put.
    stem: String,
    /// The placeholder each marker stands for, by marker number.
    originals: Vec<String>,
}

impl Marked {
    /// Parse `url` the way the forwarder does, placeholders swapped for
    /// markers. A placeholder that does not parse is left as written (the
    /// forwarder refuses such a request). `None` when the URL does not parse.
    pub fn parse(url: &str) -> Option<Self> {
        let found = scan(url).unwrap_or_default();
        // Checked against the lower-cased URL: the parser lower-cases the
        // host, and the stem must not appear there either.
        let folded = url.to_ascii_lowercase();
        let mut stem = String::from("fwph");
        while folded.contains(&stem) {
            stem.push('q');
        }
        let mut marked = String::with_capacity(url.len() + found.len() * (2 * stem.len() + 4));
        let mut originals = Vec::with_capacity(found.len());
        let mut at = 0;
        for (i, occ) in found.iter().enumerate() {
            marked.push_str(&url[at..occ.start]);
            marked.push_str(&stem);
            marked.push_str(&i.to_string());
            marked.push_str(&stem);
            originals.push(url[occ.start..occ.end].to_string());
            at = occ.end;
        }
        marked.push_str(&url[at..]);
        let url = Url::parse(&marked).ok()?;
        Some(Self {
            url,
            stem,
            originals,
        })
    }

    /// `text` with every marker replaced by its placeholder, in one pass.
    fn restore(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find(&self.stem) {
            out.push_str(&rest[..i]);
            let after = &rest[i + self.stem.len()..];
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            let original = after[..digits]
                .parse::<usize>()
                .ok()
                .filter(|_| after[digits..].starts_with(&self.stem))
                .and_then(|n| self.originals.get(n));
            match original {
                Some(original) => {
                    out.push_str(original);
                    rest = &after[digits + self.stem.len()..];
                }
                // Cannot happen (the stem occurs only in markers); keep the
                // text rather than guess.
                None => {
                    out.push_str(&self.stem);
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }

    fn is_marked(&self, text: &str) -> bool {
        text.contains(&self.stem)
    }

    /// The path as it is sent, placeholders as written.
    pub fn path(&self) -> String {
        self.restore(self.url.path())
    }

    /// The whole URL as it is sent, placeholders as written. Rebuilt from its
    /// parts so that the host, which holds no placeholder, is never touched.
    pub fn display(&self) -> String {
        let u = &self.url;
        let mut out = format!("{}://", u.scheme());
        if !u.username().is_empty() || u.password().is_some() {
            out.push_str(&self.restore(u.username()));
            if let Some(password) = u.password() {
                out.push(':');
                out.push_str(&self.restore(password));
            }
            out.push('@');
        }
        out.push_str(u.host_str().unwrap_or_default());
        if let Some(port) = u.port() {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out.push_str(&self.path());
        if let Some(query) = u.query() {
            out.push('?');
            out.push_str(&self.restore(query));
        }
        if let Some(fragment) = u.fragment() {
            out.push('#');
            out.push_str(&self.restore(fragment));
        }
        out
    }

    /// Does `sent` (the URL after substitution, parsed) have the shape of
    /// this one? Its path has the same segments, each one without a
    /// placeholder identical; and a query or fragment that held no
    /// placeholder is unchanged. A value can only fill the segment, query or
    /// fragment its placeholder stood in: it cannot add or remove a path
    /// segment, or move text out of the path.
    pub fn same_shape(&self, sent: &Url) -> bool {
        let ours: Vec<&str> = self.url.path().split('/').collect();
        let theirs: Vec<&str> = sent.path().split('/').collect();
        if ours.len() != theirs.len() {
            return false;
        }
        let segments_match = ours
            .iter()
            .zip(&theirs)
            .all(|(o, t)| self.is_marked(o) || o == t);
        let part_matches = |o: Option<&str>, t: Option<&str>| match o {
            Some(o) if self.is_marked(o) => t.is_some(),
            o => o == t,
        };
        segments_match
            && part_matches(self.url.query(), sent.query())
            && part_matches(self.url.fragment(), sent.fragment())
    }
}

#[cfg(test)]
mod tests;
