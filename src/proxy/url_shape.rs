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

/// The shortest `fwph` + letters that occurs nowhere in `folded` (the URL,
/// lower-cased: the parser lower-cases the host, and the stem must not appear
/// there either).
///
/// A URL of `n` bytes holds at most `n` different substrings of any one
/// length, and there are 26^k suffixes of `k` letters, so a free stem is
/// found with `k` of at most about log26(n) + 1: 7 letters for a URL of a
/// gigabyte. All substrings of the candidate length are collected once, so
/// the search is linear in the URL, and the stem, which every marker repeats
/// twice, stays short whatever the agent writes.
fn free_stem(folded: &str) -> String {
    const PREFIX: &[u8] = b"fwph";
    let bytes = folded.as_bytes();
    for k in 0usize.. {
        let len = PREFIX.len() + k;
        let taken: std::collections::HashSet<&[u8]> = bytes.windows(len).collect();
        // Suffixes of k letters in order: aa..a, aa..b, and so on. Among the
        // first taken.len() + 1 of them, one is free (when 26^k allows).
        let total = 26usize.checked_pow(u32::try_from(k).unwrap_or(u32::MAX));
        let tries = total.map_or(taken.len() + 1, |t| t.min(taken.len() + 1));
        for n in 0..tries {
            let mut candidate = PREFIX.to_vec();
            let mut rest = n;
            for _ in 0..k {
                candidate.push(b'a' + u8::try_from(rest % 26).unwrap_or(0));
                rest /= 26;
            }
            if !taken.contains(candidate.as_slice()) {
                return String::from_utf8(candidate).unwrap_or_default();
            }
        }
    }
    unreachable!("a free stem exists for every finite URL")
}

/// A URL parsed with its placeholders replaced by markers.
pub struct Marked {
    url: Url,
    /// The stem every marker starts and ends with. It occurs nowhere in the
    /// URL as written, in any case, so a marker matches only where one was
    /// put.
    stem: String,
    /// The placeholder each marker stands for, by marker number.
    originals: Vec<String>,
    /// Where each marker ended up after parsing, by marker number.
    places: Vec<Place>,
}

/// The part of the parsed URL a placeholder ended up in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    UserInfo,
    Path,
    Query,
    Fragment,
    /// Not in the parsed URL: the parser removed it, as with a segment that
    /// a `..` after it takes away. Such a placeholder stood in the path.
    Lost,
}

/// The characters a value may not hold where its placeholder stands, because
/// in the URL text they would end that part and move what follows into the
/// next one. A path value cannot hold a separator; a query value cannot hold
/// a `#`, which would move the rest of the query into the fragment, which is
/// not sent. In the user info the host check after substitution decides.
const PATH_FORBIDDEN: &[char] = &['/', '\\', '?', '#'];
const QUERY_FORBIDDEN: &[char] = &['#'];

impl Marked {
    /// Parse `url` the way the forwarder does, placeholders swapped for
    /// markers. A placeholder that does not parse is left as written (the
    /// forwarder refuses such a request). `None` when the URL does not parse.
    pub fn parse(url: &str) -> Option<Self> {
        // The parser drops tabs and line breaks wherever they stand, which can
        // join text across a marker; the forwarder refuses such a URL.
        if url.contains(['\t', '\n', '\r']) {
            return None;
        }
        let found = scan(url).unwrap_or_default();
        let stem = free_stem(&url.to_ascii_lowercase());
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
        let mut marked = Self {
            url,
            stem,
            places: vec![Place::Lost; originals.len()],
            originals,
        };
        // One pass over each part of the parsed URL.
        let parts = [
            (Place::UserInfo, marked.url.username().to_string()),
            (
                Place::UserInfo,
                marked.url.password().unwrap_or_default().to_string(),
            ),
            (Place::Path, marked.url.path().to_string()),
            (
                Place::Query,
                marked.url.query().unwrap_or_default().to_string(),
            ),
            (
                Place::Fragment,
                marked.url.fragment().unwrap_or_default().to_string(),
            ),
        ];
        for (place, text) in parts {
            for n in marked.markers_in(&text) {
                if let Some(p) = marked.places.get_mut(n) {
                    *p = place;
                }
            }
        }
        Some(marked)
    }

    /// The numbers of the markers in `text`, in one pass.
    fn markers_in(&self, text: &str) -> Vec<usize> {
        let mut found = Vec::new();
        let mut rest = text;
        while let Some(i) = rest.find(&self.stem) {
            let after = &rest[i + self.stem.len()..];
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            match after[..digits].parse::<usize>() {
                Ok(n) if after[digits..].starts_with(&self.stem) => {
                    found.push(n);
                    rest = &after[digits + self.stem.len()..];
                }
                _ => rest = after,
            }
        }
        found
    }

    /// `text` with every marker replaced by its placeholder, in one pass.
    fn restore(&self, text: &str) -> String {
        self.replace_markers(text, |original| original)
    }

    /// `text` with every marker removed: the text written around them.
    fn without_markers(&self, text: &str) -> String {
        self.replace_markers(text, |_| "")
    }

    /// `text` with every marker replaced by `with` of its placeholder, in one
    /// pass.
    fn replace_markers<'a>(&'a self, text: &str, with: impl Fn(&'a str) -> &'a str) -> String {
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
                    out.push_str(with(original));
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

    /// Each placeholder, as written, with the characters its value may not
    /// hold where it stands ([`PATH_FORBIDDEN`], [`QUERY_FORBIDDEN`]). A
    /// placeholder the parser removed from the path counts as in the path.
    pub fn forbidden_in_values(&self) -> Vec<(&str, &'static [char])> {
        self.originals
            .iter()
            .zip(&self.places)
            .filter_map(|(original, place)| match place {
                Place::Path | Place::Lost => Some((original.as_str(), PATH_FORBIDDEN)),
                Place::Query => Some((original.as_str(), QUERY_FORBIDDEN)),
                Place::UserInfo | Place::Fragment => None,
            })
            .collect()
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
    /// segment, or move text out of the path. A segment that held a
    /// placeholder may not come out empty (a value of `.` at the end of the
    /// path is resolved away, leaving one), nor hold more encoded `/` or `\`
    /// (`%2F`, `%5C`, which some targets decode into separators) than the
    /// text written around the placeholder. With
    /// [`Self::forbidden_in_values`] checked too, a value cannot move text
    /// from the path into a query, or from the query into the fragment, when
    /// those also hold a placeholder.
    pub fn same_shape(&self, sent: &Url) -> bool {
        let ours: Vec<&str> = self.url.path().split('/').collect();
        let theirs: Vec<&str> = sent.path().split('/').collect();
        if ours.len() != theirs.len() {
            return false;
        }
        let segments_match = ours.iter().zip(&theirs).all(|(o, t)| {
            if self.is_marked(o) {
                !t.is_empty()
                    && encoded_separators(t) == encoded_separators(&self.without_markers(o))
            } else {
                o == t
            }
        });
        let part_matches = |o: Option<&str>, t: Option<&str>| match o {
            Some(o) if self.is_marked(o) => t.is_some(),
            o => o == t,
        };
        segments_match
            && part_matches(self.url.query(), sent.query())
            && part_matches(self.url.fragment(), sent.fragment())
    }
}

/// How many encoded path separators (`%2F`, `%5C`, either case) `segment`
/// holds.
fn encoded_separators(segment: &str) -> usize {
    segment
        .as_bytes()
        .windows(3)
        .filter(|w| {
            w[0] == b'%'
                && (w[1] == b'2' && w[2].eq_ignore_ascii_case(&b'f')
                    || w[1] == b'5' && w[2].eq_ignore_ascii_case(&b'c'))
        })
        .count()
}

#[cfg(test)]
mod tests;
