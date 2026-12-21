use super::*;
use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn reads_plain_password() {
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "my_secure_password").unwrap();
    let pw = read_password_file(f.path()).unwrap();
    assert_eq!(pw.as_str(), "my_secure_password");
}

#[test]
fn strips_trailing_newline() {
    let mut f = NamedTempFile::new().unwrap();
    writeln!(f, "my_secure_password").unwrap();
    let pw = read_password_file(f.path()).unwrap();
    assert_eq!(pw.as_str(), "my_secure_password");
}

#[test]
fn strips_crlf() {
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "my_secure_password\r\n").unwrap();
    let pw = read_password_file(f.path()).unwrap();
    assert_eq!(pw.as_str(), "my_secure_password");
}

/// A second line is refused, not made part of the password; the message says
/// why and holds nothing of the file.
#[test]
fn a_file_with_more_than_one_line_is_refused() {
    let first = crate::test_values::random_secret();
    let second = crate::test_values::random_secret();
    for content in [
        format!("{first}\n{second}"),
        format!("{first}\n{second}\n"),
        format!("{first}\rmore"),
    ] {
        let mut f = NamedTempFile::new().unwrap();
        write!(f, "{content}").unwrap();
        let err = read_password_file(f.path()).unwrap_err().to_string();
        assert!(err.contains("more than one line"), "the message says why");
        assert!(
            !err.contains(&first) && !err.contains(&second),
            "nothing of the file"
        );
    }
}

#[test]
fn preserves_internal_whitespace() {
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "pass word with spaces").unwrap();
    let pw = read_password_file(f.path()).unwrap();
    assert_eq!(pw.as_str(), "pass word with spaces");
}

#[test]
fn empty_file_returns_error() {
    let f = NamedTempFile::new().unwrap();
    let err = read_password_file(f.path()).unwrap_err();
    assert!(err.to_string().contains("empty"));
}

#[test]
fn missing_file_returns_error() {
    let path = std::path::Path::new("/nonexistent/path/unlock.key");
    let err = read_password_file(path).unwrap_err();
    assert!(err.to_string().contains("Cannot read unlock file"));
}
