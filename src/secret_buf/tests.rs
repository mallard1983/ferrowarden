use super::*;
use std::io::Write;

#[test]
fn a_wiping_buffer_keeps_what_was_written_across_growth() {
    let text = crate::test_values::random_secret();
    let mut buf = WipingBuf::with_capacity(1);
    for chunk in text.as_bytes().chunks(5) {
        buf.write_all(chunk).unwrap();
    }
    assert_eq!(buf.into_inner().as_slice(), text.as_bytes());
}

#[test]
fn json_bytes_is_the_same_json_as_serde_json_writes() {
    let a = crate::test_values::random_secret();
    let b = "quote \" and backslash \\ and unicode \u{e9}";
    let value = serde_json::json!({ "a": a, "b": b });
    let wiped = json_bytes(&value, 4).unwrap();
    assert_eq!(wiped.as_slice(), serde_json::to_vec(&value).unwrap());
}

#[test]
fn a_header_value_is_the_buffer_it_was_made_from_and_is_sensitive() {
    let text = Zeroizing::new(format!("Bearer {}", crate::test_values::random_secret()));
    let at = text.as_ptr();
    let expected = text.as_str().to_string();
    let value = header_value(text).unwrap();
    assert_eq!(value.as_bytes(), expected.as_bytes());
    assert!(value.is_sensitive());
    // No copy was made: the value is the very bytes of the string.
    assert_eq!(value.as_bytes().as_ptr(), at);
    assert!(!format!("{value:?}").contains(expected.as_str()));
}

#[test]
fn a_header_value_that_cannot_be_one_is_refused() {
    assert!(header_value(Zeroizing::new("line\nbreak".to_string())).is_err());
}

#[test]
fn a_shared_body_is_the_buffer_it_was_made_from() {
    let bytes = Zeroizing::new(crate::test_values::random_secret().into_bytes());
    let at = bytes.as_ptr();
    let expected = bytes.to_vec();
    let shared = shared(bytes);
    assert_eq!(shared.as_ref(), expected.as_slice());
    assert_eq!(shared.as_ptr(), at);
}
