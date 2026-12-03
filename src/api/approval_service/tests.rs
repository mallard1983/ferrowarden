use super::*;

#[test]
fn a_grant_lasts_from_one_minute_to_the_configured_maximum() {
    for ok in [1, 2, 59, 480] {
        assert_eq!(check_minutes(480, ok).unwrap(), ok as u32);
    }
    // Zero is not a length.
    let e = check_minutes(480, 0).unwrap_err();
    assert!(matches!(e, FerroError::InvalidRequest(_)));
    assert!(e.to_string().contains("from 1 to 480"), "{e}");
    // Above the maximum is too long, and says what the maximum is: nothing
    // is cut to fit.
    for bad in [481u64, 10_080, u64::from(u32::MAX) + 1, u64::MAX] {
        let e = check_minutes(480, bad).unwrap_err();
        assert!(matches!(e, FerroError::GrantTooLong { max: 480 }), "{bad}");
        assert!(e.to_string().contains("480 minutes"), "{e}");
        assert_eq!(e.approval_code(), Some("grant_too_long"));
        assert_eq!(e.status_code(), 400);
    }
    // The maximum is the approval's (the smallest cap among its credentials).
    assert!(check_minutes(10_080, 10_080).is_ok());
    assert!(matches!(
        check_minutes(15, 16),
        Err(FerroError::GrantTooLong { max: 15 })
    ));
    assert!(matches!(
        check_minutes(1, 2),
        Err(FerroError::GrantTooLong { max: 1 })
    ));
}

#[test]
fn the_api_approver_is_a_fixed_name_that_cannot_be_a_ui_account() {
    // An email always has an `@`; the admin API's approver does not.
    assert_eq!(API_APPROVER, "admin_api");
    assert!(!API_APPROVER.contains('@'));
}

#[test]
fn the_approve_body_is_strict() {
    use crate::api::strict_json::parse_request;
    let minutes = |b: &[u8]| parse_request::<ApproveBody>(b).map(|a| a.minutes);
    assert_eq!(minutes(br#"{"minutes":15}"#).unwrap(), Some(15));
    // No `minutes` parses (the handler decides by kind whether one is needed).
    assert_eq!(minutes(br#"{}"#).unwrap(), None);
    for bad in [
        &br#"{"minutes":-1}"#[..],
        br#"{"minutes":1.5}"#,
        br#"{"minutes":"15"}"#,
        br#"{"minutes":null}"#,
        br#"{"minutes":15,"minutes":16}"#,
        br#"{"minutes":15,"extra":true}"#,
        br#"[15]"#,
        br#"15"#,
        br#"null"#,
    ] {
        assert!(minutes(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn the_stores_refusals_are_the_errors_the_caller_sees() {
    assert!(matches!(
        approve_error(approvals::ApproveError::NotPending),
        FerroError::ApprovalNotPending
    ));
    // A length the approval no longer allows (its cap came down while the
    // approver was deciding) says what is allowed now.
    assert!(matches!(
        approve_error(approvals::ApproveError::TooLong { max: 7 }),
        FerroError::GrantTooLong { max: 7 }
    ));
}
