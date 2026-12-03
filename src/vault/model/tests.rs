use super::*;

#[test]
fn field_types_map_to_kinds_and_unknown_types_are_not_offered() {
    assert_eq!(FieldKind::from_wire(0, None), Some(FieldKind::Text));
    assert_eq!(FieldKind::from_wire(1, None), Some(FieldKind::Hidden));
    assert_eq!(FieldKind::from_wire(2, None), Some(FieldKind::Boolean));
    assert_eq!(
        FieldKind::from_wire(3, Some(100)),
        Some(FieldKind::LinkedUsername)
    );
    assert_eq!(
        FieldKind::from_wire(3, Some(101)),
        Some(FieldKind::LinkedPassword)
    );
    // A linked field that points at anything else (a card or identity
    // property, or nothing) is not a username or password.
    assert_eq!(
        FieldKind::from_wire(3, Some(7)),
        Some(FieldKind::LinkedOther)
    );
    assert_eq!(FieldKind::from_wire(3, None), Some(FieldKind::LinkedOther));
    assert_eq!(FieldKind::from_wire(4, None), None);
}

#[test]
fn an_unavailable_managed_collection_reports_its_problem_and_no_secret() {
    for problem in [
        ManagedProblem::NotFound,
        ManagedProblem::ReadOnly,
        ManagedProblem::HidesPasswords,
        ManagedProblem::Ambiguous,
        ManagedProblem::NoOrganizationKey,
    ] {
        let json = ManagedState::Unavailable {
            setting: "Agents".to_string(),
            problem,
        }
        .to_json();
        assert_eq!(json["configured"], true);
        assert_eq!(json["usable"], false);
        assert_eq!(json["setting"], "Agents");
        assert_eq!(json["reason"], problem.code());
        assert_eq!(json["message"], problem.describe());
    }
    assert_eq!(
        ManagedState::Off.to_json(),
        serde_json::json!({ "configured": false, "usable": false })
    );
}

#[test]
fn a_new_login_prints_its_name_and_never_its_password_or_username() {
    let password = crate::test_values::random_secret();
    let login = NewLogin {
        name: "service".to_string(),
        username: Some("someone".to_string()),
        uris: vec!["https://a.example".to_string()],
        password: Zeroizing::new(password.clone()),
        created_by: "agent".to_string(),
        approval_required: false,
        collection_id: "col".to_string(),
    };
    let shown = format!("{login:?}");
    assert!(shown.contains("service"), "{shown}");
    assert!(!shown.contains(&password), "{shown}");
    assert!(!shown.contains("someone"), "{shown}");
}
