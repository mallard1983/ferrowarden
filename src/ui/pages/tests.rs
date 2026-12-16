use super::*;

#[test]
fn interpolated_values_are_escaped() {
    let page = MessagePage {
        css_path: "/ui/static/app-x.css",
        nav: None,
        heading: "<script>alert(1)</script>",
        message: "\"><img src=x onerror=alert(1)>",
        link: Some("/ui/login"),
        link_label: "back",
    }
    .render()
    .unwrap();
    assert!(!page.contains("<script>"));
    assert!(!page.contains("<img"));
    assert!(page.contains("&#60;script&#62;") || page.contains("&lt;script&gt;"));

    let mut status = StatusPage {
        css_path: "/c.css",
        nav: None,
        account_email: "<b>a@b.test</b>",
        vault_locked: false,
        vault_backend: "native",
        credential_count: 1,
        last_sync: "never",
        version: "1",
        https: true,
        api_tls: false,
        key_count: 0,
        events_dropped: 0,
        session_expires: "soon",
        csrf: "tok",
        cards_enabled: false,
        rotation: RotationView {
            enabled: true,
            check_at: "<b>09:00</b>".to_string(),
            due: 1,
            overdue: 2,
            pending: 0,
        },
        ca_renewal_due: Some("<b>2030-01-01</b>".to_string()),
        stores_unconfirmed: vec!["agent_keys", "ssh_targets"],
        journal: crate::journal::Status {
            on: true,
            failing: true,
            failures: 2,
            bytes: 10,
            over_limit: true,
        },
        archive: crate::archive::upload::Status {
            on: true,
            failing: true,
            pending: 2,
            uploaded: 5,
            failures: 3,
            object_lock: false,
            last_upload: Some("<b>2030-01-01T00:00:00Z</b>".to_string()),
        },
        ssh_targets_disabled: Some(vec!["<b>old</b>".to_string()]),
        managed: ManagedView {
            configured: true,
            usable: false,
            name: "<b>x</b>".to_string(),
            id: String::new(),
            problem: "<i>why</i>".to_string(),
        },
        notify: NotifyView {
            enabled: true,
            senders: vec![NotifySenderRow {
                kind: "webhook",
                host: "<i>h</i>".to_string(),
                sent: 1,
                failed: 0,
            }],
            categories: "blocked".to_string(),
            sent: 1,
            failed: 0,
            suppressed: 0,
            dropped: 0,
            test: Some(NotifyTestView {
                wait: None,
                rows: vec![NotifyTestRow {
                    sender: "webhook",
                    ok: false,
                    detail: "<u>x</u>".to_string(),
                }],
            }),
        },
    };
    let page = status.render().unwrap();
    assert!(!page.contains("<b>a@b.test"));
    assert!(page.contains("&#60;b&#62;a@b.test") || page.contains("&lt;b&gt;a@b.test"));
    assert!(!page.contains("<i>h</i>") && !page.contains("<u>x</u>"));
    assert!(page.contains("Internal CA") && !page.contains("<b>2030-01-01</b>"));
    // A disabled target is named, escaped.
    assert!(page.contains("Disabled SSH targets") && !page.contains("<b>old</b>"));
    assert!(!page.contains("Could not be checked"));
    // The archive: failing, with its counts and the lock warning.
    assert!(page.contains("Audit archive") && page.contains("Cannot upload"));
    assert!(
        page.contains("a failed upload by itself refuses no change") && page.contains("Not locked")
    );
    status.archive.failing = false;
    let page = status.render().unwrap();
    assert!(page.contains("5 segments uploaded") && page.contains("2 waiting"));
    assert!(page.contains("Not locked") && !page.contains("<b>2030-01-01T00"));
    assert!(page.contains("&#60;b&#62;2030-01-01T") || page.contains("&lt;b&gt;2030-01-01T"));
    status.archive = crate::archive::upload::Status::off();
    let page = status.render().unwrap();
    assert!(page.contains("audit.s3.endpoint</code> is not set") && !page.contains("Not locked"));
    // Targets that cannot be read are "not known", never the all-clear.
    status.ssh_targets_disabled = None;
    let page = status.render().unwrap();
    assert!(page.contains("Could not be checked"), "{page}");
    status.ssh_targets_disabled = Some(Vec::new());
    let page = status.render().unwrap();
    assert!(!page.contains("Disabled SSH targets"));
}

#[test]
fn pages_carry_no_script_or_inline_style_or_external_reference() {
    let login = LoginPage {
        css_path: "/ui/static/app-x.css",
        csrf: "tok",
        error: Some("e"),
        notice: Some("n"),
        next: None,
        kv_store: None,
        local_accounts: true,
    }
    .render()
    .unwrap();
    let local = LocalLoginPage {
        css_path: "/ui/static/app-x.css",
        csrf: "tok",
        error: Some("e"),
        notice: Some("n"),
        next: Some("/ui/keys"),
    }
    .render()
    .unwrap();
    for page in [&login, &local] {
        let lower = page.to_lowercase();
        assert!(!lower.contains("<script") && !lower.contains("style="));
        assert!(!lower.contains("http://") && !lower.contains("https://"));
        assert!(!lower.contains("onclick") && !lower.contains("onload"));
        assert!(page.contains("Local accounts are on."));
    }
    assert!(local.contains("autocomplete=\"one-time-code\""));
    let lower = login.to_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("style="));
    assert!(!lower.contains("http://") && !lower.contains("https://"));
    assert!(!lower.contains("onclick") && !lower.contains("onload"));
    assert!(login.contains("autocomplete=\"current-password\""));
    // No email field: only the password.
    assert!(!lower.contains("type=\"email\""));
    assert!(!lower.contains("name=\"email\""));
}

#[test]
fn code_field_hints() {
    let page = |is_yubikey: bool| {
        TwoFactorPage {
            css_path: "/c.css",
            csrf: "tok",
            error: None,
            notice: None,
            providers: vec![
                ProviderOption {
                    id: 0,
                    label: "Authenticator app",
                    selected: !is_yubikey,
                },
                ProviderOption {
                    id: 3,
                    label: "YubiKey",
                    selected: is_yubikey,
                },
            ],
            selected_id: if is_yubikey { 3 } else { 0 },
            selected_label: "x",
            is_email: false,
            is_yubikey,
            email_hint: None,
        }
        .render()
        .unwrap()
    };
    let totp = page(false);
    assert!(totp.contains("autocomplete=\"one-time-code\""));
    assert!(totp.contains("inputmode=\"numeric\""));
    let yubikey = page(true);
    assert!(yubikey.contains("maxlength=\"44\""));
    assert!(!yubikey.contains("one-time-code"));
}
