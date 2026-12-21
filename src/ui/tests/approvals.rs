//! Tests of the Approvals pages and of the approval patterns in the key
//! forms: the same harness as the other admin pages.

use super::*;
use crate::approvals::{AskFor, Check, Reasons};
use crate::keys::load;
use crate::sessions::Origin;
use crate::vault::model::CredentialEntry;

fn full_opts() -> Opts {
    Opts {
        keys_file: true,
        ..Opts::default()
    }
}

async fn signed_in(h: &Harness) -> Browser {
    let mut b = Browser::new();
    let r = b.sign_in(h, password()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    b
}

const URL: &str =
    "https://pve.example.com:8006/api2/json/nodes/{{vault:pve_root:username}}?ticket=QUERYMARK";

/// Open an approval as the gate does, without holding a request.
fn open_approval(h: &Harness, key: &str, items: &[&str], url: &str) -> String {
    let origin = Origin::of(
        &reqwest::Url::parse(url.replace("{{vault:pve_root:username}}", "x").as_str()).unwrap(),
    )
    .unwrap();
    let required = items
        .iter()
        .map(|i| {
            (
                (*i).to_string(),
                Reasons {
                    vault_field: true,
                    key_policy: items.len() > 1,
                    every_use: false,
                },
            )
        })
        .collect();
    let ask = AskFor {
        key_id: &format!("{key}-id"),
        gens: crate::approvals::Gens::default(),
        key_name: key,
        origin: &origin,
        method: "DELETE",
        url,
        request_id: "0193abcd-0000-7000-8000-000000000001",
        limits: &crate::approvals::Limits {
            ids: items
                .iter()
                .map(|i| ((*i).to_string(), format!("id-{i}")))
                .collect(),
            ..Default::default()
        },
    };
    let cfg = crate::config::ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..Default::default()
    };
    match h
        .app
        .approvals
        .check(
            &ask,
            &required,
            &cfg,
            chrono::Utc::now(),
            &crate::approvals::quiet,
        )
        .unwrap()
    {
        Check::Wait { view, .. } | Check::Pending { view } => {
            h.remember_link(&view.id, crate::approvals::take_opened(&view.id).as_ref());
            view.id
        }
        _ => panic!("not opened"),
    }
}

fn counts(h: &Harness) -> (usize, usize) {
    h.app.approvals.counts(chrono::Utc::now())
}

fn grant_id(h: &Harness) -> String {
    h.app.approvals.list(chrono::Utc::now()).1[0].id.clone()
}

async fn detail_csrf(b: &mut Browser, h: &Harness, id: &str) -> String {
    let r = b.get(h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.csrf()
}

// ── Pages ─────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_approvals_page_lists_what_waits_and_what_is_granted() {
    let h = harness(full_opts()).await;
    let mut anon = Browser::new();
    for p in ["/ui/approvals", "/ui/approvals/abc"] {
        assert_eq!(anon.get(&h, p).await.location(), "/ui/login", "{p}");
    }
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_security_headers(&r);
    assert!(r.body.contains("Nothing is waiting."));
    assert!(r.body.contains("aria-current=\"page\">Approvals</a>"));
    // No count in the navigation while nothing waits.
    assert!(!r.body.contains("Waiting for a decision\">"));

    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let r = b.get(&h, "/ui/approvals").await;
    assert!(r.body.contains("Waiting for a decision (1)"));
    assert!(r.body.contains("agent-a") && r.body.contains("pve_root"));
    assert!(r.body.contains("DELETE") && r.body.contains("https://pve.example.com:8006"));
    assert!(r.body.contains(&format!("href=\"/ui/approvals/{id}\"")));
    // The query string is not on the list, and the navigation shows the count.
    assert!(!r.body.contains("QUERYMARK"));
    assert!(r.body.contains("title=\"Waiting for a decision\">1</span>"));
    // Every signed-in page carries the count.
    let keys = b.get(&h, "/ui/keys").await;
    assert!(keys
        .body
        .contains("title=\"Waiting for a decision\">1</span>"));

    // Approve it: it becomes a grant, with a Revoke button and who approved.
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("preset", "15")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
    let r = b.get(&h, "/ui/approvals?m=approved").await;
    assert!(r.body.contains("Approved. The agent"));
    assert!(r.body.contains("Live grants (1)"));
    assert!(r.body.contains(EMAIL));
    assert!(r
        .body
        .contains(&format!("action=\"/ui/grants/{}/revoke\"", grant_id(&h))));
    assert!(r.body.contains("Nothing is waiting."));
    // No script, no inline style.
    let lower = r.body.to_lowercase();
    assert!(!lower.contains("<script") && !lower.contains("style=") && !lower.contains("onclick"));
    // Only fixed notices are ever shown for `?m=`.
    let r = b.get(&h, "/ui/approvals?m=%3Cscript%3E").await;
    assert!(!r.body.contains("<script>"));
}

#[tokio::test]
async fn the_detail_page_shows_what_the_agent_asked_for_and_never_a_value() {
    let h = harness(full_opts()).await;
    let hostile = "https://pve.example.com:8006/<img src=x onerror=alert(1)>?q={{vault:pve_root}}";
    let id = open_approval(&h, "agent-a", &["pve_root", "nas_admin"], hostile);
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_security_headers(&r);
    for needle in [
        "agent-a",
        "pve_root",
        "nas_admin",
        "needs approval: vault field and key policy",
        "needs approval: vault field",
        "<code>DELETE</code>",
        "<code>https://pve.example.com:8006</code>",
        "0193abcd-0000-7000-8000-000000000001",
        &id,
        "Approve this request?",
        "name=\"preset\"",
        "name=\"minutes\"",
        "max=\"480\"",
        "action=\"/ui/approvals/",
    ] {
        assert!(r.body.contains(needle), "{needle}\n{}", r.body);
    }
    // The URL as sent, with its placeholders; the parser percent-encodes the
    // markup, and the page escapes whatever is left.
    assert!(r.body.contains("{{vault:pve_root}}"));
    assert!(!r.body.contains("<img"), "escaped");
    assert!(r.body.contains("%3Cimg"), "{}", r.body);
    // Four presets, 15 minutes selected.
    for m in [5, 15, 60, 240] {
        assert!(
            r.body.contains(&format!("name=\"preset\" value=\"{m}\"")),
            "{m}"
        );
    }
    assert!(r.body.contains("value=\"15\" checked"));
    // Approve and Deny both need the CSRF token.
    assert_eq!(
        r.body.matches("name=\"csrf\"").count(),
        3,
        "two forms and sign-out"
    );
    h.assert_no_leaks(&[]);
}

#[tokio::test]
async fn an_approval_that_is_gone_is_a_404_to_view_and_a_409_to_decide() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(&h, &format!("/ui/approvals/{id}/deny"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=denied");
    // Decided: viewing says so (404), deciding again changes nothing (409).
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("not pending any more"));
    for action in ["approve", "deny"] {
        let mut fields = vec![("csrf", csrf.as_str())];
        if action == "approve" {
            fields.push(("preset", "5"));
        }
        let r = b
            .post(&h, &format!("/ui/approvals/{id}/{action}"), &fields)
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{action}");
        assert!(r.body.contains("no longer pending"), "{action}");
    }
    assert_eq!(counts(&h), (0, 0));
    // Malformed ids are the same.
    for bad in ["x.y", "a%20b", "ab"] {
        assert_eq!(
            b.get(&h, &format!("/ui/approvals/{bad}")).await.status,
            StatusCode::NOT_FOUND,
            "{bad}"
        );
        let r = b
            .post(&h, &format!("/ui/approvals/{bad}/deny"), &[("csrf", &csrf)])
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{bad}");
    }
    assert_eq!(
        h.events_of("approval_denied").len(),
        3,
        "one real and two failed"
    );
}

#[tokio::test]
async fn the_short_links_of_a_prompt_lead_to_the_pages_and_the_sign_in() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut anon = Browser::new();
    // `<public_url>/approvals/<id>` -> the page behind the link, which needs no
    // session (it approves with an approver's code), while the signed-in detail
    // page leads to the sign-in.
    // The prompt's link carries the approval's own token; the redirect
    // carries it on.
    let link = h.link_of(&id);
    assert!(link.len() >= 43, "256 bits, URL-safe: 43 characters");
    let r = anon.get(&h, &format!("/approvals/{id}?k={link}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), format!("/ui/approve/{id}?k={link}"));
    assert_eq!(anon.get(&h, &h.link_path(&id)).await.status, StatusCode::OK);
    // Without a token (an old link, an id typed by hand) the redirect goes to
    // the page without one, which says the same as for an unknown approval.
    let r = anon.get(&h, &format!("/approvals/{id}")).await;
    assert_eq!(r.location(), format!("/ui/approve/{id}"));
    let bare = anon.get(&h, &format!("/ui/approve/{id}")).await;
    assert_eq!(bare.status, StatusCode::NOT_FOUND);
    assert!(bare.body.contains("No longer pending"));
    // Only a token-shaped value is carried: nothing else of the query is
    // echoed into the Location header.
    for junk in [
        "a%20b",
        "a%0d%0aSet-Cookie:x",
        "%3Cscript%3E",
        &"a".repeat(65),
    ] {
        let r = anon.get(&h, &format!("/approvals/{id}?k={junk}")).await;
        assert_eq!(r.location(), format!("/ui/approve/{id}"), "{junk}");
    }
    let r = anon.get(&h, &format!("/approvals/{id}?k={link}&x=1")).await;
    assert_eq!(r.location(), format!("/ui/approve/{id}"));
    assert_eq!(anon.get(&h, "/approvals").await.location(), "/ui/approvals");
    assert_eq!(
        anon.get(&h, &format!("/ui/approvals/{id}"))
            .await
            .location(),
        "/ui/login"
    );
    // A bad id goes to the list; nothing is echoed.
    assert_eq!(
        anon.get(&h, "/approvals/a.b%3Cx").await.location(),
        "/ui/approvals"
    );
    // Knowing an id is not a capability: the link never decides anything.
    assert_eq!(counts(&h), (1, 0));
    // The sign-in comes back to the page afterwards.
    let page = anon
        .get(&h, &format!("/ui/login?m=sudo&next=/ui/approvals/{id}"))
        .await;
    assert!(page
        .body
        .contains(&format!("name=\"next\" value=\"/ui/approvals/{id}\"")));
}

// ── Sensitive: sudo, CSRF, origin ─────────────────────────────────────────────

#[tokio::test]
async fn deciding_needs_a_recent_sign_in_on_the_page_and_on_every_post() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    h.ui.advance(Duration::from_secs(10 * 60 + 1));

    // The page that offers a decision asks for the sign-in first.
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        r.location(),
        format!("/ui/login?m=sudo&next=/ui/approvals/{id}")
    );
    // The list can still be viewed.
    assert_eq!(b.get(&h, "/ui/approvals").await.status, StatusCode::OK);

    // Every decision with a stale sign-in is sent to sign in again.
    for (path, fields) in [
        (
            format!("/ui/approvals/{id}/approve"),
            vec![("csrf", csrf.as_str()), ("preset", "15")],
        ),
        (
            format!("/ui/approvals/{id}/deny"),
            vec![("csrf", csrf.as_str())],
        ),
    ] {
        let r = b.post(&h, &path, &fields).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(
            r.location(),
            format!("/ui/login?m=sudo&next=/ui/approvals/{id}")
        );
    }
    assert_eq!(counts(&h), (1, 0), "nothing was decided");
    assert!(h.events_of("approval_granted").is_empty());
    assert!(h.events_of("approval_denied").is_empty());

    // After a fresh sign-in it works.
    let page = b
        .get(&h, &format!("/ui/login?m=sudo&next=/ui/approvals/{id}"))
        .await;
    let r = b
        .post(
            &h,
            "/ui/login",
            &[
                ("csrf", &page.csrf()),
                ("password", password()),
                ("next", &format!("/ui/approvals/{id}")),
            ],
        )
        .await;
    assert_eq!(r.location(), format!("/ui/approvals/{id}"));
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("preset", "15")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
    assert_eq!(counts(&h), (0, 1));

    // Revoking a grant is sensitive too.
    let gid = grant_id(&h);
    h.ui.advance(Duration::from_secs(10 * 60 + 1));
    let r = b
        .post(&h, &format!("/ui/grants/{gid}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/ui/login?m=sudo&next=/ui/approvals");
    assert_eq!(counts(&h), (0, 1), "the grant stands");
}

#[tokio::test]
async fn every_decision_route_enforces_csrf_origin_and_strict_forms() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let routes: Vec<(String, Vec<(&str, String)>)> = vec![
        (
            format!("/ui/approvals/{id}/approve"),
            vec![("preset", "15".into())],
        ),
        (format!("/ui/approvals/{id}/deny"), vec![]),
        ("/ui/grants/someid/revoke".into(), vec![]),
    ];
    for (path, extra) in &routes {
        for token in [None, Some("wrong"), Some("")] {
            let r = b.post(&h, path, &with_token(token, extra)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path} {token:?}");
        }
        for headers in [
            vec![("sec-fetch-site", "cross-site")],
            vec![("sec-fetch-site", "same-site")],
            vec![("origin", "https://evil.example")],
            vec![],
        ] {
            let r = b
                .post_with(&h, path, &with_token(Some(&csrf), extra), &headers)
                .await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path} {headers:?}");
        }
        // A session is required: a link alone decides nothing.
        let r = Browser::new()
            .post(&h, path, &with_token(Some(&csrf), extra))
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(r.location(), "/ui/login");
        // Unknown and repeated fields, wrong content type.
        let mut unknown = with_token(Some(&csrf), extra);
        unknown.push(("surprise", "1"));
        assert_eq!(
            b.post(&h, path, &unknown).await.status,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
        let raw = format!("csrf={csrf}&csrf={csrf}");
        let r = b
            .send(
                &h,
                Method::POST,
                path,
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("sec-fetch-site", "same-origin"),
                ],
                Some(raw),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path} duplicate");
        let r = b
            .send(
                &h,
                Method::POST,
                path,
                &[
                    ("content-type", "text/plain"),
                    ("sec-fetch-site", "same-origin"),
                ],
                Some(format!("csrf={csrf}")),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path} content type");
    }
    // None of those decided anything.
    assert_eq!(counts(&h), (1, 0));
    assert!(h.events_of("approval_granted").is_empty());
    assert!(h.events_of("approval_denied").is_empty());
    // The rejected ones are recorded as such.
    assert!(!h.events_of("request_rejected").is_empty());
}

fn with_token<'a>(
    token: Option<&'a str>,
    extra: &'a [(&'a str, String)],
) -> Vec<(&'a str, &'a str)> {
    let mut f: Vec<(&str, &str)> = Vec::new();
    if let Some(t) = token {
        f.push(("csrf", t));
    }
    f.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
    f
}

#[tokio::test]
async fn the_ui_router_has_no_admin_api_and_no_agent_route() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    for (method, path) in [
        (Method::GET, "/v1/admin/approvals"),
        (Method::POST, "/v1/admin/approvals/x/approve"),
        (Method::DELETE, "/v1/admin/grants/x"),
        (Method::POST, "/v1/forward"),
    ] {
        let r = b
            .send(&h, method, path, &[("x-admin-key", "x")], None)
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
}

// ── Approve: durations ────────────────────────────────────────────────────────

#[tokio::test]
async fn the_length_comes_from_a_preset_or_the_number_and_is_bounded() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let path = format!("/ui/approvals/{id}/approve");

    // Nothing, not a number, out of range, signs or spaces inside: 400, and the
    // page is the form again with the reason; nothing is decided.
    for fields in [
        vec![("csrf", csrf.as_str())],
        vec![("csrf", csrf.as_str()), ("preset", "abc")],
        vec![("csrf", csrf.as_str()), ("preset", "15"), ("minutes", "0")],
        vec![
            ("csrf", csrf.as_str()),
            ("preset", "15"),
            ("minutes", "481"),
        ],
        vec![("csrf", csrf.as_str()), ("preset", "15"), ("minutes", "-5")],
        vec![
            ("csrf", csrf.as_str()),
            ("preset", "15"),
            ("minutes", "1.5"),
        ],
        vec![
            ("csrf", csrf.as_str()),
            ("preset", "15"),
            ("minutes", "1e3"),
        ],
        vec![
            ("csrf", csrf.as_str()),
            ("preset", "15"),
            ("minutes", "99999999999"),
        ],
        vec![("csrf", csrf.as_str()), ("preset", "0")],
        vec![("csrf", csrf.as_str()), ("preset", "481")],
    ] {
        let r = b.post(&h, &path, &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{fields:?}\n{}", r.body);
        assert!(r.body.contains("role=\"alert\""), "{fields:?}");
        assert_eq!(counts(&h), (1, 0), "{fields:?}");
    }

    // A number overrides the preset; the edges are allowed.
    let r = b
        .post(
            &h,
            &path,
            &[("csrf", &csrf), ("preset", "15"), ("minutes", " 480 ")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved", "{}", r.body);
    let grant = &h.app.approvals.list(chrono::Utc::now()).1[0];
    assert_eq!(
        grant.expires - grant.created,
        chrono::Duration::minutes(480)
    );
    assert_eq!(grant.approver, EMAIL, "the signed-in vault account");
    let e = &h.events_of("approval_granted")[0];
    assert_eq!(e["ferrowarden"]["details"]["via"], "ui");
    assert_eq!(e["ferrowarden"]["details"]["approver"], EMAIL);
    assert_eq!(e["ferrowarden"]["details"]["minutes"], 480);

    let id2 = open_approval(&h, "agent-a", &["nas_admin"], URL);
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id2}/approve"),
            &[("csrf", &csrf), ("preset", "5")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
    let grants = h.app.approvals.list(chrono::Utc::now()).1;
    assert!(grants
        .iter()
        .any(|g| g.expires - g.created == chrono::Duration::minutes(5)));
    let id3 = open_approval(&h, "agent-a", &["third"], URL);
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id3}/approve"),
            &[("csrf", &csrf), ("minutes", "1")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
}

#[tokio::test]
async fn the_longest_grant_follows_the_configuration() {
    let h = harness(full_opts()).await;
    // The page and the check use `approval.max_grant_minutes`; the harness keeps
    // the default, so 480 is the edge (see the other test). Here: the form says so.
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert!(r.body.contains("(1 to 480)"));
}

#[tokio::test]
async fn deny_and_revoke_take_effect_and_are_recorded() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let denied = open_approval(&h, "agent-a", &["pve_root"], URL);
    let granted = open_approval(&h, "agent-a", &["nas_admin"], URL);
    let csrf = detail_csrf(&mut b, &h, &denied).await;

    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{denied}/deny"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=denied");
    let e = &h.events_of("approval_denied")[0];
    assert_eq!(e["ferrowarden"]["details"]["via"], "ui");
    assert_eq!(e["ferrowarden"]["details"]["approver"], EMAIL);
    assert_eq!(e["ferrowarden"]["credentials"], json!(["pve_root"]));
    assert!(b
        .get(&h, "/ui/approvals?m=denied")
        .await
        .body
        .contains("Denied. The agent is refused"));

    b.post(
        &h,
        &format!("/ui/approvals/{granted}/approve"),
        &[("csrf", &csrf), ("preset", "60")],
    )
    .await;
    let gid = grant_id(&h);
    let r = b
        .post(&h, &format!("/ui/grants/{gid}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=revoked");
    assert_eq!(counts(&h), (0, 0));
    let e = &h.events_of("grant_revoked")[0];
    assert_eq!(e["ferrowarden"]["details"]["approver"], EMAIL);
    assert_eq!(e["ferrowarden"]["details"]["via"], "ui");
    // Again: it is gone.
    let r = b
        .post(&h, &format!("/ui/grants/{gid}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(r.body.contains("not live any more"));
    h.assert_no_leaks(&[]);
}

// ── The key forms ─────────────────────────────────────────────────────────────

async fn key_with_approval(h: &Harness, name: &str, approval: &[&str]) -> (String, String) {
    let ctx = crate::middleware::request_context::RequestContext::new("10.0.0.1".parse().unwrap());
    let c = crate::api::key_service::create_key(
        &h.app,
        crate::api::key_service::Caller {
            ctx: &ctx,
            via: crate::api::key_service::Via::Api,
        },
        name,
        vec!["*".into()],
        vec!["GET".into()],
        approval.iter().map(|s| s.to_string()).collect(),
        vec![],
        vec![],
    )
    .await
    .unwrap();
    (c.id, c.token.to_string())
}

fn approval_of(h: &Harness, token: &str) -> Vec<String> {
    h.app
        .agent_keys
        .try_read()
        .unwrap()
        .get(&crate::keys::hash_token(token))
        .unwrap()
        .policy
        .approval
        .clone()
}

#[tokio::test]
async fn the_create_form_takes_the_approval_patterns_and_the_token_page_shows_them() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let form = b.get(&h, "/ui/keys/new").await;
    assert!(form.body.contains("name=\"approval\""));
    assert!(form.body.contains("ferrowarden_approval"));
    let (csrf, fid) = (form.csrf(), form.form_id());
    let r = b
        .post(
            &h,
            "/ui/keys/new",
            &[
                ("csrf", &csrf),
                ("form_id", &fid),
                ("name", "guarded"),
                ("credentials", "*"),
                ("approval", "proxmox_*\r\n\r\n  nas_admin \r\n"),
                ("m_GET", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Needs approval"));
    assert!(r.body.contains("proxmox_*") && r.body.contains("nas_admin"));
    let token = token_in(&r.body);
    assert_eq!(approval_of(&h, &token), ["proxmox_*", "nas_admin"]);
    assert_eq!(
        h.events_of("key_create")[0]["ferrowarden"]["details"]["approval"],
        json!(["proxmox_*", "nas_admin"])
    );
    let stored = load(h.keys_path.as_ref().unwrap()).unwrap();
    assert_eq!(
        stored[0].approval,
        Some(vec!["proxmox_*".into(), "nas_admin".into()])
    );

    // An invalid pattern keeps the form, with the reason.
    let form = b.get(&h, "/ui/keys/new").await;
    let long = "x".repeat(300);
    let r = b
        .post(
            &h,
            "/ui/keys/new",
            &[
                ("csrf", &form.csrf()),
                ("form_id", &form.form_id()),
                ("name", "bad"),
                ("credentials", "*"),
                ("approval", &long),
                ("m_GET", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("approval[0]"), "{}", r.body);
}

fn token_in(body: &str) -> String {
    let marker = "readonly value=\"";
    let start = body.find(marker).expect("token field") + marker.len();
    let end = body[start..].find('"').unwrap();
    body[start..start + end].to_string()
}

async fn edit(b: &mut Browser, h: &Harness, id: &str, extra: &[(&str, &str)]) -> Resp {
    let page = b.get(h, &format!("/ui/keys/{id}")).await;
    let (csrf, base) = (page.csrf(), page.base());
    let mut fields = vec![("csrf", csrf.as_str())];
    // The base the page carried, unless the test names one.
    if !extra.iter().any(|(k, _)| *k == "base") {
        fields.push(("base", base.as_str()));
    }
    fields.extend_from_slice(extra);
    b.post(h, &format!("/ui/keys/{id}"), &fields).await
}

#[tokio::test]
async fn removing_or_narrowing_an_approval_pattern_needs_confirmation_like_any_widening() {
    let h = harness(full_opts()).await;
    {
        let mut c = h.app.credentials.write().await;
        let mut e = CredentialEntry::login("1", &["https://pve.example.com"]);
        e.approval_required = false;
        c.insert("proxmox_root".into(), vec![e]);
    }
    let (id, token) = key_with_approval(&h, "agent", &["proxmox_*", "nas"]).await;
    let mut b = signed_in(&h).await;
    let page = b.get(&h, &format!("/ui/keys/{id}")).await;
    assert!(page.body.contains("Needs approval:"));
    assert!(page.body.contains("<code>proxmox_*</code>"));
    assert!(page.body.contains("name=\"approval\""));

    let base = [("op", "save"), ("credentials", "*"), ("m_GET", "1")];
    // Removing a pattern, or narrowing one, asks first and saves nothing.
    for approval in ["proxmox_*", "", "proxmox_a*\nnas"] {
        let mut fields = base.to_vec();
        fields.push(("approval", approval));
        let r = edit(&mut b, &h, &id, &fields).await;
        assert_eq!(r.status, StatusCode::OK, "{approval:?}");
        assert!(r.body.contains("Confirm save"), "{approval:?}");
        // The confirmation carries the draft, approval patterns included.
        assert!(r.body.contains("name=\"approval\""), "{approval:?}");
        assert_eq!(approval_of(&h, &token), ["proxmox_*", "nas"], "unchanged");
    }
    assert!(h.events_of("key_policy_change").is_empty());

    // Confirming saves it (and ends the key's grants, as any change does).
    let mut fields = base.to_vec();
    fields.extend([("confirm", "1"), ("approval", "proxmox_*")]);
    let r = edit(&mut b, &h, &id, &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(approval_of(&h, &token), ["proxmox_*"]);
    let e = &h.events_of("key_policy_change")[0];
    assert_eq!(
        e["ferrowarden"]["details"]["before"]["approval"],
        json!(["proxmox_*", "nas"])
    );
    assert_eq!(
        e["ferrowarden"]["details"]["after"]["approval"],
        json!(["proxmox_*"])
    );

    // Adding or broadening patterns asks for more, so it saves at once.
    for approval in ["proxmox_*\nextra", "*"] {
        let mut fields = base.to_vec();
        fields.push(("approval", approval));
        let r = edit(&mut b, &h, &id, &fields).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{approval:?}: {}", r.body);
    }
    assert_eq!(approval_of(&h, &token), ["*"]);
}

#[tokio::test]
async fn the_policy_check_says_what_would_need_approval() {
    let h = harness(full_opts()).await;
    {
        let mut c = h.app.credentials.write().await;
        let mut guarded = CredentialEntry::login("1", &["https://pve.example.com"]);
        guarded.approval_required = true;
        c.insert("pve_root".into(), vec![guarded]);
        c.insert(
            "grafana".into(),
            vec![CredentialEntry::login("2", &["https://pve.example.com"])],
        );
    }
    let (id, _) = key_with_approval(&h, "agent", &[]).await;
    let mut b = signed_in(&h).await;
    let r = edit(
        &mut b,
        &h,
        &id,
        &[
            ("op", "request"),
            ("credentials", "*"),
            ("approval", "grafana"),
            ("m_GET", "1"),
            ("req_method", "GET"),
            ("req_url", "https://pve.example.com/x"),
            ("req_headers", "A: {{vault:pve_root}}\nB: {{vault:grafana}}"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Credentials that would need approval (2)"));
    assert!(r
        .body
        .contains("<code>grafana</code> <span class=\"muted\">(key policy)</span>"));
    assert!(r
        .body
        .contains("<code>pve_root</code> <span class=\"muted\">(vault field)</span>"));
    assert!(r.body.contains("This request would be held for approval"));
    // A check never asks for one.
    assert_eq!(counts(&h), (0, 0));
    assert!(h.events_of("approval_requested").is_empty());
}

#[tokio::test]
async fn a_draft_parked_by_a_stale_sign_in_keeps_the_approval_patterns() {
    let h = harness(full_opts()).await;
    let (id, token) = key_with_approval(&h, "agent", &["a_*"]).await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, &format!("/ui/keys/{id}")).await.csrf();
    h.ui.advance(Duration::from_secs(10 * 60 + 1));
    let r = b
        .post(
            &h,
            &format!("/ui/keys/{id}"),
            &[
                ("csrf", &csrf),
                ("op", "save"),
                ("credentials", "*"),
                ("approval", "a_*\nb_*"),
                ("m_GET", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let next = r.location().split("next=").nth(1).unwrap().to_string();
    // Sign in again; the page that comes back has the typed patterns.
    let page = b.get(&h, &format!("/ui/login?m=sudo&next={next}")).await;
    let r = b
        .post(
            &h,
            "/ui/login",
            &[
                ("csrf", &page.csrf()),
                ("password", password()),
                ("next", &next),
            ],
        )
        .await;
    assert_eq!(r.location(), next);
    let r = b.get(&h, &next).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Your unsaved changes were restored"));
    assert!(r.body.contains("a_*\nb_*"));
    assert_eq!(approval_of(&h, &token), ["a_*"], "restored, not saved");
}

// ── Create approvals ──────────────────────────────────────────────────────────

/// Open a create approval as the gate does, without holding a request.
fn open_create(h: &Harness, key: &str, name: &str) -> String {
    let detail = crate::approvals::CreateDetail {
        name: name.to_string(),
        username: Some("admin".to_string()),
        uris: vec![
            "https://keycloak.example.com".to_string(),
            "https://sso.example.com".to_string(),
        ],
        charset: "ascii".to_string(),
        length: 40,
        approval_required: true,
        collection: "Ferrowarden managed".to_string(),
    };
    let ask = crate::approvals::CreateAsk {
        key_id: &format!("{key}-id"),
        gens: crate::approvals::Gens::default(),
        key_name: key,
        request_id: "0193abcd-0000-7000-8000-000000000002",
        fingerprint: &format!("fp-{name}"),
        detail: &detail,
    };
    let cfg = crate::config::ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..Default::default()
    };
    match h
        .app
        .approvals
        .check_create(&ask, &cfg, chrono::Utc::now(), &crate::approvals::quiet)
        .unwrap()
    {
        Check::Wait { view, .. } | Check::Pending { view } => {
            h.remember_link(&view.id, crate::approvals::take_opened(&view.id).as_ref());
            view.id
        }
        _ => panic!("not opened"),
    }
}

#[tokio::test]
async fn a_create_approval_is_listed_with_its_kind_and_shown_in_full() {
    let h = harness(full_opts()).await;
    let id = open_create(&h, "agent-a", "agent_keycloak_admin");
    let mut b = signed_in(&h).await;

    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Waiting for a decision (1)"));
    assert!(r.body.contains("<code>create</code>"));
    assert!(r.body.contains("agent_keycloak_admin"));
    assert!(r
        .body
        .contains("Create in <code>Ferrowarden managed</code>"));

    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_security_headers(&r);
    for want in [
        "Create this credential?",
        "agent-a",
        "agent_keycloak_admin",
        "<code>admin</code>",
        "https://keycloak.example.com",
        "https://sso.example.com",
        "40 characters, <code>ascii</code>",
        "ferrowarden_approval",
        "Ferrowarden managed",
        "never sees the password",
        "one credential",
        "Approve and create",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    // Approve or deny, and nothing else: no duration to choose.
    for absent in ["name=\"preset\"", "name=\"minutes\"", "How long"] {
        assert!(!r.body.contains(absent), "unexpected {absent:?}");
    }
    assert!(r
        .body
        .contains(&format!("action=\"/ui/approvals/{id}/approve\"")));
    assert!(r
        .body
        .contains(&format!("action=\"/ui/approvals/{id}/deny\"")));
}

#[tokio::test]
async fn approving_a_create_in_the_ui_allows_one_operation_and_gives_no_grant() {
    let h = harness(full_opts()).await;
    let id = open_create(&h, "agent-a", "agent_one");
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(
        r.location(),
        "/ui/approvals?m=approved_create",
        "{}",
        r.body
    );
    assert_eq!(counts(&h), (0, 0), "no open approval and no grant");
    let r = b.get(&h, "/ui/approvals?m=approved_create").await;
    assert!(r.body.contains("covers that one credential only"));
    assert!(r.body.contains("Live grants (0)"));
    // The approval is waiting for its one request.
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-agent_one", chrono::Utc::now())
        .is_some());
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-agent_one", chrono::Utc::now())
        .is_none());

    // The event names the kind and the approver, with no grant.
    let granted = h.events_of("approval_granted");
    assert_eq!(granted.len(), 1);
    let d = &granted[0]["ferrowarden"]["details"];
    assert_eq!(d["kind"], "create");
    assert_eq!(d["via"], "ui");
    assert_eq!(d["approver"], EMAIL);
    assert!(d.get("grant_id").is_none() && d.get("minutes").is_none());
}

#[tokio::test]
async fn a_create_can_be_denied_in_the_ui_and_a_duration_field_is_refused() {
    let h = harness(full_opts()).await;
    let id = open_create(&h, "agent-a", "agent_two");
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    // The form of a forward approval is not the form of a create: a `minutes`
    // field is not accepted for it (the form has no such field).
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("minutes", "30")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("has no duration"));
    assert_eq!(counts(&h).0, 1, "still open");

    let r = b
        .post(&h, &format!("/ui/approvals/{id}/deny"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=denied", "{}", r.body);
    assert_eq!(counts(&h), (0, 0));
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-agent_two", chrono::Utc::now())
        .is_none());
    // And a second decision is "no longer pending".
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_hostile_create_request_is_escaped_on_the_pages() {
    let h = harness(full_opts()).await;
    let id = open_create(&h, "agent-a", "<script>alert(1)</script>");
    let mut b = signed_in(&h).await;
    for path in ["/ui/approvals".to_string(), format!("/ui/approvals/{id}")] {
        let r = b.get(&h, &path).await;
        assert!(!r.body.contains("<script>alert"), "{path}");
        assert!(
            r.body.contains("&lt;script&gt;") || r.body.contains("&#60;script&#62;"),
            "{path}"
        );
    }
}

// ── The create patterns in the key forms ──────────────────────────────────────

#[tokio::test]
async fn the_key_forms_take_and_show_the_create_patterns() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;

    // The create form has the field and creates a key with the list.
    let r = b.get(&h, "/ui/keys/new").await;
    assert!(r.body.contains("name=\"create\""));
    assert!(r.body.contains("Credentials this key may create"));
    let csrf = r.csrf();
    let form_id = r.form_id();
    let r = b
        .post(
            &h,
            "/ui/keys/new",
            &[
                ("csrf", &csrf),
                ("form_id", &form_id),
                ("name", "creator"),
                ("credentials", "*"),
                ("m_GET", "1"),
                ("create", "agent_*\nsvc_*"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("May create"));
    assert!(r.body.contains("agent_*") && r.body.contains("svc_*"));
    let stored = load(h.keys_path.as_ref().unwrap()).unwrap();
    assert_eq!(
        stored[0].create.as_deref(),
        Some(&["agent_*".to_string(), "svc_*".to_string()][..])
    );
    assert!(stored[0].policy().allows_create("agent_x"));

    // The detail page shows the saved list and the edit form carries it.
    let id = stored[0].id.clone();
    let r = b.get(&h, &format!("/ui/keys/{id}")).await;
    assert!(r.body.contains("May create:"));
    assert!(r.body.contains("name=\"create\""));
    assert!(r.body.contains("agent_*"));
}

async fn save_create(
    b: &mut Browser,
    h: &Harness,
    id: &str,
    csrf: &str,
    create: &str,
    confirm: bool,
) -> Resp {
    let base = b.get(h, &format!("/ui/keys/{id}")).await.base();
    let mut fields = vec![
        ("csrf", csrf),
        ("base", base.as_str()),
        ("op", "save"),
        ("credentials", "*"),
        ("m_GET", "1"),
        ("create", create),
    ];
    if confirm {
        fields.push(("confirm", "1"));
    }
    b.post(h, &format!("/ui/keys/{id}"), &fields).await
}

#[tokio::test]
async fn widening_the_create_list_needs_confirmation_and_narrowing_does_not() {
    let h = harness(full_opts()).await;
    let (id, _) = key_with_approval(&h, "creator", &[]).await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, &format!("/ui/keys/{id}")).await.csrf();

    // Adding a pattern shows the confirmation page and saves nothing yet.
    let r = save_create(&mut b, &h, &id, &csrf, "agent_*", false).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Confirm save"));
    assert!(load(h.keys_path.as_ref().unwrap()).unwrap()[0]
        .policy()
        .create
        .is_empty());
    // The draft is carried by the confirm form.
    assert!(r.body.contains("name=\"create\" value=\"agent_*\""));

    // Confirmed: saved.
    let r = save_create(&mut b, &h, &id, &csrf, "agent_*", true).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(
        load(h.keys_path.as_ref().unwrap()).unwrap()[0]
            .policy()
            .create,
        ["agent_*"]
    );

    // Narrowing needs no confirmation.
    let r = save_create(&mut b, &h, &id, &csrf, "agent_a*", false).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = save_create(&mut b, &h, &id, &csrf, "", false).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(load(h.keys_path.as_ref().unwrap()).unwrap()[0]
        .policy()
        .create
        .is_empty());
}

// ── Rotate approvals ──────────────────────────────────────────────────────────

const MANAGED_ID: &str = "6c0d7f0e-52d0-4b5b-8a39-0e8a7f6d5c4b";

/// Open a rotate approval as the gate does, without holding a request.
fn open_rotate(h: &Harness, key: &str, name: &str) -> String {
    let detail = crate::approvals::RotateDetail {
        name: name.to_string(),
        collection: "Ferrowarden managed".to_string(),
        charset: "hex".to_string(),
        length: 48,
    };
    let ask = crate::approvals::RotateAsk {
        key_id: &format!("{key}-id"),
        gens: crate::approvals::Gens::default(),
        key_name: key,
        request_id: "0193abcd-0000-7000-8000-000000000003",
        fingerprint: &format!("fp-rotate-{name}"),
        detail: &detail,
    };
    let cfg = crate::config::ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..Default::default()
    };
    match h
        .app
        .approvals
        .check_rotate(&ask, &cfg, chrono::Utc::now(), &crate::approvals::quiet)
        .unwrap()
    {
        Check::Wait { view, .. } | Check::Pending { view } => {
            h.remember_link(&view.id, crate::approvals::take_opened(&view.id).as_ref());
            view.id
        }
        _ => panic!("not opened"),
    }
}

#[tokio::test]
async fn a_rotate_approval_is_listed_with_its_kind_and_shown_in_full() {
    let h = harness(full_opts()).await;
    let id = open_rotate(&h, "agent-a", "agent_keycloak_svc");
    let mut b = signed_in(&h).await;

    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Waiting for a decision (1)"));
    assert!(r.body.contains("<code>rotate</code>"));
    assert!(r.body.contains("agent_keycloak_svc"));
    assert!(r
        .body
        .contains("Rotate the password, in <code>Ferrowarden managed</code>"));

    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_security_headers(&r);
    for want in [
        "Rotate this password?",
        "agent-a",
        "agent_keycloak_svc",
        "48 characters, <code>hex</code>",
        "Ferrowarden managed",
        "never sees either password",
        "this one rotation",
        "Approve and start the rotation",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    for absent in [
        "name=\"preset\"",
        "name=\"minutes\"",
        "How long",
        "Create this",
    ] {
        assert!(!r.body.contains(absent), "unexpected {absent:?}");
    }
}

#[tokio::test]
async fn approving_a_rotation_in_the_ui_allows_one_operation_and_gives_no_grant() {
    let h = harness(full_opts()).await;
    let id = open_rotate(&h, "agent-a", "agent_one");
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    // A duration is not part of this approval.
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("minutes", "30")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("has no duration"));
    assert_eq!(counts(&h).0, 1, "still open");

    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(
        r.location(),
        "/ui/approvals?m=approved_rotate",
        "{}",
        r.body
    );
    assert_eq!(counts(&h), (0, 0), "no open approval and no grant");
    let r = b.get(&h, "/ui/approvals?m=approved_rotate").await;
    assert!(r.body.contains("covers that one rotation only"));
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-rotate-agent_one", chrono::Utc::now())
        .is_some());
    let granted = h.events_of("approval_granted");
    let d = &granted[0]["ferrowarden"]["details"];
    assert_eq!(d["kind"], "rotate");
    assert_eq!(d["via"], "ui");
    assert!(d.get("grant_id").is_none() && d.get("minutes").is_none());
}

#[tokio::test]
async fn a_rotation_can_be_denied_in_the_ui() {
    let h = harness(full_opts()).await;
    let id = open_rotate(&h, "agent-a", "agent_two");
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(&h, &format!("/ui/approvals/{id}/deny"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=denied", "{}", r.body);
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-rotate-agent_two", chrono::Utc::now())
        .is_none());
}

#[tokio::test]
async fn a_hostile_rotate_request_is_escaped_on_the_pages() {
    let h = harness(full_opts()).await;
    let id = open_rotate(&h, "agent-a", "<script>alert(1)</script>");
    let mut b = signed_in(&h).await;
    for path in ["/ui/approvals".to_string(), format!("/ui/approvals/{id}")] {
        let r = b.get(&h, &path).await;
        // The page is shown, with the name escaped and the raw name nowhere.
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(
            r.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
                || r.body.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
            "{path}: the escaped name is on the page"
        );
        assert!(!r.body.contains("<script>alert"), "{path}");
    }
}

// ── Rotations in progress, and the operator's abort ───────────────────────────

/// A managed item with a rotation pending, as the credential cache shows it.
/// The id of the item and the rotation id of its pending value.
async fn pending_rotation_with_id(h: &Harness, name: &str) -> (String, String) {
    let fake = fake_vault(&h.app);
    fake.set_managed(crate::vault::model::ManagedState::Usable(
        crate::vault::model::ManagedCollection {
            id: MANAGED_ID.to_string(),
            organization_id: "org-1".to_string(),
            name: "Ferrowarden managed".to_string(),
            items: 0,
        },
    ));
    let id = fake.add_managed_item(name, &["https://svc.example.com"], old_value());
    let rotation_id = fake.set_next(&id, next_value());
    crate::vault::refresh::refresh_credentials(&h.app)
        .await
        .unwrap();
    (id, rotation_id)
}

#[tokio::test]
async fn the_approvals_page_lists_pending_rotations_and_aborts_one_after_a_sign_in() {
    let h = harness(full_opts()).await;
    let (item, rotation_id) = pending_rotation_with_id(&h, "agent_stuck").await;
    let mut b = signed_in(&h).await;

    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Rotations in progress (1)"), "{}", r.body);
    assert!(r.body.contains("agent_stuck"));
    assert!(r.body.contains("Abort rotation"));
    assert!(r.body.contains("action=\"/ui/rotations/abort\""));
    // The form names the rotation the page showed, and the page tells the
    // operator to check which password the service uses before aborting.
    assert!(
        r.body
            .contains(&format!("name=\"rotation_id\" value=\"{rotation_id}\"")),
        "{}",
        r.body
    );
    assert!(r.body.contains("check which password the service accepts"));
    assert!(r.body.contains("password history"));
    assert!(!r.body.contains(next_value()) && !r.body.contains(old_value()));
    let csrf = r.csrf();

    // No CSRF token: refused, nothing changed.
    let r = b
        .post(
            &h,
            "/ui/rotations/abort",
            &[("name", "agent_stuck"), ("rotation_id", &rotation_id)],
        )
        .await;
    assert_ne!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(fake_vault(&h.app).next_of(&item).is_some());

    // A stale form (another rotation's id) is refused and writes nothing; so is
    // a form without one.
    let stale = [
        ("csrf", csrf.as_str()),
        ("name", "agent_stuck"),
        ("rotation_id", "bbbbbbbbbbbbbbbbbbbbbb"),
    ];
    let missing = [("csrf", csrf.as_str()), ("name", "agent_stuck")];
    for fields in [&stale[..], &missing[..]] {
        let r = b.post(&h, "/ui/rotations/abort", fields).await;
        assert_ne!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert!(fake_vault(&h.app).next_of(&item).is_some());
        assert_eq!(fake_vault(&h.app).history_len(&item), 0);
    }

    let r = b
        .post(
            &h,
            "/ui/rotations/abort",
            &[
                ("csrf", &csrf),
                ("name", "agent_stuck"),
                ("rotation_id", &rotation_id),
            ],
        )
        .await;
    assert_eq!(
        r.location(),
        "/ui/approvals?m=rotation_aborted",
        "{}",
        r.body
    );
    assert_eq!(fake_vault(&h.app).next_of(&item), None);
    // The discarded value is kept in the item's history.
    assert_eq!(fake_vault(&h.app).history_len(&item), 1);
    assert_eq!(
        fake_vault(&h.app).password_of(&item).as_deref(),
        Some(old_value())
    );
    // The refused attempts (a stale form, one without an id) are recorded as
    // failures; the abort that worked is the one success.
    let all = h.events_of("credential_rotate_abort");
    let failures: Vec<_> = all
        .iter()
        .filter(|e| e["event"]["outcome"] == "failure")
        .collect();
    assert_eq!(failures.len(), 2, "both refusals are recorded");
    assert!(failures.iter().all(|e| e["event"]["reason"].is_string()));
    let ev: Vec<_> = all
        .into_iter()
        .filter(|e| e["event"]["outcome"] == "success")
        .collect();
    assert_eq!(ev.len(), 1);
    let d = &ev[0]["ferrowarden"]["details"];
    assert_eq!(
        (d["by"].as_str(), d["via"].as_str()),
        (Some("admin"), Some("ui"))
    );
    assert_eq!(d["approver"], EMAIL);
    let r = b.get(&h, "/ui/approvals?m=rotation_aborted").await;
    assert!(r.body.contains("Rotations in progress (0)"));
    assert!(r.body.contains("Rotation aborted"));

    // Again: nothing is pending any more.
    let r = b
        .post(
            &h,
            "/ui/rotations/abort",
            &[
                ("csrf", &csrf),
                ("name", "agent_stuck"),
                ("rotation_id", &rotation_id),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    // And a name that is not in the managed collection.
    let r = b
        .post(
            &h,
            "/ui/rotations/abort",
            &[
                ("csrf", &csrf),
                ("name", "not_there"),
                ("rotation_id", &rotation_id),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
}

#[tokio::test]
async fn a_rotation_whose_pending_value_a_person_replaced_can_still_be_aborted() {
    let h = harness(full_opts()).await;
    let (item, rotation_id) = pending_rotation_with_id(&h, "agent_replaced").await;
    // A person replaced the pending value: the record names another value,
    // which a commit refuses, but the operator's abort keeps both values in
    // the password history, so the button stays.
    fake_vault(&h.app).edit_item(&item, |e| e.next_replaced = true);
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("Needs manual repair in Vaultwarden"));
    assert_eq!(r.body.matches("Abort rotation").count(), 1);
    assert!(r
        .body
        .contains(&format!("name=\"rotation_id\" value=\"{rotation_id}\"")));
}

#[tokio::test]
async fn a_rotation_the_abort_would_refuse_has_no_button() {
    let h = harness(full_opts()).await;
    let (item, _) = pending_rotation_with_id(&h, "agent_broken").await;
    // The pending field cannot be named (say it was duplicated by hand): the
    // abort would be refused, so the page shows the row and no button.
    fake_vault(&h.app).edit_item(&item, |e| e.rotation_id = None);
    // A healthy one beside it.
    pending_rotation_with_id(&h, "agent_healthy").await;
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Rotations in progress (2)"), "{}", r.body);
    assert!(r.body.contains("agent_broken") && r.body.contains("agent_healthy"));
    assert!(r.body.contains("Needs manual repair in Vaultwarden"));
    // One form, for the healthy one only.
    let form = "action=\"/ui/rotations/abort\"";
    assert_eq!(r.body.matches(form).count(), 1);
    assert_eq!(r.body.matches("Abort rotation").count(), 1);
    let form_at = r.body.find(form).unwrap();
    assert!(r.body[form_at..].contains("agent_healthy"));
    assert!(!r.body[form_at..].contains("agent_broken"));
}

#[tokio::test]
async fn aborting_a_rotation_needs_a_recent_sign_in_and_a_session() {
    let h = harness(full_opts()).await;
    let (item, rotation_id) = pending_rotation_with_id(&h, "agent_stuck").await;
    // Nobody signed in: nothing happens.
    let mut nobody = Browser::new();
    let r = nobody
        .post(
            &h,
            "/ui/rotations/abort",
            &[
                ("csrf", "x"),
                ("name", "agent_stuck"),
                ("rotation_id", &rotation_id),
            ],
        )
        .await;
    assert_ne!(r.location(), "/ui/approvals?m=rotation_aborted");
    assert!(fake_vault(&h.app).next_of(&item).is_some());
    // The page is not shown to a visitor either.
    let r = nobody.get(&h, "/ui/approvals").await;
    assert!(!r.body.contains("agent_stuck"));

    // A sign-in that is no longer recent is sent to sign in again, and
    // nothing is aborted until then.
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/approvals").await.csrf();
    h.ui.advance(Duration::from_secs(10 * 60 + 1));
    let r = b
        .post(
            &h,
            "/ui/rotations/abort",
            &[
                ("csrf", &csrf),
                ("name", "agent_stuck"),
                ("rotation_id", &rotation_id),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.location().contains("/ui/login"), "{}", r.location());
    assert!(fake_vault(&h.app).next_of(&item).is_some());
    assert!(h.events_of("credential_rotate_abort").is_empty());
}

// ── The rotate patterns in the key forms ──────────────────────────────────────

#[tokio::test]
async fn the_key_forms_take_and_show_the_rotate_patterns() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/keys/new").await;
    assert!(r.body.contains("name=\"rotate\""));
    assert!(r.body.contains("Credentials this key may rotate"));
    let csrf = r.csrf();
    let form_id = r.form_id();
    let r = b
        .post(
            &h,
            "/ui/keys/new",
            &[
                ("csrf", &csrf),
                ("form_id", &form_id),
                ("name", "rotator"),
                ("credentials", "*"),
                ("m_GET", "1"),
                ("rotate", "agent_*\nsvc_*"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("May rotate"));
    assert!(r.body.contains("agent_*") && r.body.contains("svc_*"));
    let stored = load(h.keys_path.as_ref().unwrap()).unwrap();
    assert_eq!(
        stored[0].rotate.as_deref(),
        Some(&["agent_*".to_string(), "svc_*".to_string()][..])
    );
    assert!(stored[0].policy().allows_rotate("agent_x"));
    assert!(!stored[0].policy().allows_create("agent_x"));

    let id = stored[0].id.clone();
    let r = b.get(&h, &format!("/ui/keys/{id}")).await;
    assert!(r.body.contains("May rotate:"));
    assert!(r.body.contains("name=\"rotate\""));
}

async fn save_rotate(
    b: &mut Browser,
    h: &Harness,
    id: &str,
    csrf: &str,
    rotate: &str,
    confirm: bool,
) -> Resp {
    let base = b.get(h, &format!("/ui/keys/{id}")).await.base();
    let mut fields = vec![
        ("csrf", csrf),
        ("base", base.as_str()),
        ("op", "save"),
        ("credentials", "*"),
        ("m_GET", "1"),
        ("rotate", rotate),
    ];
    if confirm {
        fields.push(("confirm", "1"));
    }
    b.post(h, &format!("/ui/keys/{id}"), &fields).await
}

#[tokio::test]
async fn widening_the_rotate_list_needs_confirmation_and_narrowing_does_not() {
    let h = harness(full_opts()).await;
    let (id, _) = key_with_approval(&h, "rotator", &[]).await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, &format!("/ui/keys/{id}")).await.csrf();

    let r = save_rotate(&mut b, &h, &id, &csrf, "agent_*", false).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Confirm save"));
    assert!(load(h.keys_path.as_ref().unwrap()).unwrap()[0]
        .policy()
        .rotate
        .is_empty());
    assert!(r.body.contains("name=\"rotate\" value=\"agent_*\""));

    let r = save_rotate(&mut b, &h, &id, &csrf, "agent_*", true).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(
        load(h.keys_path.as_ref().unwrap()).unwrap()[0]
            .policy()
            .rotate,
        ["agent_*"]
    );

    let r = save_rotate(&mut b, &h, &id, &csrf, "agent_a*", false).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = save_rotate(&mut b, &h, &id, &csrf, "", false).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(load(h.keys_path.as_ref().unwrap()).unwrap()[0]
        .policy()
        .rotate
        .is_empty());
}

/// A stand-in secret made once at run time and kept for the whole test
/// process (see `crate::test_values`).
fn cached_secret(cell: &'static std::sync::OnceLock<String>) -> &'static str {
    cell.get_or_init(crate::test_values::random_secret)
}

fn old_value() -> &'static str {
    static CELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    cached_secret(&CELL)
}

fn next_value() -> &'static str {
    static CELL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    cached_secret(&CELL)
}

// ── Card uses ─────────────────────────────────────────────────────────────────

const CARD_URL: &str = "https://shop.example.com/pay?order=QUERYMARK";

/// Open a card-use approval as the gate does, without holding a request.
fn open_card(h: &Harness, key: &str, name: &str) -> String {
    open_card_for(h, key, name, &shown_request(CARD_URL))
}

fn open_card_for(
    h: &Harness,
    key: &str,
    name: &str,
    shown: &crate::approvals::RequestShown,
) -> String {
    let detail = crate::approvals::CardDetail {
        uses: std::collections::BTreeMap::from([(
            name.to_string(),
            vec!["code".to_string(), "number".to_string()],
        )]),
        others: vec!["ordinary_login".to_string()],
    };
    let origin = Origin::of(&reqwest::Url::parse(CARD_URL).unwrap()).unwrap();
    let ask = crate::approvals::CardAsk {
        key_id: &format!("{key}-id"),
        gens: crate::approvals::Gens::default(),
        key_name: key,
        request_id: "0193abcd-0000-7000-8000-000000000003",
        fingerprint: &format!("fp-{name}"),
        origin: &origin,
        method: "POST",
        url: CARD_URL,
        detail: &detail,
        shown,
    };
    let cfg = crate::config::ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..Default::default()
    };
    match h
        .app
        .approvals
        .check_card_use(&ask, &cfg, chrono::Utc::now(), &crate::approvals::quiet)
        .unwrap()
    {
        Check::Wait { view, .. } | Check::Pending { view } => {
            h.remember_link(&view.id, crate::approvals::take_opened(&view.id).as_ref());
            view.id
        }
        _ => panic!("not opened"),
    }
}

#[tokio::test]
async fn a_card_use_is_listed_and_shown_with_the_card_and_which_values_never_the_values() {
    let h = harness(full_opts()).await;
    let id = open_card(&h, "agent-a", "Visa");
    let mut b = signed_in(&h).await;

    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Waiting for a decision (1)"));
    assert!(r.body.contains("<code>card_use</code>"));
    assert!(r.body.contains("Visa") && r.body.contains("Card"));
    assert!(r.body.contains("https://shop.example.com") && r.body.contains("/pay"));
    assert!(!r.body.contains("QUERYMARK"), "no query on the list");

    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_security_headers(&r);
    for want in [
        "Use this card for this request?",
        "payment card",
        "agent-a",
        "<code>Visa</code>",
        "uses: code, number",
        "<code>POST</code>",
        "https://shop.example.com",
        "<code>/pay</code>",
        "0193abcd-0000-7000-8000-000000000003",
        "Also uses",
        "ordinary_login",
        "There is no approval window for a card",
        "Approve this one request",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    assert_whole_request(&r.body);
    assert!(r.body.contains("order=QUERYMARK"));
    // No duration to choose.
    for absent in ["name=\"preset\"", "name=\"minutes\"", "How long"] {
        assert!(!r.body.contains(absent), "unexpected {absent:?}");
    }
    assert!(r
        .body
        .contains(&format!("action=\"/ui/approvals/{id}/approve\"")));
    assert!(r
        .body
        .contains(&format!("action=\"/ui/approvals/{id}/deny\"")));
}

#[tokio::test]
async fn approving_a_card_use_in_the_ui_allows_one_request_and_gives_no_grant() {
    let h = harness(full_opts()).await;
    let id = open_card(&h, "agent-a", "Visa");
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved_card", "{}", r.body);
    assert_eq!(counts(&h), (0, 0), "no open approval and no grant");
    let r = b.get(&h, "/ui/approvals?m=approved_card").await;
    assert!(r.body.contains("covers that one request only"));
    assert!(r.body.contains("Live grants (0)"));
    // Waiting for its one request, which uses it up.
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-Visa", chrono::Utc::now())
        .is_some());
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-Visa", chrono::Utc::now())
        .is_none());

    let granted = h.events_of("approval_granted");
    assert_eq!(granted.len(), 1);
    let d = &granted[0]["ferrowarden"]["details"];
    assert_eq!(d["kind"], "card_use");
    assert_eq!(d["via"], "ui");
    assert_eq!(d["approver"], EMAIL);
    assert!(d.get("grant_id").is_none() && d.get("minutes").is_none());
}

#[tokio::test]
async fn a_card_use_takes_no_duration_and_can_be_denied() {
    let h = harness(full_opts()).await;
    let id = open_card(&h, "agent-a", "Visa");
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    for field in [("minutes", "30"), ("preset", "15")] {
        let r = b
            .post(
                &h,
                &format!("/ui/approvals/{id}/approve"),
                &[("csrf", &csrf), field],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains("has no duration"));
        assert!(r.body.contains("that one request"));
        assert_eq!(counts(&h).0, 1, "still open");
    }
    let r = b
        .post(&h, &format!("/ui/approvals/{id}/deny"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=denied", "{}", r.body);
    assert_eq!(counts(&h), (0, 0));
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-Visa", chrono::Utc::now())
        .is_none());
    let denied = h.events_of("approval_denied");
    assert_eq!(denied[0]["ferrowarden"]["details"]["kind"], "card_use");
}

#[tokio::test]
async fn deciding_a_card_use_needs_a_sign_in_and_the_session_token() {
    let h = harness(full_opts()).await;
    let id = open_card(&h, "agent-a", "Visa");
    let mut anon = Browser::new();
    let r = anon.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.location(), "/ui/login");
    let mut b = signed_in(&h).await;
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", "not-the-token")],
        )
        .await;
    assert_ne!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(counts(&h).0, 1, "still open");
}

#[tokio::test]
async fn a_hostile_card_name_is_escaped_on_the_pages() {
    let h = harness(full_opts()).await;
    let id = open_card(&h, "agent-a", "<script>alert(1)</script>");
    let mut b = signed_in(&h).await;
    for path in ["/ui/approvals".to_string(), format!("/ui/approvals/{id}")] {
        let r = b.get(&h, &path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(!r.body.contains("<script>alert"), "{path}");
        assert!(r.body.contains("&#60;script&#62;") || r.body.contains("&lt;script&gt;"));
    }
}

#[tokio::test]
async fn the_status_page_says_whether_cards_are_on() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Payment cards"));
    assert!(r.body.contains("Off (the default)"));
    assert!(!r.body.contains("Every single use needs a human"));

    let mut on = full_opts();
    on.cards = true;
    let h = harness(on).await;
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/").await;
    assert!(r.body.contains("Payment cards"));
    assert!(r.body.contains("Every single use needs a human"));
    assert!(!r.body.contains("Off (the default)"));
}

// ── Caps: the approver chooses up to the maximum ──────────────────────────────

/// Open an approval for `items` with the given caps and sessions, as the gate
/// does for a request that is not an every-use one.
fn open_capped(h: &Harness, items: &[&str], caps: &[(&str, u32)], via: &[(&str, &str)]) -> String {
    let origin =
        Origin::of(&reqwest::Url::parse("https://pve.example.com:8006/x").unwrap()).unwrap();
    let required = items
        .iter()
        .map(|i| {
            (
                (*i).to_string(),
                Reasons {
                    vault_field: true,
                    ..Default::default()
                },
            )
        })
        .collect();
    let limits = crate::approvals::Limits {
        caps: caps.iter().map(|(i, c)| ((*i).to_string(), *c)).collect(),
        via: via
            .iter()
            .map(|(s, i)| crate::approvals::SessionVia {
                session: (*s).to_string(),
                item: (*i).to_string(),
            })
            .collect(),
        ids: items
            .iter()
            .map(|i| ((*i).to_string(), format!("id-{i}")))
            .collect(),
    };
    let ask = AskFor {
        key_id: "agent-a-id",
        gens: crate::approvals::Gens::default(),
        key_name: "agent-a",
        origin: &origin,
        method: "POST",
        url: "https://pve.example.com:8006/api2/json/nodes",
        request_id: "0193abcd-0000-7000-8000-000000000001",
        limits: &limits,
    };
    let cfg = crate::config::ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..Default::default()
    };
    match h
        .app
        .approvals
        .check(
            &ask,
            &required,
            &cfg,
            chrono::Utc::now(),
            &crate::approvals::quiet,
        )
        .unwrap()
    {
        Check::Wait { view, .. } | Check::Pending { view } => {
            h.remember_link(&view.id, crate::approvals::take_opened(&view.id).as_ref());
            view.id
        }
        _ => panic!("not opened"),
    }
}

#[tokio::test]
async fn the_form_shows_the_maximum_hides_longer_presets_and_refuses_a_longer_length() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_capped(
        &h,
        &["pve_write", "nas_admin"],
        &[("pve_write", 15), ("nas_admin", 60)],
        &[("pve_ticket", "pve_write")],
    );
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK);
    // The maximum, and which credential set it.
    assert!(r.body.contains("(1 to 15)"), "{}", r.body);
    assert!(r.body.contains("Longest grant"));
    assert!(r.body.contains("15 minutes"));
    assert!(r.body.contains("the cap of <code>pve_write</code>"));
    // The session the request came in through, and the credential behind it.
    assert!(r.body.contains("pve_ticket") && r.body.contains("pve_write"));
    // Only the presets that fit.
    assert!(r.body.contains("name=\"preset\" value=\"5\""));
    assert!(r.body.contains("name=\"preset\" value=\"15\""));
    assert!(!r.body.contains("value=\"60\""));
    assert!(!r.body.contains("value=\"240\""));
    assert!(r.body.contains("max=\"15\""));

    // Longer than the maximum: refused with a clear message, not cut to fit.
    let csrf = r.csrf();
    let path = format!("/ui/approvals/{id}/approve");
    for fields in [
        vec![("csrf", csrf.as_str()), ("preset", "60")],
        vec![("csrf", csrf.as_str()), ("preset", "5"), ("minutes", "16")],
        vec![("csrf", csrf.as_str()), ("minutes", "480")],
    ] {
        let r = b.post(&h, &path, &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{fields:?}");
        assert!(r.body.contains("at most 15 minutes"), "{}", r.body);
        assert!(r.body.contains("the cap of the credential pve_write"));
        assert_eq!(counts(&h), (1, 0), "{fields:?}");
    }
    // The maximum itself is fine.
    let r = b
        .post(&h, &path, &[("csrf", &csrf), ("minutes", "15")])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
    let grant = &h.app.approvals.list(chrono::Utc::now()).1[0];
    assert_eq!(grant.expires - grant.created, chrono::Duration::minutes(15));
    let e = &h.events_of("approval_granted")[0];
    assert_eq!(e["ferrowarden"]["details"]["minutes"], 15);
    assert_eq!(e["ferrowarden"]["details"]["max_minutes"], 15);
    assert_eq!(
        e["ferrowarden"]["details"]["max_minutes_credential"],
        "pve_write"
    );
}

#[tokio::test]
async fn a_maximum_below_the_smallest_preset_leaves_only_the_number_field() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_capped(&h, &["pve_write"], &[("pve_write", 3)], &[]);
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert!(r.body.contains("(1 to 3)"));
    assert!(!r.body.contains("name=\"preset\""));
    assert!(r.body.contains("name=\"minutes\""));
    let csrf = r.csrf();
    let path = format!("/ui/approvals/{id}/approve");
    let r = b
        .post(&h, &path, &[("csrf", &csrf), ("minutes", "4")])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("at most 3 minutes"));
    let r = b
        .post(&h, &path, &[("csrf", &csrf), ("minutes", "3")])
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
}

#[tokio::test]
async fn without_a_cap_the_form_offers_every_preset_up_to_the_global_maximum() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_capped(&h, &["pve_write"], &[], &[]);
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert!(r.body.contains("(1 to 480)"));
    for preset in ["5", "15", "60", "240"] {
        assert!(r
            .body
            .contains(&format!("name=\"preset\" value=\"{preset}\"")));
    }
    assert!(r.body.contains("approval.max_grant_minutes"));
}

/// Open an every-use forward approval (a cap of 0), as the gate does.
fn open_every_use(h: &Harness, items: &[&str]) -> String {
    let origin =
        Origin::of(&reqwest::Url::parse("https://pve.example.com:8006/x").unwrap()).unwrap();
    let required: crate::approvals::Required = items
        .iter()
        .map(|i| {
            (
                (*i).to_string(),
                Reasons {
                    vault_field: true,
                    ..Default::default()
                },
            )
        })
        .collect();
    let limits = crate::approvals::Limits {
        caps: items.iter().map(|i| ((*i).to_string(), 0)).collect(),
        via: vec![crate::approvals::SessionVia {
            session: "pve_ticket".into(),
            item: items[0].into(),
        }],
        ..Default::default()
    };
    let ask = crate::approvals::OnceAsk {
        key_id: "agent-a-id",
        gens: crate::approvals::Gens::default(),
        key_name: "agent-a",
        request_id: "0193abcd-0000-7000-8000-000000000001",
        fingerprint: "fp-ui-1",
        origin: &origin,
        method: "POST",
        url: "https://pve.example.com:8006/api2/json/nodes",
        shown: &shown_request("https://pve.example.com:8006/api2/json/nodes"),
        required: &required,
        limits: &limits,
        global_max: 480,
    };
    match h
        .app
        .approvals
        .check_forward_once(
            &ask,
            &crate::config::ApprovalConfig::default(),
            chrono::Utc::now(),
            &crate::approvals::quiet,
        )
        .unwrap()
    {
        Check::Wait { view, .. } | Check::Pending { view } => {
            h.remember_link(&view.id, crate::approvals::take_opened(&view.id).as_ref());
            view.id
        }
        _ => panic!("not opened"),
    }
}

#[tokio::test]
async fn an_every_use_forward_has_no_duration_and_approving_it_makes_no_grant() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_every_use(&h, &["pve_write"]);
    let list = b.get(&h, "/ui/approvals").await;
    assert!(list.body.contains("Every use"));
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Approve this one request"));
    assert!(r.body.contains("no approval window"));
    assert!(r.body.contains("pve_ticket") && r.body.contains("pve_write"));
    assert_whole_request(&r.body);
    // No duration to choose.
    assert!(!r.body.contains("name=\"preset\"") && !r.body.contains("name=\"minutes\""));
    let csrf = r.csrf();
    let path = format!("/ui/approvals/{id}/approve");
    // A duration is refused; nothing is decided.
    for fields in [
        vec![("csrf", csrf.as_str()), ("minutes", "5")],
        vec![("csrf", csrf.as_str()), ("preset", "15")],
    ] {
        let r = b.post(&h, &path, &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{fields:?}");
        assert!(r.body.contains("has no duration"));
        assert_eq!(counts(&h), (1, 0));
    }
    let r = b.post(&h, &path, &[("csrf", &csrf)]).await;
    assert_eq!(r.location(), "/ui/approvals?m=approved_once");
    assert_eq!(counts(&h), (0, 0), "no grant was made");
    let now = chrono::Utc::now();
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-ui-1", now)
        .is_some());
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-ui-1", now)
        .is_none());
    let notice = b.get(&h, "/ui/approvals?m=approved_once").await;
    assert!(notice.body.contains("that one request only"));
    let e = &h.events_of("approval_granted")[0];
    assert_eq!(e["ferrowarden"]["details"]["one_shot"], true);
    assert_eq!(e["ferrowarden"]["details"]["max_minutes"], 0);
}

// ── The page behind a notification link, and the Approvers page ───────────────

/// An approver that stays: its secret.
fn enrol_approver(h: &Harness, name: &str) -> String {
    h.app
        .approvers
        .enrol(name, chrono::Utc::now())
        .unwrap()
        .secret
        .to_string()
}

fn code_now(secret: &str) -> String {
    crate::vault::totp::code(secret, crate::approvers::unix_now())
        .unwrap()
        .to_string()
}

/// A code of the right shape that is not the one `right`.
fn wrong_code(secret: &str) -> String {
    crate::approvers::wrong_code_for(secret, crate::approvers::unix_now())
}

/// The form token in a link page.
fn link_token(r: &Resp) -> String {
    let marker = "name=\"token\" value=\"";
    let start = r.body.find(marker).expect("the page has a token field") + marker.len();
    let end = r.body[start..].find('"').unwrap();
    r.body[start..start + end].to_string()
}

async fn link_page(h: &Harness, b: &mut Browser, id: &str) -> Resp {
    let r = b.get(h, &h.link_path(id)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r
}

#[tokio::test]
async fn the_link_page_shows_the_request_without_a_sign_in_and_never_a_value() {
    let h = harness(full_opts()).await;
    let hostile = "https://pve.example.com:8006/<img src=x onerror=alert(1)>?q={{vault:pve_root}}";
    let id = open_approval(&h, "agent-a", &["pve_root", "nas_admin"], hostile);
    let mut anon = Browser::new();
    let r = link_page(&h, &mut anon, &id).await;
    assert_security_headers(&r);
    for needle in [
        "agent-a",
        "pve_root",
        "nas_admin",
        "<code>DELETE</code>",
        "<code>https://pve.example.com:8006</code>",
        &id,
        "Approve this request?",
        "name=\"approver\"",
        "name=\"code\"",
        "name=\"preset\"",
        "name=\"minutes\"",
        "max=\"480\"",
        "action=\"/ui/approve/",
        "needs an approver's name",
    ] {
        assert!(r.body.contains(needle), "{needle}");
    }
    assert!(!r.body.contains("<img"), "escaped");
    assert!(
        r.body.contains("{{vault:pve_root}}"),
        "as sent, placeholders"
    );
    for m in [5, 15, 60, 240] {
        assert!(r.body.contains(&format!("name=\"preset\" value=\"{m}\"")));
    }
    // No navigation, no script, no inline style; the form has its own token
    // and no session's CSRF field.
    let lower = r.body.to_lowercase();
    assert!(!lower.contains("<script") && !lower.contains("style=") && !lower.contains("onclick"));
    assert!(!r.body.contains("name=\"csrf\""));
    assert!(!r.body.contains("Sign out"));
    // The GET decided nothing.
    assert_eq!(counts(&h), (1, 0));
    h.assert_no_leaks(&[]);
}

#[tokio::test]
async fn the_link_page_for_anything_that_is_not_pending_is_one_neutral_page() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut anon = Browser::new();
    let missing = anon.get(&h, "/ui/approve/nope").await;
    let bad_id = anon.get(&h, "/ui/approve/a.b%3Cx").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(bad_id.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body, bad_id.body);
    assert!(missing.body.contains("No longer pending"));
    // A decided approval says the same, and nothing about itself.
    let r = link_page(&h, &mut anon, &id).await;
    let token = link_token(&r);
    let r = anon
        .post(&h, &format!("/ui/approve/{id}/deny"), &[("token", &token)])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let gone = anon.get(&h, &h.link_path(&id)).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.body.replace(&id, ""), missing.body.replace("nope", ""));
    assert!(!gone.body.contains("agent-a") && !gone.body.contains("pve_root"));
}

#[tokio::test]
async fn the_approval_id_alone_opens_nothing_and_a_wrong_token_is_the_neutral_page() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let other = open_approval(&h, "agent-b", &["nas_admin"], URL);
    let mut anon = Browser::new();
    let unknown = anon.get(&h, "/ui/approve/nope?k=abc").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let own = h.link_of(&id);
    let mut wrong = own.clone();
    wrong.replace_range(..1, if own.starts_with('A') { "B" } else { "A" });
    for (what, query) in [
        ("no query", String::new()),
        ("empty token", "?k=".to_string()),
        ("a made-up token", format!("?k={}", "z".repeat(43))),
        ("one character changed", format!("?k={wrong}")),
        (
            "another approval's token",
            format!("?k={}", h.link_of(&other)),
        ),
        (
            "a prefix of the token",
            format!("?k={}", &own[..own.len() - 1]),
        ),
        ("too long", format!("?k={own}{own}")),
        ("another name", format!("?link={own}")),
        ("twice", format!("?k={own}&k={own}")),
    ] {
        let r = anon.get(&h, &format!("/ui/approve/{id}{query}")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{what}");
        // The same page as for an id that never existed, with nothing about
        // the approval.
        assert_eq!(
            r.body.replace(&id, ""),
            unknown.body.replace("nope", ""),
            "{what}"
        );
        assert!(
            !r.body.contains("agent-a") && !r.body.contains("pve_root"),
            "{what}"
        );
    }
    // The right pair opens it, and the page sends the token back with its
    // forms, in the body (never in the address of a POST).
    let page = link_page(&h, &mut anon, &id).await;
    assert_security_headers(&page);
    assert_eq!(page.headers["referrer-policy"], "no-referrer");
    assert_eq!(page.headers["cache-control"], "no-store");
    assert_eq!(
        page.body
            .matches(&format!("name=\"link\" value=\"{own}\""))
            .count(),
        2,
        "one in each form"
    );
    assert!(!page.body.contains(&format!("?k={own}")));
    assert!(!page.body.contains(&h.link_of(&other)));
    // The sign-in-protected pages never show it.
    let mut b = signed_in(&h).await;
    for path in ["/ui/approvals".to_string(), format!("/ui/approvals/{id}")] {
        let r = b.get(&h, &path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(!r.body.contains(&own), "{path}");
    }
    h.assert_not_logged(&[&own, &h.link_of(&other)]);
}

#[tokio::test]
async fn a_wrong_or_missing_link_token_never_reaches_the_code_check() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    let path = format!("/ui/approve/{id}/approve");
    let own = h.link_of(&id);
    let wrong_code = wrong_code(&secret);
    let mut other = own.clone();
    other.replace_range(..1, if own.starts_with('A') { "B" } else { "A" });
    // The form token is right (it is the page's), the link token is not: the
    // same neutral answer as for an approval that is gone, and the code is
    // never looked at. Nine such POSTs would lock the approver if they
    // counted.
    for (i, link) in [
        None,
        Some(""),
        Some(other.as_str()),
        Some("x"),
        Some(&own[1..]),
    ]
    .into_iter()
    .cycle()
    .take(9)
    .enumerate()
    {
        let mut fields = vec![
            ("token", token.as_str()),
            ("approver", "alice"),
            ("code", wrong_code.as_str()),
            ("preset", "15"),
        ];
        if let Some(link) = link {
            fields.push(("link", link));
        }
        let r = anon
            .post_with(&h, &path, &fields, &[("sec-fetch-site", "same-origin")])
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "#{i}: {}", r.body);
        assert!(r.body.contains("No longer pending"), "#{i}");
    }
    // Deny needs the token too.
    let deny = format!("/ui/approve/{id}/deny");
    for link in [None, Some(other.as_str())] {
        let mut fields = vec![("token", token.as_str())];
        if let Some(link) = link {
            fields.push(("link", link));
        }
        let r = anon
            .post_with(&h, &deny, &fields, &[("sec-fetch-site", "same-origin")])
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
    }
    // Nothing was decided or counted: no refused-code event, no lock, and the
    // approver still has its whole budget of ten.
    assert_eq!(counts(&h), (1, 0));
    assert!(h.events_of("approval_granted").is_empty());
    assert!(h.events_of("approval_denied").is_empty());
    assert!(h.events_of("approver_locked").is_empty());
    assert!(!h.app.approvers.list().unwrap()[0].locked);
    let now = crate::approvers::unix_now();
    for _ in 0..crate::approvers::MAX_FAILED_CODES - 1 {
        let wrong = crate::approvers::wrong_code_for(&secret, now);
        assert!(h.app.approvers.verify("alice", &wrong, now).is_err());
    }
    // The right pair still decides.
    assert!(!h.app.approvers.list().unwrap()[0].locked);
}

#[tokio::test]
async fn a_flood_of_wrong_tokens_spends_the_clients_page_budget_and_nothing_else() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let mut one = Browser::new();
    let mut limited = false;
    for _ in 0..(crate::ui::LINK_BURST + 5) {
        let r = one
            .get(&h, &format!("/ui/approve/{id}?k={}", "z".repeat(43)))
            .await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
        assert_eq!(r.status, StatusCode::NOT_FOUND);
    }
    assert!(limited, "wrong tokens use the page's per-address limit");
    // The approver's budget and the instance-wide code lockout were not
    // touched: ten wrong codes are still needed to lock it.
    assert!(!h.app.approvers.list().unwrap()[0].locked);
    let now = crate::approvers::unix_now();
    for _ in 0..crate::approvers::MAX_FAILED_CODES - 1 {
        let wrong = crate::approvers::wrong_code_for(&secret, now);
        assert!(h.app.approvers.verify("alice", &wrong, now).is_err());
    }
    assert!(!h.app.approvers.list().unwrap()[0].locked);
    assert!(h.events_of("approval_granted").is_empty());
}

#[tokio::test]
async fn the_link_alone_approves_nothing() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let page = link_page(&h, &mut anon, &id).await;
    let token = link_token(&page);
    let path = format!("/ui/approve/{id}/approve");
    // No code, no name, an empty code: 400, and not counted as wrong codes.
    for fields in [
        vec![("token", token.as_str()), ("preset", "15")],
        vec![
            ("token", token.as_str()),
            ("approver", "alice"),
            ("preset", "15"),
        ],
        vec![
            ("token", token.as_str()),
            ("code", "123456"),
            ("preset", "15"),
        ],
        vec![
            ("token", token.as_str()),
            ("approver", "alice"),
            ("code", ""),
            ("preset", "15"),
        ],
    ] {
        let r = anon.post(&h, &path, &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains("Enter the approver name"));
    }
    assert_eq!(counts(&h), (1, 0), "nothing was approved");
    assert!(h.events_of("approval_granted").is_empty());
    // A wrong code and an unknown name: 403 and the same page text.
    let wrong = wrong_code(&secret);
    let r1 = anon
        .post(
            &h,
            &path,
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &wrong),
                ("preset", "15"),
            ],
        )
        .await;
    let r2 = anon
        .post(
            &h,
            &path,
            &[
                ("token", &token),
                ("approver", "nobody"),
                ("code", &wrong),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r1.status, StatusCode::FORBIDDEN);
    assert_eq!(r2.status, StatusCode::FORBIDDEN);
    assert!(r1.body.contains("were not accepted"));
    assert!(!leaks(&r1.body, &wrong), "the code is not echoed");
    assert_eq!(counts(&h), (1, 0));
    let failures = h.events_of("approval_granted");
    assert_eq!(failures.len(), 2);
    assert!(failures.iter().all(|e| e["event"]["outcome"] == "failure"));
    assert!(failures
        .iter()
        .all(|e| e["ferrowarden"]["details"]["via"] == "link"));
    h.assert_no_leaks(&[&secret, &wrong]);
}

#[tokio::test]
async fn a_good_code_approves_from_the_link_and_is_good_once() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let code = code_now(&secret);
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id}/approve"),
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &code),
                ("preset", "60"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Approved"));
    assert_eq!(counts(&h), (0, 1));
    let grant = &h.app.approvals.list(chrono::Utc::now()).1[0];
    assert_eq!(grant.approver, "alice");
    assert!(grant.expires - grant.created == chrono::Duration::minutes(60));
    let granted = h.events_of("approval_granted");
    assert_eq!(granted[0]["ferrowarden"]["details"]["approver"], "alice");
    assert_eq!(granted[0]["ferrowarden"]["details"]["via"], "link");
    assert_eq!(granted[0]["ferrowarden"]["details"]["minutes"], 60);
    h.assert_no_leaks(&[&secret, &code]);

    // The same code does not approve another approval.
    let id2 = open_approval(&h, "agent-b", &["pve_root"], URL);
    let token2 = link_token(&link_page(&h, &mut anon, &id2).await);
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id2}/approve"),
            &[
                ("token", &token2),
                ("approver", "alice"),
                ("code", &code),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(counts(&h), (1, 1));
}

#[tokio::test]
async fn the_link_form_is_refused_without_its_own_token_or_origin() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let id2 = open_approval(&h, "agent-b", &["nas_admin"], URL);
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    let other = link_token(&link_page(&h, &mut anon, &id2).await);
    let path = format!("/ui/approve/{id}/approve");
    let code = code_now(&secret);
    let fields = |t: &str| {
        vec![
            ("token".to_string(), t.to_string()),
            ("approver".to_string(), "alice".to_string()),
            ("code".to_string(), code.clone()),
            ("preset".to_string(), "15".to_string()),
        ]
    };
    for (what, t) in [
        ("no token", String::new()),
        ("a made-up one", "9999999999.00".to_string()),
        ("another approval's", other.clone()),
        ("the session's csrf", "x".repeat(43)),
    ] {
        let owned = fields(&t);
        let borrowed: Vec<(&str, &str)> = owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let r = anon.post(&h, &path, &borrowed).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{what}");
    }
    // The token itself is refused from another origin, and with no proof.
    let owned = fields(&token);
    let borrowed: Vec<(&str, &str)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let r = anon
        .post_with(&h, &path, &borrowed, &[("origin", "https://evil.example")])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = anon.post_with(&h, &path, &borrowed, &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // An unknown field is a bad request, a repeated one too.
    let mut extra = borrowed.clone();
    extra.push(("csrf", "x"));
    assert_eq!(
        anon.post(&h, &path, &extra).await.status,
        StatusCode::BAD_REQUEST
    );
    // Nothing was decided, and not one code was used up: the right code
    // works now.
    assert_eq!(counts(&h), (2, 0));
    let r = anon.post(&h, &path, &borrowed).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(counts(&h), (1, 1));
    // An expired token is refused too.
    let expired = crate::ui::link_pages::form_token(&h.ui.form_key[..], &id2, 1).unwrap();
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id2}/deny"),
            &[("token", &expired)],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(counts(&h), (1, 1), "the second is still open");
}

#[tokio::test]
async fn an_approval_that_is_gone_uses_up_no_code() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let code = code_now(&secret);
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    // Decided elsewhere (the admin API's deny, say) before the form is sent.
    h.app
        .approvals
        .deny(&id, Duration::from_secs(60), chrono::Utc::now())
        .unwrap();
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id}/approve"),
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &code),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("No longer pending"));
    // The code is still good for something else.
    assert_eq!(
        h.app
            .approvers
            .verify("alice", &code, crate::approvers::unix_now()),
        Ok(())
    );
}

#[tokio::test]
async fn too_many_wrong_codes_lock_the_link_and_the_right_code_with_it() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let right = code_now(&secret);
    let wrong = wrong_code(&secret);
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    let path = format!("/ui/approve/{id}/approve");
    for _ in 0..5 {
        let r = anon
            .post(
                &h,
                &path,
                &[
                    ("token", &token),
                    ("approver", "alice"),
                    ("code", &wrong),
                    ("preset", "15"),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    let r = anon
        .post(
            &h,
            &path,
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &right),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(r.body.contains("Too many wrong codes"));
    assert_eq!(counts(&h), (1, 0));
    // The lockout is shared with the admin API's approve: same client, same
    // counter.
    assert!(h
        .app
        .approver_lockouts
        .lock()
        .unwrap()
        .check_password(
            std::net::IpAddr::from([127, 0, 0, 1]),
            std::time::Instant::now()
        )
        .is_err());
}

#[tokio::test]
async fn deny_from_the_link_needs_no_code_and_a_token() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    let path = format!("/ui/approve/{id}/deny");
    assert_eq!(
        anon.post(&h, &path, &[("token", "nope")]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(counts(&h), (1, 0));
    let r = anon.post(&h, &path, &[("token", &token)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("Denied"));
    assert_eq!(counts(&h), (0, 0));
    let denied = h.events_of("approval_denied");
    assert_eq!(denied[0]["ferrowarden"]["details"]["via"], "link");
}

#[tokio::test]
async fn with_no_approver_the_page_says_so_and_approves_nothing() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut anon = Browser::new();
    let page = link_page(&h, &mut anon, &id).await;
    assert!(page.body.contains("No approver is enrolled"));
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id}/approve"),
            &[
                ("token", &link_token(&page)),
                ("approver", "alice"),
                ("code", "123456"),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(counts(&h), (1, 0));
    // With one enrolled, the notice is gone.
    enrol_approver(&h, "alice");
    let page = link_page(&h, &mut anon, &id).await;
    assert!(!page.body.contains("No approver is enrolled"));
}

#[tokio::test]
async fn the_link_page_checks_the_length_before_it_uses_a_code() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let code = code_now(&secret);
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    let path = format!("/ui/approve/{id}/approve");
    for (fields, text) in [
        (vec![("minutes", "9999")], "too long"),
        (vec![("minutes", "0")], "from 1 to"),
        (vec![("minutes", "abc")], "whole number"),
        (vec![], "Choose how long"),
    ] {
        let mut all = vec![
            ("token", token.as_str()),
            ("approver", "alice"),
            ("code", code.as_str()),
        ];
        all.extend(fields);
        let r = anon.post(&h, &path, &all).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{text}");
        assert!(r.body.contains(text), "{text}");
    }
    assert_eq!(counts(&h), (1, 0));
    // None of those used the code.
    let r = anon
        .post(
            &h,
            &path,
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &code),
                ("minutes", "30"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn an_approval_for_one_request_has_no_duration_on_the_link_page_either() {
    let h = harness(full_opts()).await;
    let id = open_every_use(&h, &["pve_write"]);
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let page = link_page(&h, &mut anon, &id).await;
    assert!(page.body.contains("Approve this one request?"));
    assert!(!page.body.contains("name=\"preset\""));
    assert!(!page.body.contains("name=\"minutes\""));
    let token = link_token(&page);
    let path = format!("/ui/approve/{id}/approve");
    let code = code_now(&secret);
    let r = anon
        .post(
            &h,
            &path,
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &code),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = anon
        .post(
            &h,
            &path,
            &[("token", &token), ("approver", "alice"), ("code", &code)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(counts(&h), (0, 0), "one request, no grant");
    // Exactly one matching request is released, and then no more.
    let now = chrono::Utc::now();
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-ui-1", now)
        .is_some());
    assert!(h
        .app
        .approvals
        .consume_create("agent-a-id", "fp-ui-1", now)
        .is_none());
    let granted = h.events_of("approval_granted");
    assert_eq!(granted[0]["ferrowarden"]["details"]["one_shot"], true);
    assert_eq!(granted[0]["ferrowarden"]["details"]["approver"], "alice");
}

#[tokio::test]
async fn the_signed_in_ui_approves_without_a_code_and_records_the_account() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    // No approver is enrolled at all.
    assert_eq!(h.app.approvers.count().unwrap(), 0);
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("preset", "15")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved");
    assert_eq!(
        h.app.approvals.list(chrono::Utc::now()).1[0].approver,
        EMAIL
    );
}

#[tokio::test]
async fn the_approvers_page_needs_a_sign_in_and_the_sudo_window() {
    let h = harness(full_opts()).await;
    let mut anon = Browser::new();
    assert_eq!(anon.get(&h, "/ui/approvers").await.location(), "/ui/login");
    assert_eq!(
        anon.post(&h, "/ui/approvers", &[("csrf", "x"), ("name", "alice")])
            .await
            .location(),
        "/ui/login"
    );
    assert_eq!(h.app.approvers.count().unwrap(), 0);

    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/approvers").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_security_headers(&r);
    assert!(r.body.contains("aria-current=\"page\">Approvers</a>"));
    assert!(r.body.contains("No approver is enrolled"));
    let csrf = r.csrf();
    // Past the sudo window, the page and the POST send back to the sign-in.
    h.ui.advance(Duration::from_secs(10 * 60 + 1));
    let r = b.get(&h, "/ui/approvers").await;
    assert_eq!(r.location(), "/ui/login?m=sudo&next=/ui/approvers");
    let r = b
        .post(&h, "/ui/approvers", &[("csrf", &csrf), ("name", "alice")])
        .await;
    assert_eq!(r.location(), "/ui/login?m=sudo&next=/ui/approvers");
    assert_eq!(h.app.approvers.count().unwrap(), 0);
}

#[tokio::test]
async fn enrolling_shows_the_secret_once_and_a_list_never() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/approvers").await.csrf();
    // CSRF and origin are checked.
    let r = b
        .post(&h, "/ui/approvers", &[("csrf", "wrong"), ("name", "alice")])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = b
        .post_with(
            &h,
            "/ui/approvers",
            &[("csrf", &csrf), ("name", "alice")],
            &[("origin", "https://evil.example")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(h.app.approvers.count().unwrap(), 0);
    // A bad name, then a good one.
    let r = b
        .post(&h, "/ui/approvers", &[("csrf", &csrf), ("name", "a b")])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("1 to 64 letters"));
    let r = b
        .post(&h, "/ui/approvers", &[("csrf", &csrf), ("name", "alice")])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_security_headers(&r);
    assert!(r.body.contains("only time the secret is shown"));
    let marker = "<code class=\"uri\">otpauth://totp/Ferrowarden:alice?secret=";
    let start = r.body.find(marker).expect("the URI is shown") + marker.len();
    let secret: String = r.body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric())
        .collect();
    assert_eq!(secret.len(), 32);
    // The secret is the one that makes codes.
    let now = crate::approvers::unix_now();
    assert_eq!(
        h.app.approvers.verify("alice", &code_now(&secret), now),
        Ok(())
    );
    // A duplicate is refused.
    let r2 = b
        .post(&h, "/ui/approvers", &[("csrf", &csrf), ("name", "alice")])
        .await;
    assert_eq!(r2.status, StatusCode::BAD_REQUEST);
    assert!(!r2.body.contains(&secret));
    // The list shows the name and no secret, now or ever.
    let list = b.get(&h, "/ui/approvers").await;
    assert!(list.body.contains("<code>alice</code>"));
    assert!(!list.body.contains(&secret));
    assert!(!list.body.contains("otpauth"));
    // The event names the approver and the account, never the secret.
    let enrolled = h.events_of("approver_enrol");
    assert_eq!(enrolled.len(), 1);
    assert_eq!(enrolled[0]["ferrowarden"]["details"]["approver"], "alice");
    assert_eq!(enrolled[0]["ferrowarden"]["details"]["by"], EMAIL);
    h.assert_not_logged(&[&secret]);
    // Everything else the page said is in the seen list, and only the one
    // response carried the secret.
    let carrying = h
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.contains(&secret))
        .count();
    assert_eq!(carrying, 1, "the secret was shown once");
}

#[tokio::test]
async fn removing_an_approver_needs_csrf_and_ends_its_codes() {
    let h = harness(full_opts()).await;
    let secret = enrol_approver(&h, "alice");
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/approvers").await.csrf();
    let path = "/ui/approvers/alice/remove";
    assert_eq!(
        b.post(&h, path, &[("csrf", "wrong")]).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(h.app.approvers.count().unwrap(), 1);
    let r = b.post(&h, path, &[("csrf", &csrf)]).await;
    assert_eq!(r.location(), "/ui/approvers?m=removed");
    assert!(b
        .get(&h, "/ui/approvers?m=removed")
        .await
        .body
        .contains("Approver removed"));
    assert_eq!(h.app.approvers.count().unwrap(), 0);
    assert!(h
        .app
        .approvers
        .verify("alice", &code_now(&secret), crate::approvers::unix_now())
        .is_err());
    assert_eq!(h.events_of("approver_remove").len(), 1);
    // Gone is a 404; a name that cannot be one too.
    assert_eq!(
        b.post(&h, path, &[("csrf", &csrf)]).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        b.post(&h, "/ui/approvers/a%20b/remove", &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

/// Lock `name` with ten wrong codes, as a guesser would.
fn lock_approver(h: &Harness, name: &str, secret: &str) {
    let now = crate::approvers::unix_now();
    for _ in 0..crate::approvers::MAX_FAILED_CODES {
        let wrong = crate::approvers::wrong_code_for(secret, now);
        let _ = h.app.approvers.verify(name, &wrong, now);
    }
}

#[tokio::test]
async fn a_locked_approver_is_reset_in_the_ui_with_sign_in_sudo_csrf_and_origin() {
    let h = harness(full_opts()).await;
    let secret = enrol_approver(&h, "alice");
    let _other = enrol_approver(&h, "bob");
    let mut anon = Browser::new();
    // Not signed in: nothing happens.
    let r = anon
        .post(&h, "/ui/approvers/alice/unlock", &[("csrf", "x")])
        .await;
    assert_eq!(r.location(), "/ui/login");

    let mut b = signed_in(&h).await;
    // Not locked yet: the page offers no reset.
    let page = b.get(&h, "/ui/approvers").await;
    assert!(!page.body.contains("/unlock"), "no button without a lock");
    lock_approver(&h, "alice", &secret);
    let page = b.get(&h, "/ui/approvers").await;
    let csrf = page.csrf();
    assert!(page.body.contains("action=\"/ui/approvers/alice/unlock\""));
    assert!(!page.body.contains("action=\"/ui/approvers/bob/unlock\""));
    assert!(page.body.contains("reset the lock"));

    let path = "/ui/approvers/alice/unlock";
    // The CSRF token and the same-origin proof are checked.
    assert_eq!(
        b.post(&h, path, &[("csrf", "wrong")]).await.status,
        StatusCode::FORBIDDEN
    );
    let r = b
        .post_with(
            &h,
            path,
            &[("csrf", &csrf)],
            &[("origin", "https://evil.example")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(h.app.approvers.list().unwrap()[0].locked);
    assert!(h.events_of("approver_unlocked").is_empty());
    // Past the sudo window it sends back to the sign-in and does nothing.
    h.ui.advance(Duration::from_secs(10 * 60 + 1));
    let r = b.post(&h, path, &[("csrf", &csrf)]).await;
    assert_eq!(r.location(), "/ui/login?m=sudo&next=/ui/approvers");
    assert!(h.app.approvers.list().unwrap()[0].locked);
}

#[tokio::test]
async fn resetting_a_lock_clears_it_and_the_history_and_is_an_event() {
    let h = harness(full_opts()).await;
    let secret = enrol_approver(&h, "alice");
    let mut b = signed_in(&h).await;
    lock_approver(&h, "alice", &secret);
    let csrf = b.get(&h, "/ui/approvers").await.csrf();
    let r = b
        .post(&h, "/ui/approvers/alice/unlock", &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/approvers?m=unlocked");
    let page = b.get(&h, "/ui/approvers?m=unlocked").await;
    assert!(page.body.contains("Approver unlocked"));
    assert!(!page.body.contains("/unlock"), "the button is gone");
    assert!(!h.app.approvers.list().unwrap()[0].locked);
    // The code of the approver works again, and the full budget is back:
    // nine wrong codes after the reset do not lock it.
    let now = crate::approvers::unix_now();
    for _ in 0..crate::approvers::MAX_FAILED_CODES - 1 {
        let wrong = crate::approvers::wrong_code_for(&secret, now);
        assert!(h.app.approvers.verify("alice", &wrong, now).is_err());
    }
    assert!(!h.app.approvers.list().unwrap()[0].locked);
    assert_eq!(
        h.app.approvers.verify("alice", &code_now(&secret), now),
        Ok(())
    );
    // One event: the approver and the signed-in account, no code or secret.
    let events = h.events_of("approver_unlocked");
    assert_eq!(events.len(), 1);
    let details = &events[0]["ferrowarden"]["details"];
    assert_eq!(details["approver"], "alice");
    assert_eq!(details["by"], EMAIL);
    assert_eq!(details["via"], "ui");
    assert_eq!(details["was_locked"], true);
    assert_eq!(events[0]["event"]["category"][0], "iam");
    h.assert_not_logged(&[&secret]);
    // An approver that does not exist, or a name that cannot be one: 404.
    assert_eq!(
        b.post(&h, "/ui/approvers/nobody/unlock", &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        b.post(&h, "/ui/approvers/a%20b/unlock", &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_link_page_is_rate_limited_per_client_for_get_and_post() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut one = Browser::new();
    let mut limited = false;
    for _ in 0..(crate::ui::LINK_BURST + 5) {
        let r = one.get(&h, &h.link_path(&id)).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            assert!(r.body.contains("Too many requests"));
            break;
        }
    }
    assert!(limited, "a flood of GETs is refused");
    // POSTs spend the same budget, so they are refused too, and decide nothing.
    let r = one
        .post(&h, &format!("/ui/approve/{id}/deny"), &[("token", "x")])
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    let r = one
        .post(&h, &format!("/ui/approve/{id}/approve"), &[("token", "x")])
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(counts(&h), (1, 0));
    // Another client address has a budget of its own.
    assert!(h
        .ui
        .link_limiter
        .check_key(&std::net::IpAddr::from([10, 0, 0, 9]))
        .is_ok());
}

// ── What the pages say when something is wrong (issue #102) ──────────────────

/// Make the approver store unreadable: a directory where its file should be.
fn break_the_approver_store(h: &Harness) {
    let path = h.app.approvers.path().unwrap().to_path_buf();
    let _ = std::fs::remove_file(&path);
    std::fs::create_dir(&path).unwrap();
}

#[tokio::test]
async fn the_revoked_notice_is_fixed_text_and_an_unknown_code_is_not_echoed() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let r = b.get(&h, "/ui/approvals?m=revoked").await;
    assert!(r.body.contains("Grant revoked."), "{}", r.body);
    let r = b.get(&h, "/ui/approvals?m=zzz-not-a-code").await;
    assert!(!r.body.contains("zzz-not-a-code"));
    let r = b.get(&h, "/ui/approvers?m=zzz-not-a-code").await;
    assert!(!r.body.contains("zzz-not-a-code"));
}

#[tokio::test]
async fn deciding_on_an_id_that_cannot_be_one_or_a_grant_that_is_not_there_changes_nothing() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut b = signed_in(&h).await;
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let r = b
        .post(
            &h,
            "/ui/approvals/x.y/approve",
            &[("csrf", &csrf), ("preset", "5")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("no longer pending"));
    let r = b
        .post(&h, "/ui/grants/x.y/revoke", &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    assert!(r.body.contains("not live any more"));
    // A well-formed id that is not there, with a length that passes the
    // check against the smallest maximum: the store refuses it.
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{}/approve", "a".repeat(22)),
            &[("csrf", &csrf), ("minutes", "1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert_eq!(counts(&h), (1, 0), "the open approval was not touched");
}

#[tokio::test]
async fn aborting_a_rotation_without_a_name_or_when_the_abort_fails_says_so() {
    let h = harness(full_opts()).await;
    let (item, rotation_id) = pending_rotation_with_id(&h, "agent_stuck").await;
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/approvals").await.csrf();
    // No name at all.
    let r = b.post(&h, "/ui/rotations/abort", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("No rotation pending"));
    // A vault that refuses the abort for a reason the page has no words for.
    fake_vault(&h.app).set_locked(true);
    let r = b
        .post(
            &h,
            "/ui/rotations/abort",
            &[
                ("csrf", &csrf),
                ("name", "agent_stuck"),
                ("rotation_id", &rotation_id),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(r.body.contains("Something went wrong"));
    fake_vault(&h.app).set_locked(false);
    assert!(
        fake_vault(&h.app).next_of(&item).is_some(),
        "nothing changed"
    );
}

#[tokio::test]
async fn the_approvers_page_says_when_the_store_cannot_be_read_or_written() {
    let h = harness(full_opts()).await;
    let _ = enrol_approver(&h, "alice");
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/approvers").await.csrf();
    break_the_approver_store(&h);

    let r = b.get(&h, "/ui/approvers").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(r.body.contains("The approver store is not available"));

    let r = b
        .post(&h, "/ui/approvers", &[("csrf", &csrf), ("name", "bob")])
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(r.body.contains("Could not enrol"));

    let r = b
        .post(&h, "/ui/approvers/alice/remove", &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(r.body.contains("Could not remove"));

    let r = b
        .post(&h, "/ui/approvers/alice/unlock", &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(r.body.contains("Could not unlock"));
    assert!(h.events_of("approver_remove").is_empty());
    assert!(h.events_of("approver_unlocked").is_empty());
}

#[tokio::test]
async fn a_full_store_refuses_another_approver_and_removing_needs_the_sudo_window() {
    let h = harness(full_opts()).await;
    for i in 0..crate::approvers::MAX_APPROVERS {
        enrol_approver(&h, &format!("approver{i}"));
    }
    let mut b = signed_in(&h).await;
    let csrf = b.get(&h, "/ui/approvers").await.csrf();
    let r = b
        .post(
            &h,
            "/ui/approvers",
            &[("csrf", &csrf), ("name", "one-more")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("as many approvers as can be enrolled"));
    assert_eq!(
        h.app.approvers.count().unwrap(),
        crate::approvers::MAX_APPROVERS
    );
    // Past the sudo window, a remove goes to the sign-in and removes nothing.
    h.ui.advance(Duration::from_secs(10 * 60 + 1));
    let r = b
        .post(&h, "/ui/approvers/approver0/remove", &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/ui/login?m=sudo&next=/ui/approvers");
    assert_eq!(
        h.app.approvers.count().unwrap(),
        crate::approvers::MAX_APPROVERS
    );
}

// The page behind a link.

/// A link page POST that is not what the page sends: its own content type,
/// or a body past the limit. Neither is looked at.
#[tokio::test]
async fn the_link_page_refuses_a_post_that_is_not_a_small_form() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let mut anon = Browser::new();
    let _ = link_page(&h, &mut anon, &id).await;
    let path = format!("/ui/approve/{id}/deny");
    let r = anon
        .send(
            &h,
            Method::POST,
            &path,
            &[
                ("sec-fetch-site", "same-origin"),
                ("content-type", "text/plain"),
            ],
            Some("token=x".to_string()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = anon
        .send(
            &h,
            Method::POST,
            &path,
            &[
                ("sec-fetch-site", "same-origin"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            Some(format!("token={}", "x".repeat(70_000))),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(counts(&h), (1, 0), "nothing was decided");
}

#[tokio::test]
async fn the_link_page_for_an_id_that_cannot_be_one_is_the_neutral_page() {
    let h = harness(full_opts()).await;
    let mut anon = Browser::new();
    let r = anon.get(&h, "/ui/approve/x.y?k=abc").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
}

#[tokio::test]
async fn a_link_code_check_that_cannot_run_is_a_server_error_that_approves_nothing() {
    let h = harness(full_opts()).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let token = link_token(&link_page(&h, &mut anon, &id).await);
    break_the_approver_store(&h);
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id}/approve"),
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &code_now(&secret)),
                ("preset", "15"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(r.body.contains("could not check the code"));
    assert_eq!(counts(&h), (1, 0));
}

#[tokio::test]
async fn each_kind_of_approval_says_what_was_approved_on_the_link_page() {
    let h = harness(full_opts()).await;
    let secret_for = |name: &str| enrol_approver(&h, name);
    let ids = [
        open_create(&h, "agent-a", "agent_made"),
        open_rotate(&h, "agent-b", "agent_turned"),
        open_card(&h, "agent-c", "card_visa"),
    ];
    let mut anon = Browser::new();
    for (i, id) in ids.iter().enumerate() {
        let name = format!("approver{i}");
        let secret = secret_for(&name);
        let token = link_token(&link_page(&h, &mut anon, id).await);
        let r = anon
            .post(
                &h,
                &format!("/ui/approve/{id}/approve"),
                &[
                    ("token", &token),
                    ("approver", &name),
                    ("code", &code_now(&secret)),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.contains("Approved"), "{}", r.body);
    }
    let said: Vec<_> = h
        .events_of("approval_granted")
        .iter()
        .map(|e| {
            e["ferrowarden"]["details"]["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(said, ["card_use", "rotate", "create"]);
    assert_eq!(counts(&h), (0, 0), "no grant for any of them");
}

// ── SSH commands ──────────────────────────────────────────────────────────────

/// Open an `ssh_exec` approval as the gate does, without holding a request: a
/// one-shot (with the argv) or a grant.
fn open_ssh(h: &Harness, key: &str, argv: &[&str], one_shot: bool) -> String {
    open_ssh_with(h, key, argv, one_shot, None)
}

/// [`open_ssh`] for a request bound to a plan (a one-shot of a `bind_file`
/// rule); a grant given one shows it is dropped.
fn open_ssh_with(
    h: &Harness,
    key: &str,
    argv: &[&str],
    one_shot: bool,
    plan: Option<crate::approvals::PlanShown>,
) -> String {
    let stdin = format!("<b>{{{{vault:x}}}}</b>{}", "s".repeat(16 * 1024));
    let sent: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
    let detail = crate::approvals::SshDetail {
        target: "docker1-ro".to_string(),
        target_version: "v1".to_string(),
        host: "docker1.lab".to_string(),
        port: 22,
        user: "agent-ro".to_string(),
        rule_index: 4,
        rule: "docker ps **".to_string(),
        write_rule: one_shot,
        program: "docker".to_string(),
        profile: Some("free".to_string()),
        arg_count: sent.len().saturating_sub(1),
        stdin_bytes: stdin.len(),
        stdin: one_shot.then(|| crate::approvals::ShownText::new(&stdin)),
        argv: one_shot.then(|| crate::approvals::ShownArgv::new(&sent)),
        plan,
        write_file: None,
    };
    let cfg = crate::config::ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..Default::default()
    };
    let limits = crate::approvals::Limits {
        ids: std::iter::once(("vault_rw".to_string(), "id-vault_rw".to_string())).collect(),
        ..Default::default()
    };
    let key_id = format!("{key}-id");
    h.app
        .approvals
        .register_targets([("docker1-ro", "v1".to_string())]);
    let opened = if one_shot {
        let ask = crate::approvals::SshOnceAsk {
            key_id: &key_id,
            gens: crate::approvals::Gens::default(),
            key_name: key,
            request_id: "0193abcd-0000-7000-8000-000000000004",
            fingerprint: "fp-ssh",
            detail: &detail,
            items: vec![crate::approvals::ApprovalNeed {
                item: "docker1_ssh".to_string(),
                reasons: Reasons::default(),
            }],
            cap_rows: vec![("docker1_ssh", "docker1_ssh")],
            limits: &limits,
            global_max: 480,
        };
        match h
            .app
            .approvals
            .check_ssh_once(&ask, &cfg, chrono::Utc::now(), &crate::approvals::quiet)
            .unwrap()
        {
            Check::Wait { view, .. } | Check::Pending { view } => {
                let link = crate::approvals::take_opened(&view.id);
                (view, link)
            }
            _ => panic!("not opened"),
        }
    } else {
        let ask = crate::approvals::SshAsk {
            key_id: &key_id,
            gens: crate::approvals::Gens::default(),
            key_name: key,
            request_id: "0193abcd-0000-7000-8000-000000000004",
            detail: &detail,
            limits: &limits,
        };
        let required: crate::approvals::Required = [(
            "vault_rw".to_string(),
            Reasons {
                vault_field: true,
                ..Reasons::default()
            },
        )]
        .into();
        match h
            .app
            .approvals
            .check_ssh(
                &ask,
                &required,
                &cfg,
                chrono::Utc::now(),
                &crate::approvals::quiet,
            )
            .unwrap()
        {
            Check::Wait { view, .. } | Check::Pending { view } => {
                let link = crate::approvals::take_opened(&view.id);
                (view, link)
            }
            _ => panic!("not opened"),
        }
    };
    h.remember_link(&opened.0.id, opened.1.as_ref());
    opened.0.id
}

#[tokio::test]
async fn an_ssh_one_shot_is_shown_with_its_command_escaped_and_says_it_is_used_up_yet() {
    let h = harness(full_opts()).await;
    let hostile = "<script>alert('ARGV_MARKER_123')</script>";
    let id = open_ssh(&h, "agent-a", &["docker", "ps", hostile, "a&b"], true);
    let mut b = signed_in(&h).await;

    let r = b.get(&h, "/ui/approvals").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("<code>ssh_exec</code>"));
    assert!(r.body.contains("docker1-ro"));
    assert!(!r.body.contains("ARGV_MARKER_123"), "no argv on the list");

    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    for want in [
        "Run this one command?",
        "this one command, used up by it",
        "agent-a",
        "docker1-ro",
        "agent-ro@docker1.lab:22",
        "docker ps **",
        "a write rule",
        "<code>free</code>",
        "docker1_ssh",
        "Command as sent",
        "<li><code>docker</code></li>",
        "ARGV_MARKER_123",
        "Approve this one command",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    // The command is text: nothing in it is markup.
    assert!(!r.body.contains("<script>alert"), "escaped");
    assert!(r.body.contains("&#60;script&#62;") || r.body.contains("&lt;script&gt;"));
    assert!(r.body.contains("a&#38;b") || r.body.contains("a&amp;b"));
    // No duration to choose.
    for absent in ["name=\"preset\"", "name=\"minutes\"", "How long"] {
        assert!(!r.body.contains(absent), "unexpected {absent:?}");
    }

    // Approving in the UI uses it for that one command and makes no grant.
    let csrf = r.csrf();
    for field in [("minutes", "30"), ("preset", "15")] {
        let r = b
            .post(
                &h,
                &format!("/ui/approvals/{id}/approve"),
                &[("csrf", &csrf), field],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains("has no duration"));
    }
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(
        r.location(),
        "/ui/approvals?m=approved_ssh_once",
        "{}",
        r.body
    );
    assert_eq!(counts(&h), (0, 0));
    let r = b.get(&h, "/ui/approvals?m=approved_ssh_once").await;
    assert!(r
        .body
        .contains("If the agent is still waiting, it runs now"));
    let granted = h.events_of("approval_granted");
    let d = &granted[0]["ferrowarden"]["details"];
    assert_eq!(
        (d["kind"].as_str(), d["via"].as_str()),
        (Some("ssh_exec"), Some("ui"))
    );
    assert!(d.get("grant_id").is_none());
    // The command is on the approval page and in no event.
    let events = serde_json::to_string(&h.events()).unwrap();
    assert!(!events.contains("ARGV_MARKER_123"), "{events}");
}

#[tokio::test]
async fn an_ssh_grant_is_shown_as_a_rule_with_a_duration_and_no_command() {
    let h = harness(full_opts()).await;
    let id = open_ssh(&h, "agent-a", &["docker", "ps", "ARGV_MARKER_123"], false);
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    for want in [
        "Let this key run commands on this target?",
        "any read rule of",
        "another read rule of the target",
        "docker ps **",
        "with the profile",
        "for the minutes you choose",
        "vault_rw",
        "Longest grant",
        "name=\"minutes\"",
        "a read rule",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    assert!(!r.body.contains("Command as sent"));
    assert!(!r.body.contains("ARGV_MARKER_123"), "a grant shows no argv");
    let csrf = r.csrf();
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("preset", "15")],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved_ssh", "{}", r.body);
    assert_eq!(counts(&h), (0, 1));
    // The live grants list names the target and the profile, not an origin.
    let r = b.get(&h, "/ui/approvals").await;
    assert!(
        r.body.contains("ssh target docker1-ro, profile free"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("ssh://"));
    let grant = &h.app.approvals.list(chrono::Utc::now()).1[0];
    assert_eq!(grant.ssh.as_ref().unwrap().profile.as_deref(), Some("free"));
}

#[tokio::test]
async fn the_link_page_of_an_ssh_command_shows_it_and_a_code_approves_it() {
    let h = harness(full_opts()).await;
    let id = open_ssh(
        &h,
        "agent-a",
        &["docker", "ps", "<b>ARGV_MARKER_123</b>"],
        true,
    );
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let r = link_page(&h, &mut anon, &id).await;
    for want in [
        "Run this one command?",
        "Command as sent",
        "ARGV_MARKER_123",
        "name=\"approver\"",
        "name=\"code\"",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    assert!(!r.body.contains("<b>ARGV"), "escaped");
    for absent in ["name=\"preset\"", "name=\"minutes\""] {
        assert!(!r.body.contains(absent), "{absent}");
    }
    let token = link_token(&r);
    let code = code_now(&secret);
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id}/approve"),
            &[("token", &token), ("approver", "alice"), ("code", &code)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body
            .contains("If the agent is still waiting, it runs now"),
        "{}",
        r.body
    );
    assert_eq!(counts(&h), (0, 0));
    let granted = h.events_of("approval_granted");
    assert_eq!(granted[0]["ferrowarden"]["details"]["via"], "link");
    let events = serde_json::to_string(&h.events()).unwrap();
    assert!(!events.contains("ARGV_MARKER_123"), "{events}");
    h.assert_no_leaks(&[&secret, &code]);
}

#[tokio::test]
async fn an_ssh_argument_that_was_cut_is_marked_on_the_page() {
    let h = harness(full_opts()).await;
    let long = "x".repeat(crate::approvals::MAX_SHOWN_ARG_CHARS + 1);
    let exact = "y".repeat(crate::approvals::MAX_SHOWN_ARG_CHARS);
    let id = open_ssh(&h, "agent-a", &["docker", "ps", &long, &exact], true);
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body.matches("(cut: this argument is longer").count(),
        1,
        "only the argument that was cut is marked"
    );
}

fn plan_shown(output: crate::ssh::plans::PlanOutput) -> crate::approvals::PlanShown {
    crate::approvals::PlanShown {
        path: "/srv/plans/main.tfplan".to_string(),
        sha384: "ab".repeat(48),
        made_by: "docker1-ro".to_string(),
        made_with: crate::ssh::plans::MadeWith {
            key_id: "key-plan-1".to_string(),
            key_name: "plan-maker".to_string(),
        },
        made_at: chrono::Utc::now(),
        output,
    }
}

#[tokio::test]
async fn the_plan_of_a_bind_file_rule_is_shown_escaped_with_its_hash_and_where_it_was_made() {
    use crate::ssh::plans::PlanOutput;
    let h = harness(full_opts()).await;
    let output = PlanOutput::Text {
        text: "Plan: 1 to destroy <script>alert('PLAN_MARKER_88')</script> a&b".to_string(),
        cut: false,
    };
    let id = open_ssh_with(
        &h,
        "agent-a",
        &["tf", "apply", "/srv/plans/main.tfplan"],
        true,
        Some(plan_shown(output)),
    );
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    for want in [
        "Plan output",
        "/srv/plans/main.tfplan",
        &"ab".repeat(48),
        "made by <code>docker1-ro</code>",
        "by a run of agent key plan-maker",
        "<code>key-plan-1</code>",
        "Plan: 1 to destroy",
        "PLAN_MARKER_88",
    ] {
        assert!(r.body.contains(want), "missing {want:?}");
    }
    // The output is text: nothing in it is markup.
    assert!(!r.body.contains("<script>alert"), "escaped");
    assert!(r.body.contains("&#60;script&#62;") || r.body.contains("&lt;script&gt;"));
    assert!(r.body.contains("a&#38;b") || r.body.contains("a&amp;b"));
    assert!(!r.body.contains("cut at 64 KiB"));
    // The list shows none of it, and the link page shows it as the page does.
    let list = b.get(&h, "/ui/approvals").await;
    assert!(
        !list.body.contains("PLAN_MARKER_88"),
        "no output on the list"
    );
    let mut anon = Browser::new();
    let r = link_page(&h, &mut anon, &id).await;
    assert!(r.body.contains("PLAN_MARKER_88") && r.body.contains(&"ab".repeat(48)));
    assert!(!r.body.contains("<script>alert"), "escaped");
    // In no event.
    let events = serde_json::to_string(&h.events()).unwrap();
    assert!(!events.contains("PLAN_MARKER_88"), "{events}");
}

#[tokio::test]
async fn a_plan_output_that_was_cut_or_not_kept_says_so() {
    use crate::ssh::plans::PlanOutput;
    for (output, want, absent) in [
        (
            PlanOutput::Text {
                text: "the start of a long plan".to_string(),
                cut: true,
            },
            "This is not all of the output: it was cut at 64 KiB, or at the output limit of the run.",
            "No output was kept",
        ),
        (
            PlanOutput::Binary,
            "No output was kept for this plan (binary output)",
            "cut at 64 KiB",
        ),
        (
            PlanOutput::Empty,
            "No output was kept for this plan (empty)",
            "cut at 64 KiB",
        ),
    ] {
        let h = harness(full_opts()).await;
        let id = open_ssh_with(
            &h,
            "agent-a",
            &["tf", "apply", "/srv/plans/main.tfplan"],
            true,
            Some(plan_shown(output.clone())),
        );
        let mut b = signed_in(&h).await;
        let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
        assert!(r.body.contains(want), "{output:?}: missing {want:?}");
        assert!(
            !r.body.contains(absent),
            "{output:?}: unexpected {absent:?}"
        );
    }
}

#[tokio::test]
async fn a_grant_page_has_no_plan_and_a_command_without_one_shows_none() {
    use crate::ssh::plans::PlanOutput;
    let h = harness(full_opts()).await;
    let output = PlanOutput::Text {
        text: "PLAN_MARKER_88".to_string(),
        cut: false,
    };
    // A grant never keeps the plan, even if it were given one.
    let id = open_ssh_with(
        &h,
        "agent-a",
        &["docker", "ps"],
        false,
        Some(plan_shown(output)),
    );
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!r.body.contains("PLAN_MARKER_88"));
    assert!(!r.body.contains("Plan output"));
    // A one-shot of a rule with no bind file has none either.
    let h = harness(full_opts()).await;
    let id = open_ssh(&h, "agent-a", &["docker", "ps"], true);
    let mut b = signed_in(&h).await;
    let r = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert!(r.body.contains("Command as sent") && !r.body.contains("Plan output"));
}

// ── Approve: "not before" ─────────────────────────────────────────────────────

#[tokio::test]
async fn the_form_takes_a_not_before_in_the_configured_zone_and_bounds_it() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let path = format!("/ui/approvals/{id}/approve");
    // The page offers the field and names the zone.
    let page = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert!(page.body.contains("name=\"not_before\""), "{}", page.body);
    assert!(page.body.contains("UTC"), "{}", page.body);

    let at = |d: chrono::Duration| {
        (chrono::Utc::now() + d)
            .format("%Y-%m-%dT%H:%M")
            .to_string()
    };
    // More than a day ahead, in the past, or not a time: refused, decided not.
    for bad in [
        at(chrono::Duration::hours(25)),
        at(-chrono::Duration::hours(1)),
        "soon".to_string(),
    ] {
        let r = b
            .post(
                &h,
                &path,
                &[("csrf", &csrf), ("preset", "15"), ("not_before", &bad)],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}\n{}", r.body);
        assert_eq!(counts(&h), (1, 0), "{bad}");
    }
    // Three hours ahead: a grant that starts then and counts from it.
    let when = at(chrono::Duration::hours(3));
    let r = b
        .post(
            &h,
            &path,
            &[("csrf", &csrf), ("preset", "15"), ("not_before", &when)],
        )
        .await;
    assert_eq!(r.location(), "/ui/approvals?m=approved", "{}", r.body);
    let grant = &h.app.approvals.list(chrono::Utc::now()).1[0];
    let start = grant.not_before.expect("a start");
    assert_eq!(start.format("%Y-%m-%dT%H:%M").to_string(), when);
    assert_eq!(grant.expires - start, chrono::Duration::minutes(15));
}

#[tokio::test]
async fn a_not_before_typed_is_kept_when_the_form_is_shown_again_after_an_error() {
    let h = harness(full_opts()).await;
    let mut b = signed_in(&h).await;
    let id = open_approval(&h, "agent-a", &["pve_root"], URL);
    let csrf = detail_csrf(&mut b, &h, &id).await;
    let when = (chrono::Utc::now() + chrono::Duration::hours(3))
        .format("%Y-%m-%dT%H:%M")
        .to_string();
    // A good time with a length that is refused: the page comes back with the
    // time still in the field, so correcting the length does not drop it.
    let r = b
        .post(
            &h,
            &format!("/ui/approvals/{id}/approve"),
            &[("csrf", &csrf), ("minutes", "0"), ("not_before", &when)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body.contains(&format!("value=\"{when}\"")),
        "the time is kept: {}",
        r.body
    );
    assert_eq!(counts(&h), (1, 0));
    // A first visit has none.
    let page = b.get(&h, &format!("/ui/approvals/{id}")).await;
    assert!(page.body.contains("value=\"\""), "{}", page.body);

    // The link page keeps it after a wrong code, too.
    let secret = enrol_approver(&h, "alice");
    let mut anon = Browser::new();
    let link = link_page(&h, &mut anon, &id).await;
    let token = link_token(&link);
    let wrong = wrong_code(&secret);
    let r = anon
        .post(
            &h,
            &format!("/ui/approve/{id}/approve"),
            &[
                ("token", &token),
                ("approver", "alice"),
                ("code", &wrong),
                ("preset", "15"),
                ("not_before", &when),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(
        r.body.contains(&format!("value=\"{when}\"")),
        "the time is kept: {}",
        r.body
    );
}

// ── The whole request on the page ────────────────────────────────────────────

/// A request with something in every part the page shows, and a body that
/// tries to be markup.
fn shown_request(url: &str) -> crate::approvals::RequestShown {
    let request = serde_json::from_value(serde_json::json!({
        "method": "POST",
        "url": url,
        "headers": { "X-Ask": "Bearer {{vault:x}}" },
        "body": { "amount": "<b>12</b>" },
    }))
    .unwrap();
    let capture: Vec<crate::sessions::CaptureSpec> =
        serde_json::from_value(serde_json::json!([{ "from": "json:/tok", "as": "kept" }])).unwrap();
    crate::approvals::RequestShown::new(&request, Some(&capture))
}

/// The page shows every part of [`shown_request`], escaped.
fn assert_whole_request(body: &str) {
    for want in [
        "Full URL as sent",
        "Headers as sent",
        "<code>X-Ask: Bearer {{vault:x}}</code>",
        "Body as sent",
        "&#60;b&#62;12&#60;/b&#62;",
        "Kept from the answer",
        "<code>json:/tok</code>",
        "<code>kept</code>",
        "judge what the request does",
    ] {
        assert!(body.contains(want), "missing {want:?}");
    }
    assert!(!body.contains("<b>12"), "not escaped");
    assert!(!body.contains("Not all of the"), "nothing was cut");
}

#[tokio::test]
async fn the_link_page_shows_the_whole_request_of_a_one_shot() {
    let h = harness(full_opts()).await;
    let id = open_card(&h, "agent-a", "Visa");
    let r = link_page(&h, &mut Browser::new(), &id).await;
    assert_whole_request(&r.body);
    h.assert_no_leaks(&[]);
}

#[tokio::test]
async fn the_input_of_an_ssh_one_shot_is_shown_escaped_and_says_when_it_is_cut() {
    let h = harness(full_opts()).await;
    let id = open_ssh(&h, "agent-a", &["docker", "ps"], true);
    let mut b = signed_in(&h).await;
    let page = b.get(&h, &format!("/ui/approvals/{id}")).await;
    let link = link_page(&h, &mut Browser::new(), &id).await;
    for r in [page, link] {
        assert!(r.body.contains("Input (stdin) as sent"));
        assert!(r.body.contains("&#60;b&#62;{{vault:x}}&#60;/b&#62;"));
        assert!(r.body.contains("Not all of the input is shown."));
        assert!(!r.body.contains("<b>{{vault:x}}"), "not escaped");
    }
    let grant = open_ssh(&h, "agent-b", &["docker", "ps"], false);
    let r = b.get(&h, &format!("/ui/approvals/{grant}")).await;
    assert!(!r.body.contains("as sent</dt>"), "a grant shows no input");
}

#[tokio::test]
async fn a_body_or_url_that_is_cut_says_so_in_red() {
    let h = harness(full_opts()).await;
    let long = "a".repeat(16 * 1024);
    let request = serde_json::from_value(serde_json::json!({
        "method": "POST",
        "url": format!("{CARD_URL}{long}"),
        "body": format!("{long}THE_END"),
    }))
    .unwrap();
    let shown = crate::approvals::RequestShown::new(&request, None);
    let id = open_card_for(&h, "agent-a", "Visa", &shown);
    let r = link_page(&h, &mut Browser::new(), &id).await;
    for what in ["body", "URL"] {
        let says = format!(
            "<p class=\"alert error\" role=\"note\"><strong>Not all of the {what} is shown."
        );
        assert!(r.body.contains(&says), "{what}");
    }
    assert!(r.body.contains(&format!("its {} bytes", long.len() + 7)));
    assert!(!r.body.contains("THE_END"));
}
