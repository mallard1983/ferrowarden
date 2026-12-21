use super::*;
use reqwest::Url;

fn origin(url: &str) -> Origin {
    Origin::of(&Url::parse(url).unwrap()).unwrap()
}

fn cfg() -> ApprovalConfig {
    ApprovalConfig::default()
}

fn t0() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-26T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn dec(approver: &str) -> Decider<'_> {
    Decider {
        approver,
        via: "api",
    }
}

fn secs(n: i64) -> ChronoDuration {
    ChronoDuration::seconds(n)
}

fn req(items: &[&str]) -> Required {
    items
        .iter()
        .map(|i| {
            (
                (*i).to_string(),
                Reasons {
                    vault_field: true,
                    key_policy: false,
                    every_use: false,
                },
            )
        })
        .collect()
}

/// The vault item ids the tests give their item names: `id-NAME`, the same
/// item for the same name unless a test says otherwise.
fn ids_of(items: &[&str]) -> BTreeMap<String, String> {
    items
        .iter()
        .map(|i| ((*i).to_string(), format!("id-{i}")))
        .collect()
}

struct Ask {
    key_id: String,
    origin: Origin,
}

impl Ask {
    fn new(key: &str, url: &str) -> Self {
        Self {
            key_id: key.to_string(),
            origin: origin(url),
        }
    }

    fn check(
        &self,
        store: &Arc<ApprovalStore>,
        items: &[&str],
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
    ) -> Check {
        self.check_items(store, &ids_of(items), cfg, now)
    }

    /// [`check`](Self::check) of the items `ids` names, each the vault item
    /// it is mapped to.
    fn check_items(
        &self,
        store: &Arc<ApprovalStore>,
        ids: &BTreeMap<String, String>,
        cfg: &ApprovalConfig,
        now: DateTime<Utc>,
    ) -> Check {
        let items: Vec<&str> = ids.keys().map(String::as_str).collect();
        let ask = AskFor {
            key_id: &self.key_id,
            // A request that authenticated just now.
            gens: store.generations(&self.key_id),
            key_name: "agent",
            origin: &self.origin,
            method: "GET",
            url: "https://pve.example.com:8006/api2/json/nodes?secret=1",
            request_id: "req-1",
            limits: &Limits {
                ids: ids.clone(),
                ..Limits::default()
            },
        };
        store
            .check(&ask, &req(&items), cfg, now, &crate::approvals::quiet)
            .unwrap()
    }
}

fn store() -> Arc<ApprovalStore> {
    Arc::new(ApprovalStore::default())
}

/// Did the check that answered `view` open it just now? It did if it
/// announced it ([`quiet`] notes that): every approval is announced once.
fn created(view: &PendingView) -> bool {
    take_opened(&view.id).is_some()
}

/// Is `c` a hold on an approval, and did the check open it just now (`new`)
/// or find it open?
fn waits<G>(c: Check<G>, new: bool) -> bool {
    matches!(&c, Check::Wait { view, .. } if created(view) == new)
}

fn pending_id<G>(c: Check<G>) -> (String, bool, Option<WaiterGuard>) {
    match c {
        Check::Wait { view, guard, .. } => {
            let created = created(&view);
            (view.id, created, Some(guard))
        }
        Check::Pending { view } => {
            let created = created(&view);
            (view.id, created, None)
        }
        Check::Granted(_) => panic!("granted"),
        Check::NotYet { .. } => panic!("not yet"),
        Check::Denied => panic!("denied"),
        Check::LimitReached => panic!("limit reached"),
        Check::Superseded => panic!("superseded"),
        Check::KeyChanged => panic!("key changed"),
        Check::VaultLocked => panic!("vault locked"),
    }
}

fn approve(s: &Arc<ApprovalStore>, id: &str, minutes: u32, now: DateTime<Utc>) -> GrantView {
    s.approve(id, new_id().unwrap(), minutes, &dec("tester"), now)
        .unwrap()
        .1
}

// ── Which items need approval ─────────────────────────────────────────────────

#[test]
fn either_source_requires_approval_and_neither_can_exempt_the_other() {
    let mut policy =
        KeyPolicy::from_raw(vec!["*".into()], vec!["*".into()], vec![], vec![], vec![]).unwrap();
    let flags: BTreeMap<String, bool> = [
        ("plain".to_string(), false),
        ("field".to_string(), true),
        ("pol_only".to_string(), false),
        ("both".to_string(), true),
    ]
    .into();

    // No policy patterns: only the vault field asks.
    let r = required_items(&policy, &flags);
    assert_eq!(r.keys().collect::<Vec<_>>(), ["both", "field"]);
    assert_eq!(r["field"].names(), ["vault_field"]);

    // A policy list adds its own matches, and says why.
    policy.approval = vec!["pol_*".into(), "both".into()];
    let r = required_items(&policy, &flags);
    assert_eq!(r.keys().collect::<Vec<_>>(), ["both", "field", "pol_only"]);
    assert_eq!(r["pol_only"].names(), ["key_policy"]);
    assert_eq!(r["both"].names(), ["vault_field", "key_policy"]);
    assert_eq!(r["field"].names(), ["vault_field"]);

    // The key policy can never exempt an item that carries the field: an
    // empty list, a narrower one or an unrelated one change nothing for it.
    for list in [
        vec![],
        vec!["other".to_string()],
        vec!["field_x".to_string()],
    ] {
        policy.approval = list;
        assert!(required_items(&policy, &flags).contains_key("field"));
    }

    // `["*"]` asks for everything.
    policy.approval = vec!["*".into()];
    assert_eq!(required_items(&policy, &flags).len(), 4);
}

#[test]
fn the_path_shown_is_the_path_that_is_sent() {
    for input in [
        "https://api.example.com\\admin\\delete",
        "https://api.example.com/ok\\..\\..\\admin",
        "https://api.example.com/a/%2e%2e/%2E%2E/admin?x=1",
        "https://api.example.com/a/b/../c/./d",
        "https://api.example.com/{{vault:x}}/../{{vault:y}}/p",
    ] {
        let sent = Url::parse(input).unwrap().path().to_string();
        let expected = sent
            .replace("%7B", "{")
            .replace("%7b", "{")
            .replace("%7D", "}")
            .replace("%7d", "}");
        assert_eq!(path_of(input), expected, "{input}");
    }
    assert_eq!(
        path_of("https://api.example.com\\admin\\delete"),
        "/admin/delete"
    );
    assert_eq!(
        path_of("https://api.example.com/ok\\..\\..\\admin"),
        "/admin"
    );
    assert_eq!(
        path_of("https://api.example.com/a/%2e%2e/%2E%2E/admin"),
        "/admin"
    );
    // A tab or line break: the forwarder refuses the URL, nothing is shown.
    assert_eq!(path_of("https://api.example.com/ad\tmi\nn"), "/");
    // A quoted name with a space: the parser would encode it, the marker keeps it.
    assert_eq!(path_of("https://h/{{vault:'x y'}}/p"), "/{{vault:'x y'}}/p");
    // Structure-changing escapes stay as the parser leaves them.
    assert_eq!(path_of("https://h/a%2Fb"), "/a%2Fb");
}

#[test]
fn the_path_of_a_url_has_no_query_or_fragment_and_is_cut() {
    assert_eq!(path_of("https://h.example.com/a/b?x=1#f"), "/a/b");
    assert_eq!(path_of("https://h.example.com:8006/a?x=1"), "/a");
    assert_eq!(path_of("https://h.example.com?x=1"), "/");
    assert_eq!(path_of("https://h.example.com"), "/");
    assert_eq!(path_of("https://u:p@h.example.com/z"), "/z");
    assert_eq!(path_of("https://h/{{vault:x}}/p?k=v"), "/{{vault:x}}/p");
    assert_eq!(path_of("not a url"), "/");
    let long = format!("https://h.example.com/{}", "a".repeat(500));
    assert_eq!(path_of(&long).chars().count(), MAX_PATH_CHARS);
}

#[test]
fn ids_are_long_random_and_url_safe() {
    let a = new_id().unwrap();
    let b = new_id().unwrap();
    assert_ne!(a, b);
    // 18 random bytes: 144 bits.
    assert_eq!(a.len(), 24);
    assert!(valid_id(&a));
    for bad in ["", "a b", "a/b", "a.b", "../x", &"a".repeat(65)] {
        assert!(!valid_id(bad), "{bad:?}");
    }
}

// ── Grants, denials and reuse ─────────────────────────────────────────────────

/// A grant covers the vault item it was given for, under its name: the item
/// deleted and another one made under the same name is not covered, and is
/// asked about anew (on an approval of its own: the open one for the old item
/// is not reused). The same item still is, and the grant says which it is.
#[test]
fn a_grant_covers_the_vault_item_and_not_another_item_of_the_same_name() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let old: BTreeMap<String, String> = [("deploy".to_string(), "item-old".to_string())].into();
    let new: BTreeMap<String, String> = [("deploy".to_string(), "item-new".to_string())].into();
    let (id, created, _g) = pending_id(a.check_items(&s, &old, &cfg(), t0()));
    assert!(created);
    let grant = approve(&s, &id, 480, t0());
    assert_eq!(grant.items, ["deploy"]);
    assert_eq!(grant.item_ids, ["item-old"]);
    assert_eq!(grant.to_json()["item_ids"], serde_json::json!(["item-old"]));

    // The same item: covered.
    assert!(matches!(
        a.check_items(&s, &old, &cfg(), t0() + secs(60)),
        Check::Granted(_)
    ));
    let required = req(&["deploy"]);
    assert!(s
        .grants_covering(
            "k1",
            &Scope::Http(a.origin.clone()),
            (&required, &old),
            t0() + secs(60)
        )
        .is_some());
    // Another item under the name: not covered, a new approval is opened.
    let (other, created, _g2) = pending_id(a.check_items(&s, &new, &cfg(), t0() + secs(60)));
    assert!(created, "a new prompt goes out for the new item");
    assert_ne!(other, id);
    assert!(s
        .grants_covering(
            "k1",
            &Scope::Http(a.origin.clone()),
            (&required, &new),
            t0() + secs(60)
        )
        .is_none());
    // The same new item again reuses its own approval, and the old item is
    // still covered.
    let (again, created, _g3) = pending_id(a.check_items(&s, &new, &cfg(), t0() + secs(61)));
    assert_eq!(again, other);
    assert!(!created);
    assert!(matches!(
        a.check_items(&s, &old, &cfg(), t0() + secs(62)),
        Check::Granted(_)
    ));
    // Approving the new one covers the new item.
    let second = approve(&s, &other, 30, t0() + secs(63));
    assert_eq!(second.item_ids, ["item-new"]);
    assert!(matches!(
        a.check_items(&s, &new, &cfg(), t0() + secs(64)),
        Check::Granted(_)
    ));
}

/// A request whose item has no known vault item is refused, not asked about:
/// nothing could be approved for it.
#[test]
fn an_item_without_a_vault_item_id_is_not_checked_against_any_grant() {
    let s = store();
    let o = origin("https://pve.example.com:8006/x");
    let ask = AskFor {
        key_id: "k1",
        gens: s.generations("k1"),
        key_name: "agent",
        origin: &o,
        method: "GET",
        url: "https://pve.example.com:8006/x",
        request_id: "req-1",
        limits: &Limits::default(),
    };
    let checked = s.check(&ask, &req(&["pve"]), &cfg(), t0(), &crate::approvals::quiet);
    assert!(matches!(checked, Err(FerroError::Internal(_))));
    assert_eq!(s.counts(t0()), (0, 0), "nothing was opened");
}

#[test]
fn a_grant_covers_the_key_the_items_and_the_origin_of_the_approval() {
    let s = store();
    let c = ApprovalConfig {
        max_pending_per_key: 50,
        ..cfg()
    };
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, created, _g) = pending_id(a.check(&s, &["pve", "nas"], &c, t0()));
    assert!(created);
    // The grant covers every item of the approval, for 15 minutes.
    let grant = approve(&s, &id, 15, t0());
    assert_eq!(grant.items, ["nas", "pve"]);
    assert_eq!(grant.expires, t0() + ChronoDuration::minutes(15));
    assert_eq!(grant.approver, "tester");
    assert_eq!(grant.host, "pve.example.com:8006");

    // Any selector of the same item passes: the grant is per item, not per
    // placeholder. A subset of the items passes too.
    assert!(matches!(
        a.check(&s, &["pve"], &c, t0() + secs(60)),
        Check::Granted(_)
    ));
    assert!(matches!(
        a.check(&s, &["nas", "pve"], &c, t0() + secs(60)),
        Check::Granted(_)
    ));
    // Another origin (host, scheme or port), another key, another item: asks.
    for other in [
        Ask::new("k1", "https://pve.example.com:8007/x"),
        Ask::new("k1", "http://pve.example.com:8006/x"),
        Ask::new("k1", "https://other.example.com:8006/x"),
        Ask::new("k2", "https://pve.example.com:8006/x"),
    ] {
        assert!(waits(other.check(&s, &["pve"], &c, t0() + secs(60)), true));
    }
    assert!(waits(
        a.check(&s, &["pve", "third"], &c, t0() + secs(60)),
        true
    ));
    // The grant ends at its time.
    assert!(matches!(
        a.check(&s, &["pve"], &c, t0() + ChronoDuration::minutes(15)),
        Check::Wait { .. }
    ));
}

#[test]
fn an_open_approval_for_the_same_key_origin_and_items_is_reused() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, created, g1) = pending_id(a.check(&s, &["pve"], &cfg(), t0()));
    assert!(created);
    let (id2, created2, g2) = pending_id(a.check(&s, &["pve"], &cfg(), t0() + secs(5)));
    assert_eq!(id, id2);
    assert!(!created2, "no new prompt");
    drop((g1, g2));
    // Another item set is another approval; the first stays.
    let (id3, created3, _g) = pending_id(a.check(&s, &["pve", "nas"], &cfg(), t0() + secs(6)));
    assert!(created3);
    assert_ne!(id, id3);
    assert_eq!(s.counts(t0() + secs(6)), (2, 0));
    // Once an item has a grant, a request for both asks for the rest only.
    approve(&s, &id, 5, t0() + secs(7));
    let (id4, created4, _g) = pending_id(a.check(&s, &["pve", "nas"], &cfg(), t0() + secs(8)));
    assert!(
        created4,
        "a new approval for the item that is still missing"
    );
    assert!(id4 != id && id4 != id3);
}

#[test]
fn a_denial_stands_for_its_time_and_a_later_approval_replaces_it() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, _, _g) = pending_id(a.check(&s, &["pve"], &cfg(), t0()));
    s.deny(&id, Duration::from_secs(600), t0() + secs(10))
        .unwrap();
    // At once, without a new prompt, for any request that includes the item.
    for items in [&["pve"][..], &["nas", "pve"][..]] {
        assert!(matches!(
            a.check(&s, items, &cfg(), t0() + secs(11)),
            Check::Denied
        ));
    }
    assert_eq!(
        s.counts(t0() + secs(11)),
        (0, 0),
        "no new approval was opened"
    );
    // Another key or origin is not affected.
    assert!(waits(
        Ask::new("k2", "https://pve.example.com:8006/x").check(
            &s,
            &["pve"],
            &cfg(),
            t0() + secs(11)
        ),
        true
    ));
    // It ends after the window.
    assert!(waits(
        a.check(&s, &["pve"], &cfg(), t0() + secs(10 + 600)),
        true
    ));

    // A newer approval (made before the denial, still pending) wins over it.
    let s = store();
    let (first, _, _g1) = pending_id(a.check(&s, &["pve"], &cfg(), t0()));
    let (second, _, _g2) = pending_id(a.check(&s, &["nas", "pve"], &cfg(), t0() + secs(1)));
    s.deny(&first, Duration::from_secs(600), t0() + secs(2))
        .unwrap();
    approve(&s, &second, 5, t0() + secs(3));
    assert!(matches!(
        a.check(&s, &["pve"], &cfg(), t0() + secs(4)),
        Check::Granted(_)
    ));
}

#[test]
fn deciding_twice_or_after_expiry_changes_nothing() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, _, _g) = pending_id(a.check(&s, &["pve"], &cfg(), t0()));
    approve(&s, &id, 5, t0());
    // Decided: neither another approval nor a denial, and no second grant.
    assert_eq!(
        s.approve(&id, new_id().unwrap(), 5, &dec("x"), t0())
            .unwrap_err(),
        ApproveError::NotPending
    );
    assert_eq!(
        s.deny(&id, Duration::from_secs(60), t0()).unwrap_err(),
        NotPending
    );
    assert_eq!(s.counts(t0()), (0, 1));

    // Expired (even before the sweep): not pending.
    let (id2, _, _g2) = pending_id(a.check(&s, &["nas"], &cfg(), t0()));
    let late = t0() + secs(cfg().pending_ttl_secs as i64);
    assert_eq!(
        s.approve(&id2, new_id().unwrap(), 5, &dec("x"), late)
            .unwrap_err(),
        ApproveError::NotPending
    );
    assert_eq!(
        s.deny(&id2, Duration::from_secs(60), late).unwrap_err(),
        NotPending
    );
    assert!(s.get(&id2, late).is_none());
    // Unknown id.
    assert_eq!(
        s.approve("nope", new_id().unwrap(), 5, &dec("x"), t0())
            .unwrap_err(),
        ApproveError::NotPending
    );
}

#[test]
fn a_grant_can_be_revoked_early_and_then_the_next_request_asks_again() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, _, _g) = pending_id(a.check(&s, &["pve"], &cfg(), t0()));
    let grant = approve(&s, &id, 60, t0());
    assert!(matches!(
        a.check(&s, &["pve"], &cfg(), t0()),
        Check::Granted(_)
    ));
    let revoked = s.revoke_grant(&grant.id, t0() + secs(1)).unwrap();
    assert_eq!(revoked.id, grant.id);
    assert!(waits(a.check(&s, &["pve"], &cfg(), t0() + secs(2)), true));
    // Twice, unknown and expired ids are all "not live".
    assert_eq!(s.revoke_grant(&grant.id, t0()).unwrap_err(), NotPending);
    assert_eq!(s.revoke_grant("nope", t0()).unwrap_err(), NotPending);
    let (id2, _, _g2) = pending_id(a.check(&s, &["nas"], &cfg(), t0()));
    let g2 = approve(&s, &id2, 1, t0());
    assert_eq!(
        s.revoke_grant(&g2.id, t0() + secs(60)).unwrap_err(),
        NotPending
    );
}

// ── Limits ────────────────────────────────────────────────────────────────────

#[test]
fn a_key_may_have_only_so_many_approvals_open() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let c = cfg();
    let mut guards = Vec::new();
    for i in 0..c.max_pending_per_key {
        let (_, created, g) = pending_id(a.check(&s, &[&format!("item{i}")], &c, t0()));
        assert!(created);
        guards.push(g);
    }
    // The next distinct approval is refused; an open one is still reused.
    assert!(matches!(
        a.check(&s, &["item_extra"], &c, t0()),
        Check::LimitReached
    ));
    assert!(waits(a.check(&s, &["item0"], &c, t0()), false));
    // Another key is not affected.
    assert!(waits(
        Ask::new("k2", "https://pve.example.com:8006/x").check(&s, &["item_extra"], &c, t0()),
        true
    ));
    // When one of them expires, there is room again.
    let later = t0() + secs(c.pending_ttl_secs as i64);
    assert!(waits(a.check(&s, &["item_extra"], &c, later), true));
}

#[test]
fn new_prompts_per_key_are_limited_in_a_sliding_hour() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let c = ApprovalConfig {
        max_requests_per_key_per_hour: 3,
        max_pending_per_key: 50,
        ..cfg()
    };
    for i in 0..3 {
        let (_, created, _g) =
            pending_id(a.check(&s, &[&format!("i{i}")], &c, t0() + secs(i * 60)));
        assert!(created);
    }
    // Reusing an open one does not count; a fourth new one does.
    assert!(waits(a.check(&s, &["i0"], &c, t0() + secs(200)), false));
    assert!(matches!(
        a.check(&s, &["i3"], &c, t0() + secs(200)),
        Check::LimitReached
    ));
    // The window slides: an hour after the first prompt there is room for one.
    let (_, created, _g) = pending_id(a.check(&s, &["i3"], &c, t0() + secs(3600)));
    assert!(created);
    assert!(matches!(
        a.check(&s, &["i4"], &c, t0() + secs(3600)),
        Check::LimitReached
    ));
}

#[test]
fn held_requests_per_key_are_limited_and_counted_until_they_end() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let c = ApprovalConfig {
        max_waiters_per_key: 2,
        ..cfg()
    };
    let (id, _, g1) = pending_id(a.check(&s, &["pve"], &c, t0()));
    let (_, _, g2) = pending_id(a.check(&s, &["pve"], &c, t0()));
    assert!(g1.is_some() && g2.is_some());
    // The third is not held: it is told to retry at once.
    match a.check(&s, &["pve"], &c, t0()) {
        Check::Pending { view } => {
            assert_eq!(view.id, id);
            assert!(!created(&view));
        }
        _ => panic!("expected an immediate pending"),
    }
    // Another key has its own count.
    assert!(matches!(
        Ask::new("k2", "https://pve.example.com:8006/x").check(&s, &["pve"], &c, t0()),
        Check::Wait { .. }
    ));
    // A request that ends (or whose client goes away) frees its place.
    drop(g1);
    assert!(matches!(
        a.check(&s, &["pve"], &c, t0()),
        Check::Wait { .. }
    ));
}

// ── Waking held requests ──────────────────────────────────────────────────────

#[test]
fn deciding_wakes_the_held_requests_with_the_decision() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let wait = |c: Check| match c {
        Check::Wait { rx, guard, .. } => (rx, guard),
        _ => panic!("expected a hold"),
    };
    let (rx_approved, _g1) = wait(a.check(&s, &["pve"], &cfg(), t0()));
    assert_eq!(*rx_approved.borrow(), Decision::Pending);
    let id = s.list(t0()).0[0].id.clone();
    approve(&s, &id, 5, t0());
    assert_eq!(*rx_approved.borrow(), Decision::Approved);

    let (rx_denied, _g2) = wait(a.check(&s, &["nas"], &cfg(), t0()));
    let id = s.get_by_item("nas", t0());
    s.deny(&id, Duration::from_secs(60), t0()).unwrap();
    assert_eq!(*rx_denied.borrow(), Decision::Denied);

    let (rx_expired, _g3) = wait(a.check(&s, &["third"], &cfg(), t0()));
    let swept = s.sweep(t0() + secs(cfg().pending_ttl_secs as i64));
    assert_eq!(swept.expired.len(), 1);
    assert_eq!(*rx_expired.borrow(), Decision::Expired);
}

impl ApprovalStore {
    /// The id of the open approval that has `item` (test helper).
    fn get_by_item(&self, item: &str, now: DateTime<Utc>) -> String {
        self.list(now)
            .0
            .into_iter()
            .find(|p| p.items.iter().any(|n| n.item == item))
            .unwrap()
            .id
    }
}

// ── Clearing and sweeping ─────────────────────────────────────────────────────

#[test]
fn clearing_a_key_drops_its_approvals_grants_and_denials_only() {
    let s = store();
    let k1 = Ask::new("k1", "https://pve.example.com:8006/x");
    let k2 = Ask::new("k2", "https://pve.example.com:8006/x");
    let (granted, _, _g1) = pending_id(k1.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &granted, 30, t0());
    let (denied, _, _g2) = pending_id(k1.check(&s, &["b"], &cfg(), t0()));
    s.deny(&denied, Duration::from_secs(600), t0()).unwrap();
    let (open, _, _g3) = pending_id(k1.check(&s, &["c"], &cfg(), t0()));
    let (other, _, _g4) = pending_id(k2.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &other, 30, t0());

    let cleared = s.clear_key("k1");
    assert_eq!(cleared.pending.len(), 1);
    assert_eq!(cleared.pending[0].id, open);
    assert_eq!(cleared.grants.len(), 1);
    // Nothing of the key is left: it asks again, and the denial is gone.
    assert!(waits(k1.check(&s, &["a"], &cfg(), t0()), true));
    assert!(waits(k1.check(&s, &["b"], &cfg(), t0()), true));
    // The other key keeps its grant.
    assert!(matches!(
        k2.check(&s, &["a"], &cfg(), t0()),
        Check::Granted(_)
    ));
}

#[test]
fn clearing_everything_and_the_sweep() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (one, _, _g1) = pending_id(a.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &one, 1, t0());
    let (_two, _, _g2) = pending_id(a.check(&s, &["b"], &cfg(), t0()));
    assert_eq!(s.counts(t0()), (1, 1));

    // The sweep removes what ran out: a grant after its minutes, an
    // approval after its time.
    let swept = s.sweep(t0() + secs(61));
    assert_eq!(swept.grants.len(), 1);
    assert!(swept.expired.is_empty());
    let swept = s.sweep(t0() + secs(cfg().pending_ttl_secs as i64));
    assert_eq!(swept.expired.len(), 1);
    assert_eq!(s.counts(t0() + secs(10_000)), (0, 0));

    let (id, _, _g3) = pending_id(a.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &id, 30, t0());
    let (_p, _, _g4) = pending_id(a.check(&s, &["b"], &cfg(), t0()));
    let cleared = s.clear_all();
    assert_eq!((cleared.pending.len(), cleared.grants.len()), (1, 1));
    assert_eq!(s.counts(t0()), (0, 0));
}

#[test]
fn the_listing_is_ordered_and_never_shows_expired_entries() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (_, _, _g1) = pending_id(a.check(&s, &["b"], &cfg(), t0()));
    let (_, _, _g2) = pending_id(a.check(&s, &["a"], &cfg(), t0() + secs(5)));
    let (pending, grants) = s.list(t0() + secs(6));
    assert_eq!(pending.len(), 2);
    assert!(pending[0].created < pending[1].created);
    assert!(grants.is_empty());
    let (pending, _) = s.list(t0() + secs(cfg().pending_ttl_secs as i64));
    assert_eq!(pending.len(), 1, "the older one has expired");
    // The view carries the URL as sent, never a value.
    let json = pending[0].to_json();
    assert_eq!(json["method"], "GET");
    assert_eq!(json["origin"]["port"], 8006);
    assert!(json["url"].as_str().unwrap().contains("/api2/json/nodes"));
}

// ── Errors, events ────────────────────────────────────────────────────────────

#[test]
fn approval_errors_have_stable_codes_and_statuses() {
    let pending = FerroError::ApprovalPending {
        id: "abc".into(),
        runs_after: None,
    };
    assert_eq!(pending.status_code(), 403);
    assert_eq!(pending.approval_code(), Some("approval_pending"));
    assert!(pending.to_string().contains("retry the same request"));
    assert!(pending.to_string().contains("admin UI"));
    assert!(pending.to_string().contains("abc"));
    assert_eq!(FerroError::ApprovalDenied.status_code(), 403);
    assert_eq!(
        FerroError::ApprovalDenied.approval_code(),
        Some("approval_denied")
    );
    assert_eq!(FerroError::ApprovalLimitReached.status_code(), 429);
    assert_eq!(
        FerroError::ApprovalLimitReached.approval_code(),
        Some("approval_limit_reached")
    );
    assert_eq!(FerroError::ApprovalNotPending.status_code(), 409);
    assert_eq!(FerroError::GrantNotFound.status_code(), 404);
    assert_eq!(FerroError::Unauthorized.approval_code(), None);
    assert_eq!(refusal_result(&pending), Some("pending"));
    assert_eq!(refusal_result(&FerroError::ApprovalDenied), Some("denied"));
    assert_eq!(
        refusal_result(&FerroError::ApprovalLimitReached),
        Some("limit_reached")
    );
    assert_eq!(refusal_result(&FerroError::VaultLocked), None);
}

#[test]
fn the_debug_output_of_the_store_shows_counts_only() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, _, _g) = pending_id(a.check(&s, &["secret_item_name"], &cfg(), t0()));
    let text = format!("{s:?}");
    assert!(text.contains("pending: 1"), "{text}");
    assert!(
        !text.contains("secret_item_name") && !text.contains(&id),
        "{text}"
    );
}

// ── Create approvals: one operation, once ─────────────────────────────────────

fn detail(name: &str) -> CreateDetail {
    CreateDetail {
        name: name.to_string(),
        username: Some("admin".to_string()),
        uris: vec!["https://keycloak.example.com".to_string()],
        charset: "alphanumeric".to_string(),
        length: 32,
        approval_required: false,
        collection: "Ferrowarden managed".to_string(),
    }
}

/// A create ask for `key`, whose operation is identified by `fp`.
fn check_create(
    s: &Arc<ApprovalStore>,
    key: &str,
    fp: &str,
    cfg: &ApprovalConfig,
    now: DateTime<Utc>,
) -> Check<ApprovedBy> {
    let d = detail("agent_keycloak_admin");
    let ask = CreateAsk {
        key_id: key,
        gens: Gens::default(),
        key_name: "agent",
        request_id: "req-9",
        fingerprint: fp,
        detail: &d,
    };
    s.check_create(&ask, cfg, now, &crate::approvals::quiet)
        .unwrap()
}

fn approve_create(s: &Arc<ApprovalStore>, id: &str, now: DateTime<Utc>) -> PendingView {
    s.approve_create(id, Duration::from_secs(600), &dec("tester"), now)
        .unwrap()
}

#[test]
fn a_create_opens_an_approval_of_the_create_kind_and_a_repeat_reuses_it() {
    let s = store();
    let (id, created, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    assert!(created);
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.kind, ApprovalKind::Create);
    assert_eq!(view.create.as_ref().unwrap().name, "agent_keycloak_admin");
    assert_eq!(view.items.len(), 1);
    assert_eq!(view.items[0].item, "agent_keycloak_admin");
    assert_eq!(s.kind_of(&id, t0()), Some(ApprovalKind::Create));
    assert_eq!(s.kind_of("nope", t0()), None);

    // The same operation from the same key: the same approval, no new prompt.
    let (again, created, _g2) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    assert_eq!(again, id);
    assert!(!created);
    assert_eq!(s.counts(t0()).0, 1);

    // Another operation, or another key: its own approval.
    let (other, created, _g3) = pending_id(check_create(&s, "k1", "fp-b", &cfg(), t0()));
    assert!(created && other != id);
    let (other_key, created, _g4) = pending_id(check_create(&s, "k2", "fp-a", &cfg(), t0()));
    assert!(created && other_key != id);
}

#[test]
fn an_approved_create_is_used_up_by_the_first_matching_request() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let view = approve_create(&s, &id, t0() + secs(5));
    assert_eq!(view.kind, ApprovalKind::Create);
    // No grant, and the approval is gone from the open list.
    assert_eq!(s.counts(t0() + secs(5)), (0, 0));
    assert!(s.list(t0() + secs(5)).1.is_empty());

    // Not for another operation or another key.
    assert!(s.consume_create("k1", "fp-b", t0() + secs(6)).is_none());
    assert!(s.consume_create("k2", "fp-a", t0() + secs(6)).is_none());
    // The first matching request uses it; the second needs a new approval.
    assert!(matches!(
        check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(7)),
        Check::Granted(_)
    ));
    let (new_id, created, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(8)));
    assert!(created);
    assert_ne!(new_id, id);
}

#[test]
fn a_woken_request_and_a_retry_cannot_both_use_one_approval() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    approve_create(&s, &id, t0());
    assert!(s.consume_create("k1", "fp-a", t0()).is_some(), "the first");
    assert!(s.consume_create("k1", "fp-a", t0()).is_none(), "not twice");
}

#[test]
fn an_approved_create_that_is_not_used_expires() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    approve_create(&s, &id, t0());
    // It is kept for the 600 seconds `approve_create` gives it.
    assert!(s.consume_create("k1", "fp-a", t0() + secs(601)).is_none());

    // The sweep drops it too.
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-b", &cfg(), t0() + secs(700)));
    approve_create(&s, &id, t0() + secs(700));
    s.sweep(t0() + secs(2000));
    assert!(s.consume_create("k1", "fp-b", t0() + secs(701)).is_none());
}

#[tokio::test]
async fn a_client_that_left_wins_over_an_approval_given_in_the_same_instant() {
    // Both are ready when the held request's task resumes: it is not sent,
    // since nobody waits for it; the approval stays for the retry (#136).
    let (_decided, rx) = watch::channel(Decision::Approved);
    let (_stop, shutdown) = watch::channel(false);
    let waited = crate::middleware::run_to_end::as_request_whose_client_left(wait_for_decision(
        rx,
        shutdown,
        Duration::from_secs(30),
    ))
    .await;
    assert!(matches!(waited, Waited::ClientGone));
    // Outside a request, the decision is used.
    let (_decided, rx) = watch::channel(Decision::Approved);
    let (_stop, shutdown) = watch::channel(false);
    let waited = wait_for_decision(rx, shutdown, Duration::from_secs(30)).await;
    assert!(matches!(waited, Waited::Decision(Decision::Approved)));
}

#[test]
fn an_approved_create_that_runs_out_is_reported_by_the_sweep() {
    // #136: an approved one-shot nobody used ends with an `approval_expired`
    // like every other approval, not silently.
    let s = store();
    let (a, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let view = approve_create(&s, &a, t0());
    // Before it runs out: kept, and nothing to report.
    let swept = s.sweep(t0() + secs(599));
    assert!(swept.approved.is_empty());
    // A use after it ran out is refused and leaves it for the sweep.
    assert!(s.consume_create("k1", "fp-a", t0() + secs(601)).is_none());
    let swept = s.sweep(t0() + secs(601));
    let ids: Vec<&str> = swept.approved.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(ids, [view.id.as_str()]);
    // Reported once.
    assert!(s.sweep(t0() + secs(700)).approved.is_empty());
}

#[test]
fn a_denied_create_is_refused_without_a_new_prompt_for_the_cooldown() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    s.deny(&id, Duration::from_secs(600), t0() + secs(10))
        .unwrap();
    assert!(matches!(
        check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(20)),
        Check::Denied
    ));
    // Only that operation, and only for that key.
    let (_, created, _g2) = pending_id(check_create(&s, "k1", "fp-b", &cfg(), t0() + secs(20)));
    assert!(created);
    let (_, created, _g3) = pending_id(check_create(&s, "k2", "fp-a", &cfg(), t0() + secs(20)));
    assert!(created);
    // After the cooldown it can be asked again.
    let (_, created, _g4) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(700)));
    assert!(created);
}

#[test]
fn approving_replaces_a_denial_of_the_same_operation() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    s.deny(&id, Duration::from_secs(600), t0()).unwrap();
    // A later approval of the same operation (a new prompt after the
    // cooldown) clears the denial.
    let (id2, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(601)));
    approve_create(&s, &id2, t0() + secs(602));
    assert!(matches!(
        check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(603)),
        Check::Granted(_)
    ));
}

#[test]
fn the_two_kinds_are_decided_with_their_own_calls_only() {
    let s = store();
    let (create_id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let ask = Ask::new("k1", "https://pve.example.com:8006/x");
    let (fwd_id, _, _g2) = pending_id(ask.check(&s, &["proxmox_root"], &cfg(), t0()));
    assert_eq!(s.kind_of(&fwd_id, t0()), Some(ApprovalKind::Forward));

    // A create cannot be given a grant, and a forward cannot be approved as
    // a create: each call refuses the other kind and changes nothing.
    assert_eq!(
        s.approve(&create_id, new_id().unwrap(), 5, &dec("x"), t0())
            .unwrap_err(),
        ApproveError::NotPending
    );
    assert_eq!(
        s.approve_create(&fwd_id, Duration::from_secs(60), &dec("tester"), t0())
            .unwrap_err(),
        NotPending
    );
    assert_eq!(s.counts(t0()).0, 2, "both still open");
    assert!(s.list(t0()).1.is_empty(), "no grant was made");
}

#[test]
fn create_approvals_count_towards_the_per_key_limits_with_forwards() {
    let s = store();
    let mut c = cfg();
    c.max_pending_per_key = 2;
    let ask = Ask::new("k1", "https://pve.example.com:8006/x");
    let (_, _, _g1) = pending_id(ask.check(&s, &["a"], &c, t0()));
    let (_, _, _g2) = pending_id(check_create(&s, "k1", "fp-a", &c, t0()));
    // Two open (one of each kind): a third of either kind is over the limit.
    assert!(matches!(
        check_create(&s, "k1", "fp-b", &c, t0()),
        Check::LimitReached
    ));
    assert!(matches!(
        ask.check(&s, &["b"], &c, t0()),
        Check::LimitReached
    ));
    // Another key is not affected.
    let (_, created, _g3) = pending_id(check_create(&s, "k2", "fp-a", &c, t0()));
    assert!(created);

    // The hourly limit counts both kinds too.
    let s = store();
    let mut c = cfg();
    c.max_requests_per_key_per_hour = 2;
    c.max_pending_per_key = 10;
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &c, t0()));
    approve_create(&s, &id, t0());
    let (_, _, _g) = pending_id(ask.check(&s, &["a"], &c, t0() + secs(1)));
    assert!(matches!(
        check_create(&s, "k1", "fp-c", &c, t0() + secs(2)),
        Check::LimitReached
    ));
}

#[test]
fn waiters_are_limited_per_key_for_creates_too() {
    let s = store();
    let mut c = cfg();
    c.max_waiters_per_key = 1;
    // Held (its guard is kept to the end), and opened by this check.
    let first = check_create(&s, "k1", "fp-a", &c, t0());
    assert!(matches!(&first, Check::Wait { view, .. } if created(view)));
    // The same operation again: reused, but not held (over the waiter limit).
    match check_create(&s, "k1", "fp-a", &c, t0()) {
        Check::Pending { view } => assert!(!created(&view)),
        _ => panic!("expected pending"),
    }
}

#[test]
fn clearing_a_key_or_the_vault_drops_create_approvals_and_approved_creates() {
    let s = store();
    let (a, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let (b, _, _g2) = pending_id(check_create(&s, "k1", "fp-b", &cfg(), t0()));
    approve_create(&s, &b, t0());
    let (_, _, _g3) = pending_id(check_create(&s, "k2", "fp-a", &cfg(), t0()));

    let cleared = s.clear_key("k1");
    assert_eq!(cleared.pending.len(), 1);
    assert_eq!(cleared.pending[0].id, a);
    assert_eq!(cleared.pending[0].kind, ApprovalKind::Create);
    // The approved-but-unused one of that key went too.
    assert!(s.consume_create("k1", "fp-b", t0()).is_none());
    assert_eq!(s.counts(t0()).0, 1, "the other key still has one open");

    let cleared = s.clear_all();
    assert_eq!(cleared.pending.len(), 1);
    assert_eq!(s.counts(t0()), (0, 0));
}

#[test]
fn the_views_say_what_a_create_asks_for_and_never_a_value() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let v = s.get(&id, t0()).unwrap();
    let j = v.to_json();
    assert_eq!(j["kind"], "create");
    assert_eq!(j["create"]["name"], "agent_keycloak_admin");
    assert_eq!(j["create"]["username"], "admin");
    assert_eq!(j["create"]["generate"]["length"], 32);
    assert_eq!(j["create"]["collection"], "Ferrowarden managed");
    assert!(j.get("method").is_none() && j.get("origin").is_none() && j.get("url").is_none());
    assert_eq!(j["credentials"][0]["credential"], "agent_keycloak_admin");

    // The prompt event names the kind and what is asked.
    let ctx = RequestContext::new("127.0.0.1".parse().unwrap());
    let e = serde_json::to_value(requested_event(&ctx, &v)).unwrap();
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["kind"], "create");
    assert_eq!(d["create"]["name"], "agent_keycloak_admin");
    // The event never has the link: it carries the approval's token.
    assert!(d.get("link").is_none());
    assert!(d.get("host").is_none() && d.get("path").is_none());
    assert!(e.get("url").is_none());

    // A forward still says `forward` and has its request.
    let ask = Ask::new("k1", "https://pve.example.com:8006/x");
    let (fid, _, _g2) = pending_id(ask.check(&s, &["proxmox_root"], &cfg(), t0()));
    let fv = s.get(&fid, t0()).unwrap();
    assert_eq!(fv.to_json()["kind"], "forward");
    assert_eq!(fv.to_json()["method"], "GET");
    let e = serde_json::to_value(requested_event(&ctx, &fv)).unwrap();
    assert_eq!(e["ferrowarden"]["details"]["kind"], "forward");
}

// ── The link token ────────────────────────────────────────────────────────────

/// The approval a check answered with, and the link token of its prompt when
/// the check opened it (as [`quiet`] noted it): `None` for one it reused.
fn link_of<G>(c: Check<G>) -> (String, Option<LinkToken>) {
    match c {
        Check::Wait { view, .. } | Check::Pending { view } => {
            let link = take_opened(&view.id);
            (view.id, link)
        }
        _ => panic!("not opened"),
    }
}

#[test]
fn each_new_approval_has_its_own_256_bit_link_token_and_a_reused_one_has_none() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id1, first) = link_of(a.check(&s, &["pve"], &cfg(), t0()));
    let first = first.expect("a new approval has a token");
    // 32 bytes, URL-safe base64 without padding.
    assert_eq!(first.as_str().len(), 43);
    assert!(valid_link_token_shape(first.as_str()));
    // The same open approval again (a retry) is not new: no token.
    let (again, none) = link_of(a.check(&s, &["pve"], &cfg(), t0()));
    assert_eq!(again, id1);
    assert!(none.is_none());
    // Another approval has another token.
    let b = Ask::new("k2", "https://pve.example.com:8006/x");
    let (id2, second) = link_of(b.check(&s, &["pve"], &cfg(), t0()));
    let second = second.unwrap();
    assert_ne!(first.as_str(), second.as_str());
    // A create, rotate or card use gets one too.
    let (_, create) = link_of(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    assert_eq!(create.unwrap().as_str().len(), 43);

    // The page's lookup needs the id and its own token, and says nothing else.
    let now = t0();
    assert_eq!(
        s.get_with_link(&id1, first.as_str(), now).map(|v| v.id),
        Some(id1.clone())
    );
    assert!(s.get_with_link(&id1, second.as_str(), now).is_none());
    assert!(s.get_with_link(&id2, first.as_str(), now).is_none());
    assert!(s.get_with_link("nope", first.as_str(), now).is_none());
    for bad in ["", "x", &"a".repeat(65), "a b", "a.b", "é"] {
        assert!(s.get_with_link(&id1, bad, now).is_none(), "{bad:?}");
    }
    // The same id with the token cut or extended by one character.
    let t = first.as_str();
    assert!(s.get_with_link(&id1, &t[..t.len() - 1], now).is_none());
    assert!(s.get_with_link(&id1, &format!("{t}A"), now).is_none());
    // An approval that has expired, or was decided, is not found by it.
    assert!(s
        .get_with_link(&id1, t, now + chrono::Duration::hours(2))
        .is_none());
    s.deny(&id1, Duration::from_secs(60), now).unwrap();
    assert!(s.get_with_link(&id1, t, now).is_none());
}

#[test]
fn the_token_is_not_in_a_view_a_listing_or_a_debug_line() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, link) = link_of(a.check(&s, &["pve"], &cfg(), t0()));
    let link = link.unwrap();
    let token = link.as_str().to_string();
    assert_eq!(format!("{link:?}"), "LinkToken(<redacted>)");
    let view = s.get(&id, t0()).unwrap();
    let (pending, grants) = s.list(t0());
    let shown = format!(
        "{view:?} {} {pending:?} {grants:?}",
        serde_json::to_string(&view.to_json()).unwrap()
    );
    assert!(!shown.contains(&token));
    // The event of the prompt has no link either.
    let ctx = RequestContext::new("127.0.0.1".parse().unwrap());
    let event = serde_json::to_string(&requested_event(&ctx, &view)).unwrap();
    assert!(!event.contains(&token) && !event.contains("\"link\""));
}

// ── Rotate approvals: the same one-shot approval ──────────────────────────────

fn rotate_detail(name: &str) -> RotateDetail {
    RotateDetail {
        name: name.to_string(),
        collection: "Ferrowarden managed".to_string(),
        charset: "alphanumeric".to_string(),
        length: 32,
    }
}

fn check_rotate(
    s: &Arc<ApprovalStore>,
    key: &str,
    fp: &str,
    cfg: &ApprovalConfig,
    now: DateTime<Utc>,
) -> Check<ApprovedBy> {
    let d = rotate_detail("agent_keycloak_svc");
    let ask = RotateAsk {
        key_id: key,
        gens: Gens::default(),
        key_name: "agent",
        request_id: "req-9",
        fingerprint: fp,
        detail: &d,
    };
    s.check_rotate(&ask, cfg, now, &crate::approvals::quiet)
        .unwrap()
}

#[test]
fn a_rotation_opens_an_approval_of_the_rotate_kind_and_a_repeat_reuses_it() {
    let s = store();
    let (id, created, _g) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0()));
    assert!(created);
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.kind, ApprovalKind::Rotate);
    assert_eq!(view.kind.as_str(), "rotate");
    assert!(view.create.is_none());
    assert_eq!(view.rotate.as_ref().unwrap().name, "agent_keycloak_svc");
    assert_eq!(view.items[0].item, "agent_keycloak_svc");
    assert_eq!(s.kind_of(&id, t0()), Some(ApprovalKind::Rotate));
    let json = view.to_json();
    assert_eq!(json["kind"], "rotate");
    assert_eq!(json["rotate"]["name"], "agent_keycloak_svc");
    assert_eq!(json["rotate"]["generate"]["length"], 32);
    assert!(json.get("origin").is_none() && json.get("method").is_none());

    let (again, created, _g2) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0()));
    assert_eq!((again.as_str(), created), (id.as_str(), false));
    let (other, created, _g3) = pending_id(check_rotate(&s, "k1", "fp-b", &cfg(), t0()));
    assert!(created && other != id);
    let (other_key, created, _g4) = pending_id(check_rotate(&s, "k2", "fp-a", &cfg(), t0()));
    assert!(created && other_key != id);
}

#[test]
fn an_approved_rotation_is_used_up_once_and_is_never_a_grant() {
    let s = store();
    let (id, _, _g) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0()));
    let view = approve_create(&s, &id, t0() + secs(5));
    assert_eq!(view.kind, ApprovalKind::Rotate);
    assert_eq!(s.counts(t0() + secs(5)), (0, 0), "no grant");
    assert!(s.consume_create("k2", "fp-a", t0() + secs(6)).is_none());
    assert!(matches!(
        check_rotate(&s, "k1", "fp-a", &cfg(), t0() + secs(7)),
        Check::Granted(_)
    ));
    let (_, created, _g) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0() + secs(8)));
    assert!(created, "used up: the next one asks again");
}

#[test]
fn a_forward_approval_cannot_be_approved_as_a_rotation_and_the_reverse() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let (fwd, _, _g) = pending_id(a.check(&s, &["item"], &cfg(), t0()));
    assert!(s
        .approve_create(&fwd, Duration::from_secs(60), &dec("tester"), t0())
        .is_err());
    let (rot, _, _g2) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0()));
    assert!(s.approve(&rot, "g1".into(), 5, &dec("x"), t0()).is_err());
}

#[test]
fn a_denied_rotation_stands_for_that_operation_only() {
    let s = store();
    let (id, _, _g) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0()));
    s.deny(&id, Duration::from_secs(300), t0()).unwrap();
    assert!(matches!(
        check_rotate(&s, "k1", "fp-a", &cfg(), t0() + secs(10)),
        Check::Denied
    ));
    let (_, created, _g) = pending_id(check_rotate(&s, "k1", "fp-b", &cfg(), t0() + secs(10)));
    assert!(created, "another operation is asked about");
    // After the cooldown the same operation asks again.
    let (_, created, _g) = pending_id(check_rotate(&s, "k1", "fp-a", &cfg(), t0() + secs(400)));
    assert!(created);
}

#[test]
fn rotate_approvals_count_towards_the_same_limits_as_the_other_kinds() {
    let s = store();
    let mut c = cfg();
    c.max_pending_per_key = 2;
    let _a = pending_id(check_rotate(&s, "k1", "fp-1", &c, t0()));
    let _b = pending_id(check_create(&s, "k1", "fp-2", &c, t0()));
    assert!(matches!(
        check_rotate(&s, "k1", "fp-3", &c, t0()),
        Check::LimitReached
    ));
}

// ── Card-use approvals: one request, once ─────────────────────────────────────

fn card_detail() -> CardDetail {
    CardDetail {
        uses: BTreeMap::from([(
            "Visa".to_string(),
            vec!["code".to_string(), "number".to_string()],
        )]),
        others: vec!["ordinary".to_string()],
    }
}

/// A card-use ask for `key`, whose request is identified by `fp`.
fn check_card(
    s: &Arc<ApprovalStore>,
    key: &str,
    fp: &str,
    cfg: &ApprovalConfig,
    now: DateTime<Utc>,
) -> Check<ApprovedBy> {
    let d = card_detail();
    let o = origin("https://shop.example.com/pay");
    let ask = CardAsk {
        key_id: key,
        gens: Gens::default(),
        key_name: "agent",
        request_id: "req-7",
        fingerprint: fp,
        origin: &o,
        method: "POST",
        url: "https://shop.example.com/pay?order=5#frag",
        detail: &d,
        shown: shown(),
    };
    s.check_card_use(&ask, cfg, now, &crate::approvals::quiet)
        .unwrap()
}

#[test]
fn a_card_use_opens_an_approval_of_its_own_kind_that_shows_no_query() {
    let s = store();
    let (id, created, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0()));
    assert!(created);
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.kind, ApprovalKind::CardUse);
    assert_eq!(view.kind.as_str(), "card_use");
    assert_eq!(view.items.len(), 1);
    assert_eq!(view.items[0].item, "Visa");
    assert!(view.items[0].reasons.every_use);
    assert_eq!(view.method, "POST");
    assert_eq!(view.host, "shop.example.com");
    assert_eq!(view.path(), "/pay");
    assert_eq!(s.kind_of(&id, t0()), Some(ApprovalKind::CardUse));

    let json = view.to_json();
    assert_eq!(json["kind"], "card_use");
    assert_eq!(json["path"], "/pay");
    assert_eq!(json["origin"]["host"], "shop.example.com");
    assert_eq!(json["credentials"][0]["reasons"], json!(["every_use"]));
    assert_eq!(
        json["card_use"]["credentials"][0]["values"],
        json!(["code", "number"])
    );
    assert_eq!(json["card_use"]["also_uses"], json!(["ordinary"]));
    assert_eq!(json["card_use"]["covers"], "this one request");
    assert!(json.get("url").is_none(), "no query, no full URL");
    assert!(!json.to_string().contains("order=5"));

    // The same request from the same key: the same approval. Another request
    // or another key: its own.
    let (again, created, _g2) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0()));
    assert_eq!((again.as_str(), created), (id.as_str(), false));
    let (other, created, _g3) = pending_id(check_card(&s, "k1", "fp-b", &cfg(), t0()));
    assert!(created && other != id);
    let (other, created, _g4) = pending_id(check_card(&s, "k2", "fp-a", &cfg(), t0()));
    assert!(created && other != id);
}

#[test]
fn an_approved_card_use_is_used_up_by_the_first_matching_request_and_is_never_a_grant() {
    let s = store();
    let (id, _, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0()));
    // The approval of a forward makes a grant: it does not apply to this one.
    assert!(s
        .approve(&id, "g1".into(), 15, &dec("me"), t0() + secs(5))
        .is_err());
    let view = approve_create(&s, &id, t0() + secs(5));
    assert_eq!(view.kind, ApprovalKind::CardUse);
    assert_eq!(
        s.counts(t0() + secs(5)),
        (0, 0),
        "no open approval, no grant"
    );
    assert!(s.list(t0() + secs(5)).1.is_empty());
    let o = origin("https://shop.example.com/pay");
    assert!(s
        .grants_covering(
            "k1",
            &Scope::Http(o.clone()),
            (&req(&["Visa"]), &ids_of(&["Visa"])),
            t0() + secs(5)
        )
        .is_none());

    assert!(
        s.consume_create("k1", "fp-b", t0() + secs(6)).is_none(),
        "another request"
    );
    assert!(
        s.consume_create("k2", "fp-a", t0() + secs(6)).is_none(),
        "another key"
    );
    assert!(matches!(
        check_card(&s, "k1", "fp-a", &cfg(), t0() + secs(7)),
        Check::Granted(_)
    ));
    let (new_id, created, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0() + secs(8)));
    assert!(created, "the second identical request is a new question");
    assert_ne!(new_id, id);
}

#[test]
fn an_approved_card_use_that_is_not_used_in_time_is_gone() {
    let s = store();
    let (id, _, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0()));
    s.approve_create(&id, Duration::from_secs(10), &dec("tester"), t0() + secs(1))
        .unwrap();
    let (_, created, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0() + secs(60)));
    assert!(created, "late: asked again");
}

#[test]
fn a_denied_card_use_stands_for_that_request_only() {
    let s = store();
    let (id, _, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0()));
    s.deny(&id, Duration::from_secs(60), t0() + secs(1))
        .unwrap();
    assert!(matches!(
        check_card(&s, "k1", "fp-a", &cfg(), t0() + secs(2)),
        Check::Denied
    ));
    let (_, created, _g) = pending_id(check_card(&s, "k1", "fp-b", &cfg(), t0() + secs(2)));
    assert!(created, "another request is not denied");
    assert!(!matches!(
        check_card(&s, "k1", "fp-a", &cfg(), t0() + secs(120)),
        Check::Denied
    ));
}

#[test]
fn an_existing_grant_never_covers_a_card_and_a_card_use_never_matches_a_forward() {
    let s = store();
    // A grant for the item `Visa` (as a forward approval makes it).
    let a = Ask::new("k1", "https://shop.example.com/pay");
    let (id, _, _g) = pending_id(a.check(&s, &["Visa"], &cfg(), t0()));
    s.approve(&id, "g1".into(), 30, &dec("me"), t0() + secs(1))
        .unwrap();
    assert!(matches!(
        a.check(&s, &["Visa"], &cfg(), t0() + secs(2)),
        Check::Granted(_)
    ));
    // The card-use gate does not look at it.
    let (_, created, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0() + secs(3)));
    assert!(created);
    // And an open card use is not found by a forward ask for the same item.
    let b = Ask::new("k2", "https://shop.example.com/pay");
    let (card_id, _, _g) = pending_id(check_card(&s, "k2", "fp-a", &cfg(), t0() + secs(3)));
    let (fwd_id, created, _g) = pending_id(b.check(&s, &["Visa"], &cfg(), t0() + secs(3)));
    assert!(created);
    assert_ne!(card_id, fwd_id);
    assert_eq!(
        s.kind_of(&fwd_id, t0() + secs(3)),
        Some(ApprovalKind::Forward)
    );
}

#[test]
fn card_uses_count_against_the_same_limits() {
    let s = store();
    let mut limited = cfg();
    limited.max_pending_per_key = 2;
    let _a = pending_id(check_card(&s, "k1", "fp-a", &limited, t0()));
    let _b = pending_id(check_card(&s, "k1", "fp-b", &limited, t0()));
    assert!(matches!(
        check_card(&s, "k1", "fp-c", &limited, t0()),
        Check::LimitReached
    ));
    // Another key is not affected.
    assert!(!matches!(
        check_card(&s, "k2", "fp-c", &limited, t0()),
        Check::LimitReached
    ));
}

#[test]
fn clearing_a_key_removes_its_card_approvals_pending_and_approved() {
    let s = store();
    let (id_a, _, _g) = pending_id(check_card(&s, "k1", "fp-a", &cfg(), t0()));
    let (id_b, _, _g) = pending_id(check_card(&s, "k1", "fp-b", &cfg(), t0()));
    approve_create(&s, &id_b, t0() + secs(1));
    let cleared = s.clear_key("k1");
    assert_eq!(cleared.pending.len(), 1);
    assert_eq!(cleared.pending[0].id, id_a);
    assert!(
        s.consume_create("k1", "fp-b", t0() + secs(2)).is_none(),
        "the approved one is gone too"
    );
    assert!(s.get(&id_a, t0() + secs(2)).is_none());
}

#[test]
fn needs_with_cards_adds_every_use_to_card_items_and_keeps_the_rest() {
    let mut required = req(&["Visa", "other"]);
    required.get_mut("other").unwrap().vault_field = false;
    required.get_mut("other").unwrap().key_policy = true;
    let needs = needs_with_cards(&required, &card_detail());
    let by_name: BTreeMap<&str, Reasons> =
        needs.iter().map(|n| (n.item.as_str(), n.reasons)).collect();
    assert!(by_name["Visa"].every_use && by_name["Visa"].vault_field);
    assert!(by_name["other"].key_policy && !by_name["other"].every_use);
    assert_eq!(by_name["Visa"].names(), ["vault_field", "every_use"]);
    // A card alone, with nothing else that needs approval.
    let only = needs_with_cards(&Required::new(), &card_detail());
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].to_json()["reasons"], json!(["every_use"]));
}

// ── Caps: the longest a grant may be ──────────────────────────────────────────

fn limits(caps: &[(&str, u32)]) -> Limits {
    Limits {
        caps: caps.iter().map(|(i, c)| ((*i).to_string(), *c)).collect(),
        ..Limits::default()
    }
}

fn check_capped(
    s: &Arc<ApprovalStore>,
    items: &[&str],
    limits: &Limits,
    cfg: &ApprovalConfig,
    now: DateTime<Utc>,
) -> Check {
    let key = "k1".to_string();
    let origin = origin("https://pve.example.com:8006/x");
    // The items' ids, unless the test gave its own.
    let mut limits = limits.clone();
    for (item, id) in ids_of(items) {
        limits.ids.entry(item).or_insert(id);
    }
    let ask = AskFor {
        key_id: &key,
        gens: Gens::default(),
        key_name: "agent",
        origin: &origin,
        method: "GET",
        url: "https://pve.example.com:8006/api2/json",
        request_id: "req-1",
        limits: &limits,
    };
    s.check(&ask, &req(items), cfg, now, &crate::approvals::quiet)
        .unwrap()
}

#[test]
fn the_smallest_cap_among_the_items_is_the_effective_maximum_and_never_above_the_global_one() {
    let l = limits(&[("a", 60), ("b", 15), ("c", 100_000)]);
    // No item has a cap: the global maximum, and no item to blame.
    assert_eq!(l.effective(["x", "y"], 480), (480, None));
    // The smallest wins, and says which item set it.
    assert_eq!(l.effective(["a", "b"], 480), (15, Some("b".to_string())));
    assert_eq!(l.effective(["a"], 480), (60, Some("a".to_string())));
    // A cap above the global maximum is the global maximum.
    assert_eq!(l.effective(["c"], 480), (480, None));
    assert_eq!(l.cap_of("c", 480), 480);
    // 0 means every use; it beats every other cap.
    let l = limits(&[("a", 60), ("z", 0)]);
    assert_eq!(l.effective(["a", "z"], 480), (0, Some("z".to_string())));
    let required = req(&["a", "z"]);
    assert!(l.every_use(&required, 480));
    assert!(!l.every_use(&req(&["a"]), 480));
    // An item that is not named has no cap of its own.
    assert!(!limits(&[]).every_use(&req(&["a"]), 480));
}

#[test]
fn an_open_approval_knows_its_maximum_and_refuses_a_longer_grant() {
    let s = store();
    let l = limits(&[("pve", 15)]);
    let (id, _, _g) = pending_id(check_capped(&s, &["pve", "nas"], &l, &cfg(), t0()));
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.max_minutes, 15);
    assert_eq!(view.max_item.as_deref(), Some("pve"));
    assert!(!view.is_one_shot());
    let json = view.to_json();
    assert_eq!(json["max_minutes"], 15);
    assert_eq!(json["max_minutes_credential"], "pve");
    assert_eq!(json["one_shot"], false);

    // Too long: refused with the maximum, and still open. Not cut to fit.
    let too_long = s.approve(&id, new_id().unwrap(), 16, &dec("x"), t0());
    assert_eq!(too_long.unwrap_err(), ApproveError::TooLong { max: 15 });
    assert_eq!(s.counts(t0()), (1, 0));
    // The cap itself is fine.
    let grant = s
        .approve(&id, new_id().unwrap(), 15, &dec("x"), t0())
        .unwrap()
        .1;
    assert_eq!(grant.expires, t0() + ChronoDuration::minutes(15));
}

#[test]
fn without_a_cap_the_global_maximum_applies() {
    let s = store();
    let (id, _, _g) = pending_id(check_capped(&s, &["pve"], &limits(&[]), &cfg(), t0()));
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.max_minutes, cfg().max_grant_minutes);
    assert_eq!(view.max_item, None);
    assert_eq!(
        s.approve(
            &id,
            new_id().unwrap(),
            cfg().max_grant_minutes + 1,
            &dec("x"),
            t0()
        )
        .unwrap_err(),
        ApproveError::TooLong {
            max: cfg().max_grant_minutes
        }
    );
}

#[test]
fn a_cap_that_comes_down_applies_to_the_open_approval_and_one_that_goes_up_does_not() {
    let s = store();
    let (id, _, _g) = pending_id(check_capped(
        &s,
        &["pve"],
        &limits(&[("pve", 60)]),
        &cfg(),
        t0(),
    ));
    // A later request sees a lower cap: the prompt is bounded by it.
    let (again, created, _g2) = pending_id(check_capped(
        &s,
        &["pve"],
        &limits(&[("pve", 30)]),
        &cfg(),
        t0(),
    ));
    assert_eq!((again.as_str(), created), (id.as_str(), false));
    assert_eq!(s.get(&id, t0()).unwrap().max_minutes, 30);
    // A higher one never lengthens it.
    let _ = check_capped(&s, &["pve"], &limits(&[("pve", 120)]), &cfg(), t0());
    assert_eq!(s.get(&id, t0()).unwrap().max_minutes, 30);
}

/// A request for the asks of these tests: what it shows is not looked at.
fn shown() -> &'static RequestShown {
    static SHOWN: std::sync::LazyLock<crate::approvals::RequestShown> =
        std::sync::LazyLock::new(|| {
            let request =
                serde_json::json!({ "method": "POST", "url": "https://shop.example.com/pay" });
            crate::approvals::RequestShown::new(&serde_json::from_value(request).unwrap(), None)
        });
    &SHOWN
}

fn once_ask<'a>(
    required: &'a Required,
    l: &'a Limits,
    origin: &'a Origin,
    fingerprint: &'a str,
) -> OnceAsk<'a> {
    OnceAsk {
        key_id: "k1",
        gens: Gens::default(),
        key_name: "agent",
        request_id: "req-1",
        fingerprint,
        origin,
        method: "POST",
        url: "https://pve.example.com:8006/api2/json/access/ticket",
        required,
        limits: l,
        global_max: 480,
        shown: shown(),
    }
}

#[test]
fn an_every_use_forward_is_one_shot_and_makes_no_grant() {
    let s = store();
    let o = origin("https://pve.example.com:8006/x");
    let required = req(&["pve", "nas"]);
    let l = limits(&[("pve", 0)]);
    let ask = once_ask(&required, &l, &o, "fp-1");
    let (id, created, _g) = pending_id(
        s.check_forward_once(&ask, &cfg(), t0(), &crate::approvals::quiet)
            .unwrap(),
    );
    assert!(created);
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.kind, ApprovalKind::Forward);
    assert_eq!(view.max_minutes, 0);
    assert_eq!(view.max_item.as_deref(), Some("pve"));
    assert!(view.is_one_shot());
    assert_eq!(view.to_json()["one_shot"], true);

    // The same request reuses it; it cannot be given a grant, of any length.
    let (again, created, _g2) = pending_id(
        s.check_forward_once(&ask, &cfg(), t0(), &crate::approvals::quiet)
            .unwrap(),
    );
    assert_eq!((again.as_str(), created), (id.as_str(), false));
    assert_eq!(
        s.approve(&id, new_id().unwrap(), 1, &dec("x"), t0())
            .unwrap_err(),
        ApproveError::NotPending
    );
    assert_eq!(s.counts(t0()), (1, 0));

    // The one-shot call approves it: no grant, one use, then it asks again.
    approve_create(&s, &id, t0() + secs(1));
    assert!(s.list(t0() + secs(1)).1.is_empty());
    assert!(matches!(
        s.check_forward_once(&ask, &cfg(), t0() + secs(2), &crate::approvals::quiet)
            .unwrap(),
        Check::Granted(_)
    ));
    let (new_id, created, _g3) = pending_id(
        s.check_forward_once(&ask, &cfg(), t0() + secs(3), &crate::approvals::quiet)
            .unwrap(),
    );
    assert!(created && new_id != id);

    // Another request (another fingerprint) is not covered.
    let other = once_ask(&required, &l, &o, "fp-2");
    assert!(!matches!(
        s.check_forward_once(&other, &cfg(), t0() + secs(3), &crate::approvals::quiet)
            .unwrap(),
        Check::Granted(_)
    ));
}

#[test]
fn a_grant_for_an_item_is_not_looked_at_when_the_request_needs_approval_for_every_use() {
    let s = store();
    let (id, _, _g) = pending_id(check_capped(&s, &["pve"], &limits(&[]), &cfg(), t0()));
    approve(&s, &id, 60, t0());
    assert!(matches!(
        check_capped(&s, &["pve"], &limits(&[]), &cfg(), t0() + secs(1)),
        Check::Granted(_)
    ));
    // The same item with a cap of 0 now: the gate for a one-shot request never
    // consults the grant.
    let o = origin("https://pve.example.com:8006/x");
    let required = req(&["pve"]);
    let l = limits(&[("pve", 0)]);
    let ask = once_ask(&required, &l, &o, "fp-1");
    assert!(!matches!(
        s.check_forward_once(&ask, &cfg(), t0() + secs(2), &crate::approvals::quiet)
            .unwrap(),
        Check::Granted(_)
    ));
}

#[test]
fn a_grant_prompt_shows_the_sessions_its_request_came_in_through() {
    let s = store();
    let l = Limits {
        caps: BTreeMap::new(),
        via: vec![SessionVia {
            session: "pve_ticket".into(),
            item: "pve".into(),
        }],
        ids: BTreeMap::new(),
    };
    let (id, _, _g) = pending_id(check_capped(&s, &["pve"], &l, &cfg(), t0()));
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.via, l.via);
    assert_eq!(
        view.to_json()["sessions"],
        json!([{"session": "pve_ticket", "credential": "pve"}])
    );
}

// ── Who approved: what the gate hands to the event of an action ──────────────

#[test]
fn a_grant_names_its_approval_its_approver_and_the_door_while_it_lives() {
    let s = store();
    let k = Ask::new("k1", "https://pve.example.com:8006/");
    let (id, _, _g) = pending_id(k.check(&s, &["a"], &cfg(), t0()));
    let by = Decider {
        approver: "alice",
        via: "link",
    };
    let (_, grant) = s
        .approve(&id, "g-1".into(), 5, &by, t0() + secs(1))
        .unwrap();
    let want = ApprovedBy {
        approval_id: id.clone(),
        grant_id: Some("g-1".into()),
        approver: "alice".into(),
        via: "link".into(),
        not_before: None,
    };
    assert_eq!(grant.approver, "alice");
    // The request that comes next, and the one that was waiting, name it.
    match k.check(&s, &["a"], &cfg(), t0() + secs(2)) {
        Check::Granted(by) => assert_eq!(by, std::slice::from_ref(&want)),
        _ => panic!("granted"),
    }
    assert_eq!(
        s.grants_covering(
            "k1",
            &Scope::Http(k.origin.clone()),
            (&req(&["a"]), &ids_of(&["a"])),
            t0() + secs(2)
        ),
        Some(vec![want.clone()])
    );
    // An item with no grant is not covered, so nothing is named.
    assert_eq!(
        s.grants_covering(
            "k1",
            &Scope::Http(k.origin.clone()),
            (&req(&["a", "b"]), &ids_of(&["a", "b"])),
            t0() + secs(2)
        ),
        None
    );
    // Another key has none of it.
    assert_eq!(
        s.grants_covering(
            "k2",
            &Scope::Http(k.origin.clone()),
            (&req(&["a"]), &ids_of(&["a"])),
            t0() + secs(2)
        ),
        None
    );
}

#[test]
fn two_items_on_one_grant_are_named_once_and_on_two_grants_twice() {
    let s = store();
    let k = Ask::new("k1", "https://pve.example.com:8006/");
    let (id, _, _g) = pending_id(k.check(&s, &["a", "b"], &cfg(), t0()));
    s.approve(&id, "g-1".into(), 5, &dec("alice"), t0() + secs(1))
        .unwrap();
    let both = s
        .grants_covering(
            "k1",
            &Scope::Http(k.origin.clone()),
            (&req(&["a", "b"]), &ids_of(&["a", "b"])),
            t0() + secs(2),
        )
        .unwrap();
    assert_eq!(both.len(), 1);

    let (id, _, _g2) = pending_id(k.check(&s, &["c"], &cfg(), t0() + secs(3)));
    s.approve(&id, "g-2".into(), 5, &dec("bob"), t0() + secs(4))
        .unwrap();
    let all = s
        .grants_covering(
            "k1",
            &Scope::Http(k.origin.clone()),
            (&req(&["a", "b", "c"]), &ids_of(&["a", "b", "c"])),
            t0() + secs(5),
        )
        .unwrap();
    let mut approvers: Vec<_> = all.iter().map(|b| b.approver.as_str()).collect();
    approvers.sort_unstable();
    assert_eq!(approvers, ["alice", "bob"]);
}

#[test]
fn an_approved_operation_names_its_approval_once_and_never_a_grant() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let by = Decider {
        approver: "carol",
        via: "ui",
    };
    s.approve_create(&id, Duration::from_secs(600), &by, t0() + secs(1))
        .unwrap();
    let want = ApprovedBy {
        approval_id: id,
        grant_id: None,
        approver: "carol".into(),
        via: "ui".into(),
        not_before: None,
    };
    assert_eq!(s.consume_create("k1", "fp-a", t0() + secs(2)), Some(want));
    assert_eq!(s.consume_create("k1", "fp-a", t0() + secs(2)), None);
}

#[test]
fn the_event_names_none_one_or_several_decisions() {
    let by = |n: &str, grant: Option<&str>| ApprovedBy {
        approval_id: format!("ap-{n}"),
        grant_id: grant.map(str::to_string),
        approver: n.to_string(),
        via: "api".into(),
        not_before: None,
    };
    let details = |by: &[ApprovedBy]| {
        let event = name_approvals(SecurityEvent::new(Action::Forward), by);
        serde_json::to_value(&event).unwrap()["ferrowarden"]["details"].clone()
    };
    assert!(details(&[]).is_null());
    let one = details(&[by("alice", Some("g-1"))]);
    assert_eq!(
        one,
        json!({"approval_id": "ap-alice", "grant_id": "g-1", "approver": "alice", "via": "api"})
    );
    let one_shot = details(&[by("bob", None)]);
    assert_eq!(
        one_shot,
        json!({"approval_id": "ap-bob", "approver": "bob", "via": "api"})
    );
    let two = details(&[by("alice", Some("g-1")), by("bob", Some("g-2"))]);
    assert_eq!(two["approvals"].as_array().unwrap().len(), 2);
    assert!(two.get("approval_id").is_none());
}

// ── The ordering of what is cleared and swept, grants that overlap ───────────

#[test]
fn what_is_cleared_or_swept_comes_out_in_a_stable_order() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    // Two grants and two open approvals, created at different times.
    let (g1, _, _w1) = pending_id(a.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &g1, 1, t0());
    let (g2, _, _w2) = pending_id(a.check(&s, &["b"], &cfg(), t0() + secs(1)));
    approve(&s, &g2, 1, t0() + secs(1));
    let (_p1, _, _w3) = pending_id(a.check(&s, &["c"], &cfg(), t0() + secs(2)));
    let (_p2, _, _w4) = pending_id(a.check(&s, &["d"], &cfg(), t0() + secs(3)));

    let swept = s.sweep(t0() + secs(cfg().pending_ttl_secs as i64 + 100));
    assert_eq!(swept.grants.len(), 2);
    assert_eq!(swept.expired.len(), 2);
    assert!(swept.grants[0].id < swept.grants[1].id);
    assert!(swept.expired[0].created < swept.expired[1].created);

    // The same for clearing one key.
    let (g1, _, _w5) = pending_id(a.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &g1, 30, t0());
    let (g2, _, _w6) = pending_id(a.check(&s, &["b"], &cfg(), t0() + secs(1)));
    approve(&s, &g2, 30, t0() + secs(1));
    let (_p1, _, _w7) = pending_id(a.check(&s, &["c"], &cfg(), t0() + secs(2)));
    let (_p2, _, _w8) = pending_id(a.check(&s, &["d"], &cfg(), t0() + secs(3)));
    let cleared = s.clear_key("k1");
    assert_eq!((cleared.grants.len(), cleared.pending.len()), (2, 2));
    assert!(cleared.grants[0].id < cleared.grants[1].id);
    assert!(cleared.pending[0].created < cleared.pending[1].created);
}

#[test]
fn of_two_grants_that_cover_an_item_the_one_that_lasts_longer_is_named() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    // Both approvals are open before either is decided, so that both name `a`.
    let (one, _, _w1) = pending_id(a.check(&s, &["a", "b"], &cfg(), t0()));
    let (two, _, _w2) = pending_id(a.check(&s, &["a", "c"], &cfg(), t0()));
    let short = s
        .approve(&one, "g-short".into(), 5, &dec("alice"), t0())
        .unwrap()
        .1;
    let long = s
        .approve(&two, "g-long".into(), 50, &dec("bob"), t0())
        .unwrap()
        .1;
    assert!(long.expires > short.expires);
    match a.check(&s, &["a"], &cfg(), t0() + secs(10)) {
        Check::Granted(by) => assert_eq!(by[0].grant_id.as_deref(), Some("g-long")),
        _ => panic!("not granted"),
    }
}

#[test]
fn a_reused_approval_collects_the_sessions_its_requests_came_in_through_once_each() {
    let s = store();
    let via = |session: &str| SessionVia {
        session: session.into(),
        item: "pve".into(),
    };
    let first = Limits {
        caps: BTreeMap::new(),
        via: vec![via("one")],
        ids: BTreeMap::new(),
    };
    let (id, _, _g1) = pending_id(check_capped(&s, &["pve"], &first, &cfg(), t0()));
    let second = Limits {
        caps: BTreeMap::new(),
        via: vec![via("one"), via("two")],
        ids: BTreeMap::new(),
    };
    let (again, created, _g2) = pending_id(check_capped(&s, &["pve"], &second, &cfg(), t0()));
    assert_eq!((again.as_str(), created), (id.as_str(), false));
    assert_eq!(s.get(&id, t0()).unwrap().via, [via("one"), via("two")]);
}

#[test]
fn a_source_item_that_is_also_used_directly_keeps_the_smaller_cap_and_both_reasons() {
    use crate::sessions::sources::{Inherited, InheritedItem};
    use crate::vault::model::CredentialEntry;
    let policy =
        KeyPolicy::from_raw(vec!["*".into()], vec!["*".into()], vec![], vec![], vec![]).unwrap();
    let inherit = |id: &str, reasons: Reasons, cap: u32| InheritedItem {
        id: id.into(),
        reasons,
        cap,
        windows: Default::default(),
    };
    let inherited = Inherited {
        items: [
            (
                "shared".to_string(),
                inherit(
                    "id-shared",
                    Reasons {
                        key_policy: true,
                        ..Reasons::default()
                    },
                    5,
                ),
            ),
            (
                "only_session".to_string(),
                inherit(
                    "id-only",
                    Reasons {
                        vault_field: true,
                        ..Reasons::default()
                    },
                    20,
                ),
            ),
        ]
        .into(),
        via: vec![],
    };
    // The request itself names `shared`, without a reason of its own.
    let placeholders: std::collections::BTreeSet<_> = [crate::proxy::placeholder::Placeholder {
        item: "shared".into(),
        selector: crate::proxy::placeholder::Selector::Password,
    }]
    .into();
    let credentials: crate::vault::model::CredentialMap = [(
        "shared".to_string(),
        vec![CredentialEntry::login(
            "vault-shared",
            &["https://pve.example.com"],
        )],
    )]
    .into();
    let plan = crate::proxy::check_credentials(
        &placeholders,
        &credentials,
        &Url::parse("https://pve.example.com/").unwrap(),
        crate::proxy::HostRules {
            enforce_hosts: false,
            allow_http: false,
        },
    )
    .unwrap();
    let (required, limits) = requirements(&policy, &plan, &inherited, 60);
    assert_eq!(limits.cap_of("shared", 60), 5, "the smaller cap wins");
    assert_eq!(limits.cap_of("only_session", 60), 20);
    assert!(required["shared"].key_policy && required["only_session"].vault_field);

    // The id of an item the request names comes from the request; the id of
    // one only the session names comes from the session.
    let item_ids: BTreeMap<String, String> =
        [("shared".to_string(), "vault-shared".to_string())].into();
    let sources = session_sources(&required, &limits, &item_ids, &inherited, 60);
    let ids: Vec<_> = sources
        .iter()
        .map(|s| (s.item.as_str(), s.item_id.as_str()))
        .collect();
    assert_eq!(
        ids,
        [("only_session", "id-only"), ("shared", "vault-shared")]
    );
    // An item with an id nowhere is left out.
    let none = Inherited::default();
    let sources = session_sources(&required, &limits, &item_ids, &none, 60);
    let ids: Vec<_> = sources.iter().map(|s| s.item.as_str()).collect();
    assert_eq!(ids, ["shared"]);
}

#[test]
fn the_full_url_shown_is_the_url_that_is_sent() {
    // Backslashes and dot segments are what the target gets after parsing.
    assert_eq!(
        url_as_sent(r"https://api.example.com\admin\delete?x=1"),
        "https://api.example.com/admin/delete?x=1"
    );
    assert_eq!(
        url_as_sent("https://h.example.com/ok/%2e%2e/admin"),
        "https://h.example.com/admin"
    );
    // Placeholders read as written, wherever they stand.
    assert_eq!(
        url_as_sent("https://{{vault:u}}:{{vault:p}}@h.example.com/{{vault:x}}/../a?k={{vault:t}}"),
        "https://{{vault:u}}:{{vault:p}}@h.example.com/a?k={{vault:t}}"
    );
    assert_eq!(
        path_of("https://h.example.com/{{vault:x}}/{{session:s}}"),
        "/{{vault:x}}/{{session:s}}"
    );
}

#[test]
fn an_encoded_brace_is_not_shown_as_a_placeholder() {
    // Not substituted by the forwarder, so it must not read like a placeholder.
    let p = path_of("https://h.example.com/%7B%7Bvault:x%7D%7D");
    assert!(!p.contains("{{"), "{p}");
    let u = url_as_sent("https://h.example.com/a?q=%7B%7Bvault:x%7D%7D");
    assert!(!u.contains("{{"), "{u}");
}

#[test]
fn markers_never_collide_with_the_agents_text() {
    // The agent's URL already holds the default marker stem.
    let url = "https://h.example.com/fwph0fwph/{{vault:x}}/fwphx";
    assert_eq!(path_of(url), "/fwph0fwph/{{vault:x}}/fwphx");
    let many: String = (0..12).map(|i| format!("/{{{{vault:n{i}}}}}")).collect();
    let url = format!("https://h.example.com{many}");
    assert_eq!(path_of(&url), many);
}

// ── SSH commands (kind `ssh_exec`) ────────────────────────────────────────────

fn ssh_detail(target: &str, profile: Option<&str>, write_rule: bool, one_shot: bool) -> SshDetail {
    SshDetail {
        target: target.to_string(),
        target_version: "v1".to_string(),
        host: "docker1.lab".to_string(),
        port: 22,
        user: "agent-ro".to_string(),
        rule_index: 3,
        rule: "docker ps".to_string(),
        write_rule,
        program: "docker".to_string(),
        profile: profile.map(str::to_string),
        arg_count: 1,
        stdin_bytes: 0,
        stdin: None,
        argv: one_shot.then(|| ShownArgv::new(&["docker".to_string(), "ps".to_string()])),
        plan: None,
        write_file: None,
    }
}

/// The target of `d` has the version of `d`, unless it has a live version
/// already (which tests of versions set themselves).
fn live(s: &ApprovalStore, d: &SshDetail) {
    s.lock()
        .live_targets
        .entry(d.target.clone())
        .or_insert_with(|| d.target_version.clone());
}

fn ssh_check(
    s: &Arc<ApprovalStore>,
    key: &str,
    d: &SshDetail,
    items: &[&str],
    now: DateTime<Utc>,
) -> Check {
    live(s, d);
    ssh_check_as_is(s, key, d, items, now)
}

/// [`ssh_check`] without giving the target a live version first.
fn ssh_check_as_is(
    s: &Arc<ApprovalStore>,
    key: &str,
    d: &SshDetail,
    items: &[&str],
    now: DateTime<Utc>,
) -> Check {
    ssh_check_gens(s, key, Gens::default(), d, items, now)
}

/// [`ssh_check_as_is`] for a request authenticated with `gens`.
fn ssh_check_gens(
    s: &Arc<ApprovalStore>,
    key: &str,
    gens: Gens,
    d: &SshDetail,
    items: &[&str],
    now: DateTime<Utc>,
) -> Check {
    let l = Limits {
        ids: ids_of(items),
        ..Limits::default()
    };
    let ask = SshAsk {
        key_id: key,
        gens,
        key_name: "agent",
        request_id: "req-1",
        detail: d,
        limits: &l,
    };
    let roomy = ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..cfg()
    };
    s.check_ssh(&ask, &req(items), &roomy, now, &crate::approvals::quiet)
        .unwrap()
}

fn ssh_once(
    s: &Arc<ApprovalStore>,
    key: &str,
    d: &SshDetail,
    fingerprint: &str,
    now: DateTime<Utc>,
) -> Check<ApprovedBy> {
    ssh_once_gens(s, key, Gens::default(), d, fingerprint, now)
}

/// [`ssh_once`] for a request authenticated with `gens`.
fn ssh_once_gens(
    s: &Arc<ApprovalStore>,
    key: &str,
    gens: Gens,
    d: &SshDetail,
    fingerprint: &str,
    now: DateTime<Utc>,
) -> Check<ApprovedBy> {
    let l = Limits::default();
    live(s, d);
    let ask = SshOnceAsk {
        key_id: key,
        gens,
        key_name: "agent",
        request_id: "req-1",
        fingerprint,
        detail: d,
        items: needs(&req(&["docker1_ssh"])),
        cap_rows: vec![("docker1_ssh", "docker1_ssh")],
        limits: &l,
        global_max: 480,
    };
    s.check_ssh_once(&ask, &cfg(), now, &crate::approvals::quiet)
        .unwrap()
}

fn is_granted<G>(c: &Check<G>) -> bool {
    matches!(c, Check::Granted(_))
}

#[test]
fn an_ssh_grant_covers_this_key_these_items_this_target_and_this_profile_only() {
    let s = store();
    let d = ssh_detail("docker1", Some("free"), false, false);
    let (id, created, _g) = pending_id(ssh_check(&s, "k1", &d, &["vault_ro"], t0()));
    assert!(created);
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.kind, ApprovalKind::SshExec);
    assert_eq!(
        (view.scheme.as_str(), view.host.as_str()),
        ("ssh", "docker1")
    );
    assert!(view.ssh.as_ref().unwrap().argv.is_none());
    assert!(!view.is_one_shot());
    let grant = approve(&s, &id, 30, t0());
    assert!(grant.ssh.is_some());

    let at = t0() + secs(5);
    // The same key, items, target and profile, and any command: covered.
    let other_command = SshDetail {
        arg_count: 9,
        rule_index: 7,
        ..d.clone()
    };
    assert!(is_granted(&ssh_check(&s, "k1", &d, &["vault_ro"], at)));
    assert!(is_granted(&ssh_check(
        &s,
        "k1",
        &other_command,
        &["vault_ro"],
        at
    )));
    // Another profile, no profile, another target, the target changed since,
    // another key, another item: each asks again.
    let profile = ssh_detail("docker1", Some("other"), false, false);
    let bare = ssh_detail("docker1", None, false, false);
    let target = ssh_detail("docker2", Some("free"), false, false);
    // The same target after a change: its grants were for the old version.
    let changed = SshDetail {
        target_version: "v2".to_string(),
        ..d.clone()
    };
    for (what, key, detail, items) in [
        ("changed target", "k1", &changed, &["vault_ro"][..]),
        ("profile", "k1", &profile, &["vault_ro"][..]),
        ("no profile", "k1", &bare, &["vault_ro"][..]),
        ("target", "k1", &target, &["vault_ro"][..]),
        ("key", "k2", &d, &["vault_ro"][..]),
        ("item", "k1", &d, &["vault_rw"][..]),
        ("extra item", "k1", &d, &["vault_ro", "vault_rw"][..]),
    ] {
        assert!(
            !is_granted(&ssh_check(&s, key, detail, items, at)),
            "{what} must ask again"
        );
    }
    // Over: it is gone.
    assert!(!is_granted(&ssh_check(
        &s,
        "k1",
        &d,
        &["vault_ro"],
        t0() + secs(30 * 60 + 1)
    )));
}

#[test]
fn an_http_grant_never_covers_ssh_and_an_ssh_grant_never_covers_http() {
    let s = store();
    // An HTTP grant for `pve` at an origin.
    let http = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, _, _g) = pending_id(http.check(&s, &["pve"], &cfg(), t0()));
    approve(&s, &id, 30, t0());
    assert!(is_granted(&http.check(
        &s,
        &["pve"],
        &cfg(),
        t0() + secs(1)
    )));
    let d = ssh_detail("docker1", None, false, false);
    assert!(!is_granted(&ssh_check(
        &s,
        "k1",
        &d,
        &["pve"],
        t0() + secs(1)
    )));

    // An SSH grant for the same item name.
    let (id, _, _g2) = pending_id(ssh_check(&s, "k1", &d, &["pve2"], t0()));
    approve(&s, &id, 30, t0());
    assert!(is_granted(&ssh_check(
        &s,
        "k1",
        &d,
        &["pve2"],
        t0() + secs(1)
    )));
    let other = Ask::new("k1", "https://pve2.example.com:8006/x");
    assert!(!is_granted(&other.check(
        &s,
        &["pve2"],
        &cfg(),
        t0() + secs(1)
    )));
    // `covering_grants` agrees, scope by scope.
    let ssh_scope = d.scope();
    assert!(s
        .grants_covering(
            "k1",
            &ssh_scope,
            (&req(&["pve2"]), &ids_of(&["pve2"])),
            t0() + secs(1)
        )
        .is_some());
    assert!(s
        .grants_covering(
            "k1",
            &ssh_scope,
            (&req(&["pve"]), &ids_of(&["pve"])),
            t0() + secs(1)
        )
        .is_none());
    assert!(s
        .grants_covering(
            "k1",
            &Scope::Http(http.origin.clone()),
            (&req(&["pve2"]), &ids_of(&["pve2"])),
            t0() + secs(1)
        )
        .is_none());
}

#[test]
fn an_open_ssh_grant_approval_is_reused_per_scope_and_is_not_an_http_one() {
    let s = store();
    let d = ssh_detail("docker1", Some("free"), false, false);
    let (id, created, _g) = pending_id(ssh_check(&s, "k1", &d, &["vault_ro"], t0()));
    assert!(created);
    // The same key, scope and items: the same approval, no new prompt, even
    // for another command.
    let again = SshDetail {
        arg_count: 4,
        ..d.clone()
    };
    let (same, created, _g2) = pending_id(ssh_check(&s, "k1", &again, &["vault_ro"], t0()));
    assert_eq!((same.as_str(), created), (id.as_str(), false));
    // Another profile or target or key: its own.
    for (key, detail) in [
        ("k1", ssh_detail("docker1", None, false, false)),
        ("k1", ssh_detail("docker2", Some("free"), false, false)),
        ("k2", d.clone()),
    ] {
        let (other, created, _g) = pending_id(ssh_check(&s, key, &detail, &["vault_ro"], t0()));
        assert!(created && other != id);
    }
    // An HTTP request for the same item name is not it either.
    let http = Ask::new("k1", "https://pve.example.com:8006/x");
    let roomy = ApprovalConfig {
        max_pending_per_key: 50,
        max_requests_per_key_per_hour: 1000,
        ..cfg()
    };
    let (other, created, _g) = pending_id(http.check(&s, &["vault_ro"], &roomy, t0()));
    assert!(created && other != id);
    // The pending view of a grant shows `ssh` and no origin, method or URL.
    let json = s.get(&id, t0()).unwrap().to_json();
    assert_eq!(json["kind"], "ssh_exec");
    assert_eq!(json["ssh"]["target"], "docker1");
    assert!(json["ssh"].get("argv").is_none());
    assert!(
        json.get("origin").is_none() && json.get("method").is_none() && json.get("url").is_none()
    );
}

#[test]
fn a_denied_ssh_grant_stands_for_its_own_scope_only() {
    let s = store();
    let d = ssh_detail("docker1", Some("free"), false, false);
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &d, &["vault_ro"], t0()));
    s.deny(&id, Duration::from_secs(60), t0()).unwrap();
    let at = t0() + secs(5);
    assert!(matches!(
        ssh_check(&s, "k1", &d, &["vault_ro"], at),
        Check::Denied
    ));
    // Another profile, target or key is asked afresh; so is HTTP.
    for (key, detail) in [
        ("k1", ssh_detail("docker1", Some("other"), false, false)),
        ("k1", ssh_detail("docker2", Some("free"), false, false)),
        ("k2", d.clone()),
    ] {
        assert!(!matches!(
            ssh_check(&s, key, &detail, &["vault_ro"], at),
            Check::Denied
        ));
    }
    let http = Ask::new("k1", "https://pve.example.com:8006/x");
    assert!(!matches!(
        http.check(&s, &["vault_ro"], &cfg(), at),
        Check::Denied
    ));
    // The cooldown ends.
    assert!(!matches!(
        ssh_check(&s, "k1", &d, &["vault_ro"], t0() + secs(61)),
        Check::Denied
    ));
}

#[test]
fn an_ssh_one_shot_shows_its_argv_is_used_up_once_and_makes_no_grant() {
    let s = store();
    let d = ssh_detail("docker1", None, true, true);
    let (id, created, _g) = pending_id(ssh_once(&s, "k1", &d, "fp-1", t0()));
    assert!(created);
    let view = s.get(&id, t0()).unwrap();
    assert_eq!(view.kind, ApprovalKind::SshExec);
    assert!(view.is_one_shot());
    assert_eq!(
        view.ssh.as_ref().unwrap().argv.as_ref().unwrap().args,
        ["docker", "ps"]
    );
    let json = view.to_json();
    assert_eq!(json["ssh"]["argv"]["args"][1], "ps");
    assert_eq!(json["one_shot"], true);
    // A grant cannot be made of it.
    assert_eq!(
        s.approve(&id, new_id().unwrap(), 5, &dec("t"), t0())
            .unwrap_err(),
        ApproveError::NotPending
    );
    // The same command: the same approval. Another fingerprint: its own.
    let (same, created, _g2) = pending_id(ssh_once(&s, "k1", &d, "fp-1", t0()));
    assert_eq!((same.as_str(), created), (id.as_str(), false));
    let (other, created, _g3) = pending_id(ssh_once(&s, "k1", &d, "fp-2", t0()));
    assert!(created && other != id);
    let (other_key, created, _g4) = pending_id(ssh_once(&s, "k2", &d, "fp-1", t0()));
    assert!(created && other_key != id);

    // Approved: used up by the first request that matches, once.
    approve_create(&s, &id, t0());
    assert!(is_granted(&ssh_once(&s, "k1", &d, "fp-1", t0() + secs(1))));
    assert!(!is_granted(&ssh_once(&s, "k1", &d, "fp-1", t0() + secs(2))));
    // No grant came of it, for this item or any other command.
    let read = ssh_detail("docker1", None, false, false);
    assert!(!is_granted(&ssh_check(
        &s,
        "k1",
        &read,
        &["docker1_ssh"],
        t0() + secs(3)
    )));
}

#[test]
fn an_ssh_one_shot_is_denied_for_its_fingerprint_only() {
    let s = store();
    let d = ssh_detail("docker1", None, true, true);
    let (id, _, _g) = pending_id(ssh_once(&s, "k1", &d, "fp-1", t0()));
    s.deny(&id, Duration::from_secs(60), t0()).unwrap();
    assert!(matches!(
        ssh_once(&s, "k1", &d, "fp-1", t0() + secs(1)),
        Check::Denied
    ));
    assert!(!matches!(
        ssh_once(&s, "k1", &d, "fp-2", t0() + secs(1)),
        Check::Denied
    ));
}

#[test]
fn the_argv_shown_is_bounded_and_left_out_of_a_grant() {
    let many: Vec<String> = (0..70).map(|i| format!("a{i}")).collect();
    let shown = ShownArgv::new(&many);
    assert_eq!(shown.args.len(), MAX_SHOWN_ARGS);
    assert_eq!(shown.omitted, 6);
    let long = ShownArgv::new(&["x".repeat(1000), "\u{1F511}".repeat(300)]);
    assert!(long
        .args
        .iter()
        .all(|a| a.chars().count() == MAX_SHOWN_ARG_CHARS));
    assert_eq!(long.omitted, 0);
    assert_eq!(long.truncated, [0, 1], "both were cut, and which");
    assert!(shown.truncated.is_empty(), "no argument was cut");
    // An argument one character longer than the limit is marked; one of
    // exactly the limit is not (the two would otherwise look the same).
    let edge = ShownArgv::new(&[
        "a".repeat(MAX_SHOWN_ARG_CHARS),
        "b".repeat(MAX_SHOWN_ARG_CHARS + 1),
        "c".to_string(),
    ]);
    assert_eq!(edge.truncated, [1]);
    assert_eq!(edge.args[0].chars().count(), MAX_SHOWN_ARG_CHARS);
    assert_eq!(edge.args[1].chars().count(), MAX_SHOWN_ARG_CHARS);
    let d = ssh_detail("docker1", None, true, true);
    assert!(d.without_argv().argv.is_none());
    assert!(d.to_json()["argv"].is_object());
    assert_eq!(d.to_json()["argv"]["truncated"], serde_json::json!([]));
    assert!(d.without_argv().to_json().get("argv").is_none());
}

#[test]
fn clearing_an_ssh_target_removes_its_approvals_grants_denials_and_unused_approvals() {
    let s = store();
    let d1 = ssh_detail("docker1", Some("free"), false, false);
    let d2 = ssh_detail("docker2", Some("free"), false, false);
    // docker1: a grant, an open grant approval, an open one-shot, an
    // approved one-shot nobody used yet, and a denial. docker2: a grant.
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &d1, &["a"], t0()));
    let grant = approve(&s, &id, 30, t0());
    let (open_grant, _, _g2) = pending_id(ssh_check(&s, "k1", &d1, &["b"], t0()));
    let once = ssh_detail("docker1", None, true, true);
    let (open_once, _, _g3) = pending_id(ssh_once(&s, "k1", &once, "fp-open", t0()));
    let (approved_once, _, _g4) = pending_id(ssh_once(&s, "k1", &once, "fp-approved", t0()));
    approve_create(&s, &approved_once, t0());
    let (denied, _, _g5) = pending_id(ssh_check(&s, "k1", &d1, &["c"], t0()));
    s.deny(&denied, Duration::from_secs(600), t0()).unwrap();
    let (id2, _, _g6) = pending_id(ssh_check(&s, "k1", &d2, &["a"], t0()));
    let other_grant = approve(&s, &id2, 30, t0());
    // And an HTTP grant, which a target never touches.
    let http = Ask::new("k1", "https://pve.example.com:8006/x");
    let (hid, _, _g7) = pending_id(http.check(&s, &["a"], &cfg(), t0()));
    let http_grant = approve(&s, &hid, 30, t0());

    let version = d1.target_version.clone();
    let cleared = s.ssh_target_changed("docker1", Some(&version), None);
    let mut ids: Vec<&str> = cleared.pending.iter().map(|p| p.id.as_str()).collect();
    ids.sort_unstable();
    let mut want = vec![open_grant.as_str(), open_once.as_str()];
    want.sort_unstable();
    assert_eq!(ids, want);
    assert_eq!(
        cleared
            .grants
            .iter()
            .map(|g| g.id.as_str())
            .collect::<Vec<_>>(),
        [grant.id.as_str()]
    );
    let at = t0() + secs(1);
    // The grant, the approved one-shot and the denial are gone.
    assert!(!is_granted(&ssh_check(&s, "k1", &d1, &["a"], at)));
    assert!(!is_granted(&ssh_once(&s, "k1", &once, "fp-approved", at)));
    assert!(!matches!(
        ssh_check(&s, "k1", &d1, &["c"], at),
        Check::Denied
    ));
    // The other target's grant and the HTTP grant stand.
    assert!(is_granted(&ssh_check(&s, "k1", &d2, &["a"], at)));
    assert!(is_granted(&http.check(&s, &["a"], &cfg(), at)));
    assert!(s.list(at).1.iter().any(|g| g.id == other_grant.id));
    assert!(s.list(at).1.iter().any(|g| g.id == http_grant.id));
}

fn ssh_detail_at(target: &str, version: &str, write_rule: bool) -> SshDetail {
    SshDetail {
        target_version: version.to_string(),
        ..ssh_detail(target, Some("free"), write_rule, write_rule)
    }
}

#[test]
fn retiring_a_version_clears_only_that_versions_entries() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let v2 = ssh_detail_at("docker1", "v2", false);
    let (old, _, _g) = pending_id(ssh_check(&s, "k1", &v1, &["a"], t0()));
    let old_grant = approve(&s, &old, 30, t0());
    let once_old = ssh_detail_at("docker1", "v1", true);
    let (o1, _, _g4) = pending_id(ssh_once(&s, "k1", &once_old, "fp-1", t0()));
    approve_create(&s, &o1, t0());

    let cleared = s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert!(cleared.pending.is_empty(), "the v1 approval was approved");
    assert_eq!(cleared.grants.len(), 1);
    assert_eq!(cleared.grants[0].id, old_grant.id);
    assert_eq!(cleared.approved.len(), 1, "the unused v1 one-shot");
    assert_eq!(cleared.approved[0].id, o1);

    // What is opened or approved for v2 now stands when v1 is cleared again.
    let (new, _, _g2) = pending_id(ssh_check(&s, "k1", &v2, &["a"], t0()));
    let (new_open, _, _g3) = pending_id(ssh_check(&s, "k1", &v2, &["b"], t0()));
    let once_new = ssh_detail_at("docker1", "v2", true);
    let (o2, _, _g5) = pending_id(ssh_once(&s, "k1", &once_new, "fp-2", t0()));
    approve_create(&s, &o2, t0());
    let again = s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert!(again.pending.is_empty() && again.grants.is_empty() && again.approved.is_empty());
    let at = t0() + secs(1);
    assert!(s.get(&new, at).is_some() && s.get(&new_open, at).is_some());
    assert!(is_granted(&ssh_once(&s, "k1", &once_new, "fp-2", at)));
}

#[test]
fn a_retired_version_opens_nothing_and_counts_nothing() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let once = ssh_detail_at("docker1", "v1", true);
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &v1, &["a"], t0()));
    let grant = approve(&s, &id, 30, t0());
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    let prompts_before = s.lock().prompts.get("k1").map_or(0, VecDeque::len);
    let held_before = s.lock().waiters.get("k1").copied().unwrap_or(0);
    let at = t0() + secs(1);
    // A request with an old snapshot: no grant (it is gone), no approval, no
    // prompt, and nothing held.
    assert!(matches!(
        ssh_check(&s, "k1", &v1, &["a"], at),
        Check::Superseded
    ));
    assert!(matches!(
        ssh_check(&s, "k1", &v1, &["z"], at),
        Check::Superseded
    ));
    assert!(matches!(
        ssh_once(&s, "k1", &once, "fp", at),
        Check::Superseded
    ));
    assert_eq!(s.counts(at), (0, 0));
    assert_eq!(
        s.lock().prompts.get("k1").map_or(0, VecDeque::len),
        prompts_before
    );
    assert_eq!(
        s.lock().waiters.get("k1").copied().unwrap_or(0),
        held_before,
        "nothing was held"
    );
    assert!(s.list(at).1.iter().all(|g| g.id != grant.id));
    // Another version of the target, and another target, are not affected.
    let v2 = ssh_detail_at("docker1", "v2", false);
    assert!(!matches!(
        ssh_check(&s, "k1", &v2, &["a"], at),
        Check::Superseded
    ));
    let other = ssh_detail_at("docker2", "v1", false);
    assert!(!matches!(
        ssh_check(&s, "k1", &other, &["a"], at),
        Check::Superseded
    ));
}

#[test]
fn a_version_that_is_the_targets_again_is_not_retired_any_more() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let at = t0() + secs(1);
    // Changed from v1 to v2: v1 is retired.
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert!(matches!(
        ssh_check_as_is(&s, "k1", &v1, &["a"], at),
        Check::Superseded
    ));
    // Changed back (v2 retired, v1 current): v1 is live again, v2 is not.
    s.ssh_target_changed("docker1", Some("v2"), Some("v1"));
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &v1, &["a"], at),
        Check::Superseded
    ));
    let v2 = ssh_detail_at("docker1", "v2", false);
    assert!(matches!(
        ssh_check_as_is(&s, "k1", &v2, &["a"], at),
        Check::Superseded
    ));

    // Deleted (v1 retired, none current), then made again with the same
    // content: a creation names no retired version and v1 as current.
    s.ssh_target_changed("docker1", Some("v1"), None);
    assert!(matches!(
        ssh_check_as_is(&s, "k1", &v1, &["b"], at),
        Check::Superseded
    ));
    let cleared = s.ssh_target_changed("docker1", None, Some("v1"));
    assert!(cleared.pending.is_empty() && cleared.grants.is_empty());
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &v1, &["b"], at),
        Check::Superseded
    ));
    // A change to the same version retires nothing.
    s.ssh_target_changed("docker1", Some("v1"), Some("v1"));
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &v1, &["b"], at),
        Check::Superseded
    ));
}

#[test]
fn a_held_request_is_woken_as_superseded_and_an_ordinary_expiry_is_not() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let Check::Wait { rx, guard, .. } = ssh_check(&s, "k1", &v1, &["a"], t0()) else {
        panic!("held");
    };
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert_eq!(*rx.borrow(), Decision::Superseded);
    drop(guard);
    // A timeout is the ordinary expiry.
    let other = ssh_detail_at("docker2", "v1", false);
    let Check::Wait { rx, guard, .. } = ssh_check(&s, "k1", &other, &["a"], t0()) else {
        panic!("held");
    };
    s.sweep(t0() + secs(100_000));
    assert_eq!(*rx.borrow(), Decision::Expired);
    drop(guard);
}

#[test]
fn a_stale_version_is_refused_however_long_the_request_was_delayed() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let once = ssh_detail_at("docker1", "v1", true);
    s.register_targets([("docker1", "v1".to_string())]);
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    // No time bound: far past any approval's life, v1 is still not v2.
    for later in [secs(1), secs(100_000), secs(100_000_000)] {
        assert!(matches!(
            ssh_check(&s, "k1", &v1, &["a"], t0() + later),
            Check::Superseded
        ));
        assert!(matches!(
            ssh_once(&s, "k1", &once, "fp", t0() + later),
            Check::Superseded
        ));
        // And the sweep drops nothing that decides it.
        s.sweep(t0() + later);
    }
    assert_eq!(s.counts(t0()), (0, 0));
    let v2 = ssh_detail_at("docker1", "v2", false);
    assert!(!matches!(
        ssh_check(&s, "k1", &v2, &["a"], t0() + secs(100_000_000)),
        Check::Superseded
    ));
}

#[test]
fn a_deleted_and_recreated_target_makes_the_old_version_stale_and_the_new_one_live() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let v2 = ssh_detail_at("docker1", "v2", false);
    s.register_targets([("docker1", "v1".to_string())]);
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &v1, &["a"], t0()),
        Check::Superseded
    ));
    // Deleted: no version is live, so neither opens anything.
    s.ssh_target_changed("docker1", Some("v1"), None);
    for d in [&v1, &v2] {
        assert!(matches!(
            ssh_check_as_is(&s, "k1", d, &["a"], t0() + secs(1)),
            Check::Superseded
        ));
    }
    // Made again with other content.
    s.ssh_target_changed("docker1", None, Some("v2"));
    assert!(matches!(
        ssh_check_as_is(&s, "k1", &v1, &["a"], t0() + secs(2)),
        Check::Superseded
    ));
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &v2, &["a"], t0() + secs(2)),
        Check::Superseded
    ));
}

#[test]
fn many_changes_keep_one_entry_per_target() {
    let s = store();
    s.register_targets([("docker1", "v0".to_string()), ("docker2", "w0".to_string())]);
    for i in 0..5000 {
        s.ssh_target_changed(
            "docker1",
            Some(&format!("v{i}")),
            Some(&format!("v{}", i + 1)),
        );
    }
    assert_eq!(s.live_target_count(), 2);
    let now = ssh_detail_at("docker1", "v5000", false);
    assert!(!matches!(
        ssh_check(&s, "k1", &now, &["a"], t0()),
        Check::Superseded
    ));
    let old = ssh_detail_at("docker1", "v0", false);
    assert!(matches!(
        ssh_check(&s, "k1", &old, &["a"], t0()),
        Check::Superseded
    ));
}

#[test]
fn a_target_that_was_never_registered_has_no_live_version() {
    let s = store();
    let d = ssh_detail_at("ghost", "v1", false);
    // Not through `ssh_check`, which registers: straight to the store.
    let l = Limits::default();
    let ask = SshAsk {
        key_id: "k1",
        gens: Gens::default(),
        key_name: "agent",
        request_id: "req-1",
        detail: &d,
        limits: &l,
    };
    assert!(matches!(
        s.check_ssh(&ask, &req(&["a"]), &cfg(), t0(), &crate::approvals::quiet)
            .unwrap(),
        Check::Superseded
    ));
}

#[test]
fn a_grant_lookup_uses_the_set_of_granted_items() {
    let s = store();
    let d = ssh_detail("docker1", Some("free"), false, false);
    let names: Vec<String> = (0..2000).map(|i| format!("item_{i:04}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &d, &refs, t0()));
    approve(&s, &id, 30, t0());
    assert!(is_granted(&ssh_check(&s, "k1", &d, &refs, t0() + secs(1))));
    assert!(!is_granted(&ssh_check(
        &s,
        "k1",
        &d,
        &["item_0000", "other"],
        t0() + secs(1)
    )));
}

#[test]
fn the_attribution_of_many_decisions_is_listed_while_it_fits_and_the_rest_is_counted() {
    let by: Vec<ApprovedBy> = (0..64)
        .map(|i| ApprovedBy {
            approval_id: format!("{i:024}"),
            grant_id: Some(format!("g{i:023}")),
            approver: "a".repeat(128),
            via: "api".to_string(),
            not_before: None,
        })
        .collect();
    let ctx_event = || SecurityEvent::new(Action::SshExec);
    let entry = serde_json::to_string(&by[0].to_json()).unwrap().len();
    // Room for exactly ten entries (and their commas and brackets).
    let budget = 2 + 10 * entry + 9;
    let e = serde_json::to_value(name_approvals_within(ctx_event(), &by, budget)).unwrap();
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approvals"].as_array().unwrap().len(), 10);
    assert_eq!(d["approvals_omitted"], 54);
    assert_eq!(d["approvals"][0]["approval_id"], by[0].approval_id.as_str());
    assert!(d.get("approval_id").is_none());
    // Enough room: all, and no count.
    let e = serde_json::to_value(name_approvals_within(ctx_event(), &by, usize::MAX)).unwrap();
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approvals"].as_array().unwrap().len(), 64);
    assert!(d.get("approvals_omitted").is_none());
    // One decision is named flat, whatever the budget.
    let e = serde_json::to_value(name_approvals_within(ctx_event(), &by[..1], 0)).unwrap();
    let d = &e["ferrowarden"]["details"];
    assert_eq!(d["approval_id"], by[0].approval_id.as_str());
    assert!(d.get("approvals").is_none());
}

#[test]
fn a_key_revoke_and_a_vault_lock_clear_ssh_entries_too() {
    for all in [false, true] {
        let s = store();
        let d = ssh_detail("docker1", Some("free"), false, false);
        let (id, _, _g) = pending_id(ssh_check(&s, "k1", &d, &["a"], t0()));
        let grant = approve(&s, &id, 30, t0());
        let (open, _, _g2) = pending_id(ssh_check(&s, "k1", &d, &["b"], t0()));
        let once = ssh_detail("docker1", None, true, true);
        let (open_once, _, _g3) = pending_id(ssh_once(&s, "k1", &once, "fp", t0()));
        let (other, _, _g4) = pending_id(ssh_once(&s, "k2", &once, "fp", t0()));
        let cleared = if all {
            s.clear_all()
        } else {
            s.clear_key("k1")
        };
        let mut ids: Vec<String> = cleared.pending.iter().map(|p| p.id.clone()).collect();
        ids.sort();
        let mut want = vec![open, open_once];
        if all {
            want.push(other.clone());
        }
        want.sort();
        assert_eq!(ids, want, "all: {all}");
        assert_eq!(cleared.grants.len(), 1);
        assert_eq!(cleared.grants[0].id, grant.id);
        assert_eq!(cleared.grants[0].host, "docker1");
        assert_eq!(s.get(&other, t0()).is_some(), !all);
    }
}

#[test]
fn an_ssh_grant_lists_its_target_and_profile_instead_of_an_origin() {
    let s = store();
    let d = ssh_detail("docker1", Some("free"), false, false);
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &d, &["a"], t0()));
    let grant = approve(&s, &id, 30, t0());
    let json = grant.to_json();
    assert_eq!(json["ssh"]["target"], "docker1");
    assert_eq!(json["ssh"]["profile"], "free");
    assert!(json.get("origin").is_none());
    assert!(json["ssh"].get("argv").is_none());
    // An HTTP grant is unchanged: an origin, no `ssh`.
    let http = Ask::new("k1", "https://pve.example.com:8006/x");
    let (hid, _, _g2) = pending_id(http.check(&s, &["a"], &cfg(), t0()));
    let json = approve(&s, &hid, 30, t0()).to_json();
    assert_eq!(json["origin"]["host"], "pve.example.com:8006");
    assert!(json.get("ssh").is_none());
}

// ── A request that authenticated before a clearing ───────────────────────────

/// What the paths that open, reuse or grant an approval answer to the request
/// that authenticated at generation `(0, 0)`, in a store where `clear` has
/// happened since.
fn stale_answers(s: &Arc<ApprovalStore>) -> Vec<(&'static str, Check<()>)> {
    let d = ssh_detail("docker1", Some("free"), false, false);
    let once_d = ssh_detail("docker1", None, true, true);
    let o = origin("https://pve.example.com:8006/x");
    let required = req(&["a"]);
    let l = Limits::default();
    let fwd_once = s
        .check_forward_once(
            &once_ask(&required, &l, &o, "fp-once"),
            &cfg(),
            t0(),
            &crate::approvals::quiet,
        )
        .unwrap();
    let nothing = |c: Check<ApprovedBy>| match c {
        Check::Granted(_) => Check::Granted(()),
        Check::Denied => Check::Denied,
        Check::LimitReached => Check::LimitReached,
        Check::Superseded => Check::Superseded,
        Check::KeyChanged => Check::KeyChanged,
        Check::VaultLocked => Check::VaultLocked,
        Check::NotYet { .. } => panic!("not yet"),
        Check::Pending { .. } | Check::Wait { .. } => panic!("opened"),
    };
    let grant = |c: Check| match c {
        Check::Granted(_) => Check::Granted(()),
        Check::KeyChanged => Check::KeyChanged,
        Check::VaultLocked => Check::VaultLocked,
        Check::Pending { .. } | Check::Wait { .. } => panic!("opened"),
        _ => panic!("another answer"),
    };
    vec![
        (
            "forward",
            grant(check_capped(s, &["a"], &l, &cfg(), t0() + secs(1))),
        ),
        ("ssh grant", {
            live(s, &d);
            grant(ssh_check_as_is(s, "k1", &d, &["a"], t0() + secs(1)))
        }),
        (
            "ssh one-shot",
            nothing({
                live(s, &once_d);
                ssh_once(s, "k1", &once_d, "fp-ssh", t0() + secs(1))
            }),
        ),
        ("forward every use", nothing(fwd_once)),
        (
            "create",
            nothing(check_create(s, "k1", "fp-create", &cfg(), t0() + secs(1))),
        ),
    ]
}

fn nothing_was_opened_or_counted(s: &Arc<ApprovalStore>) {
    assert_eq!(s.counts(t0() + secs(2)), (0, 0));
    assert!(s.lock().prompts.is_empty(), "no prompt was counted");
    assert!(s.lock().waiters.is_empty(), "nothing was held");
}

#[test]
fn a_request_from_before_a_key_clearing_opens_nothing_on_any_path() {
    let s = store();
    // Another key's clearing is not this key's.
    s.clear_key("k2");
    assert_eq!(s.generations("k1"), Gens::default());
    s.clear_key("k1");
    assert_eq!(s.generations("k1").key, 1);
    for (path, answer) in stale_answers(&s) {
        assert!(matches!(answer, Check::KeyChanged), "{path}");
    }
    nothing_was_opened_or_counted(&s);
}

#[test]
fn a_request_from_before_a_vault_lock_opens_nothing_on_any_path() {
    let s = store();
    s.clear_all();
    assert_eq!(s.generations("k1").vault, 1);
    for (path, answer) in stale_answers(&s) {
        assert!(matches!(answer, Check::VaultLocked), "{path}");
    }
    nothing_was_opened_or_counted(&s);
}

#[test]
fn a_stale_request_gets_no_grant_that_a_newer_request_made() {
    let s = store();
    let d = ssh_detail("docker1", Some("free"), false, false);
    s.clear_key("k1");
    // A request that authenticated after the clearing opens and is approved.
    let fresh = s.generations("k1");
    let l = Limits {
        ids: ids_of(&["a"]),
        ..Limits::default()
    };
    let ask = SshAsk {
        key_id: "k1",
        gens: fresh,
        key_name: "agent",
        request_id: "req-1",
        detail: &d,
        limits: &l,
    };
    live(&s, &d);
    let (id, _, _g) = pending_id(
        s.check_ssh(&ask, &req(&["a"]), &cfg(), t0(), &crate::approvals::quiet)
            .unwrap(),
    );
    approve(&s, &id, 30, t0());
    // It is covered; the request from before the clearing is not.
    assert!(is_granted(
        &s.check_ssh(
            &ask,
            &req(&["a"]),
            &cfg(),
            t0() + secs(1),
            &crate::approvals::quiet
        )
        .unwrap()
    ));
    assert!(matches!(
        ssh_check_as_is(&s, "k1", &d, &["a"], t0() + secs(1)),
        Check::KeyChanged
    ));
}

#[test]
fn a_clearing_counts_for_its_key_and_the_vault_only() {
    let s = store();
    s.clear_key("k1");
    s.clear_key("k1");
    assert_eq!(s.generations("k1"), Gens { key: 2, vault: 0 });
    assert_eq!(s.generations("k2"), Gens::default());
    s.clear_all();
    assert_eq!(s.generations("k2"), Gens { key: 0, vault: 1 });
}

// ── An approval used after its target was cleared ────────────────────────────

#[test]
fn a_woken_request_is_told_the_target_changed_when_the_change_removed_its_approval() {
    let s = store();
    let scope_d = ssh_detail_at("docker1", "v1", false);
    let scope = scope_d.scope();
    let required = req(&["a"]);
    // A grant approved, then the target changes before the waiter looks.
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &scope_d, &["a"], t0()));
    approve(&s, &id, 30, t0());
    assert!(matches!(
        s.covering_grants(
            "k1",
            s.generations("k1"),
            &scope,
            (&required, &ids_of(&["a"])),
            t0() + secs(1)
        ),
        Ok(Use::Ready(_))
    ));
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert_eq!(
        s.covering_grants(
            "k1",
            s.generations("k1"),
            &scope,
            (&required, &ids_of(&["a"])),
            t0() + secs(1)
        ),
        Err(Stale::Target)
    );
}

#[test]
fn a_woken_one_shot_is_told_the_target_changed_and_otherwise_keeps_its_fallback() {
    let s = store();
    let once_d = ssh_detail_at("docker1", "v1", true);
    let target = Some(("docker1", "v1"));
    let (id, _, _g) = pending_id(ssh_once(&s, "k1", &once_d, "fp-x", t0()));
    approve_create(&s, &id, t0());
    // An identical retry used it first: the waiter finds nothing, and the
    // target has not changed: the fallback (ask again).
    assert!(s
        .consume_woken("k1", s.generations("k1"), "fp-x", target, t0() + secs(1))
        .is_ok_and(|u| matches!(u, Use::Ready(_))));
    assert_eq!(
        s.consume_woken("k1", s.generations("k1"), "fp-x", target, t0() + secs(1)),
        Ok(Use::Missing)
    );
    // Approved again, and then the target changes: the approval is removed,
    // and the waiter is told why.
    let (id, _, _g2) = pending_id(ssh_once(&s, "k1", &once_d, "fp-y", t0() + secs(2)));
    approve_create(&s, &id, t0() + secs(2));
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert_eq!(
        s.consume_woken("k1", s.generations("k1"), "fp-y", target, t0() + secs(3)),
        Err(Stale::Target)
    );
    // A kind with no target is never stale.
    assert_eq!(
        s.consume_woken("k1", s.generations("k1"), "fp-z", None, t0()),
        Ok(Use::Missing)
    );
}

#[test]
fn a_woken_request_never_uses_a_grant_given_after_a_clear_it_did_not_see() {
    let s = store();
    let d = ssh_detail_at("docker1", "v1", false);
    let scope = d.scope();
    let required = req(&["a"]);
    // Checked (and held) before the key's policy changed.
    let stale = s.generations("k1");
    let (id, _, _g) = pending_id(ssh_check(&s, "k1", &d, &["a"], t0()));
    approve(&s, &id, 30, t0());
    s.clear_key("k1");
    // A newer request, checked against the new policy, is approved a grant
    // of the same scope before the first one looks.
    live(&s, &d);
    let fresh = s.generations("k1");
    let (id, _, _g2) = pending_id(ssh_check_gens(&s, "k1", fresh, &d, &["a"], t0() + secs(1)));
    approve(&s, &id, 30, t0() + secs(1));
    let at = t0() + secs(2);
    assert!(matches!(
        s.covering_grants(
            "k1",
            s.generations("k1"),
            &scope,
            (&required, &ids_of(&["a"])),
            at
        ),
        Ok(Use::Ready(_))
    ));
    assert_eq!(
        s.covering_grants("k1", stale, &scope, (&required, &ids_of(&["a"])), at),
        Err(Stale::Key)
    );
    // The vault locked (and unlocked) meanwhile: the same.
    let before_lock = s.generations("k1");
    s.clear_all();
    assert_eq!(
        s.covering_grants("k1", before_lock, &scope, (&required, &ids_of(&["a"])), at),
        Err(Stale::Vault)
    );
}

#[test]
fn a_woken_one_shot_is_not_used_by_a_request_checked_before_a_clear() {
    let s = store();
    let once_d = ssh_detail_at("docker1", "v1", true);
    let target = Some(("docker1", "v1"));
    let stale = s.generations("k1");
    s.clear_key("k1");
    // Approved for a request checked after the clear (same fingerprint).
    let fresh = s.generations("k1");
    let (id, _, _g) = pending_id(ssh_once_gens(&s, "k1", fresh, &once_d, "fp-k", t0()));
    approve_create(&s, &id, t0());
    assert_eq!(
        s.consume_woken("k1", stale, "fp-k", target, t0() + secs(1)),
        Err(Stale::Key)
    );
    // Not used up by the refusal: the request checked after the clear gets it.
    assert!(s
        .consume_woken("k1", s.generations("k1"), "fp-k", target, t0() + secs(1))
        .is_ok_and(|u| matches!(u, Use::Ready(_))));
    // A kind with no target and a vault locked since: refused too.
    let before_lock = s.generations("k1");
    s.clear_all();
    assert_eq!(
        s.consume_woken("k1", before_lock, "fp-z", None, t0()),
        Err(Stale::Vault)
    );
}

// ── The reasons of the approval-request event ────────────────────────────────

#[test]
fn the_reasons_of_an_event_are_cut_to_the_budget_and_count_what_is_left_out() {
    let needs: Vec<ApprovalNeed> = (0..10)
        .map(|i| ApprovalNeed {
            item: format!("item_{i}"),
            reasons: Reasons {
                vault_field: true,
                ..Reasons::default()
            },
        })
        .collect();
    let (all, omitted) = reasons_within(&needs, usize::MAX);
    assert_eq!(omitted, 0);
    assert_eq!(all.as_object().unwrap().len(), 10);
    let one = reasons_within(&needs[..1], usize::MAX).0.to_string().len();
    // Room for exactly three entries (and the braces and commas).
    let (three, omitted) = reasons_within(&needs, one * 3);
    assert_eq!(three.as_object().unwrap().len(), 3);
    assert!(three.to_string().len() <= one * 3);
    assert_eq!(omitted, 7);
    // The first ones, in order.
    assert!(three.get("item_0").is_some() && three.get("item_2").is_some());
    let (none, omitted) = reasons_within(&needs, 1);
    assert_eq!(none.as_object().unwrap().len(), 0);
    assert_eq!(omitted, 10);
}

#[test]
fn settling_in_commit_order_leaves_only_the_last_version_live() {
    let s = store();
    s.register_targets([("docker1", "v1".to_string())]);
    // V1 -> V2 -> V3, settled in the order they were committed.
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    s.ssh_target_changed("docker1", Some("v2"), Some("v3"));
    let at = t0() + secs(1);
    for stale in ["v1", "v2"] {
        let d = ssh_detail_at("docker1", stale, false);
        assert!(matches!(
            ssh_check_as_is(&s, "k1", &d, &["a"], at),
            Check::Superseded
        ));
    }
    let live = ssh_detail_at("docker1", "v3", false);
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &live, &["a"], at),
        Check::Superseded
    ));
}

// ── The prompt is announced under the lock the approval is inserted under ─────

/// What the announcement and a clear that races it recorded, in order.
type Order = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// Run `open` (a check that opens a new approval, given the announcement it
/// must call) with a clear of the key that starts **inside** the announcement:
/// the clear is on another thread, and waits for the store's lock, which the
/// check holds until it returns. Whatever the order the threads are scheduled
/// in, the clear can only run after the announcement.
fn announce_with_a_racing_clear(
    s: &Arc<ApprovalStore>,
    key: &str,
    open: impl FnOnce(Announce<'_>) -> String,
) -> Vec<String> {
    let order: Order = Order::default();
    let racing = std::sync::Mutex::new(None);
    let announce = |view: &PendingView, _link: &LinkToken| {
        // The announcement runs under the store's lock: the ordering below
        // is only a guarantee because of that.
        assert!(
            matches!(s.inner.try_lock(), Err(std::sync::TryLockError::WouldBlock)),
            "the announcement must run while the store's lock is held"
        );
        order.lock().unwrap().push(format!("requested {}", view.id));
        let (s, key, order) = (s.clone(), key.to_string(), order.clone());
        *racing.lock().unwrap() = Some(std::thread::spawn(move || {
            // Blocks until the check has released the store.
            let cleared = s.clear_key(&key);
            for v in &cleared.pending {
                order.lock().unwrap().push(format!("expired {}", v.id));
            }
        }));
    };
    let id = open(&announce);
    let racer = racing.lock().unwrap().take().expect("announced");
    racer.join().unwrap();
    let order = order.lock().unwrap().clone();
    assert_eq!(order, [format!("requested {id}"), format!("expired {id}")]);
    // The clear ran after the announcement: nothing is open, and nothing was
    // announced twice or for another approval.
    assert!(s.list(t0()).0.is_empty());
    order
}

#[test]
fn a_clear_racing_the_announcement_of_a_forward_approval_comes_after_it() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    announce_with_a_racing_clear(&s, "k1", |announce| {
        let ask = AskFor {
            key_id: &a.key_id,
            gens: s.generations(&a.key_id),
            key_name: "agent",
            origin: &a.origin,
            method: "GET",
            url: "https://pve.example.com:8006/x",
            request_id: "req-1",
            limits: &Limits {
                ids: ids_of(&["pve"]),
                ..Limits::default()
            },
        };
        let check = s
            .check(&ask, &req(&["pve"]), &cfg(), t0(), announce)
            .unwrap();
        pending_id(check).0
    });
}

#[test]
fn a_clear_racing_the_announcement_of_a_one_shot_approval_comes_after_it() {
    let s = store();
    let d = detail("agent_keycloak_admin");
    announce_with_a_racing_clear(&s, "k1", |announce| {
        let ask = CreateAsk {
            key_id: "k1",
            gens: Gens::default(),
            key_name: "agent",
            request_id: "req-9",
            fingerprint: "fp-race",
            detail: &d,
        };
        let check = s.check_create(&ask, &cfg(), t0(), announce).unwrap();
        pending_id(check).0
    });
}

#[test]
fn a_reused_approval_is_not_announced_again_and_a_refused_check_announces_nothing() {
    let s = store();
    let count = std::cell::Cell::new(0);
    let announce = |_: &PendingView, _: &LinkToken| {
        assert!(matches!(
            s.inner.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        count.set(count.get() + 1);
    };
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let ask = AskFor {
        key_id: &a.key_id,
        gens: s.generations(&a.key_id),
        key_name: "agent",
        origin: &a.origin,
        method: "GET",
        url: "https://pve.example.com:8006/x",
        request_id: "req-1",
        limits: &Limits {
            ids: ids_of(&["pve"]),
            ..Limits::default()
        },
    };
    let _first = s
        .check(&ask, &req(&["pve"]), &cfg(), t0(), &announce)
        .unwrap();
    let _again = s
        .check(&ask, &req(&["pve"]), &cfg(), t0(), &announce)
        .unwrap();
    assert_eq!(count.get(), 1);
    // A request from before a clear opens nothing and announces nothing.
    let stale = AskFor {
        gens: Gens::default(),
        ..ask
    };
    s.clear_key("k1");
    let before = count.get();
    let check = s
        .check(&stale, &req(&["other"]), &cfg(), t0(), &announce)
        .unwrap();
    assert!(matches!(check, Check::KeyChanged));
    assert_eq!(count.get(), before);
}

// ── An SSH one-shot names the row that owns the cap by its own label ──────────

#[test]
fn a_zero_cap_is_named_by_the_label_of_the_row_that_owns_it() {
    let s = store();
    let d = ssh_detail_at("docker1-ro", "v1", true);
    live(&s, &d);
    let mut l = Limits::default();
    // The target's key and a placeholder are the same item: one cap.
    l.caps.insert("registry".into(), 0);
    let items = vec![
        ApprovalNeed {
            item: "registry (target key)".into(),
            reasons: req(&["registry"])["registry"],
        },
        ApprovalNeed {
            item: "registry:username".into(),
            reasons: req(&["registry"])["registry"],
        },
    ];
    let ask = SshOnceAsk {
        key_id: "k1",
        gens: Gens::default(),
        key_name: "agent",
        request_id: "req-1",
        fingerprint: "fp-label",
        detail: &d,
        items,
        cap_rows: vec![
            ("registry (target key)", "registry"),
            ("registry:username", "registry"),
        ],
        limits: &l,
        global_max: 480,
    };
    let (view, _, _) = pending_id_view(
        s.check_ssh_once(&ask, &cfg(), t0(), &crate::approvals::quiet)
            .unwrap(),
    );
    // The API and the events keep the item's name; the pages get the label.
    assert_eq!(view.max_item.as_deref(), Some("registry"));
    assert_eq!(
        view.max_item_label.as_deref(),
        Some("registry (target key)")
    );
    let event = requested_event(&RequestContext::new("127.0.0.1".parse().unwrap()), &view);
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(
        json["ferrowarden"]["details"]["max_minutes_credential"],
        "registry"
    );
}

fn pending_id_view<G>(c: Check<G>) -> (PendingView, bool, Option<WaiterGuard>) {
    match c {
        Check::Wait { view, guard, .. } => {
            let created = created(&view);
            (view, created, Some(guard))
        }
        Check::Pending { view } => {
            let created = created(&view);
            (view, created, None)
        }
        _ => panic!("not opened"),
    }
}

#[test]
fn clearing_wakes_a_held_request_with_why_and_a_sweep_with_expired() {
    let s = store();
    let a = Ask::new("k1", "https://pve.example.com:8006/x");
    let wait = |c: Check| match c {
        Check::Wait { rx, guard, .. } => (rx, guard),
        _ => panic!("expected a hold"),
    };
    let (rx_key, _g1) = wait(a.check(&s, &["pve"], &cfg(), t0()));
    s.clear_key("k1");
    assert_eq!(*rx_key.borrow(), Decision::KeyChanged);

    let (rx_vault, _g2) = wait(a.check(&s, &["nas"], &cfg(), t0()));
    s.clear_all();
    assert_eq!(*rx_vault.borrow(), Decision::VaultLocked);
}

#[test]
fn the_no_notifier_warning_is_noted_once_and_logged_only_when_the_gate_asks() {
    let s = store();
    let due = || s.warn_due.load(std::sync::atomic::Ordering::Relaxed);
    assert!(!due());
    // Noted under the lock (an atomic flip), once however often it is asked.
    s.note_no_notifier_once();
    assert!(due());
    s.log_due_warning();
    assert!(!due(), "logged by the gate, after the lock");
    s.note_no_notifier_once();
    assert!(!due(), "never due again");
}

// ── A target that is being changed ───────────────────────────────────────────

#[test]
fn a_target_in_transition_refuses_every_version_until_it_is_settled() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    let v2 = ssh_detail_at("docker1", "v2", false);
    let other = ssh_detail_at("docker2", "v1", false);
    s.ssh_target_changed("docker1", None, Some("v1"));
    s.ssh_target_changed("docker2", None, Some("v1"));
    let (id, _, _g) = pending_id(ssh_check_as_is(&s, "k1", &v1, &["a"], t0()));
    let grant = approve(&s, &id, 30, t0());
    let _ = grant;

    let mark = s.ssh_target_in_transition("docker1");
    // The target store may already show v2; v2 is not live yet. Both are
    // turned away: no grant, no prompt.
    for d in [&v1, &v2] {
        assert!(
            matches!(
                ssh_check_as_is(&s, "k1", d, &["a"], t0() + secs(1)),
                Check::Superseded
            ),
            "{}",
            d.target_version
        );
    }
    let once = ssh_detail_at("docker1", "v2", true);
    assert!(matches!(
        ssh_once(&s, "k1", &once, "fp", t0() + secs(1)),
        Check::Superseded
    ));
    // A request woken meanwhile is told the target changed.
    let gens = s.generations("k1");
    let scope = v1.scope();
    assert!(matches!(
        s.covering_grants(
            "k1",
            gens,
            &scope,
            (&req(&["a"]), &ids_of(&["a"])),
            t0() + secs(1)
        ),
        Err(Stale::Target)
    ));
    assert!(matches!(
        s.consume_woken("k1", gens, "fp", Some(("docker1", "v1")), t0() + secs(1)),
        Err(Stale::Target)
    ));
    // Another target is not affected.
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &other, &["a"], t0() + secs(1)),
        Check::Superseded
    ));

    // Settled: v2 is live, v1 is retired, the mark is gone.
    s.ssh_target_changed("docker1", Some("v1"), Some("v2"));
    assert!(!matches!(
        ssh_check_as_is(&s, "k1", &v2, &["a"], t0() + secs(2)),
        Check::Superseded
    ));
    assert!(matches!(
        ssh_check_as_is(&s, "k1", &v1, &["a"], t0() + secs(2)),
        Check::Superseded
    ));
    drop(mark);
    assert!(
        !matches!(
            ssh_check_as_is(&s, "k1", &v2, &["a"], t0() + secs(3)),
            Check::Superseded
        ),
        "dropping the mark after the settlement changes nothing"
    );
}

#[test]
fn a_change_that_failed_leaves_the_live_version_as_it_was() {
    let s = store();
    let v1 = ssh_detail_at("docker1", "v1", false);
    s.ssh_target_changed("docker1", None, Some("v1"));
    let (id, _, _g) = pending_id(ssh_check_as_is(&s, "k1", &v1, &["a"], t0()));
    approve(&s, &id, 30, t0());
    {
        let _mark = s.ssh_target_in_transition("docker1");
        assert!(matches!(
            ssh_check_as_is(&s, "k1", &v1, &["a"], t0() + secs(1)),
            Check::Superseded
        ));
        // The mutation failed: the mark is dropped, nothing is settled.
    }
    assert!(
        is_granted(&ssh_check_as_is(&s, "k1", &v1, &["a"], t0() + secs(2))),
        "the old version and its grant still work"
    );
}

#[test]
fn a_wait_that_ends_in_shutdown_without_an_open_approval_says_so() {
    let s = store();
    // An approval that is gone is not named; a retryable error instead.
    assert!(matches!(
        super::still_open_or_shutting_down::<()>(&s, "gone".to_string()),
        Err(FerroError::ShuttingDown)
    ));
    let err = FerroError::ShuttingDown;
    assert_eq!(
        err.status_code(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(err.create_code(), Some("shutting_down"));
}

// ── "Not before" ──────────────────────────────────────────────────────────────

#[test]
fn a_grant_approved_for_later_counts_its_minutes_from_then_and_waits_until_it() {
    let s = store();
    let k = Ask::new("k1", "https://pve.example.com:8006");
    let (id, _, _g) = pending_id(k.check(&s, &["a"], &cfg(), t0()));
    let start = t0() + secs(3600);
    let (view, grant) = s
        .approve_not_before(&id, "g-1".into(), 30, Some(start), &dec("alice"), t0())
        .unwrap();
    assert_eq!(view.not_before, Some(start));
    assert_eq!(grant.not_before, Some(start));
    assert_eq!(
        grant.expires,
        start + secs(30 * 60),
        "the minutes count from not-before"
    );
    assert_eq!(grant.to_json()["not_before"], json!(rfc3339(start)));

    // Before it: not run, no new approval, and the answer names the time.
    match k.check(&s, &["a"], &cfg(), t0() + secs(10)) {
        Check::NotYet {
            approval_id,
            runs_after,
        } => {
            assert_eq!(approval_id, id);
            assert_eq!(runs_after, start);
        }
        _ => panic!("not yet"),
    }
    assert!(
        s.list(t0() + secs(10)).0.is_empty(),
        "no approval was opened"
    );
    // At it, and for its minutes: granted, and the attribution names the time.
    match k.check(&s, &["a"], &cfg(), start) {
        Check::Granted(by) => assert_eq!(by[0].not_before, Some(start)),
        _ => panic!("granted"),
    }
    assert!(matches!(
        k.check(&s, &["a"], &cfg(), start + secs(30 * 60 - 1)),
        Check::Granted(_)
    ));
    // Afterwards it has ended, as any grant does: the next request asks again.
    assert!(matches!(
        k.check(&s, &["a"], &cfg(), start + secs(30 * 60)),
        Check::Wait { .. } | Check::Pending { .. }
    ));
}

#[test]
fn a_live_denial_is_told_before_a_later_start_of_another_item() {
    let s = store();
    let k = Ask::new("k1", "https://pve.example.com:8006");
    let (id, _, _g) = pending_id(k.check(&s, &["a"], &cfg(), t0()));
    let start = t0() + secs(3600);
    s.approve_not_before(&id, "g-1".into(), 30, Some(start), &dec("alice"), t0())
        .unwrap();
    // A human denies `b`.
    let (idb, _, _g) = pending_id(k.check(&s, &["b"], &cfg(), t0() + secs(1)));
    s.deny(&idb, Duration::from_secs(600), t0() + secs(2))
        .unwrap();
    // A request for both is refused as denied, not told to come back later.
    assert!(matches!(
        k.check(&s, &["a", "b"], &cfg(), t0() + secs(3)),
        Check::Denied
    ));
    // `a` alone still waits for its start.
    assert!(matches!(
        k.check(&s, &["a"], &cfg(), t0() + secs(3)),
        Check::NotYet { .. }
    ));
}

#[test]
fn a_woken_request_with_a_denied_item_is_missing_not_waiting() {
    let s = store();
    let k = Ask::new("k1", "https://pve.example.com:8006");
    let (id, _, _g) = pending_id(k.check(&s, &["a"], &cfg(), t0()));
    let start = t0() + secs(3600);
    s.approve_not_before(&id, "g-1".into(), 30, Some(start), &dec("alice"), t0())
        .unwrap();
    let (idb, _, _g) = pending_id(k.check(&s, &["b"], &cfg(), t0() + secs(1)));
    s.deny(&idb, Duration::from_secs(600), t0() + secs(2))
        .unwrap();
    let scope = Scope::Http(k.origin.clone());
    let at = t0() + secs(3);
    let covering = |items: &[&str]| {
        s.covering_grants(
            "k1",
            s.generations("k1"),
            &scope,
            (&req(items), &ids_of(items)),
            at,
        )
        .unwrap()
    };
    // `b` is denied: the fallback must see it, so this is not "not yet".
    assert!(matches!(covering(&["a", "b"]), Use::Missing));
    // Without the denied item it waits for the start.
    assert!(matches!(covering(&["a"]), Use::NotYet { .. }));
}

#[test]
fn a_time_in_the_past_is_no_wait() {
    let s = store();
    let k = Ask::new("k1", "https://pve.example.com:8006");
    let (id, _, _g) = pending_id(k.check(&s, &["a"], &cfg(), t0()));
    let (_, grant) = s
        .approve_not_before(&id, "g-1".into(), 5, Some(t0() - secs(30)), &dec("a"), t0())
        .unwrap();
    assert_eq!(grant.not_before, None);
    assert_eq!(grant.expires, t0() + secs(300));
}

#[test]
fn a_one_shot_approved_for_later_is_kept_until_then_and_its_usual_lifetime_after() {
    let s = store();
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-a", &cfg(), t0()));
    let start = t0() + secs(3600);
    let view = s
        .approve_create_not_before(
            &id,
            Duration::from_secs(600),
            Some(start),
            &dec("bob"),
            t0(),
        )
        .unwrap();
    assert_eq!(view.not_before, Some(start));

    // Before the time: kept, not used, the answer names the time.
    match s.lock().consume_create("k1", "fp-a", t0() + secs(10)) {
        Use::NotYet {
            approval_id,
            runs_after,
        } => {
            assert_eq!(approval_id, id);
            assert_eq!(runs_after, start);
        }
        _ => panic!("not yet"),
    }
    // A request that asks again is told the same and opens nothing.
    assert!(matches!(
        check_create(&s, "k1", "fp-a", &cfg(), t0() + secs(20)),
        Check::NotYet { .. }
    ));
    // The approval of another operation is not affected.
    assert!(!matches!(
        check_create(&s, "k1", "fp-other", &cfg(), t0() + secs(20)),
        Check::NotYet { .. }
    ));
    // At the time it is used, once, and names it.
    match s.lock().consume_create("k1", "fp-a", start) {
        Use::Ready(by) => assert_eq!(by.not_before, Some(start)),
        _ => panic!("ready"),
    }
    assert!(matches!(
        s.lock().consume_create("k1", "fp-a", start),
        Use::Missing
    ));

    // Unused, it ends the usual lifetime (here 600 s) after the time.
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-b", &cfg(), t0()));
    s.approve_create_not_before(
        &id,
        Duration::from_secs(600),
        Some(start),
        &dec("bob"),
        t0(),
    )
    .unwrap();
    assert!(matches!(
        s.lock().consume_create("k1", "fp-b", start + secs(599)),
        Use::Ready(_)
    ));
    let (id, _, _g) = pending_id(check_create(&s, "k1", "fp-c", &cfg(), t0()));
    s.approve_create_not_before(
        &id,
        Duration::from_secs(600),
        Some(start),
        &dec("bob"),
        t0(),
    )
    .unwrap();
    assert!(matches!(
        s.lock().consume_create("k1", "fp-c", start + secs(601)),
        Use::Missing
    ));
}

/// A clear that comes between the end of a grant's minutes and the sweep
/// says what ended it: the minutes.
#[test]
fn a_cleared_grant_whose_minutes_had_run_out_expired() {
    let s = store();
    let ask = Ask::new("k1", "https://pve.example.com:8006/x");
    let (id, _, _g) = pending_id(ask.check(&s, &["a"], &cfg(), t0()));
    approve(&s, &id, 1, t0());
    let cleared = s.clear_key("k1");
    assert!(cleared.at.is_some());
    let grant = &cleared.grants[0];
    let just_before = grant.expires - chrono::Duration::milliseconds(1);
    let revoked = cleared_grant_event(grant, ClearCause::KeyRevoke, Some(just_before));
    assert_eq!(revoked.event.action, Action::GrantRevoked);
    let expired = cleared_grant_event(grant, ClearCause::KeyRevoke, Some(grant.expires));
    assert_eq!(expired.event.action, Action::GrantExpired);
}

#[test]
fn a_grant_event_pairs_each_item_id_with_its_name_and_stays_bounded() {
    use crate::events::schema::MAX_CREDENTIAL_LABELS;
    let n = 2_000;
    let items: Vec<String> = (0..n).map(|i| format!("item{i:04}")).collect();
    let item_ids: Vec<String> = (0..n).map(|i| format!("id{i:04}")).collect();
    let g = GrantView {
        id: "g".into(),
        approval_id: "a".into(),
        key_id: "k".into(),
        key_name: "agent".into(),
        items,
        item_ids,
        scheme: "https".into(),
        host: "h.example".into(),
        port: 443,
        ssh: None,
        approver: "x".into(),
        created: t0(),
        expires: t0() + secs(60),
        not_before: None,
    };
    for event in [
        grant_event(crate::events::schema::Action::GrantExpired, &g),
        cleared_grant_event(&g, ClearCause::VaultLock, None),
    ] {
        let v = serde_json::to_value(&event).unwrap();
        let names = v["ferrowarden"]["credentials"].as_array().unwrap();
        let ids = v["ferrowarden"]["details"]["item_ids"].as_array().unwrap();
        assert_eq!(names.len(), MAX_CREDENTIAL_LABELS);
        assert_eq!(ids.len(), names.len(), "one id per name");
        for (name, id) in names.iter().zip(ids) {
            assert_eq!(
                name.as_str().unwrap().replace("item", "id"),
                id.as_str().unwrap(),
                "item_ids[i] is the item of credentials[i]"
            );
        }
    }
    // The grant keeps them all.
    assert_eq!(g.item_ids.len(), n);
}
