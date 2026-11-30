//! Card items in the native vault: off by default, bound and read when
//! `vault.allow_cards` is on. Every card value here is made at run time.

use super::*;
use crate::test_values::{card_number_where, random_card_code, random_digits, random_secret};
use crate::vault::model::{CardValue, ItemKind};

/// The values of one test card.
struct Card {
    number: String,
    code: String,
    holder: String,
    brand: String,
    month: String,
    year: String,
}

impl Card {
    fn new() -> Self {
        Self {
            number: card_number_where(16, |n| n.starts_with('4')),
            code: random_card_code(),
            holder: format!("holder-{}", random_digits(6)),
            brand: format!("brand-{}", random_digits(6)),
            month: "07".to_string(),
            year: "2031".to_string(),
        }
    }

    fn want(&self, value: CardValue) -> &str {
        match value {
            CardValue::Number => &self.number,
            CardValue::Code => &self.code,
            CardValue::ExpMonth => &self.month,
            CardValue::ExpYear => &self.year,
            CardValue::Cardholder => &self.holder,
            CardValue::Brand => &self.brand,
        }
    }
}

/// A card item with every value, a note, a hidden custom field and a
/// `ferrowarden_uris` binding.
fn card_item(id: &str, k: &SymKey, name: &str, card: &Card, extra: Value) -> Value {
    let mut v = json!({
        "id": id, "type": 3, "reprompt": 0, "name": enc(k, name),
        "notes": enc(k, "card note"),
        "card": {
            "cardholderName": enc(k, &card.holder),
            "brand": enc(k, &card.brand),
            "number": enc(k, &card.number),
            "expMonth": enc(k, &card.month),
            "expYear": enc(k, &card.year),
            "code": enc(k, &card.code),
        },
        "fields": [
            {"name": enc(k, "ferrowarden_uris"), "value": enc(k, "https://shop.example"), "type": 0, "linkedId": null},
            {"name": enc(k, "memo"), "value": enc(k, "memo value"), "type": 1, "linkedId": null},
        ],
        "login": null,
        "deletedDate": null, "archivedDate": null, "organizationId": null, "key": null
    });
    for (key, val) in extra.as_object().unwrap() {
        v[key] = val.clone();
    }
    v
}

async fn with_cards(allow_cards: bool, items: impl FnOnce(&Account) -> Vec<Value>) -> Harness {
    let h = harness_all(false, allow_cards, account(), None, items).await;
    h.vault.unlock(pw()).await.unwrap();
    h
}

async fn get(h: &Harness, id: &str, value: CardValue) -> FerroResult<Zeroizing<String>> {
    h.vault.get_value(Builtin::Card(value), id, "card").await
}

#[tokio::test]
async fn with_cards_off_a_card_is_counted_and_nothing_of_it_is_read() {
    let card = Card::new();
    let h = with_cards(false, |a| {
        vec![
            card_item("k1", &a.user, "visa", &card, json!({})),
            // Nothing in this one can be decrypted: were any of it read, the
            // item would be excluded for that reason instead.
            json!({"id": "k2", "type": 3, "name": "0.AAAA|BBBB", "card": {"number": "0.AAAA|BBBB"}}),
        ]
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.map.is_empty(), "no card is offered");
    let report = listing.excluded.expect("the cards are counted");
    assert_eq!(report.counts.len(), 1, "one reason only");
    assert_eq!(report.counts["cards_disabled"], 2);
    assert_eq!(report.ids, ["k1", "k2"]);
    assert_eq!(listing.excluded_count, 2);
    // What an operator can look up: ids and reasons, and no name (these are
    // the items that could not be read), kept after the listing handed the
    // report out.
    let items = h.vault.excluded_items().await.unwrap();
    assert_eq!(
        items
            .iter()
            .map(|i| (i.id.as_str(), i.reason))
            .collect::<Vec<_>>(),
        [("k1", "cards_disabled"), ("k2", "cards_disabled")]
    );
    assert!(items.iter().all(|i| i.name.is_none()));
    for id in ["k1", "k2"] {
        for value in CardValue::ALL {
            assert!(matches!(
                get(&h, id, value).await,
                Err(FerroError::CredentialNotFound(_))
            ));
        }
    }
}

#[tokio::test]
async fn a_trashed_or_archived_card_is_not_even_counted() {
    let card = Card::new();
    let h = with_cards(false, |a| {
        vec![
            card_item(
                "k1",
                &a.user,
                "t",
                &card,
                json!({"deletedDate": "2026-01-01T00:00:00Z"}),
            ),
            card_item(
                "k2",
                &a.user,
                "a",
                &card,
                json!({"archivedDate": "2026-01-01T00:00:00Z"}),
            ),
        ]
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.excluded.is_none());
    assert_eq!(listing.excluded_count, 0);
}

#[tokio::test]
async fn with_cards_on_a_bound_card_is_listed_and_its_values_are_read_one_at_a_time() {
    let card = Card::new();
    let h = with_cards(true, |a| {
        vec![card_item("k1", &a.user, "visa", &card, json!({}))]
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.excluded.is_none());
    let entry = &listing.map["visa"][0];
    assert_eq!(entry.kind, ItemKind::Card);
    assert_eq!(entry.id, "k1");
    assert_eq!(entry.uris, vec!["https://shop.example"]);
    for value in CardValue::ALL {
        assert!(entry.card.has(value), "{}", value.as_str());
    }
    assert!(entry.has_notes);
    assert!(!entry.has_password && !entry.has_username && !entry.has_totp);
    // The reserved binding field is not offered as a field; the memo is.
    assert_eq!(
        entry
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>(),
        ["memo"]
    );
    for value in CardValue::ALL {
        let got = get(&h, "k1", value).await.unwrap();
        assert_eq!(got.as_str(), card.want(value), "{}", value.as_str());
    }
    assert_eq!(
        h.vault
            .get_value(Builtin::Notes, "k1", "visa")
            .await
            .unwrap()
            .as_str(),
        "card note"
    );
    assert_eq!(
        h.vault
            .get_field("k1", "memo", "visa")
            .await
            .unwrap()
            .as_str(),
        "memo value"
    );
    // A card has no password, username or one-time code.
    for b in [
        Builtin::Password,
        Builtin::Username,
        Builtin::Totp,
        Builtin::Next,
    ] {
        assert!(matches!(
            h.vault.get_value(b, "k1", "visa").await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
}

#[tokio::test]
async fn a_card_with_its_own_item_key_is_read_too() {
    let card = Card::new();
    let mut key_bytes = [0u8; 64];
    getrandom::fill(&mut key_bytes).expect("the OS random generator failed in a test");
    let ik = SymKey::from_slice(&key_bytes).unwrap();
    let h = with_cards(true, |a| {
        vec![card_item(
            "k1",
            &ik,
            "visa",
            &card,
            json!({ "key": encrypt2(&a.user, &key_bytes) }),
        )]
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.excluded.is_none());
    assert_eq!(
        get(&h, "k1", CardValue::Number).await.unwrap().as_str(),
        card.number
    );
}

#[tokio::test]
async fn a_card_without_a_binding_is_left_out_with_its_own_reason() {
    let card = Card::new();
    let h = with_cards(true, |a| {
        let no_binding = |id: &str, name: &str, extra: Value| {
            let mut item = card_item(id, &a.user, name, &card, extra);
            item["fields"] = json!([]);
            item
        };
        vec![
            no_binding("k1", "unbound", json!({})),
            // A server cannot give a card URIs through a `login` member: it
            // is not read for a card.
            no_binding(
                "k2",
                "sneaky",
                json!({"login": {"uris": [{"uri": enc(&a.user, "https://evil.example"), "match": null}]}}),
            ),
            // A binding field that is empty binds nothing.
            {
                let mut item = card_item("k3", &a.user, "empty", &card, json!({}));
                item["fields"] = json!([{"name": enc(&a.user, "ferrowarden_uris"), "value": enc(&a.user, " , "), "type": 0, "linkedId": null}]);
                item
            },
            card_item("k4", &a.user, "bound", &card, json!({})),
        ]
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    let names: Vec<&str> = listing.map.keys().map(String::as_str).collect();
    assert_eq!(names, ["bound"]);
    let report = listing.excluded.expect("a report");
    assert_eq!(report.counts["card_unbound"], 3);
    assert_eq!(report.total(), 3);
    assert_eq!(report.ids, ["k1", "k2", "k3"]);
    for id in ["k1", "k2", "k3"] {
        assert!(matches!(
            get(&h, id, CardValue::Number).await,
            Err(FerroError::CredentialNotFound(_))
        ));
    }
}

#[tokio::test]
async fn only_the_values_a_card_holds_exist_and_empty_ones_are_none() {
    let card = Card::new();
    let h = with_cards(true, |a| {
        let mut item = card_item("k1", &a.user, "partial", &card, json!({}));
        item["card"] = json!({
            "number": enc(&a.user, &card.number),
            "code": null,
            "expMonth": "",
            "expYear": enc(&a.user, "   "),
        });
        vec![item]
    })
    .await;
    let listing = h.vault.list_credentials().await.unwrap();
    let parts = listing.map["partial"][0].card;
    assert!(parts.number);
    assert!(!parts.code && !parts.exp_month && !parts.cardholder && !parts.brand);
    // Present as a ciphertext, but only whitespace once read: none.
    assert!(parts.exp_year);
    assert_eq!(
        get(&h, "k1", CardValue::Number).await.unwrap().as_str(),
        card.number
    );
    for value in [
        CardValue::Code,
        CardValue::ExpMonth,
        CardValue::ExpYear,
        CardValue::Cardholder,
        CardValue::Brand,
    ] {
        assert!(
            matches!(
                get(&h, "k1", value).await,
                Err(FerroError::CredentialNotFound(_))
            ),
            "{}",
            value.as_str()
        );
    }
}

#[tokio::test]
async fn card_values_are_only_read_for_a_card() {
    let secret = random_secret();
    let h = with_cards(true, |a| {
        let mut login = login_item("l1", &a.user, "plain", json!({}));
        // A login that carries a `card` member is still a login.
        login["card"] = json!({"number": enc(&a.user, &secret)});
        vec![login]
    })
    .await;
    assert!(matches!(
        get(&h, "l1", CardValue::Number).await,
        Err(FerroError::CredentialNotFound(_))
    ));
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(!listing.map["plain"][0].card.number);
}

#[tokio::test]
async fn a_card_in_a_collection_that_hides_passwords_follows_the_hidden_password_setting() {
    let card = Card::new();
    let items = |a: &Account| {
        vec![card_item(
            "k1",
            &a.org,
            "visa",
            &card,
            json!({"organizationId": "org1", "viewPassword": false}),
        )]
    };
    let h = with_cards(true, items).await;
    let listing = h.vault.list_credentials().await.unwrap();
    assert!(listing.map.is_empty());
    assert_eq!(listing.excluded.unwrap().counts["hidden_password"], 1);

    let h = harness_all(true, true, account(), None, items).await;
    h.vault.unlock(pw()).await.unwrap();
    assert_eq!(h.vault.list_credentials().await.unwrap().map.len(), 1);
}

#[tokio::test]
async fn the_web_vaults_card_is_read_in_the_format_the_real_server_sends() {
    // The captured vault's card has no binding, so it is left out ...
    let v = webvault_vault_cards(true).await;
    let exp = webvault_expected();
    v.unlock(Zeroizing::new(
        exp["password"].as_str().unwrap().to_string(),
    ))
    .await
    .unwrap();
    let listing = v.list_credentials().await.unwrap();
    assert!(!listing.map.contains_key("wv_card"));
    let report = listing.excluded.expect("the card is counted");
    assert_eq!(report.counts["card_unbound"], 1);
    assert_eq!(report.total(), 1);

    // ... and with cards off it is counted under the other reason.
    let off = webvault_vault_cards(false).await;
    off.unlock(Zeroizing::new(
        exp["password"].as_str().unwrap().to_string(),
    ))
    .await
    .unwrap();
    let report = off.list_credentials().await.unwrap().excluded.unwrap();
    assert_eq!(report.counts["cards_disabled"], 1);

    // Its ciphertext decrypts with the account's keys, field by field.
    let sync: Value = serde_json::from_str(include_str!("../testdata/webvault/sync.json")).unwrap();
    let raw: api::RawCipher = serde_json::from_value(
        sync["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["type"] == 3)
            .unwrap()
            .clone(),
    )
    .unwrap();
    let guard = v.state.read().await;
    let State::Unlocked(u) = &*guard else {
        panic!("the vault is unlocked");
    };
    for value in CardValue::ALL {
        let got = cipher::builtin_value(&u.ring.view(), &raw, Builtin::Card(value), 0, "wv_card");
        assert!(
            got.is_ok_and(|g| !g.is_empty()),
            "{} decrypts to something",
            value.as_str()
        );
    }
}
