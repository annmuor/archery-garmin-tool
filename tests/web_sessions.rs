mod web_common;

use archery_journal::model::{Id, id_hex};
use archery_journal::store::Store;
use axum::http::StatusCode;
use web_common::*;

const COMPOUND: &str =
    "name=Hoyt&bow_type=compound&peak_lb=60&holding_lb=12&rig_weight=4&rig_unit=kg";

async fn make_bow(t: &TestApp, cookie: &str, form: &str) -> Id {
    let (st, _, body) = send(&t.app, post_form("/bows", Some(cookie), form)).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let user = t.store.login_user_for_test(cookie);
    t.store
        .bows(user)
        .unwrap()
        .into_iter()
        .find(|b| form.contains(&format!("name={}", b.name)))
        .unwrap()
        .id
}

fn session_form(bow: Id, extra: &str) -> String {
    format!(
        "bow_id={}&start=2026-12-14T10:30&utc_offset_min=120&end_size=6&shots=120{extra}",
        id_hex(bow)
    )
}

trait LoginUser {
    fn login_user_for_test(&self, cookie: &str) -> Id;
}

impl LoginUser for Store {
    fn login_user_for_test(&self, cookie: &str) -> Id {
        let hex = cookie.trim_start_matches("aj_login=");
        let token: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let token: [u8; 32] = token.try_into().unwrap();
        self.login(archery_journal::web::token_hash(&token), 0)
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn save_session_computes_server_side() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let (st, h, body) = send(
        &t.app,
        post_form("/sessions", Some(&cookie), &session_form(bow, "")),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let sessions = t.store.sessions(user).unwrap();
    assert_eq!(sessions.len(), 1);
    let s = &sessions[0];
    assert_eq!(location(&h), format!("/sessions/{}", id_hex(s.id)));
    assert_eq!(s.result.kcal, 21);
    assert_eq!(s.shots, 120);
    assert_eq!(s.utc_offset_min, 120);
    // 10:30 at UTC+2 is 08:30Z.
    assert_eq!(s.start_unix, 1_797_237_000);
    assert_eq!(s.bow_name, "Hoyt");
    assert_eq!(s.exported_unix, None);
}

#[tokio::test]
async fn save_is_post_redirect_get() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let (st, h, _) = send(
        &t.app,
        post_form("/sessions", Some(&cookie), &session_form(bow, "")),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (st, _, body) = send(&t.app, get(location(&h), Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("21 kcal"), "{body}");
    assert!(body.contains("7200 lb drawn"), "{body}");
    assert!(body.contains("hold 1800 s @ 12 lb"), "{body}");
    assert!(body.contains("rig 1800 s @ 4 kg"), "{body}");
    assert!(
        body.contains("Mon 14 Dec 2026, 10:30"),
        "local start: {body}"
    );
}

#[tokio::test]
async fn snapshot_survives_bow_edit_and_delete() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let (_, h, _) = send(
        &t.app,
        post_form("/sessions", Some(&cookie), &session_form(bow, "")),
    )
    .await;
    let detail = location(&h).to_string();
    let edited = COMPOUND
        .replace("peak_lb=60", "peak_lb=30")
        .replace("name=Hoyt", "name=Other");
    send(
        &t.app,
        post_form(&format!("/bows/{}", id_hex(bow)), Some(&cookie), &edited),
    )
    .await;
    send(
        &t.app,
        post_form(&format!("/bows/{}/delete", id_hex(bow)), Some(&cookie), ""),
    )
    .await;
    assert!(t.store.bows(user).unwrap().is_empty());
    let (st, _, body) = send(&t.app, get(&detail, Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("21 kcal") && body.contains("Hoyt"), "{body}");
}

#[tokio::test]
async fn default_duration_is_one_min_per_shot() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    send(
        &t.app,
        post_form(
            "/sessions",
            Some(&cookie),
            &session_form(bow, "&duration_min="),
        ),
    )
    .await;
    assert_eq!(t.store.sessions(user).unwrap()[0].duration_s, 120 * 60);
    send(
        &t.app,
        post_form(
            "/sessions",
            Some(&cookie),
            &session_form(bow, "&duration_min=90"),
        ),
    )
    .await;
    assert!(
        t.store
            .sessions(user)
            .unwrap()
            .iter()
            .any(|s| s.duration_s == 90 * 60)
    );
}

#[tokio::test]
async fn rejects_bad_input() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let ok = session_form(bow, "");
    for bad in [
        ok.replace("utc_offset_min=120", "utc_offset_min=900"),
        ok.replace("utc_offset_min=120", "utc_offset_min=abc"),
        ok.replace("shots=120", "shots=0"),
        ok.replace("shots=120", "shots=lots"),
        ok.replace("start=2026-12-14T10:30", "start=yesterday"),
        ok.replace("start=2026-12-14T10:30", "start=1990-01-01T10:00"),
        format!("{ok}&duration_min=0"),
        format!("{ok}&duration_min=100000"),
        ok.replace("end_size=6", "end_size=custom&end_size_custom=0"),
    ] {
        let (st, _, body) = send(&t.app, post_form("/sessions", Some(&cookie), &bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
        assert!(body.contains("role=\"alert\""), "{body}");
    }
    assert!(t.store.sessions(user).unwrap().is_empty());
}

#[tokio::test]
async fn rejects_other_users_bow() {
    let t = test_app();
    let (_, a_cookie) = signed_in(&t.store);
    let a_bow = make_bow(&t, &a_cookie, COMPOUND).await;
    let (b, b_cookie) = signed_in(&t.store);
    let (st, _, _) = send(
        &t.app,
        post_form("/sessions", Some(&b_cookie), &session_form(a_bow, "")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(t.store.sessions(b).unwrap().is_empty());
}

#[tokio::test]
async fn other_users_session_is_404() {
    let t = test_app();
    let (a, a_cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &a_cookie, COMPOUND).await;
    send(
        &t.app,
        post_form("/sessions", Some(&a_cookie), &session_form(bow, "")),
    )
    .await;
    let id = id_hex(t.store.sessions(a).unwrap()[0].id);
    let (_, b_cookie) = signed_in(&t.store);
    let (st, _, _) = send(&t.app, get(&format!("/sessions/{id}"), Some(&b_cookie))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(
        &t.app,
        post_form(&format!("/sessions/{id}/delete"), Some(&b_cookie), ""),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(
        &t.app,
        post_form(
            &format!("/sessions/{id}/exported"),
            Some(&b_cookie),
            "value=1",
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let s = &t.store.sessions(a).unwrap()[0];
    assert_eq!(s.exported_unix, None);
}

#[tokio::test]
async fn delete_and_mark_exported() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let (_, h, _) = send(
        &t.app,
        post_form("/sessions", Some(&cookie), &session_form(bow, "")),
    )
    .await;
    let detail = location(&h).to_string();
    let (st, h, _) = send(
        &t.app,
        post_form(&format!("{detail}/exported"), Some(&cookie), "value=1"),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), detail);
    assert!(t.store.sessions(user).unwrap()[0].exported_unix.is_some());
    send(
        &t.app,
        post_form(&format!("{detail}/exported"), Some(&cookie), "value=0"),
    )
    .await;
    assert!(t.store.sessions(user).unwrap()[0].exported_unix.is_none());
    let (st, h, _) = send(
        &t.app,
        post_form(&format!("{detail}/delete"), Some(&cookie), ""),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/sessions");
    assert!(t.store.sessions(user).unwrap().is_empty());
}

#[tokio::test]
async fn list_newest_first_and_pending_filter() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let older = session_form(bow, "")
        .replace("2026-12-14T10:30", "2026-12-01T09:00")
        .replace("shots=120", "shots=30");
    send(&t.app, post_form("/sessions", Some(&cookie), &older)).await;
    send(
        &t.app,
        post_form("/sessions", Some(&cookie), &session_form(bow, "")),
    )
    .await;
    let (st, _, body) = send(&t.app, get("/sessions", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    let (i_new, i_old) = (body.find("14 Dec").unwrap(), body.find("1 Dec").unwrap());
    assert!(i_new < i_old, "newest first");
    assert!(body.contains("/export/pending.zip"));
    // Mark the newer one exported; the pending filter shows only the older.
    let newer = t.store.sessions(user).unwrap()[0].id;
    send(
        &t.app,
        post_form(
            &format!("/sessions/{}/exported", id_hex(newer)),
            Some(&cookie),
            "value=1",
        ),
    )
    .await;
    let (_, _, body) = send(&t.app, get("/sessions?pending=1", Some(&cookie))).await;
    assert!(body.contains("1 Dec") && !body.contains("14 Dec"), "{body}");
}

#[tokio::test]
async fn remembers_end_size_per_bow() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let form = session_form(bow, "").replace("end_size=6", "end_size=custom&end_size_custom=4");
    let (st, _, body) = send(&t.app, post_form("/sessions", Some(&cookie), &form)).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(t.store.bow(user, bow).unwrap().unwrap().last_end_size, 4);
    assert_eq!(t.store.sessions(user).unwrap()[0].end_size, 4);
}

#[tokio::test]
async fn home_shows_log_form_with_bow_params() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    let (_, _, body) = send(&t.app, get("/", Some(&cookie))).await;
    assert!(
        body.contains(r#"href="/bows/new""#),
        "no bows → link: {body}"
    );
    assert!(!body.contains(r#"action="/sessions""#));
    make_bow(&t, &cookie, COMPOUND).await;
    let (_, _, body) = send(&t.app, get("/", Some(&cookie))).await;
    assert!(body.contains(r#"action="/sessions""#), "{body}");
    assert!(body.contains("data-params"), "{body}");
    assert!(body.contains(r#"name="utc_offset_min""#));
    assert!(body.contains(r#"name="shots""#));
}

#[tokio::test]
async fn home_selects_last_used_bow() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    let first = make_bow(&t, &cookie, "name=Aaa&bow_type=recurve&peak_lb=30").await;
    let second = make_bow(&t, &cookie, "name=Zzz&bow_type=recurve&peak_lb=40").await;
    send(
        &t.app,
        post_form("/sessions", Some(&cookie), &session_form(second, "")),
    )
    .await;
    let (_, _, body) = send(&t.app, get("/", Some(&cookie))).await;
    let sel = format!(r#"value="{}" selected"#, id_hex(second));
    assert!(body.contains(&sel), "{body}");
    assert!(!body.contains(&format!(r#"value="{}" selected"#, id_hex(first))));
}

#[tokio::test]
async fn detail_and_list_show_chips() {
    use archery_journal::model::{GarminStatus, NotSentReason};
    use archery_journal::store::GarminRec;
    use archery_journal::vault;

    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let bow = make_bow(&t, &cookie, COMPOUND).await;
    let mut ids = Vec::new();
    for _ in 0..4 {
        let (_, h, _) = send(
            &t.app,
            post_form("/sessions", Some(&cookie), &session_form(bow, "")),
        )
        .await;
        let id = location(&h).trim_start_matches("/sessions/").to_string();
        ids.push(archery_journal::model::parse_id(&id).unwrap());
    }
    // Not connected: no Garmin status and no Send button.
    let page = |id: Id| format!("/sessions/{}", id_hex(id));
    let (_, _, body) = send(&t.app, get(&page(ids[0]), Some(&cookie))).await;
    assert!(!body.contains("Send to Garmin"), "{body}");
    assert!(!body.contains("Not sent"), "{body}");

    let dek = vault::new_dek();
    let rec = GarminRec {
        blob: vault::seal_blob(&dek, user, b"{}"),
        needs_reconnect: false,
        connected_unix: 0,
    };
    let wrap = vault::wrap_dek(&FAKE_PRF, user, b"cred", &dek);
    t.store
        .put_garmin(user, &rec, &[(b"cred".to_vec(), wrap)])
        .unwrap();
    let statuses = [
        GarminStatus::Sent {
            at_unix: 1_797_237_000,
            activity_id: Some("1".into()),
        },
        // Recent: an old `Sending` is shown as not sent (retry window over).
        GarminStatus::Sending {
            since_unix: archery_journal::web::now_unix(),
        },
        GarminStatus::NotSent {
            reason: NotSentReason::NeedsReconnect,
        },
    ];
    for (id, st) in ids.iter().zip(&statuses) {
        assert!(t.store.set_session_garmin(user, *id, st).unwrap());
    }

    let (_, _, body) = send(&t.app, get("/sessions", Some(&cookie))).await;
    assert!(body.contains("Sent to Garmin"), "{body}");
    assert!(body.contains("Sending…"), "{body}");
    assert!(body.contains("Not sent"), "{body}");

    let (_, _, body) = send(&t.app, get(&page(ids[0]), Some(&cookie))).await;
    assert!(body.contains("Sent to Garmin"), "{body}");
    assert!(!body.contains(">Send to Garmin<"), "{body}");
    let (_, _, body) = send(&t.app, get(&page(ids[1]), Some(&cookie))).await;
    assert!(body.contains("Sending…"), "{body}");
    assert!(!body.contains(">Send to Garmin<"), "{body}");
    let (_, _, body) = send(&t.app, get(&page(ids[2]), Some(&cookie))).await;
    assert!(body.contains("Not sent"), "{body}");
    assert!(
        body.contains("Garmin signed you out — reconnect on the account page."),
        "{body}"
    );
    assert!(body.contains(">Send to Garmin<"), "{body}");
    assert!(body.contains("data-garmin"), "{body}");
    // Logged before connecting (no status): can still be sent.
    let (_, _, body) = send(&t.app, get(&page(ids[3]), Some(&cookie))).await;
    assert!(body.contains(">Send to Garmin<"), "{body}");
    assert!(!body.contains("Not sent"), "{body}");
}
