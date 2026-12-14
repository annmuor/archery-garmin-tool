mod web_common;

use archery_journal::model::id_hex;
use axum::http::StatusCode;
use web_common::*;

const BOW: &str = "name=R&bow_type=recurve&peak_lb=40";

async fn populate(t: &TestApp, cookie: &str) {
    send(&t.app, post_form("/bows", Some(cookie), BOW)).await;
}

#[tokio::test]
async fn account_shows_passkey_count() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    t.store.add_credential(user, b"one", b"{}").unwrap();
    t.store.add_credential(user, b"two", b"{}").unwrap();
    let (st, _, body) = send(&t.app, get("/account", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("2 passkeys"), "{body}");
    assert!(body.contains(r#"data-passkey="add""#));
    assert!(body.contains(r#"action="/account/delete""#));
}

#[tokio::test]
async fn delete_requires_confirm_word() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    for form in ["", "confirm=delete", "confirm=yes"] {
        let (st, _, _) = send(&t.app, post_form("/account/delete", Some(&cookie), form)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{form}");
    }
    assert!(t.store.user_exists(user).unwrap());
}

#[tokio::test]
async fn delete_account_removes_everything() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    t.store.add_credential(user, b"cred", b"{}").unwrap();
    populate(&t, &cookie).await;
    let bow = t.store.bows(user).unwrap()[0].id;
    let form = format!(
        "bow_id={}&start=2026-12-14T10:30&utc_offset_min=0&end_size=6&shots=6",
        id_hex(bow)
    );
    send(&t.app, post_form("/sessions", Some(&cookie), &form)).await;
    assert_eq!(t.store.sessions(user).unwrap().len(), 1);

    let (st, h, _) = send(
        &t.app,
        post_form("/account/delete", Some(&cookie), "confirm=DELETE"),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
    assert!(h["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    assert!(!t.store.user_exists(user).unwrap());
    assert!(t.store.bows(user).unwrap().is_empty());
    assert!(t.store.sessions(user).unwrap().is_empty());
    assert_eq!(t.store.credential(b"cred").unwrap(), None);
    let (st, h, _) = send(&t.app, get("/", Some(&cookie))).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn delete_leaves_other_users() {
    let t = test_app();
    let (_, a_cookie) = signed_in(&t.store);
    let (b, b_cookie) = signed_in(&t.store);
    populate(&t, &b_cookie).await;
    send(
        &t.app,
        post_form("/account/delete", Some(&a_cookie), "confirm=DELETE"),
    )
    .await;
    assert!(t.store.user_exists(b).unwrap());
    assert_eq!(t.store.bows(b).unwrap().len(), 1);
    let (st, _, _) = send(&t.app, get("/", Some(&b_cookie))).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn account_requires_login() {
    let t = test_app();
    let (st, _, _) = send(&t.app, get("/account", None)).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (st, _, _) = send(&t.app, post_form("/account/delete", None, "confirm=DELETE")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
}
