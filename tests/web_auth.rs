mod web_common;

use axum::http::{HeaderMap, StatusCode};
use web_common::*;

fn set_cookies(h: &HeaderMap) -> Vec<String> {
    h.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

/// `name=value` of the ceremony cookie set by a start endpoint.
fn ceremony_cookie(h: &HeaderMap) -> String {
    set_cookies(h)
        .into_iter()
        .find(|c| c.starts_with("aj_cer="))
        .expect("aj_cer cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn register_start_rejects_wrong_invite() {
    let t = test_app();
    let (st, h, body) = send(
        &t.app,
        post_json("/auth/register/start", None, r#"{"invite":"nope"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(body.contains("invalid invite code"), "{body}");
    assert!(set_cookies(&h).is_empty());
}

#[tokio::test]
async fn register_start_requires_resident_key() {
    let t = test_app();
    let (st, h, body) = send(
        &t.app,
        post_json(
            "/auth/register/start",
            None,
            &format!(r#"{{"invite":"{INVITE}"}}"#),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let sel = &v["publicKey"]["authenticatorSelection"];
    assert_eq!(sel["residentKey"], "required", "{body}");
    assert_eq!(sel["requireResidentKey"], true);
    let c = set_cookies(&h)
        .into_iter()
        .find(|c| c.starts_with("aj_cer="))
        .unwrap();
    assert!(
        c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Max-Age=300"),
        "{c}"
    );
}

#[tokio::test]
async fn register_finish_with_garbage_creates_nothing() {
    let t = test_app();
    let (_, h, _) = send(
        &t.app,
        post_json(
            "/auth/register/start",
            None,
            &format!(r#"{{"invite":"{INVITE}"}}"#),
        ),
    )
    .await;
    let cer = ceremony_cookie(&h);
    let (st, h, _) = send(
        &t.app,
        post_json("/auth/register/finish", Some(&cer), r#"{"id":"x"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(t.store.user_count().unwrap(), 0);
    assert!(
        !set_cookies(&h)
            .iter()
            .any(|c| c.starts_with("aj_login=") && !c.contains("Max-Age=0"))
    );
}

#[tokio::test]
async fn login_finish_with_garbage_is_400_without_cookie() {
    let t = test_app();
    let (st, h, body) = send(&t.app, post_json("/auth/login/start", None, "")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["publicKey"]["challenge"].is_string());
    let cer = ceremony_cookie(&h);
    let (st, h, body) = send(
        &t.app,
        post_json("/auth/login/finish", Some(&cer), r#"{"bogus":true}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("passkey not recognised"), "{body}");
    assert!(
        !set_cookies(&h)
            .iter()
            .any(|c| c.starts_with("aj_login=") && !c.contains("Max-Age=0"))
    );
    assert_eq!(t.store.user_count().unwrap(), 0);
}

#[tokio::test]
async fn ceremony_cookie_single_use() {
    let t = test_app();
    let (_, h, _) = send(&t.app, post_json("/auth/login/start", None, "")).await;
    let cer = ceremony_cookie(&h);
    let id = archery_journal::model::parse_id(cer.trim_start_matches("aj_cer=")).unwrap();
    send(
        &t.app,
        post_json("/auth/login/finish", Some(&cer), r#"{"bogus":true}"#),
    )
    .await;
    assert_eq!(
        t.store.take_ceremony(id, 0).unwrap(),
        None,
        "ceremony consumed by the first finish"
    );
    let (st, _, body) = send(
        &t.app,
        post_json("/auth/login/finish", Some(&cer), r#"{"bogus":true}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("expired"), "{body}");
}

#[tokio::test]
async fn expired_ceremony_refused() {
    let t = test_app();
    t.store.put_ceremony(77, b"{}", 1).unwrap();
    let cer = format!("aj_cer={}", archery_journal::model::id_hex(77));
    let (st, _, body) = send(
        &t.app,
        post_json("/auth/login/finish", Some(&cer), r#"{"bogus":true}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("expired"), "{body}");
}

#[tokio::test]
async fn finish_without_ceremony_cookie_refused() {
    let t = test_app();
    let (st, _, body) = send(
        &t.app,
        post_json("/auth/register/finish", None, r#"{"id":"x"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("expired"), "{body}");
}

#[tokio::test]
async fn login_ceremony_cannot_finish_registration() {
    let t = test_app();
    let (_, h, _) = send(&t.app, post_json("/auth/login/start", None, "")).await;
    let cer = ceremony_cookie(&h);
    let (st, _, _) = send(
        &t.app,
        post_json("/auth/register/finish", Some(&cer), r#"{"id":"x"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(t.store.user_count().unwrap(), 0);
}

#[tokio::test]
async fn signin_page_has_passkey_button() {
    let t = test_app();
    let (_, _, body) = send(&t.app, get("/signin", None)).await;
    assert!(body.contains(r#"data-passkey="signin""#), "{body}");
    assert!(body.contains(r#"href="/signup""#));
}

#[tokio::test]
async fn signup_page_warns_no_recovery() {
    let t = test_app();
    let (st, _, body) = send(&t.app, get("/signup", None)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("no recovery"), "{body}");
    assert!(body.contains(r#"name="invite""#));
    assert!(body.contains(r#"data-passkey="signup""#));
}

#[tokio::test]
async fn add_passkey_requires_login() {
    let t = test_app();
    let (st, h, _) = send(&t.app, post_json("/auth/passkey/start", None, "")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
    let (_, cookie) = signed_in(&t.store);
    let (st, h, body) = send(&t.app, post_json("/auth/passkey/start", Some(&cookie), "")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let cer = ceremony_cookie(&h);
    // A different user cannot finish someone else's add-passkey ceremony.
    let (_, other) = signed_in(&t.store);
    let both = format!("{other}; {cer}");
    let (st, _, _) = send(
        &t.app,
        post_json("/auth/passkey/finish", Some(&both), r#"{"id":"x"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// A well-formed assertion (not garbage) for a passkey the server doesn't
/// know, or whose user handle doesn't match its owner, is refused.
#[tokio::test]
async fn well_formed_assertion_for_unknown_or_mismatched_passkey_is_400() {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let t = test_app();
    let owner = t.store.create_user(0).unwrap();
    t.store.add_credential(owner, b"known-cred", b"{}").unwrap();
    let other = t.store.create_user(0).unwrap();
    let cases = [
        (b"unknown-cred".as_slice(), owner),
        (b"known-cred".as_slice(), other), // handle of a different user
    ];
    for (cred, handle) in cases {
        let (_, h, _) = send(&t.app, post_json("/auth/login/start", None, "")).await;
        let cer = ceremony_cookie(&h);
        let body = serde_json::json!({
            "id": b64(cred),
            "rawId": b64(cred),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": b64(&[0u8; 37]),
                "clientDataJSON": b64(br#"{"type":"webauthn.get","challenge":"x","origin":"http://localhost:8080"}"#),
                "signature": b64(&[1u8; 64]),
                "userHandle": b64(&handle.to_be_bytes()),
            }
        });
        let (st, h, text) = send(
            &t.app,
            post_json("/auth/login/finish", Some(&cer), &body.to_string()),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{text}");
        assert!(text.contains("passkey not recognised"), "{text}");
        assert!(
            !set_cookies(&h)
                .iter()
                .any(|c| c.starts_with("aj_login=") && !c.contains("Max-Age=0"))
        );
    }
    assert_eq!(t.store.user_count().unwrap(), 2);
}
