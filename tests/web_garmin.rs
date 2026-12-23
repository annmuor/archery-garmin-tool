//! Connecting and disconnecting Garmin from the account page, against a
//! scripted fake Garmin.

mod web_common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use archery_journal::garmin::GarminError;
use archery_journal::garmin::fake::{FakeGarmin, FakeSignIn};
use archery_journal::store::GarminRec;
use archery_journal::vault;
use axum::http::StatusCode;
use web_common::*;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

const EMAIL: &str = "archer@example.org";
const PASSWORD: &str = "correct horse battery staple";

fn connect_body(assertion: &str) -> String {
    serde_json::json!({
        "email": EMAIL,
        "password": PASSWORD,
        "assertion": assertion,
        "prf": b64(&FAKE_PRF),
    })
    .to_string()
}

/// Unlocks with `cred` and posts `/garmin/connect`.
async fn connect(
    t: &TestApp,
    a: &Account,
    token: &mut SoftPasskey,
    cred: &[u8],
) -> (StatusCode, axum::http::HeaderMap, String) {
    let (cookies, assertion) = unlocked(t, a, token, cred).await;
    send(
        &t.app,
        post_json("/garmin/connect", Some(&cookies), &connect_body(&assertion)),
    )
    .await
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn connect_stores_encrypted_tokens() {
    let (t, fake) = test_app_fake();
    let tokens = FakeGarmin::tokens("tok-connect");
    fake.push_sign_in(Ok(FakeSignIn::Done(tokens.clone())));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;

    let (st, h, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.contains(r#""redirect":"/account""#), "{body}");
    assert!(clears_cookie(&h, "aj_cer"), "ceremony cookie cleared");
    assert_eq!(
        fake.sign_ins(),
        vec![(EMAIL.to_string(), PASSWORD.to_string())]
    );

    let rec = t.store.garmin(a.user).unwrap().expect("record stored");
    assert!(!rec.needs_reconnect);
    for secret in [
        tokens.access_token.as_bytes(),
        tokens.refresh_token.as_bytes(),
        tokens.oauth1_token.as_bytes(),
        tokens.oauth1_secret.as_bytes(),
        PASSWORD.as_bytes(),
    ] {
        assert!(!contains(&rec.blob.ct, secret), "blob leaks a secret");
    }
    assert_eq!(
        t.store.garmin_wrapped_credentials(a.user).unwrap(),
        vec![a.cred.clone()]
    );
    // The wrap really is under the PRF-derived key and opens the blob.
    let wrap = t.store.garmin_wrap(a.user, &a.cred).unwrap().unwrap();
    let dek = vault::unwrap_dek(&FAKE_PRF, a.user, &a.cred, &wrap).expect("wrap opens");
    let plain = vault::open_blob(&dek, a.user, &rec.blob).expect("blob opens");
    assert!(contains(&plain, tokens.access_token.as_bytes()));
}

#[tokio::test]
async fn connect_with_mfa() {
    let (t, fake) = test_app_fake();
    let tokens = FakeGarmin::tokens("tok-mfa");
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    fake.push_mfa(Ok(tokens));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;

    let (st, h, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["mfa"], true, "{body}");
    assert!(t.store.garmin(a.user).unwrap().is_none(), "no record yet");
    let set: Vec<_> = h
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    let mfa_cookie = set
        .iter()
        .find(|c| c.starts_with("aj_mfa="))
        .expect("aj_mfa cookie");
    assert!(mfa_cookie.contains("Max-Age=300"), "{mfa_cookie}");
    assert!(mfa_cookie.contains("SameSite=Strict"), "{mfa_cookie}");
    assert!(mfa_cookie.contains("HttpOnly"), "{mfa_cookie}");
    assert!(clears_cookie(&h, "aj_cer"), "ceremony cookie cleared");
    let mfa = cookie_pair(&h, "aj_mfa").unwrap();
    let cookies = format!("{}; {mfa}", a.login);

    let (st, h, body) = send(
        &t.app,
        post_json("/garmin/mfa", Some(&cookies), r#"{"code":"123456"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.contains(r#""redirect":"/account""#), "{body}");
    assert!(clears_cookie(&h, "aj_mfa"));
    assert_eq!(fake.mfa_codes(), vec!["123456".to_string()]);
    assert!(t.store.garmin(a.user).unwrap().is_some(), "record stored");
    assert_eq!(
        t.store.garmin_wrapped_credentials(a.user).unwrap(),
        vec![a.cred.clone()]
    );

    // The pending sign-in is single use.
    let (st, _, body) = send(
        &t.app,
        post_json("/garmin/mfa", Some(&cookies), r#"{"code":"123456"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("expired"), "{body}");
    assert_eq!(fake.mfa_codes().len(), 1);
}

#[tokio::test]
async fn mfa_pending_is_bound_to_its_user() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    fake.push_mfa(Ok(FakeGarmin::tokens("tok")));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let b = sign_up(&t, &mut SoftPasskey::new(true)).await;
    let (_, h, _) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    let mfa = cookie_pair(&h, "aj_mfa").unwrap();

    let other = format!("{}; {mfa}", b.login);
    let (st, _, body) = send(
        &t.app,
        post_json("/garmin/mfa", Some(&other), r#"{"code":"1"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("expired"), "{body}");
    assert!(t.store.garmin(b.user).unwrap().is_none());
    assert!(fake.mfa_codes().is_empty());

    // Still usable by its owner.
    let own = format!("{}; {mfa}", a.login);
    let (st, _, body) = send(
        &t.app,
        post_json("/garmin/mfa", Some(&own), r#"{"code":"1"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn expired_mfa_entries_are_dropped() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (_, h, _) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert!(cookie_pair(&h, "aj_mfa").is_some());
    let now = archery_journal::web::now_unix();
    assert_eq!(archery_journal::web::garmin::purge_mfa(&t.state, now), 0);
    assert_eq!(
        archery_journal::web::garmin::purge_mfa(&t.state, now + 301),
        1
    );
    let cookies = format!("{}; {}", a.login, cookie_pair(&h, "aj_mfa").unwrap());
    let (st, _, _) = send(
        &t.app,
        post_json("/garmin/mfa", Some(&cookies), r#"{"code":"1"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn connect_bad_password_shows_message_and_stores_nothing() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Err(GarminError::BadCredentials));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (st, h, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("Garmin rejected the email or password."),
        "{body}"
    );
    assert!(clears_cookie(&h, "aj_cer"));
    assert!(cookie_pair(&h, "aj_mfa").is_none());
    assert!(t.store.garmin(a.user).unwrap().is_none());
    assert!(
        t.store
            .garmin_wrapped_credentials(a.user)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn garmin_errors_map_to_messages() {
    for (err, msg) in [
        (
            GarminError::Blocked,
            "Garmin asked for a check we can't do automatically. Try again later.",
        ),
        (GarminError::Transient, "Couldn't reach Garmin. Try again."),
        (GarminError::Protocol, "Couldn't reach Garmin. Try again."),
        (
            GarminError::AuthRejected,
            "Couldn't reach Garmin. Try again.",
        ),
    ] {
        let (t, fake) = test_app_fake();
        fake.push_sign_in(Err(err));
        let mut phone = SoftPasskey::new(true);
        let a = sign_up(&t, &mut phone).await;
        let (st, _, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
        assert!(st.is_client_error() || st.is_server_error(), "{err:?}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"], msg, "{err:?}");
        assert!(t.store.garmin(a.user).unwrap().is_none());
    }
}

#[tokio::test]
async fn connect_without_unlock_does_not_call_garmin() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::Done(FakeGarmin::tokens("tok"))));
    let a = sign_up(&t, &mut SoftPasskey::new(true)).await;
    let (st, _, body) = send(
        &t.app,
        post_json("/garmin/connect", Some(&a.login), &connect_body("{}")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(fake.sign_ins().is_empty());
    assert!(t.store.garmin(a.user).unwrap().is_none());
}

#[tokio::test]
async fn disconnect_removes_record_and_wraps() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::Done(FakeGarmin::tokens("tok"))));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (st, _, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(t.store.garmin(a.user).unwrap().is_some());

    let (st, h, _) = send(&t.app, post_form("/garmin/disconnect", Some(&a.login), "")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/account");
    assert!(t.store.garmin(a.user).unwrap().is_none());
    assert!(
        t.store
            .garmin_wrapped_credentials(a.user)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn disconnect_requires_sign_in() {
    let (t, _) = test_app_fake();
    let (st, h, _) = send(&t.app, post_form("/garmin/disconnect", None, "")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn reconnect_replaces_wraps() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::Done(FakeGarmin::tokens("first"))));
    fake.push_sign_in(Ok(FakeSignIn::Done(FakeGarmin::tokens("second"))));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (st, _, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    t.store.set_garmin_needs_reconnect(a.user).unwrap();

    let mut laptop = SoftPasskey::new(true);
    let (st, _, body, laptop_cred) = register(
        &t,
        &mut laptop,
        "/auth/passkey/start",
        "/auth/passkey/finish",
        "",
        Some(&a.login),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, _, body) = connect(&t, &a, &mut laptop, &laptop_cred).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    assert_eq!(
        t.store.garmin_wrapped_credentials(a.user).unwrap(),
        vec![laptop_cred.clone()],
        "only the reconnecting passkey wraps the new key"
    );
    let rec = t.store.garmin(a.user).unwrap().unwrap();
    assert!(!rec.needs_reconnect);
    let wrap = t.store.garmin_wrap(a.user, &laptop_cred).unwrap().unwrap();
    let dek = vault::unwrap_dek(&FAKE_PRF, a.user, &laptop_cred, &wrap).unwrap();
    let plain = vault::open_blob(&dek, a.user, &rec.blob).unwrap();
    assert!(contains(&plain, b"second"));
}

/// A `MakeWriter` that appends everything to a shared buffer.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn secrets_never_logged() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    // tokio::test runs on this thread, so a thread-local default sees it all.
    // Keep a second dispatcher alive first: with exactly one registered,
    // tracing-core resolves callsites that other tests' threads register
    // against *their* (empty) default and caches them as never enabled.
    static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    SECOND.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    let _guard = tracing::subscriber::set_default(subscriber);

    let (t, fake) = test_app_fake();
    let tokens = FakeGarmin::tokens("tok-secret-marker");
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    fake.push_mfa(Err(GarminError::Transient));
    fake.push_sign_in(Ok(FakeSignIn::Done(tokens.clone())));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;

    // Ends in a Garmin error at the 2FA step...
    let (st, h, _) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let cookies = format!("{}; {}", a.login, cookie_pair(&h, "aj_mfa").unwrap());
    let (st, _, _) = send(
        &t.app,
        post_json("/garmin/mfa", Some(&cookies), r#"{"code":"987654"}"#),
    )
    .await;
    assert!(!st.is_success());
    // ...and one that succeeds, so the token passes through the server.
    let (st, _, _) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK);

    let out = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        out.contains("/garmin/connect"),
        "capture must see the request logs: {out}"
    );
    let prf = b64(&FAKE_PRF);
    for secret in [
        PASSWORD,
        "987654",
        tokens.access_token.as_str(),
        tokens.refresh_token.as_str(),
        tokens.oauth1_token.as_str(),
        tokens.oauth1_secret.as_str(),
        "tok-secret-marker",
        prf.as_str(),
    ] {
        assert!(!out.contains(secret), "log contains {secret:?}:\n{out}");
    }
}

#[tokio::test]
async fn account_page_states() {
    let (t, _) = test_app_fake();
    let (user, cookie) = signed_in(&t.store);

    let off = "Garmin auto-upload sends each session to Garmin Connect when you save it. \
               Your Garmin password is not stored; the sign-in token is encrypted with your passkey, \
               and each save asks for a passkey tap. This uses Garmin's unofficial app sign-in.";
    let (st, _, body) = send(&t.app, get("/account", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains(off), "{body}");
    assert!(body.contains("data-garmin-connect"), "{body}");
    assert!(!body.contains(r#"action="/garmin/disconnect""#));
    assert!(!body.contains("Garmin auto-upload: on"));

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
    let (_, _, body) = send(&t.app, get("/account", Some(&cookie))).await;
    assert!(body.contains("Garmin auto-upload: on"), "{body}");
    assert!(body.contains(r#"action="/garmin/disconnect""#), "{body}");
    assert!(body.contains("Disconnect"), "{body}");
    assert!(!body.contains("data-garmin-connect"), "{body}");

    t.store.set_garmin_needs_reconnect(user).unwrap();
    let (_, _, body) = send(&t.app, get("/account", Some(&cookie))).await;
    assert!(
        body.contains("Garmin signed you out. Sign in again to resume auto-upload."),
        "{body}"
    );
    assert!(body.contains("data-garmin-connect"), "{body}");
    assert!(!body.contains("Garmin auto-upload: on"), "{body}");
}
