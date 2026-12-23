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

/// Flags the user's current Garmin connection as signed out.
fn flag_signed_out(store: &archery_journal::store::Store, user: archery_journal::model::Id) {
    let blob = store.garmin(user).unwrap().unwrap().blob;
    assert!(store.set_garmin_needs_reconnect(user, &blob).unwrap());
}

fn mfa_pending(t: &TestApp) -> usize {
    t.state.mfa.lock().unwrap().len()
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

#[tokio::test(start_paused = true)]
async fn pending_mfa_is_dropped_after_its_ttl() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (_, h, _) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert!(cookie_pair(&h, "aj_mfa").is_some());
    assert_eq!(mfa_pending(&t), 1);
    tokio::time::advance(std::time::Duration::from_secs(299)).await;
    tokio::task::yield_now().await;
    assert_eq!(mfa_pending(&t), 1, "still pending inside the TTL");
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(mfa_pending(&t), 0, "the PRF is not held past the TTL");
}

#[tokio::test]
async fn deleting_account_drops_pending_mfa() {
    let (t, fake) = test_app_fake();
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    fake.push_sign_in(Ok(FakeSignIn::NeedsMfa));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let mut other_phone = SoftPasskey::new(true);
    let b = sign_up(&t, &mut other_phone).await;
    connect(&t, &a, &mut phone, &a.cred.clone()).await;
    connect(&t, &b, &mut other_phone, &b.cred.clone()).await;
    assert_eq!(mfa_pending(&t), 2);
    let (st, _, _) = send(
        &t.app,
        post_form("/account/delete", Some(&a.login), "confirm=DELETE"),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let map = t.state.mfa.lock().unwrap();
    assert_eq!(map.len(), 1);
    assert!(map.values().all(|p| p.user == b.user));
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
    flag_signed_out(&t.store, a.user);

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

    flag_signed_out(&t.store, user);
    let (_, _, body) = send(&t.app, get("/account", Some(&cookie))).await;
    assert!(
        body.contains("Garmin signed you out. Sign in again to resume auto-upload."),
        "{body}"
    );
    assert!(body.contains("data-garmin-connect"), "{body}");
    assert!(!body.contains("Garmin auto-upload: on"), "{body}");
}

// ---------- upload on save, Send to Garmin ----------

use archery_journal::garmin::UploadOutcome;
use archery_journal::model::{GarminStatus, Id, NotSentReason, id_hex, parse_id};

const BOW: &str = "name=Hoyt&bow_type=compound&peak_lb=60&holding_lb=12&rig_weight=4&rig_unit=kg";

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn session_form(bow: Id, unlock: &str, prf: &str) -> String {
    format!(
        "bow_id={}&start=2026-12-14T10:30&utc_offset_min=120&end_size=6&shots=120&unlock={}&prf={}",
        id_hex(bow),
        enc(unlock),
        enc(prf)
    )
}

struct Connected {
    t: TestApp,
    fake: Arc<FakeGarmin>,
    a: Account,
    phone: SoftPasskey,
    bow: Id,
}

/// A signed-up user with Garmin connected (by `phone`) and one bow; the
/// upload worker retries with zero backoff.
async fn connected() -> Connected {
    let (t, fake) = test_app_fake_fast();
    fake.push_sign_in(Ok(FakeSignIn::Done(FakeGarmin::tokens("tok"))));
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (st, _, body) = connect(&t, &a, &mut phone, &a.cred.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, _, body) = send(&t.app, post_form("/bows", Some(&a.login), BOW)).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let bow = t.store.bows(a.user).unwrap()[0].id;
    Connected {
        t,
        fake,
        a,
        phone,
        bow,
    }
}

impl Connected {
    /// A `use` unlock by the connecting passkey: (cookies, assertion).
    async fn unlock(&mut self) -> (String, String) {
        let cred = self.a.cred.clone();
        unlocked_for(&self.t, &self.a, &mut self.phone, &cred, "use").await
    }

    async fn save(
        &self,
        cookies: &str,
        unlock: &str,
        prf: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Id) {
        let (st, h, body) = send(
            &self.t.app,
            post_form(
                "/sessions",
                Some(cookies),
                &session_form(self.bow, unlock, prf),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
        let id = location(&h)
            .strip_prefix("/sessions/")
            .and_then(parse_id)
            .unwrap_or_else(|| panic!("redirect to a session: {:?}", location(&h)));
        assert!(self.t.store.session(self.a.user, id).unwrap().is_some());
        (st, h, id)
    }

    fn status(&self, id: Id) -> Option<GarminStatus> {
        self.t
            .store
            .session(self.a.user, id)
            .unwrap()
            .unwrap()
            .garmin
    }

    /// Waits for the background worker to finish with session `id`.
    async fn settled(&self, id: Id) -> Option<GarminStatus> {
        for _ in 0..300 {
            let st = self.status(id);
            if !matches!(st, Some(GarminStatus::Sending { .. })) {
                return st;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("upload never finished");
    }
}

fn uploaded() -> Result<UploadOutcome, GarminError> {
    Ok(UploadOutcome::Uploaded {
        activity_id: Some("42".into()),
    })
}

fn not_sent(reason: NotSentReason) -> Option<GarminStatus> {
    Some(GarminStatus::NotSent { reason })
}

#[tokio::test]
async fn save_with_unlock_sends() {
    let mut c = connected().await;
    c.fake.push_upload(uploaded());
    let (cookies, assertion) = c.unlock().await;
    let (_, h, id) = c.save(&cookies, &assertion, &b64(&FAKE_PRF)).await;
    assert_eq!(location(&h), format!("/sessions/{}", id_hex(id)));
    assert!(clears_cookie(&h, "aj_cer"), "ceremony cookie cleared");
    assert!(
        cookie_pair(&h, "aj_login").is_none(),
        "login cookie untouched"
    );
    match c.settled(id).await {
        Some(GarminStatus::Sent { activity_id, .. }) => {
            assert_eq!(activity_id.as_deref(), Some("42"))
        }
        other => panic!("unexpected status {other:?}"),
    }
    let ups = c.fake.uploads();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].file_name, format!("archery-{}.fit", id_hex(id)));
    let s = c.t.store.session(c.a.user, id).unwrap().unwrap();
    assert!(
        s.exported_unix.is_some(),
        "a sent session counts as imported"
    );
}

#[tokio::test]
async fn save_without_unlock_marks_no_unlock() {
    let c = connected().await;
    let (_, h, id) = c.save(&c.a.login, "", "").await;
    assert!(!clears_cookie(&h, "aj_cer"));
    assert_eq!(c.status(id), not_sent(NotSentReason::NoUnlock));
    assert!(c.fake.uploads().is_empty());
}

#[tokio::test]
async fn save_not_connected_has_no_status() {
    let (t, fake) = test_app_fake_fast();
    let a = sign_up(&t, &mut SoftPasskey::new(true)).await;
    let (st, _, body) = send(&t.app, post_form("/bows", Some(&a.login), BOW)).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let bow = t.store.bows(a.user).unwrap()[0].id;
    let (st, _, body) = send(
        &t.app,
        post_form("/sessions", Some(&a.login), &session_form(bow, "", "")),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let s = &t.store.sessions(a.user).unwrap()[0];
    assert_eq!(s.garmin, None);
    assert!(fake.uploads().is_empty());
    // The log form has no Garmin hooks.
    let (_, _, body) = send(&t.app, get("/", Some(&a.login))).await;
    assert!(!body.contains("data-garmin"), "{body}");
    assert!(!body.contains("Saving also sends to Garmin"), "{body}");
}

#[tokio::test]
async fn log_form_offers_garmin_when_connected() {
    let c = connected().await;
    let (_, _, body) = send(&c.t.app, get("/", Some(&c.a.login))).await;
    assert!(body.contains("data-garmin"), "{body}");
    assert!(body.contains(r#"name="unlock""#), "{body}");
    assert!(body.contains(r#"name="prf""#), "{body}");
    assert!(
        body.contains("Saving also sends to Garmin (passkey tap)."),
        "{body}"
    );
}

#[tokio::test]
async fn save_with_unlinked_passkey_or_bad_prf_saves_and_hints() {
    let mut c = connected().await;
    c.fake.push_upload(uploaded());
    let (cookies, assertion) = c.unlock().await;
    // The right passkey, but a PRF output that doesn't open its wrap.
    let (_, h, id) = c.save(&cookies, &assertion, &b64(&[0xAB; 32])).await;
    assert!(clears_cookie(&h, "aj_cer"));
    assert_eq!(c.status(id), not_sent(NotSentReason::PasskeyNotLinked));
    assert!(c.fake.uploads().is_empty());
    let (st, _, body) = send(&c.t.app, get(location(&h), Some(&c.a.login))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Not sent"), "{body}");
    assert!(
        body.contains(
            "This passkey isn't linked to Garmin. Reconnect Garmin from this device on the account page."
        ),
        "{body}"
    );
}

#[tokio::test]
async fn save_twice_with_same_unlock() {
    let mut c = connected().await;
    c.fake.push_upload(uploaded());
    let (cookies, assertion) = c.unlock().await;
    let prf = b64(&FAKE_PRF);
    let (_, _, first) = c.save(&cookies, &assertion, &prf).await;
    // A replay of the same (single-use) unlock still saves, without sending.
    let (_, _, second) = c.save(&cookies, &assertion, &prf).await;
    assert_ne!(first, second);
    assert_eq!(c.t.store.sessions(c.a.user).unwrap().len(), 2);
    assert_eq!(c.status(second), not_sent(NotSentReason::NoUnlock));
    assert!(matches!(
        c.settled(first).await,
        Some(GarminStatus::Sent { .. })
    ));
    assert_eq!(c.fake.uploads().len(), 1);
}

#[tokio::test]
async fn garmin_failure_never_fails_save() {
    let mut c = connected().await;
    c.fake.push_upload(Err(GarminError::Protocol));
    let (cookies, assertion) = c.unlock().await;
    let (_, _, id) = c.save(&cookies, &assertion, &b64(&FAKE_PRF)).await;
    assert_eq!(c.settled(id).await, not_sent(NotSentReason::GaveUp));
    assert_eq!(c.fake.uploads().len(), 1);
    assert_eq!(c.t.store.sessions(c.a.user).unwrap().len(), 1);
}

#[tokio::test]
async fn save_when_signed_out_of_garmin_needs_reconnect() {
    let mut c = connected().await;
    flag_signed_out(&c.t.store, c.a.user);
    let (cookies, assertion) = c.unlock().await;
    let (_, h, id) = c.save(&cookies, &assertion, &b64(&FAKE_PRF)).await;
    assert_eq!(c.status(id), not_sent(NotSentReason::NeedsReconnect));
    assert!(c.fake.uploads().is_empty());
    let (_, _, body) = send(&c.t.app, get(location(&h), Some(&c.a.login))).await;
    assert!(
        body.contains("Garmin signed you out — reconnect on the account page."),
        "{body}"
    );
}

#[tokio::test]
async fn send_to_garmin_button_retries() {
    let mut c = connected().await;
    let (_, _, id) = c.save(&c.a.login, "", "").await;
    assert_eq!(c.status(id), not_sent(NotSentReason::NoUnlock));
    let page = format!("/sessions/{}", id_hex(id));
    let (_, _, body) = send(&c.t.app, get(&page, Some(&c.a.login))).await;
    assert!(body.contains("Send to Garmin"), "{body}");
    assert!(
        body.contains(&format!(r#"action="{page}/garmin""#)),
        "{body}"
    );

    c.fake.push_upload(uploaded());
    let (cookies, assertion) = c.unlock().await;
    let form = format!("unlock={}&prf={}", enc(&assertion), enc(&b64(&FAKE_PRF)));
    let (st, h, body) = send(
        &c.t.app,
        post_form(&format!("{page}/garmin"), Some(&cookies), &form),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location(&h), page);
    assert!(clears_cookie(&h, "aj_cer"));
    assert!(matches!(
        c.settled(id).await,
        Some(GarminStatus::Sent { .. })
    ));
    assert_eq!(c.fake.uploads().len(), 1);
    let (_, _, body) = send(&c.t.app, get(&page, Some(&c.a.login))).await;
    assert!(body.contains("Sent to Garmin"), "{body}");
    assert!(!body.contains(">Send to Garmin<"), "{body}");
}

#[tokio::test]
async fn send_to_garmin_is_owner_only() {
    let c = connected().await;
    let (_, _, id) = c.save(&c.a.login, "", "").await;
    let other = sign_up(&c.t, &mut SoftPasskey::new(true)).await;
    let (st, _, _) = send(
        &c.t.app,
        post_form(
            &format!("/sessions/{}/garmin", id_hex(id)),
            Some(&other.login),
            "unlock=&prf=",
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(c.status(id), not_sent(NotSentReason::NoUnlock));
}

#[tokio::test]
async fn disconnect_interrupts_sending_sessions() {
    let c = connected().await;
    let (_, _, id) = c.save(&c.a.login, "", "").await;
    c.t.store
        .set_session_garmin(c.a.user, id, &GarminStatus::Sending { since_unix: 1 })
        .unwrap();
    let (st, _, _) = send(
        &c.t.app,
        post_form("/garmin/disconnect", Some(&c.a.login), ""),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(c.status(id), not_sent(NotSentReason::Interrupted));
}

/// Puts session `id` in `Sending` that started `age_s` seconds ago.
fn sending_for(c: &Connected, id: Id, age_s: i64) {
    let since_unix = archery_journal::web::now_unix() - age_s;
    c.t.store
        .set_session_garmin(c.a.user, id, &GarminStatus::Sending { since_unix })
        .unwrap();
}

#[tokio::test]
async fn stale_sending_is_shown_as_not_sent() {
    let c = connected().await;
    let limit = archery_journal::web::uploader::SENDING_STALE_AFTER.as_secs() as i64;
    let (_, _, id) = c.save(&c.a.login, "", "").await;
    let page = format!("/sessions/{}", id_hex(id));

    // Inside the retry window: still sending, no button.
    sending_for(&c, id, limit - 60);
    let (_, _, body) = send(&c.t.app, get(&page, Some(&c.a.login))).await;
    assert!(body.contains("Sending…"), "{body}");
    assert!(!body.contains(">Send to Garmin<"), "{body}");
    let (_, _, body) = send(&c.t.app, get("/sessions", Some(&c.a.login))).await;
    assert!(body.contains("Sending…"), "{body}");

    // Past it: not sent, and it can be sent again.
    sending_for(&c, id, limit + 60);
    let (_, _, body) = send(&c.t.app, get(&page, Some(&c.a.login))).await;
    assert!(!body.contains("Sending…"), "{body}");
    assert!(body.contains("Not sent"), "{body}");
    assert!(body.contains(">Send to Garmin<"), "{body}");
    let (_, _, body) = send(&c.t.app, get("/sessions", Some(&c.a.login))).await;
    assert!(!body.contains("Sending…"), "{body}");
    assert!(body.contains("Not sent"), "{body}");
}

#[tokio::test]
async fn send_button_accepts_stale_sending_only() {
    let mut c = connected().await;
    let limit = archery_journal::web::uploader::SENDING_STALE_AFTER.as_secs() as i64;
    let (_, _, id) = c.save(&c.a.login, "", "").await;
    let page = format!("/sessions/{}", id_hex(id));
    c.fake.push_upload(uploaded());
    c.fake.push_upload(uploaded());

    sending_for(&c, id, limit - 60);
    let (cookies, assertion) = c.unlock().await;
    let form = format!("unlock={}&prf={}", enc(&assertion), enc(&b64(&FAKE_PRF)));
    send(
        &c.t.app,
        post_form(&format!("{page}/garmin"), Some(&cookies), &form),
    )
    .await;
    assert!(matches!(c.status(id), Some(GarminStatus::Sending { .. })));
    assert!(
        c.fake.uploads().is_empty(),
        "an upload may still be running"
    );

    sending_for(&c, id, limit + 60);
    let (cookies, assertion) = c.unlock().await;
    let form = format!("unlock={}&prf={}", enc(&assertion), enc(&b64(&FAKE_PRF)));
    send(
        &c.t.app,
        post_form(&format!("{page}/garmin"), Some(&cookies), &form),
    )
    .await;
    assert!(matches!(
        c.settled(id).await,
        Some(GarminStatus::Sent { .. })
    ));
    assert_eq!(c.fake.uploads().len(), 1);
}

#[tokio::test]
async fn no_unlock_hint_when_connected() {
    let c = connected().await;
    let (_, h, id) = c.save(&c.a.login, "", "").await;
    assert_eq!(c.status(id), not_sent(NotSentReason::NoUnlock));
    let hint = "No passkey tap — press Send to Garmin to try again.";
    let (_, _, body) = send(&c.t.app, get(location(&h), Some(&c.a.login))).await;
    assert!(body.contains(hint), "{body}");
    // Disconnected: no Send button, so no hint pointing at it.
    send(
        &c.t.app,
        post_form("/garmin/disconnect", Some(&c.a.login), ""),
    )
    .await;
    let (_, _, body) = send(&c.t.app, get(location(&h), Some(&c.a.login))).await;
    assert!(!body.contains(hint), "{body}");
}
