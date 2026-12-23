//! Shared helpers for the HTTP tests.
#![allow(dead_code)]

use std::sync::Arc;

use archery_journal::garmin::GarminApi;
use archery_journal::garmin::fake::FakeGarmin;
use archery_journal::model::Id;
use archery_journal::store::Store;
use archery_journal::web::{self, AppState};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use http_body_util::BodyExt;
use tower::ServiceExt;
use url::Url;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::{AuthenticatorBackend, WebauthnAuthenticator};
use webauthn_rs_proto::{CreationChallengeResponse, RequestChallengeResponse};

pub const ORIGIN: &str = "http://localhost:8080";
pub const INVITE: &str = "letmein";

pub struct TestApp {
    pub app: Router,
    pub store: Store,
    pub state: AppState,
    _file: tempfile::NamedTempFile,
}

pub fn test_app() -> TestApp {
    let file = tempfile::NamedTempFile::new().unwrap();
    let store = Store::open(file.path()).unwrap();
    let state = web::new_state(store.clone(), ORIGIN, INVITE).unwrap();
    TestApp {
        app: web::app(state.clone()),
        store,
        state,
        _file: file,
    }
}

/// A test app whose Garmin calls go to `garmin`.
pub fn test_app_with(garmin: Arc<dyn GarminApi>) -> TestApp {
    let file = tempfile::NamedTempFile::new().unwrap();
    let store = Store::open(file.path()).unwrap();
    let state = web::new_state_with(store.clone(), ORIGIN, INVITE, garmin).unwrap();
    TestApp {
        app: web::app(state.clone()),
        store,
        state,
        _file: file,
    }
}

/// A test app wired to a fresh scripted [`FakeGarmin`].
pub fn test_app_fake() -> (TestApp, Arc<FakeGarmin>) {
    let fake = Arc::new(FakeGarmin::new());
    (test_app_with(fake.clone()), fake)
}

/// Like [`test_app_fake`], but the upload worker retries with zero backoff.
pub fn test_app_fake_fast() -> (TestApp, Arc<FakeGarmin>) {
    let fake = Arc::new(FakeGarmin::new());
    let file = tempfile::NamedTempFile::new().unwrap();
    let store = Store::open(file.path()).unwrap();
    let mut state = web::new_state_with(store.clone(), ORIGIN, INVITE, fake.clone()).unwrap();
    state.uploader = web::Uploader::new(
        store.clone(),
        fake.clone(),
        vec![std::time::Duration::ZERO, std::time::Duration::ZERO],
    );
    let t = TestApp {
        app: web::app(state.clone()),
        store,
        state,
        _file: file,
    };
    (t, fake)
}

/// Creates a user and a login; returns the id and a `Cookie` header value.
pub fn signed_in(store: &Store) -> (Id, String) {
    let user = store.create_user(0).unwrap();
    let set_cookie = web::start_login(store, user, false).unwrap();
    (user, set_cookie.split(';').next().unwrap().to_string())
}

pub async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

pub async fn send_bytes(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body.to_vec())
}

pub fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(path);
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::empty()).unwrap()
}

/// Same-origin form POST.
pub fn post_form(path: &str, cookie: Option<&str>, form: &str) -> Request<Body> {
    let mut b = Request::post(path)
        .header("origin", ORIGIN)
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::from(form.to_string())).unwrap()
}

/// Same-origin JSON POST.
pub fn post_json(path: &str, cookie: Option<&str>, json: &str) -> Request<Body> {
    let mut b = Request::post(path)
        .header("origin", ORIGIN)
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::from(json.to_string())).unwrap()
}

pub fn location(h: &HeaderMap) -> &str {
    h.get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

// ---------- passkeys (webauthn-rs software authenticator) ----------
//
// The soft token can't make discoverable credentials or return a user
// handle, so these relax the resident-key flag on the options they receive
// and fill in `userHandle` afterwards; the user handle is not covered by the
// signature, so the server still verifies a real signature.

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// `name=value` of a cookie the response sets (not one it clears).
pub fn cookie_pair(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|c| c.starts_with(&format!("{name}=")) && !c.contains("Max-Age=0"))
        .map(|c| c.split(';').next().unwrap().to_string())
}

/// True if the response clears the named cookie.
pub fn clears_cookie(h: &HeaderMap, name: &str) -> bool {
    h.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .any(|c| c.starts_with(&format!("{name}=;")) && c.contains("Max-Age=0"))
}

/// Runs a registration ceremony (`start`/`finish` paths) with `token`.
/// Returns the finish response and the new credential's raw id.
pub async fn register(
    t: &TestApp,
    token: &mut impl AuthenticatorBackend,
    start: &str,
    finish: &str,
    start_body: &str,
    login: Option<&str>,
) -> (StatusCode, HeaderMap, String, Vec<u8>) {
    let (st, h, body) = send(&t.app, post_json(start, login, start_body)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let cer = cookie_pair(&h, "aj_cer").unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&body).unwrap();
    v["publicKey"]["authenticatorSelection"]["requireResidentKey"] = false.into();
    v["publicKey"]["authenticatorSelection"]["residentKey"] = "discouraged".into();
    let ccr: CreationChallengeResponse = serde_json::from_value(v).unwrap();
    let cred = token
        .do_registration(Url::parse(ORIGIN).unwrap(), ccr)
        .unwrap();
    let raw_id = cred.raw_id.to_vec();
    let cookies = match login {
        Some(l) => format!("{l}; {cer}"),
        None => cer,
    };
    let (st, h, body) = send(
        &t.app,
        post_json(
            finish,
            Some(&cookies),
            &serde_json::to_string(&cred).unwrap(),
        ),
    )
    .await;
    (st, h, body, raw_id)
}

pub async fn sign_in(
    t: &TestApp,
    token: &mut SoftPasskey,
    cred_id: &[u8],
    user: u128,
) -> (StatusCode, HeaderMap, String) {
    let (st, h, body) = send(&t.app, post_json("/auth/login/start", None, "")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let cer = cookie_pair(&h, "aj_cer").unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&body).unwrap();
    v["publicKey"]["allowCredentials"] =
        serde_json::json!([{ "type": "public-key", "id": b64(cred_id) }]);
    let rcr: RequestChallengeResponse = serde_json::from_value(v).unwrap();
    let assertion = token
        .do_authentication(Url::parse(ORIGIN).unwrap(), rcr)
        .unwrap();
    let mut a = serde_json::to_value(&assertion).unwrap();
    a["response"]["userHandle"] = b64(&user.to_be_bytes()).into();
    send(
        &t.app,
        post_json("/auth/login/finish", Some(&cer), &a.to_string()),
    )
    .await
}

/// What a browser would report as the PRF output. The server cannot check it
/// against anything, by design; it only passes it on.
pub const FAKE_PRF: [u8; 32] = [7; 32];

pub struct Account {
    pub user: u128,
    pub login: String,
    pub cred: Vec<u8>,
}

pub async fn sign_up(t: &TestApp, token: &mut impl AuthenticatorBackend) -> Account {
    let invite = format!(r#"{{"invite":"{INVITE}"}}"#);
    let (st, h, body, cred) = register(
        t,
        token,
        "/auth/register/start",
        "/auth/register/finish",
        &invite,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (user, _) = t.store.credential(&cred).unwrap().unwrap();
    Account {
        user,
        login: cookie_pair(&h, "aj_login").unwrap(),
        cred,
    }
}

/// Starts an unlock; returns the ceremony cookie headers and the options.
pub async fn unlock_start(
    t: &TestApp,
    a: &Account,
    purpose: &str,
) -> (HeaderMap, serde_json::Value) {
    let (st, h, body) = send(
        &t.app,
        post_json(
            "/garmin/unlock/start",
            Some(&a.login),
            &format!(r#"{{"purpose":"{purpose}"}}"#),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        cookie_pair(&h, "aj_cer").unwrap().parse().unwrap(),
    );
    (headers, serde_json::from_str(&body).unwrap())
}

/// Signs the unlock challenge with `token`'s credential `cred_id`.
pub fn sign(
    token: &mut impl AuthenticatorBackend,
    opts: &serde_json::Value,
    cred_id: &[u8],
) -> String {
    let mut v = opts.clone();
    v["publicKey"]["allowCredentials"] =
        serde_json::json!([{ "type": "public-key", "id": b64(cred_id) }]);
    let rcr: RequestChallengeResponse = serde_json::from_value(v).unwrap();
    let assertion = token
        .do_authentication(Url::parse(ORIGIN).unwrap(), rcr)
        .unwrap();
    serde_json::to_string(&assertion).unwrap()
}

/// A full unlock (purpose `connect`) by `token`'s credential `cred_id`:
/// returns the `Cookie` header (login + ceremony) and the signed assertion,
/// ready for an endpoint that takes `{ assertion, prf }`.
pub async fn unlocked(
    t: &TestApp,
    a: &Account,
    token: &mut impl AuthenticatorBackend,
    cred_id: &[u8],
) -> (String, String) {
    unlocked_for(t, a, token, cred_id, "connect").await
}

/// Like [`unlocked`] with the given purpose (`connect` or `use`).
pub async fn unlocked_for(
    t: &TestApp,
    a: &Account,
    token: &mut impl AuthenticatorBackend,
    cred_id: &[u8],
    purpose: &str,
) -> (String, String) {
    let (headers, opts) = unlock_start(t, a, purpose).await;
    let cer = headers.get("cookie").unwrap().to_str().unwrap();
    let cookies = format!("{}; {cer}", a.login);
    (cookies, sign(token, &opts, cred_id))
}
