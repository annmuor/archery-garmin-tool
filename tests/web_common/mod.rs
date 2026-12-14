//! Shared helpers for the HTTP tests.
#![allow(dead_code)]

use archery_journal::model::Id;
use archery_journal::store::Store;
use archery_journal::web::{self, AppState};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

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
