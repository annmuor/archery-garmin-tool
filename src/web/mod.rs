//! HTTP server: state, router, login cookie, origin guard, errors.

pub mod account;
pub mod auth;
pub mod bows;
pub mod garmin;
pub mod layout;
pub mod sessions;
pub mod uploader;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{FromRequestParts, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use maud::html;
use sha2::{Digest, Sha256};
use tower_http::trace::TraceLayer;
use url::Url;
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::garmin::{GarminApi, GarminClient};
use crate::model::Id;
use crate::store::{Store, StoreError};

pub use layout::{Nav, page};
pub use uploader::{Job, Uploader, prepare_store};

pub const LOGIN_COOKIE: &str = "aj_login";
pub const LOGIN_TTL_S: i64 = 90 * 24 * 3600;

pub struct Config {
    pub origin: Url,
    pub rp_id: String,
    pub invite_code: String,
}

impl Config {
    /// Plain `http` is only allowed for localhost (browsers require HTTPS for
    /// passkeys everywhere else).
    pub fn new(origin: &str, invite_code: &str) -> Result<Config, String> {
        let origin = Url::parse(origin).map_err(|e| format!("invalid origin: {e}"))?;
        let rp_id = origin.host_str().ok_or("origin has no host")?.to_string();
        let local = matches!(rp_id.as_str(), "localhost" | "127.0.0.1");
        match origin.scheme() {
            "https" => {}
            "http" if local => {}
            _ => return Err("origin must be https (http only for localhost)".into()),
        }
        if invite_code.is_empty() {
            return Err("invite code must not be empty".into());
        }
        Ok(Config {
            origin,
            rp_id,
            invite_code: invite_code.to_string(),
        })
    }

    pub fn secure_cookies(&self) -> bool {
        self.origin.scheme() == "https"
    }

    /// The value browsers send in the `Origin` header.
    pub fn origin_header(&self) -> String {
        self.origin.origin().ascii_serialization()
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub config: Arc<Config>,
    pub webauthn: Arc<Webauthn>,
    pub garmin: Arc<dyn GarminApi>,
    /// Garmin sign-ins waiting for a 2FA code, keyed by the `aj_mfa` cookie.
    /// In memory only: they hold the user's PRF output.
    pub mfa: Arc<Mutex<HashMap<Id, garmin::PendingMfa>>>,
    /// Background Garmin uploads; its worker starts on the first enqueue.
    pub uploader: Uploader,
}

pub fn new_state(store: Store, origin: &str, invite_code: &str) -> Result<AppState, String> {
    new_state_with(store, origin, invite_code, Arc::new(GarminClient::new()?))
}

/// Like [`new_state`], with the given Garmin client (tests pass a fake).
pub fn new_state_with(
    store: Store,
    origin: &str,
    invite_code: &str,
    garmin: Arc<dyn GarminApi>,
) -> Result<AppState, String> {
    let config = Config::new(origin, invite_code)?;
    let webauthn = WebauthnBuilder::new(&config.rp_id, &config.origin)
        .and_then(|b| b.rp_name("Archery Journal").build())
        .map_err(|e| format!("webauthn setup: {e}"))?;
    let uploader = Uploader::new(store.clone(), garmin.clone(), uploader::BACKOFF.to_vec());
    Ok(AppState {
        store,
        config: Arc::new(config),
        webauthn: Arc::new(webauthn),
        garmin,
        mfa: Arc::default(),
        uploader,
    })
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn token_hash(token: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// Value of the named cookie in the request's `Cookie` header(s).
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub fn set_cookie(name: &str, value: &str, max_age: i64, same_site: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; HttpOnly; SameSite={same_site}; Max-Age={max_age}{secure}")
}

/// Stores a new login for `user`; returns the `Set-Cookie` value.
pub fn start_login(store: &Store, user: Id, secure: bool) -> Result<String, StoreError> {
    let token: [u8; 32] = rand::random();
    store.put_login(token_hash(&token), user, now_unix() + LOGIN_TTL_S)?;
    Ok(set_cookie(
        LOGIN_COOKIE,
        &hex(&token),
        LOGIN_TTL_S,
        "Lax",
        secure,
    ))
}

/// The signed-in user. Requests without a valid login are redirected to /signin.
pub struct CurrentUser(pub Id);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let token = cookie(&parts.headers, LOGIN_COOKIE).and_then(unhex32);
        let Some(token) = token else {
            return Err(Redirect::to("/signin").into_response());
        };
        match state.store.login(token_hash(&token), now_unix()) {
            Ok(Some(user)) => Ok(CurrentUser(user)),
            Ok(None) => Err(Redirect::to("/signin").into_response()),
            Err(e) => Err(AppError::from(e).into_response()),
        }
    }
}

#[derive(Debug)]
pub enum AppError {
    NotFound,
    BadRequest(String),
    Forbidden,
    Internal(String),
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        AppError::Internal(e.to_string())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            AppError::NotFound => (StatusCode::NOT_FOUND, "Not found.".to_string()),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "Forbidden.".to_string()),
            AppError::Internal(m) => {
                tracing::error!("internal error: {m}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Something went wrong.".to_string(),
                )
            }
        };
        let body = page(
            "Error",
            Nav::None,
            html! { p role="alert" { (msg) } p { a href="/" { "Back" } } },
        );
        (status, body).into_response()
    }
}

/// Rejects state-changing requests from other origins.
async fn origin_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD)
        && let Some(o) = req.headers().get(header::ORIGIN)
        && o.as_bytes() != state.config.origin_header().as_bytes()
    {
        return AppError::Forbidden.into_response();
    }
    next.run(req).await
}

const APP_CSS: &str = include_str!("../../assets/app.css");
const APP_JS: &str = include_str!("../../assets/app.js");

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            ),
        ],
        body,
    )
        .into_response()
}

async fn signin_page() -> maud::Html {
    page(
        "Sign in",
        Nav::None,
        html! {
            h1 { "Archery Journal" }
            p { "Log your shooting sessions and add the bow work to Garmin Connect." }
            button.primary type="button" data-passkey="signin" { "Sign in with passkey" }
            p role="alert" {}
            p { "New here? " a href="/signup" { "Create an account" } }
        },
    )
}

async fn signout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AppError> {
    if let Some(token) = cookie(&headers, LOGIN_COOKIE).and_then(unhex32) {
        state.store.delete_login(token_hash(&token))?;
    }
    let clear = set_cookie(LOGIN_COOKIE, "", 0, "Lax", state.config.secure_cookies());
    Ok(([(header::SET_COOKIE, clear)], Redirect::to("/signin")).into_response())
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(sessions::home))
        .route("/sessions", get(sessions::list).post(sessions::create))
        .route("/sessions/{id}", get(sessions::detail))
        .route("/sessions/{id}/fit", get(sessions::download_fit))
        .route("/sessions/{id}/delete", post(sessions::delete))
        .route("/export/pending.zip", get(sessions::download_pending))
        .route("/sessions/{id}/exported", post(sessions::set_exported))
        .route("/sessions/{id}/garmin", post(sessions::send_to_garmin))
        .route("/signin", get(signin_page))
        .route("/signout", post(signout))
        .route("/signup", get(auth::signup_page))
        .route("/account", get(account::show))
        .route("/account/delete", post(account::delete))
        .route("/bows", get(bows::list).post(bows::create))
        .route("/bows/new", get(bows::new_form))
        .route("/bows/{id}", get(bows::edit_form).post(bows::update))
        .route("/bows/{id}/delete", post(bows::delete))
        .route("/auth/register/start", post(auth::register_start))
        .route("/auth/register/finish", post(auth::register_finish))
        .route("/auth/login/start", post(auth::login_start))
        .route("/auth/login/finish", post(auth::login_finish))
        .route("/auth/passkey/start", post(auth::passkey_start))
        .route("/auth/passkey/finish", post(auth::passkey_finish))
        .route("/garmin/unlock/start", post(auth::unlock_start))
        .route("/garmin/connect", post(garmin::connect))
        .route("/garmin/mfa", post(garmin::mfa))
        .route("/garmin/disconnect", post(garmin::disconnect))
        .route(
            "/static/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/static/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .layer(middleware::from_fn_with_state(state.clone(), origin_guard))
        .layer(
            // Logs method, route template and status only: no IPs, headers or ids.
            TraceLayer::new_for_http()
                .make_span_with(|req: &Request| {
                    let path = req
                        .extensions()
                        .get::<MatchedPath>()
                        .map(|p| p.as_str().to_owned())
                        .unwrap_or_else(|| "<unmatched>".into());
                    tracing::info_span!("http", method = %req.method(), path)
                })
                .on_response(
                    tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO),
                ),
        )
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// app.js hardcodes the PRF input; it must be `vault::prf_input()` or
    /// every wrap would be made under a key the server never expects.
    #[test]
    fn js_prf_constant_matches() {
        let want = format!(
            "const PRF_INPUT_HEX = '{}';",
            hex(&crate::vault::prf_input())
        );
        assert!(APP_JS.contains(&want), "app.js must contain: {want}");
    }
}
