//! Garmin connect (password once, optional 2FA code), disconnect, and the
//! account-page section.
//!
//! The password goes straight to Garmin and is dropped; the resulting tokens
//! are sealed under a fresh DEK, which is wrapped under the unlocking
//! passkey's PRF output. Nothing here logs request bodies, tokens or the PRF.

use std::sync::MutexGuard;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Html, html};
use serde::Deserialize;
use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::auth::{self, ApiError, ceremony_clear_cookie, verify_unlock};
use super::{AppError, AppState, CurrentUser, cookie, now_unix, set_cookie};
use crate::garmin::{GarminError, GarminTokens, MfaPending, SignIn};
use crate::model::{Id, id_hex, new_id, parse_id};
use crate::store::GarminRec;
use crate::vault::{self, Prf};

pub const MFA_COOKIE: &str = "aj_mfa";
pub const MFA_TTL_S: i64 = 300;

const BAD_BODY: ApiError = ApiError::new(StatusCode::BAD_REQUEST, "bad request");
const MISSING_CREDENTIALS: ApiError = ApiError::new(
    StatusCode::BAD_REQUEST,
    "Enter your Garmin email and password.",
);
const MISSING_CODE: ApiError =
    ApiError::new(StatusCode::BAD_REQUEST, "Enter the code from Garmin.");
const BAD_CREDENTIALS: ApiError = ApiError::new(
    StatusCode::BAD_REQUEST,
    "Garmin rejected the email or password.",
);
const BAD_CODE: ApiError = ApiError::new(
    StatusCode::BAD_REQUEST,
    "Garmin rejected the code. Sign in again.",
);
const BLOCKED: ApiError = ApiError::new(
    StatusCode::BAD_GATEWAY,
    "Garmin asked for a check we can't do automatically. Try again later.",
);
const UNREACHABLE: ApiError =
    ApiError::new(StatusCode::BAD_GATEWAY, "Couldn't reach Garmin. Try again.");
const INTERNAL: ApiError = ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong");

/// A Garmin sign-in waiting for its 2FA code. Deliberately no Debug: `prf`
/// is key material.
pub struct PendingMfa {
    pub user: Id,
    pub cred_id: Vec<u8>,
    pub prf: Prf,
    pub pending: MfaPending,
    pub expires_unix: i64,
}

fn connect_error(e: GarminError) -> ApiError {
    // The Display text is a fixed sentence; it never carries secrets.
    tracing::info!("garmin connect failed: {e}");
    match e {
        GarminError::BadCredentials => BAD_CREDENTIALS,
        GarminError::Blocked => BLOCKED,
        GarminError::Transient | GarminError::AuthRejected | GarminError::Protocol => UNREACHABLE,
    }
}

/// Adds `Set-Cookie` headers (appended, so none overwrites another).
fn with_cookies(resp: impl IntoResponse, cookies: &[String]) -> Response {
    let mut resp = resp.into_response();
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

fn redirect_account() -> Json<serde_json::Value> {
    Json(json!({ "redirect": "/account" }))
}

/// Seals `tokens` under a new DEK, wraps the DEK for `cred_id` and replaces
/// the user's Garmin record (and every older wrap) with it.
pub fn finish_connect(
    state: &AppState,
    user: Id,
    cred_id: &[u8],
    prf: &Prf,
    tokens: &GarminTokens,
) -> Result<(), ApiError> {
    let plain = Zeroizing::new(serde_json::to_vec(tokens).map_err(|_| INTERNAL)?);
    let dek = vault::new_dek();
    let rec = GarminRec {
        blob: vault::seal_blob(&dek, user, &plain),
        needs_reconnect: false,
        connected_unix: now_unix(),
    };
    let wrap = vault::wrap_dek(prf, user, cred_id, &dek);
    state
        .store
        .put_garmin(user, &rec, &[(cred_id.to_vec(), wrap)])?;
    Ok(())
}

fn mfa_map(state: &AppState) -> MutexGuard<'_, std::collections::HashMap<Id, PendingMfa>> {
    state.mfa.lock().unwrap_or_else(|e| e.into_inner())
}

/// Drops every pending 2FA sign-in of `user` (disconnect, account deletion).
pub fn drop_pending_mfa(state: &AppState, user: Id) {
    mfa_map(state).retain(|_, p| p.user != user);
}

/// Drops expired pending 2FA sign-ins; returns how many.
pub fn purge_mfa(state: &AppState, now: i64) -> usize {
    let mut map = mfa_map(state);
    let before = map.len();
    map.retain(|_, p| p.expires_unix > now);
    before - map.len()
}

/// Takes (single use) the pending sign-in `id` if it belongs to `user`.
fn take_mfa(state: &AppState, id: Id, user: Id, now: i64) -> Option<PendingMfa> {
    let mut map = mfa_map(state);
    map.retain(|_, p| p.expires_unix > now);
    if map.get(&id)?.user != user {
        return None;
    }
    map.remove(&id)
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ConnectBody {
    email: String,
    password: String,
    assertion: String,
    prf: String,
}

/// `POST /garmin/connect` with `{ email, password, assertion, prf }`.
pub async fn connect(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Parsed by hand: axum's rejection text could quote the body.
    let Ok(b) = serde_json::from_slice::<ConnectBody>(&body) else {
        return BAD_BODY.into_response();
    };
    drop(body);
    if b.email.trim().is_empty() || b.password.is_empty() {
        return MISSING_CREDENTIALS.into_response();
    }
    // The ceremony is single use: clear its cookie whatever happens next.
    let clear_cer = ceremony_clear_cookie(&state);
    let unlocked = match verify_unlock(&state, &headers, user, &b.assertion, &b.prf) {
        Ok(u) => u,
        Err(e) => return with_cookies(e, &[clear_cer]),
    };
    let r = state.garmin.sign_in(b.email.trim(), &b.password).await;
    drop(b); // the password is not needed past the sign-in request
    let auth::Unlocked { cred_id, prf } = unlocked;
    match r {
        Ok(SignIn::Done(tokens)) => match finish_connect(&state, user, &cred_id, &prf, &tokens) {
            Ok(()) => with_cookies(redirect_account(), &[clear_cer]),
            Err(e) => with_cookies(e, &[clear_cer]),
        },
        Ok(SignIn::NeedsMfa(pending)) => {
            let id = new_id();
            let now = now_unix();
            {
                let mut map = mfa_map(&state);
                map.retain(|_, p| p.expires_unix > now);
                map.insert(
                    id,
                    PendingMfa {
                        user,
                        cred_id,
                        prf,
                        pending,
                        expires_unix: now + MFA_TTL_S,
                    },
                );
            }
            // The entry holds the PRF: drop it at its TTL even if nothing
            // else touches the map.
            let mfa = state.mfa.clone();
            let deadline =
                tokio::time::Instant::now() + std::time::Duration::from_secs(MFA_TTL_S as u64);
            tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                mfa.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
            });
            let mfa_cookie = set_cookie(
                MFA_COOKIE,
                &id_hex(id),
                MFA_TTL_S,
                "Strict",
                state.config.secure_cookies(),
            );
            with_cookies(Json(json!({ "mfa": true })), &[mfa_cookie, clear_cer])
        }
        Err(e) => with_cookies(connect_error(e), &[clear_cer]),
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MfaBody {
    code: String,
}

/// `POST /garmin/mfa` with `{ code }` and the `aj_mfa` cookie.
pub async fn mfa(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(b) = serde_json::from_slice::<MfaBody>(&body) else {
        return BAD_BODY.into_response();
    };
    let code = b.code.trim();
    if code.is_empty() {
        return MISSING_CODE.into_response();
    }
    let clear = set_cookie(MFA_COOKIE, "", 0, "Strict", state.config.secure_cookies());
    let taken = cookie(&headers, MFA_COOKIE)
        .and_then(parse_id)
        .and_then(|id| take_mfa(&state, id, user, now_unix()));
    let Some(PendingMfa {
        cred_id,
        prf,
        pending,
        ..
    }) = taken
    else {
        return with_cookies(auth::EXPIRED, &[clear]);
    };
    let r = state.garmin.submit_mfa(pending, code).await;
    drop(b);
    match r {
        Ok(tokens) => match finish_connect(&state, user, &cred_id, &prf, &tokens) {
            Ok(()) => with_cookies(redirect_account(), &[clear]),
            Err(e) => with_cookies(e, &[clear]),
        },
        Err(GarminError::BadCredentials) => {
            tracing::info!("garmin 2FA code rejected");
            with_cookies(BAD_CODE, &[clear])
        }
        Err(e) => with_cookies(connect_error(e), &[clear]),
    }
}

/// `POST /garmin/disconnect` (form): forgets the tokens and every wrap.
/// Uploads still in flight stop, so their sessions become "Not sent".
pub async fn disconnect(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> Result<Redirect, AppError> {
    state.store.delete_garmin(user)?;
    drop_pending_mfa(&state, user);
    // One transaction, only sessions still `Sending`: a `Sent` written by
    // the worker meanwhile is kept.
    state.store.interrupt_user_uploads(user)?;
    Ok(Redirect::to("/account"))
}

const OFF_COPY: &str = "Garmin auto-upload sends each session to Garmin Connect when you save it. \
Your Garmin password is not stored; the sign-in token is encrypted with your passkey, and each \
save asks for a passkey tap. This uses Garmin's unofficial app sign-in.";

fn connect_form() -> Html {
    html! {
        form data-garmin-connect method="post" action="/garmin/connect" {
            div data-creds {
                label for="garmin-email" { "Garmin email" }
                input #garmin-email name="email" type="email" autocomplete="email" autocapitalize="off" spellcheck="false";
                label for="garmin-password" { "Garmin password" }
                input #garmin-password name="password" type="password" autocomplete="current-password";
                button.primary type="submit" { "Connect Garmin" }
            }
            div data-mfa hidden {
                label for="garmin-code" { "Code from Garmin" }
                input #garmin-code name="code" inputmode="numeric" autocomplete="one-time-code";
                p.hint { "Garmin sent a verification code to your email or phone." }
                button.primary type="submit" { "Verify code" }
            }
            p role="alert" {}
        }
    }
}

fn disconnect_form() -> Html {
    html! {
        form method="post" action="/garmin/disconnect" {
            button.danger type="submit" { "Disconnect" }
        }
    }
}

/// The Garmin part of the account page.
pub fn section(rec: Option<&GarminRec>) -> Html {
    html! {
        h2 { "Garmin Connect" }
        @match rec {
            None => {
                p { (OFF_COPY) }
                (connect_form())
            }
            Some(r) if r.needs_reconnect => {
                p { "Garmin signed you out. Sign in again to resume auto-upload." }
                (connect_form())
                (disconnect_form())
            }
            Some(_) => {
                p { "Garmin auto-upload: on" }
                (disconnect_form())
            }
        }
    }
}
