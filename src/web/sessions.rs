//! Log, view, list and delete sessions.

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse, Redirect, Response};
use chrono::{DateTime, NaiveDateTime};
use maud::{Html, html};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::auth::{ceremony_clear_cookie, verify_unlock};
use super::uploader::sending_is_stale;
use super::{AppError, AppState, CurrentUser, Job, Nav, now_unix, page};
use crate::calc::compute;
use crate::export::local_start;
use crate::fit::FitActivity;
use crate::model::{Bow, GarminStatus, Id, NotSentReason, Session, id_hex, new_id, parse_id};
use crate::vault::{self, Dek};

const END_SIZES: [u32; 3] = [3, 6, 12];
const MAX_OFFSET_MIN: i32 = 14 * 60;
const MAX_END_SIZE: u32 = 100;

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct SessionForm {
    pub bow_id: String,
    pub start: String,
    pub utc_offset_min: String,
    pub end_size: String,
    pub end_size_custom: String,
    pub shots: String,
    pub duration_min: String,
    /// Passkey assertion (JSON) from the unlock for Garmin; empty if none.
    pub unlock: String,
    /// The unlock's PRF output (base64url); empty if none. Key material.
    pub prf: String,
}

fn fmt_num(v: f64) -> String {
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

struct Parsed {
    bow: Bow,
    start_unix: i64,
    utc_offset_min: i32,
    end_size: u32,
    shots: u32,
    duration_s: u32,
}

fn parse_form(state: &AppState, user: Id, f: &SessionForm) -> Result<Parsed, String> {
    let bow = parse_id(&f.bow_id)
        .and_then(|id| state.store.bow(user, id).ok().flatten())
        .ok_or("choose a bow")?;
    let shots: u32 = f
        .shots
        .trim()
        .parse()
        .map_err(|_| "shots must be a whole number")?;
    if shots == 0 {
        return Err("shots must be at least 1".into());
    }
    let end_size: u32 = if f.end_size == "custom" {
        f.end_size_custom.trim()
    } else {
        f.end_size.trim()
    }
    .parse()
    .map_err(|_| "end size must be a whole number")?;
    if !(1..=MAX_END_SIZE).contains(&end_size) {
        return Err(format!("end size must be between 1 and {MAX_END_SIZE}"));
    }
    let utc_offset_min: i32 = f
        .utc_offset_min
        .trim()
        .parse()
        .map_err(|_| "time zone offset is missing or invalid")?;
    if !(-MAX_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&utc_offset_min) {
        return Err("time zone offset is out of range".into());
    }
    let start = f.start.trim();
    let local = NaiveDateTime::parse_from_str(start, "%Y-%m-%dT%H:%M")
        .or_else(|_| NaiveDateTime::parse_from_str(start, "%Y-%m-%dT%H:%M:%S"))
        .map_err(|_| "start date and time are invalid")?;
    let start_unix = local.and_utc().timestamp() - i64::from(utc_offset_min) * 60;
    let duration_min: u32 = match f.duration_min.trim() {
        "" => shots,
        d => d
            .parse()
            .map_err(|_| "duration must be a whole number of minutes")?,
    };
    let duration_s = duration_min.saturating_mul(60);
    // Reuse the FIT checks so every stored session can be exported.
    FitActivity {
        start_unix,
        utc_offset_min,
        duration_s,
        kcal: 0,
        created_unix: now_unix(),
        serial: 1,
    }
    .validate()?;
    Ok(Parsed {
        bow,
        start_unix,
        utc_offset_min,
        end_size,
        shots,
        duration_s,
    })
}

/// `garmin`: the user has a working Garmin connection, so saving also asks
/// for a passkey tap and sends the session.
fn log_form(
    bows: &[Bow],
    selected: Option<Id>,
    f: &SessionForm,
    error: Option<&str>,
    garmin: bool,
) -> Html {
    let selected = selected.or_else(|| bows.first().map(|b| b.id));
    let sel_bow = bows.iter().find(|b| Some(b.id) == selected);
    let end_size: String = if f.end_size.is_empty() {
        sel_bow.map(|b| b.last_end_size).unwrap_or(6).to_string()
    } else if f.end_size == "custom" {
        f.end_size_custom.clone()
    } else {
        f.end_size.clone()
    };
    let is_chip = END_SIZES.iter().any(|n| n.to_string() == end_size);
    page(
        "Log session",
        Nav::Log,
        html! {
            h1 { "Log session" }
            @if bows.is_empty() {
                p { "Add a bow first; sessions are calculated from its profile." }
                a.button.primary href="/bows/new" { "Add bow" }
            } @else {
                form method="post" action="/sessions" data-session-form data-garmin[garmin] {
                    p role="alert" { @if let Some(e) = error { (e) } }
                    label for="bow_id" { "Bow" }
                    select #bow_id name="bow_id" {
                        @for b in bows {
                            option value=(id_hex(b.id)) selected[Some(b.id) == selected]
                                data-params=(serde_json::to_string(&b.params).unwrap_or_default())
                                data-end-size=(b.last_end_size) { (b.name) }
                        }
                    }

                    label for="start" { "When" }
                    input #start name="start" type="datetime-local" value=(f.start) required data-default-now[f.start.is_empty()];
                    input type="hidden" name="utc_offset_min" value=(f.utc_offset_min);

                    label { "Arrows per end" }
                    div.chips {
                        @for n in END_SIZES {
                            label { input type="radio" name="end_size" value=(n) checked[n.to_string() == end_size]; span { (n) } }
                        }
                        label { input type="radio" name="end_size" value="custom" checked[!is_chip]; span { "Other" } }
                        input.custom name="end_size_custom" inputmode="numeric" aria-label="Arrows per end"
                            value=(if is_chip { String::new() } else { end_size.clone() });
                    }

                    label for="shots" { "Shots" }
                    div.stepper {
                        button type="button" data-step="-1" aria-label="One end less" { "−" }
                        input #shots name="shots" inputmode="numeric" value=(f.shots) placeholder="0" required;
                        button type="button" data-step="1" aria-label="One end more" { "+" }
                    }

                    label for="duration_min" { "Duration (minutes)" }
                    input #duration_min name="duration_min" inputmode="numeric" value=(f.duration_min) placeholder="1 per shot";

                    p.preview data-preview aria-live="polite" { "" }
                    @if garmin {
                        // Filled by app.js right before submitting; never echoed back.
                        input type="hidden" name="unlock" value="";
                        input type="hidden" name="prf" value="";
                        p.hint { "Saving also sends to Garmin (passkey tap)." }
                    }
                    button.primary type="submit" { "Save" }
                }
            }
        },
    )
}

/// Bows with the one used in the most recent session selected.
fn bows_and_last(state: &AppState, user: Id) -> Result<(Vec<Bow>, Option<Id>), AppError> {
    let bows = state.store.bows(user)?;
    let last = state
        .store
        .sessions(user)?
        .into_iter()
        .max_by_key(|s| s.created_unix)
        .map(|s| s.bow_id)
        .filter(|id| bows.iter().any(|b| b.id == *id));
    Ok((bows, last))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct HomeQuery {
    bow: String,
}

pub async fn home(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Query(q): Query<HomeQuery>,
) -> Result<Html, AppError> {
    let (bows, last) = bows_and_last(&state, user)?;
    // `?bow=` (e.g. right after adding a bow) wins if it is one of the user's.
    let last = parse_id(&q.bow)
        .filter(|id| bows.iter().any(|b| b.id == *id))
        .or(last);
    let now = DateTime::from_timestamp(now_unix(), 0).unwrap_or_default();
    let f = SessionForm {
        start: now.format("%Y-%m-%dT%H:%M").to_string(),
        utc_offset_min: "0".into(),
        ..Default::default()
    };
    Ok(log_form(
        &bows,
        last,
        &f,
        None,
        garmin_usable(&state, user)?,
    ))
}

/// Connected to Garmin and not flagged as signed out.
fn garmin_usable(state: &AppState, user: Id) -> Result<bool, AppError> {
    Ok(state
        .store
        .garmin(user)?
        .is_some_and(|r| !r.needs_reconnect))
}

/// The Garmin data key from a form's unlock, or why there is none.
fn unlock_dek(
    state: &AppState,
    headers: &HeaderMap,
    user: Id,
    unlock: &str,
    prf: &str,
) -> Result<Dek, NotSentReason> {
    // Verified first even when it can't be used: the ceremony is single use.
    let unlocked = (!unlock.is_empty() || !prf.is_empty())
        .then(|| verify_unlock(state, headers, user, unlock, prf));
    let rec = match state.store.garmin(user) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(NotSentReason::NeedsReconnect),
        Err(_) => {
            tracing::error!("garmin: could not read the connection");
            return Err(NotSentReason::GaveUp);
        }
    };
    if rec.needs_reconnect {
        return Err(NotSentReason::NeedsReconnect);
    }
    let unlocked = match unlocked {
        None => return Err(NotSentReason::NoUnlock),
        Some(Err(_)) => {
            tracing::info!("garmin: unlock not accepted");
            return Err(NotSentReason::NoUnlock);
        }
        Some(Ok(u)) => u,
    };
    let wrap = match state.store.garmin_wrap(user, &unlocked.cred_id) {
        Ok(Some(w)) => w,
        Ok(None) => return Err(NotSentReason::PasskeyNotLinked),
        Err(_) => {
            tracing::error!("garmin: could not read the key wrap");
            return Err(NotSentReason::GaveUp);
        }
    };
    vault::unwrap_dek(&unlocked.prf, user, &unlocked.cred_id, &wrap)
        .ok_or(NotSentReason::PasskeyNotLinked)
}

/// Unlocks the Garmin key with the passkey assertion and PRF output from a
/// form and queues the upload of `session`. Never fails: the outcome is the
/// returned status, which is also stored on the session (`Sending` is stored
/// before the job is queued, so the worker's result is never overwritten).
pub fn start_upload(
    state: &AppState,
    headers: &HeaderMap,
    user: Id,
    session: Id,
    unlock: &str,
    prf: &str,
) -> GarminStatus {
    let st = match unlock_dek(state, headers, user, unlock, prf) {
        Ok(dek) => {
            let sending = GarminStatus::Sending {
                since_unix: now_unix(),
            };
            match state.store.set_session_garmin(user, session, &sending) {
                Ok(true) => {
                    state.uploader.enqueue(Job { user, session, dek });
                    return sending;
                }
                // The session is gone; there is nothing to send or mark.
                Ok(false) => return sending,
                Err(_) => {
                    tracing::error!("garmin: could not mark the session sending");
                    GarminStatus::NotSent {
                        reason: NotSentReason::GaveUp,
                    }
                }
            }
        }
        Err(reason) => GarminStatus::NotSent { reason },
    };
    if state.store.set_session_garmin(user, session, &st).is_err() {
        tracing::error!("garmin: could not save the session status");
    }
    st
}

/// Adds the clearing of the (single-use) unlock ceremony cookie when the
/// request carried an unlock.
fn clear_ceremony(state: &AppState, had_unlock: bool, resp: impl IntoResponse) -> Response {
    if had_unlock {
        (
            AppendHeaders([(header::SET_COOKIE, ceremony_clear_cookie(state))]),
            resp,
        )
            .into_response()
    } else {
        resp.into_response()
    }
}

pub async fn create(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    Form(mut f): Form<SessionForm>,
) -> Result<Response, AppError> {
    let unlock = std::mem::take(&mut f.unlock);
    let prf = Zeroizing::new(std::mem::take(&mut f.prf));
    let had_unlock = !unlock.is_empty() || !prf.is_empty();
    let p = match parse_form(&state, user, &f) {
        Ok(p) => p,
        Err(e) => {
            let bows = state.store.bows(user)?;
            let selected = parse_id(&f.bow_id);
            let garmin = garmin_usable(&state, user)?;
            return Ok(clear_ceremony(
                &state,
                had_unlock,
                (
                    StatusCode::BAD_REQUEST,
                    log_form(&bows, selected, &f, Some(&e), garmin),
                ),
            ));
        }
    };
    let now = now_unix();
    let session = Session {
        id: new_id(),
        bow_id: p.bow.id,
        bow_name: p.bow.name.clone(),
        params: p.bow.params.clone(),
        start_unix: p.start_unix,
        utc_offset_min: p.utc_offset_min,
        duration_s: p.duration_s,
        end_size: p.end_size,
        shots: p.shots,
        result: compute(&p.bow.params, p.shots),
        created_unix: now,
        exported_unix: None,
        garmin: None,
    };
    state.store.add_session(user, &session, p.end_size)?;
    // The session is saved; nothing about Garmin may fail the request now.
    match state.store.garmin(user) {
        Ok(Some(_)) => {
            start_upload(&state, &headers, user, session.id, &unlock, &prf);
        }
        Ok(None) => {}
        Err(_) => tracing::error!("garmin: could not start upload"),
    }
    let to = Redirect::to(&format!("/sessions/{}", id_hex(session.id)));
    Ok(clear_ceremony(&state, had_unlock, to))
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UnlockForm {
    #[serde(default)]
    unlock: String,
    #[serde(default)]
    prf: String,
}

/// The status as shown and acted on: a `Sending` older than the retry
/// window can no longer be in flight, so it counts as not sent.
fn effective(st: &GarminStatus, now: i64) -> GarminStatus {
    match st {
        GarminStatus::Sending { since_unix } if sending_is_stale(*since_unix, now) => {
            GarminStatus::NotSent {
                reason: NotSentReason::Interrupted,
            }
        }
        other => other.clone(),
    }
}

/// Sessions that may be (re)sent: not sent (including a stale `Sending`),
/// or logged before connecting.
fn can_send(st: &Option<GarminStatus>, now: i64) -> bool {
    match st {
        None => true,
        Some(st) => matches!(effective(st, now), GarminStatus::NotSent { .. }),
    }
}

/// `POST /sessions/{id}/garmin` with `{unlock, prf}`: the "Send to Garmin"
/// button. Redirects to the session page whatever the outcome.
pub async fn send_to_garmin(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(f): Form<UnlockForm>,
) -> Result<Response, AppError> {
    let s = owned_session(&state, user, &id)?;
    let had_unlock = !f.unlock.is_empty() || !f.prf.is_empty();
    if can_send(&s.garmin, now_unix()) && state.store.garmin(user)?.is_some() {
        start_upload(&state, &headers, user, s.id, &f.unlock, &f.prf);
    }
    drop(f);
    let to = Redirect::to(&format!("/sessions/{}", id_hex(s.id)));
    Ok(clear_ceremony(&state, had_unlock, to))
}

fn garmin_chip(st: &GarminStatus, now: i64) -> Html {
    html! {
        @match effective(st, now) {
            GarminStatus::Sent { .. } => span.badge.sent { "Sent to Garmin" },
            GarminStatus::Sending { .. } => span.badge { "Sending…" },
            GarminStatus::NotSent { .. } => span.badge.warn { "Not sent" },
        }
    }
}

/// `can_send`: the Send to Garmin button is shown.
fn not_sent_hint(st: &GarminStatus, can_send: bool) -> Option<&'static str> {
    match st {
        GarminStatus::NotSent {
            reason: NotSentReason::NoUnlock,
        } if can_send => Some("No passkey tap — press Send to Garmin to try again."),
        GarminStatus::NotSent {
            reason: NotSentReason::PasskeyNotLinked,
        } => Some(
            "This passkey isn't linked to Garmin. Reconnect Garmin from this device on the account page.",
        ),
        GarminStatus::NotSent {
            reason: NotSentReason::NeedsReconnect,
        } => Some("Garmin signed you out — reconnect on the account page."),
        _ => None,
    }
}

fn owned_session(state: &AppState, user: Id, id: &str) -> Result<Session, AppError> {
    let id = parse_id(id).ok_or(AppError::NotFound)?;
    state.store.session(user, id)?.ok_or(AppError::NotFound)
}

fn pending_count(state: &AppState, user: Id) -> Result<usize, AppError> {
    Ok(state
        .store
        .sessions(user)?
        .iter()
        .filter(|s| s.exported_unix.is_none())
        .count())
}

pub async fn detail(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> Result<Html, AppError> {
    let s = owned_session(&state, user, &id)?;
    let r = &s.result;
    let base = format!("/sessions/{}", id_hex(s.id));
    let pending = pending_count(&state, user)?;
    let now = now_unix();
    let send = garmin_usable(&state, user)? && can_send(&s.garmin, now);
    Ok(page(
        "Session",
        Nav::Sessions,
        html! {
            h1 { (s.bow_name) " · " (s.shots) " shots" }
            p.hint { (local_start(&s).format("%a %-d %b %Y, %H:%M")) " · " (s.duration_s / 60) " min · ends of " (s.end_size) }
            div.stats {
                div.big { (r.kcal) " kcal" }
                div { (fmt_num(r.total_drawn_lb)) " lb drawn" }
                div { "hold " (fmt_num(r.hold_seconds)) " s @ " (fmt_num(r.holding_lb)) " lb" }
                div { "rig " (fmt_num(r.hold_seconds)) " s @ " (fmt_num(r.rig_kg)) " kg" }
            }
            @if let Some(g) = &s.garmin {
                p { (garmin_chip(g, now)) }
                @if let Some(h) = not_sent_hint(g, send) { p.hint { (h) } }
            }
            @if send {
                form method="post" action={ (base) "/garmin" } data-garmin="send" {
                    input type="hidden" name="unlock" value="";
                    input type="hidden" name="prf" value="";
                    button.primary type="submit" { "Send to Garmin" }
                    p role="alert" {}
                }
            }
            a.button.primary href={ (base) "/fit" } download { "Download .FIT" }
            p.hint {
                @match s.exported_unix { Some(_) => "Downloaded for Garmin.", None => "Not yet in Garmin." }
                " "
                form.inline method="post" action={ (base) "/exported" } {
                    input type="hidden" name="value" value=(if s.exported_unix.is_some() { "0" } else { "1" });
                    button type="submit" { @if s.exported_unix.is_some() { "Mark as not imported" } @else { "Mark as imported" } }
                }
            }
            @if pending > 0 {
                p { a href="/sessions?pending=1" { "Not yet in Garmin: " (pending) } }
            }
            form method="post" action={ (base) "/delete" } {
                button.danger type="submit" { "Delete session" }
            }
            p { a href="/" { "Log another session" } }
        },
    ))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ListQuery {
    pending: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Query(q): Query<ListQuery>,
) -> Result<Html, AppError> {
    let all = state.store.sessions(user)?;
    let now = now_unix();
    let pending_only = q.pending.as_deref() == Some("1");
    let pending = all.iter().filter(|s| s.exported_unix.is_none()).count();
    let shown: Vec<&Session> = all
        .iter()
        .filter(|s| !pending_only || s.exported_unix.is_none())
        .collect();
    Ok(page(
        "Sessions",
        Nav::Sessions,
        html! {
            h1 { "Sessions" }
            p.chips {
                a.button href="/sessions" { "All" }
                a.button href="/sessions?pending=1" { "Not yet in Garmin (" (pending) ")" }
            }
            @if shown.is_empty() { p { "Nothing here yet." } }
            ul.list {
                @for s in &shown {
                    li { a href={ "/sessions/" (id_hex(s.id)) } {
                        span {
                            (local_start(s).format("%-d %b %Y %H:%M")) " · " (s.bow_name)
                            @if let Some(g) = &s.garmin { " " (garmin_chip(g, now)) }
                            @else if s.exported_unix.is_none() { " " span.badge { "not in Garmin" } }
                        }
                        span.meta { (s.shots) " shots · " (s.result.kcal) " kcal" }
                    } }
                }
            }
            @if pending > 0 {
                a.button.primary href="/export/pending.zip" download { "Download all pending (.zip)" }
            }
        },
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let s = owned_session(&state, user, &id)?;
    state.store.delete_session(user, s.id)?;
    Ok(Redirect::to("/sessions").into_response())
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ExportedForm {
    value: String,
}

pub async fn set_exported(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    Form(f): Form<ExportedForm>,
) -> Result<Response, AppError> {
    let s = owned_session(&state, user, &id)?;
    // Single-field writes: a concurrent Garmin status update is kept.
    match f.value.as_str() {
        "1" => state.store.mark_exported(user, s.id, now_unix())?,
        "0" => state.store.clear_exported(user, s.id)?,
        _ => return Err(AppError::BadRequest("invalid value".into())),
    };
    Ok(Redirect::to(&format!("/sessions/{}", id_hex(s.id))).into_response())
}

fn attachment(content_type: &'static str, filename: &str, body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response()
}

/// Downloads mark sessions exported, so refuse them when a browser says the
/// request came from another site (a link or redirect elsewhere). Browsers
/// that don't send `Sec-Fetch-Site` are allowed.
fn refuse_cross_site(headers: &axum::http::HeaderMap) -> Result<(), AppError> {
    match headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        Some("cross-site") => Err(AppError::Forbidden),
        _ => Ok(()),
    }
}

/// One session's FIT file. Marks the session exported (keeps the first time).
pub async fn download_fit(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, AppError> {
    refuse_cross_site(&headers)?;
    let s = owned_session(&state, user, &id)?;
    let bytes = crate::fit::encode(&crate::export::activity(&s));
    if s.exported_unix.is_none() {
        state.store.mark_exported(user, s.id, now_unix())?;
    }
    Ok(attachment(
        "application/vnd.ant.fit",
        &crate::export::filename(&s),
        bytes,
    ))
}

/// All sessions not yet exported, as one zip; marks them exported.
pub async fn download_pending(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    headers: axum::http::HeaderMap,
) -> Result<Response, AppError> {
    refuse_cross_site(&headers)?;
    let pending: Vec<Session> = state
        .store
        .sessions(user)?
        .into_iter()
        .filter(|s| s.exported_unix.is_none())
        .collect();
    if pending.is_empty() {
        return Ok(Redirect::to("/sessions").into_response());
    }
    let bytes = crate::export::zip(&pending).map_err(|e| AppError::Internal(e.to_string()))?;
    let now = now_unix();
    for s in &pending {
        state.store.mark_exported(user, s.id, now)?;
    }
    let today = DateTime::from_timestamp(now, 0)
        .unwrap_or_default()
        .format("%Y%m%d");
    Ok(attachment(
        "application/zip",
        &format!("archery-pending-{today}.zip"),
        bytes,
    ))
}
