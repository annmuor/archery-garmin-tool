//! Log, view, list and delete sessions.

use axum::Form;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::{DateTime, NaiveDateTime};
use maud::{Html, html};
use serde::Deserialize;

use super::{AppError, AppState, CurrentUser, Nav, now_unix, page};
use crate::calc::compute;
use crate::export::local_start;
use crate::fit::FitActivity;
use crate::model::{Bow, Id, Session, id_hex, new_id, parse_id};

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

fn log_form(bows: &[Bow], selected: Option<Id>, f: &SessionForm, error: Option<&str>) -> Html {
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
                form method="post" action="/sessions" data-session-form {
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
    Ok(log_form(&bows, last, &f, None))
}

pub async fn create(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Form(f): Form<SessionForm>,
) -> Result<Response, AppError> {
    let p = match parse_form(&state, user, &f) {
        Ok(p) => p,
        Err(e) => {
            let bows = state.store.bows(user)?;
            let selected = parse_id(&f.bow_id);
            return Ok((
                StatusCode::BAD_REQUEST,
                log_form(&bows, selected, &f, Some(&e)),
            )
                .into_response());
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
    Ok(Redirect::to(&format!("/sessions/{}", id_hex(session.id))).into_response())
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
                            @if s.exported_unix.is_none() { " " span.badge { "not in Garmin" } }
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
    let mut s = owned_session(&state, user, &id)?;
    s.exported_unix = match f.value.as_str() {
        "1" => Some(s.exported_unix.unwrap_or_else(now_unix)),
        "0" => None,
        _ => return Err(AppError::BadRequest("invalid value".into())),
    };
    state.store.put_session(user, &s)?;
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
    let mut s = owned_session(&state, user, &id)?;
    let bytes = crate::fit::encode(&crate::export::activity(&s));
    if s.exported_unix.is_none() {
        s.exported_unix = Some(now_unix());
        state.store.put_session(user, &s)?;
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
    for mut s in pending {
        s.exported_unix = Some(now);
        state.store.put_session(user, &s)?;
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
