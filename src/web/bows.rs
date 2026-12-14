//! Bow profiles: list, create, edit, delete.

use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Html, html};
use serde::Deserialize;

use super::{AppError, AppState, CurrentUser, Nav, page};
use crate::calc::{BowParams, BowType};
use crate::model::{Bow, Id, id_hex, new_id, parse_id};

pub const LB_TO_KG: f64 = 0.453_592_37;
const DEFAULT_DRAW_IN: f64 = 28.0;
const DEFAULT_HOLD_S: f64 = 15.0;
const DEFAULT_END_SIZE: u32 = 6;
const MAX_NAME_CHARS: usize = 60;

/// Raw form fields (strings, so bad numbers re-render the form instead of
/// failing extraction).
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct BowForm {
    pub name: String,
    pub bow_type: String,
    pub peak_lb: String,
    pub holding_lb: String,
    pub draw_length_in: String,
    pub rig_weight: String,
    pub rig_unit: String,
    pub hold_s: String,
}

impl BowForm {
    fn from_bow(b: &Bow) -> BowForm {
        let p = &b.params;
        BowForm {
            name: b.name.clone(),
            bow_type: match p.bow_type {
                BowType::Recurve => "recurve",
                BowType::Compound => "compound",
            }
            .into(),
            peak_lb: num(p.peak_lb),
            holding_lb: num(p.holding_lb),
            draw_length_in: num(p.draw_length_in),
            rig_weight: num(p.rig_kg),
            rig_unit: "kg".into(),
            hold_s: num(p.hold_s),
        }
    }
}

/// Short number formatting: 4 → "4", 3.99 → "3.99".
fn num(v: f64) -> String {
    let s = format!("{:.2}", v);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn parse_num(field: &str, s: &str, default: Option<f64>) -> Result<f64, String> {
    let s = s.trim();
    if s.is_empty() {
        return default.ok_or_else(|| format!("{field} is required"));
    }
    s.replace(',', ".")
        .parse::<f64>()
        .map_err(|_| format!("{field} must be a number"))
}

pub fn bow_from_form(f: &BowForm) -> Result<BowParams, String> {
    let bow_type = match f.bow_type.as_str() {
        "recurve" => BowType::Recurve,
        "compound" => BowType::Compound,
        _ => return Err("choose recurve or compound".into()),
    };
    let peak_lb = parse_num("peak weight", &f.peak_lb, None)?;
    let holding_lb = match bow_type {
        BowType::Recurve => peak_lb,
        BowType::Compound => parse_num("holding weight", &f.holding_lb, None)?,
    };
    let rig = parse_num("rig weight", &f.rig_weight, Some(0.0))?;
    let rig_kg = match f.rig_unit.as_str() {
        "lb" => rig * LB_TO_KG,
        _ => rig,
    };
    let p = BowParams {
        bow_type,
        peak_lb,
        holding_lb,
        draw_length_in: parse_num("draw length", &f.draw_length_in, Some(DEFAULT_DRAW_IN))?,
        rig_kg,
        hold_s: parse_num("hold time", &f.hold_s, Some(DEFAULT_HOLD_S))?,
    };
    p.validate()?;
    Ok(p)
}

fn name_from_form(f: &BowForm) -> Result<String, String> {
    let name = f.name.trim();
    if name.is_empty() {
        return Err("give the bow a name".into());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("name is longer than {MAX_NAME_CHARS} characters"));
    }
    Ok(name.to_string())
}

fn let_off_pct(f: &BowForm) -> Option<f64> {
    let peak = parse_num("", &f.peak_lb, None).ok()?;
    let hold = parse_num("", &f.holding_lb, None).ok()?;
    (peak > 0.0 && hold <= peak).then(|| ((1.0 - hold / peak) * 100.0).round())
}

fn form_page(
    title: &str,
    action: &str,
    f: &BowForm,
    error: Option<&str>,
    delete: Option<&str>,
) -> Html {
    let compound = f.bow_type == "compound";
    page(
        title,
        Nav::Bows,
        html! {
            h1 { (title) }
            form method="post" action=(action) data-bow-form {
                p role="alert" { @if let Some(e) = error { (e) } }
                label for="name" { "Name" }
                input #name name="name" value=(f.name) maxlength="60" required;

                label { "Type" }
                div.chips {
                    label { input type="radio" name="bow_type" value="recurve" checked[!compound]; span { "Recurve" } }
                    label { input type="radio" name="bow_type" value="compound" checked[compound]; span { "Compound" } }
                }

                label for="peak_lb" { "Peak draw weight (lb)" }
                input #peak_lb name="peak_lb" value=(f.peak_lb) inputmode="decimal" required;

                div data-compound-only hidden[!compound] {
                    label for="holding_lb" { "Holding weight at full draw (lb)" }
                    input #holding_lb name="holding_lb" value=(f.holding_lb) inputmode="decimal";
                    p.hint data-let-off {
                        @if let Some(l) = let_off_pct(f) { "Let-off " (l) " %" }
                    }
                }

                label for="draw_length_in" { "Draw length (inches)" }
                input #draw_length_in name="draw_length_in" value=(f.draw_length_in) inputmode="decimal" placeholder="28";

                label for="rig_weight" { "Rig weight, with stabilizers and weights" }
                div.row {
                    input #rig_weight name="rig_weight" value=(f.rig_weight) inputmode="decimal" placeholder="0";
                    select name="rig_unit" aria-label="Rig weight unit" {
                        option value="kg" selected[f.rig_unit != "lb"] { "kg" }
                        option value="lb" selected[f.rig_unit == "lb"] { "lb" }
                    }
                }

                label for="hold_s" { "Hold time per shot (seconds)" }
                input #hold_s name="hold_s" value=(f.hold_s) inputmode="decimal" placeholder="15";

                button.primary type="submit" { "Save bow" }
            }
            @if let Some(del) = delete {
                form method="post" action=(del) {
                    button.danger type="submit" { "Delete bow" }
                }
                p.hint { "Sessions already logged with this bow keep their numbers." }
            }
        },
    )
}

fn bad_form(title: &str, action: &str, f: &BowForm, msg: &str, delete: Option<&str>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        form_page(title, action, f, Some(msg), delete),
    )
        .into_response()
}

fn owned_bow(state: &AppState, user: Id, id: &str) -> Result<Bow, AppError> {
    let id = parse_id(id).ok_or(AppError::NotFound)?;
    state.store.bow(user, id)?.ok_or(AppError::NotFound)
}

pub async fn list(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> Result<Html, AppError> {
    let bows = state.store.bows(user)?;
    Ok(page(
        "Bows",
        Nav::Bows,
        html! {
            h1 { "Bows" }
            @if bows.is_empty() { p { "No bows yet." } }
            ul.list {
                @for b in &bows {
                    li { a href={ "/bows/" (id_hex(b.id)) } {
                        span { (b.name) }
                        span.meta {
                            @match b.params.bow_type {
                                BowType::Recurve => { "recurve · " (num(b.params.peak_lb)) " lb" }
                                BowType::Compound => { "compound · " (num(b.params.peak_lb)) " / " (num(b.params.holding_lb)) " lb" }
                            }
                        }
                    } }
                }
            }
            a.button.primary href="/bows/new" { "Add bow" }
        },
    ))
}

pub async fn new_form(CurrentUser(_): CurrentUser) -> Html {
    let f = BowForm {
        bow_type: "recurve".into(),
        rig_unit: "kg".into(),
        ..Default::default()
    };
    form_page("Add bow", "/bows", &f, None, None)
}

pub async fn create(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Form(f): Form<BowForm>,
) -> Result<Response, AppError> {
    let parsed = name_from_form(&f).and_then(|n| bow_from_form(&f).map(|p| (n, p)));
    let (name, params) = match parsed {
        Ok(v) => v,
        Err(e) => return Ok(bad_form("Add bow", "/bows", &f, &e, None)),
    };
    let bow = Bow {
        id: new_id(),
        name,
        params,
        last_end_size: DEFAULT_END_SIZE,
    };
    state.store.put_bow(user, &bow)?;
    // Straight to logging a session with the new bow.
    Ok(Redirect::to(&format!("/?bow={}", id_hex(bow.id))).into_response())
}

pub async fn edit_form(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> Result<Html, AppError> {
    let bow = owned_bow(&state, user, &id)?;
    let action = format!("/bows/{}", id_hex(bow.id));
    let delete = format!("{action}/delete");
    Ok(form_page(
        "Edit bow",
        &action,
        &BowForm::from_bow(&bow),
        None,
        Some(&delete),
    ))
}

pub async fn update(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
    Form(f): Form<BowForm>,
) -> Result<Response, AppError> {
    let mut bow = owned_bow(&state, user, &id)?;
    let action = format!("/bows/{}", id_hex(bow.id));
    let delete = format!("{action}/delete");
    match name_from_form(&f).and_then(|n| bow_from_form(&f).map(|p| (n, p))) {
        Ok((name, params)) => {
            bow.name = name;
            bow.params = params;
            state.store.put_bow(user, &bow)?;
            Ok(Redirect::to("/bows").into_response())
        }
        Err(e) => Ok(bad_form("Edit bow", &action, &f, &e, Some(&delete))),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let bow = owned_bow(&state, user, &id)?;
    state.store.delete_bow(user, bow.id)?;
    Ok(Redirect::to("/bows").into_response())
}
