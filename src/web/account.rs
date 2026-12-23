//! Account page: passkeys, Garmin, sign out, delete account.

use axum::Form;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Html, html};
use serde::Deserialize;

use super::{AppError, AppState, CurrentUser, LOGIN_COOKIE, Nav, page, set_cookie};

pub async fn show(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> Result<Html, AppError> {
    let n = state.store.credential_ids(user)?.len();
    let garmin = state.store.garmin(user)?;
    Ok(page(
        "Account",
        Nav::Account,
        html! {
            h1 { "Account" }
            p { (n) @if n == 1 { " passkey" } @else { " passkeys" } " can sign in to this account." }
            p.hint { "Add a passkey on another device or password manager so you can't get locked out. There is no other way to recover the account." }
            button type="button" data-passkey="add" { "Add another passkey" }
            p role="alert" {}

            (super::garmin::section(garmin.as_ref()))

            h2 { "Sign out" }
            form method="post" action="/signout" { button type="submit" { "Sign out" } }

            h2 { "Delete account" }
            p { "Deletes your bows, sessions and passkey registrations from this server. Activities already imported into Garmin Connect stay there." }
            form method="post" action="/account/delete" {
                label for="confirm" { "Type DELETE to confirm" }
                input #confirm name="confirm" autocomplete="off" autocapitalize="characters" required;
                button.danger type="submit" { "Delete account and all data" }
            }
        },
    ))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct DeleteForm {
    confirm: String,
}

pub async fn delete(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Form(f): Form<DeleteForm>,
) -> Result<Response, AppError> {
    if f.confirm != "DELETE" {
        return Err(AppError::BadRequest(
            "Type DELETE (in capitals) to confirm.".into(),
        ));
    }
    state.store.delete_user(user)?;
    // A pending Garmin 2FA step holds this user's PRF output.
    super::garmin::drop_pending_mfa(&state, user);
    let clear = set_cookie(LOGIN_COOKIE, "", 0, "Lax", state.config.secure_cookies());
    Ok(([(header::SET_COOKIE, clear)], Redirect::to("/signin")).into_response())
}
