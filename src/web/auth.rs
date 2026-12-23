//! Passkey sign-up (invite only), sign-in, add-passkey and the Garmin
//! "unlock" (a passkey assertion that also yields the WebAuthn PRF output).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse, Response};
use maud::{Html, html};
use serde::{Deserialize, Serialize};
use serde_json::json;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, DiscoverableAuthentication, Passkey,
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    Uuid,
};
use zeroize::Zeroizing;

use webauthn_rs_proto::ResidentKeyRequirement;

use super::{AppState, CurrentUser, Nav, cookie, now_unix, page, set_cookie, start_login};
use crate::model::{Id, id_hex, new_id, parse_id};
use crate::vault;

const CEREMONY_COOKIE: &str = "aj_cer";
const CEREMONY_TTL_S: i64 = 300;
const USER_NAME: &str = "archery-journal";
const USER_DISPLAY_NAME: &str = "Archery Journal";

// The user id is stored as hex: serde's internally tagged enums buffer their
// content and cannot carry u128 numbers ("u128 is not supported").
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Ceremony {
    Register {
        #[serde(with = "id_hex_serde")]
        user: Id,
        state: PasskeyRegistration,
    },
    Login {
        state: DiscoverableAuthentication,
    },
    AddPasskey {
        #[serde(with = "id_hex_serde")]
        user: Id,
        state: PasskeyRegistration,
    },
    Unlock {
        #[serde(with = "id_hex_serde")]
        user: Id,
        state: PasskeyAuthentication,
    },
}

mod id_hex_serde {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(id: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::model::id_hex(*id))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let s = String::deserialize(d)?;
        crate::model::parse_id(&s).ok_or_else(|| D::Error::custom("invalid id"))
    }
}

/// JSON error for the fetch() calls from app.js.
#[derive(Debug, PartialEq, Eq)]
pub struct ApiError(StatusCode, &'static str);

impl ApiError {
    pub(crate) const fn new(status: StatusCode, message: &'static str) -> ApiError {
        ApiError(status, message)
    }

    pub fn status(&self) -> StatusCode {
        self.0
    }

    pub fn message(&self) -> &'static str {
        self.1
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<crate::store::StoreError> for ApiError {
    fn from(e: crate::store::StoreError) -> Self {
        tracing::error!("auth: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
    }
}

pub const EXPIRED: ApiError =
    ApiError(StatusCode::BAD_REQUEST, "sign-in expired, please try again");
pub const NOT_RECOGNISED: ApiError = ApiError(StatusCode::BAD_REQUEST, "passkey not recognised");
pub const NOT_CONNECTED: ApiError = ApiError(StatusCode::CONFLICT, "Garmin is not connected");
pub const NO_PASSKEY: ApiError = ApiError(StatusCode::BAD_REQUEST, "this account has no passkey");
pub const BAD_PRF: ApiError = ApiError(
    StatusCode::BAD_REQUEST,
    "this passkey did not return a usable key",
);
const INTERNAL: ApiError = ApiError(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong");
const REGISTRATION_FAILED: ApiError =
    ApiError(StatusCode::BAD_REQUEST, "passkey could not be registered");

fn ceremony_set_cookie(state: &AppState, id: Id) -> String {
    set_cookie(
        CEREMONY_COOKIE,
        &id_hex(id),
        CEREMONY_TTL_S,
        "Strict",
        state.config.secure_cookies(),
    )
}

pub(crate) fn ceremony_clear_cookie(state: &AppState) -> String {
    set_cookie(
        CEREMONY_COOKIE,
        "",
        0,
        "Strict",
        state.config.secure_cookies(),
    )
}

fn begin(state: &AppState, c: &Ceremony) -> Result<String, ApiError> {
    let id = new_id();
    let json = serde_json::to_vec(c)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong"))?;
    let now = now_unix();
    state
        .store
        .put_ceremony_at(id, &json, now + CEREMONY_TTL_S, now)?;
    Ok(ceremony_set_cookie(state, id))
}

/// Takes (single use) the ceremony named by the request's cookie.
fn take(state: &AppState, headers: &HeaderMap) -> Result<Ceremony, ApiError> {
    let id = cookie(headers, CEREMONY_COOKIE)
        .and_then(parse_id)
        .ok_or(EXPIRED)?;
    let json = state.store.take_ceremony(id, now_unix())?.ok_or(EXPIRED)?;
    serde_json::from_slice(&json).map_err(|e| {
        tracing::error!("stored ceremony does not decode: {e}");
        EXPIRED
    })
}

/// Passkey registration options that insist on a discoverable credential, so
/// sign-in works without a username.
fn registration(
    state: &AppState,
    user: Id,
    exclude: Option<Vec<CredentialID>>,
) -> Result<(CreationChallengeResponse, PasskeyRegistration), ApiError> {
    let (mut ccr, reg) = state
        .webauthn
        .start_passkey_registration(Uuid::from_u128(user), USER_NAME, USER_DISPLAY_NAME, exclude)
        .map_err(|e| {
            tracing::error!("start registration: {e}");
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
        })?;
    if let Some(sel) = ccr.public_key.authenticator_selection.as_mut() {
        sel.resident_key = Some(ResidentKeyRequirement::Required);
        sel.require_resident_key = true;
    }
    Ok((ccr, reg))
}

fn finish_registration(
    state: &AppState,
    body: &[u8],
    reg_state: &PasskeyRegistration,
) -> Result<Passkey, ApiError> {
    let cred: RegisterPublicKeyCredential =
        serde_json::from_slice(body).map_err(|_| REGISTRATION_FAILED)?;
    state
        .webauthn
        .finish_passkey_registration(&cred, reg_state)
        .map_err(|e| {
            tracing::info!("registration failed: {e}");
            REGISTRATION_FAILED
        })
}

const ALREADY_REGISTERED: ApiError = ApiError(
    StatusCode::BAD_REQUEST,
    "this passkey is already registered",
);

fn passkey_json(pk: &Passkey) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(pk)
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong"))
}

fn duplicate_to_400(e: crate::store::StoreError) -> ApiError {
    if e.is_duplicate() {
        ALREADY_REGISTERED
    } else {
        e.into()
    }
}

fn signed_in_response(state: &AppState, user: Id) -> Result<Response, ApiError> {
    let login = start_login(&state.store, user, state.config.secure_cookies())?;
    Ok((
        AppendHeaders([
            (header::SET_COOKIE, login),
            (header::SET_COOKIE, ceremony_clear_cookie(state)),
        ]),
        Json(json!({ "redirect": "/" })),
    )
        .into_response())
}

/// Compares SHA-256 digests, so response timing reveals nothing about how
/// much of a guess matched.
fn invite_matches(given: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    Sha256::digest(given.as_bytes()) == Sha256::digest(expected.as_bytes())
}

#[derive(Deserialize)]
pub struct InviteBody {
    invite: String,
}

pub async fn register_start(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let invite: Option<InviteBody> = serde_json::from_slice(&body).ok();
    if !invite.is_some_and(|i| invite_matches(&i.invite, &state.config.invite_code)) {
        return Err(ApiError(StatusCode::FORBIDDEN, "invalid invite code"));
    }
    let user = new_id();
    let (ccr, reg) = registration(&state, user, None)?;
    let cookie = begin(&state, &Ceremony::Register { user, state: reg })?;
    Ok(([(header::SET_COOKIE, cookie)], Json(ccr)).into_response())
}

pub async fn register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Ceremony::Register { user, state: reg } = take(&state, &headers)? else {
        return Err(EXPIRED);
    };
    let pk = finish_registration(&state, &body, &reg)?;
    state
        .store
        .create_user_with_credential(user, now_unix(), pk.cred_id().as_ref(), &passkey_json(&pk)?)
        .map_err(duplicate_to_400)?;
    signed_in_response(&state, user)
}

pub async fn login_start(State(state): State<AppState>) -> Result<Response, ApiError> {
    let (rcr, auth) = state
        .webauthn
        .start_discoverable_authentication()
        .map_err(|e| {
            tracing::error!("start authentication: {e}");
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "something went wrong")
        })?;
    let cookie = begin(&state, &Ceremony::Login { state: auth })?;
    Ok(([(header::SET_COOKIE, cookie)], Json(rcr)).into_response())
}

pub async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Ceremony::Login { state: auth } = take(&state, &headers)? else {
        return Err(EXPIRED);
    };
    let cred: PublicKeyCredential = serde_json::from_slice(&body).map_err(|_| NOT_RECOGNISED)?;
    let (handle, cred_id) = state
        .webauthn
        .identify_discoverable_authentication(&cred)
        .map_err(|_| NOT_RECOGNISED)?;
    let (user, pk_json) = state.store.credential(cred_id)?.ok_or(NOT_RECOGNISED)?;
    if handle != Uuid::from_u128(user) {
        return Err(NOT_RECOGNISED);
    }
    let mut pk: Passkey = serde_json::from_slice(&pk_json).map_err(|_| NOT_RECOGNISED)?;
    let res = state
        .webauthn
        .finish_discoverable_authentication_v2(&cred, auth, &pk)
        .map_err(|e| {
            tracing::info!("authentication failed: {e}");
            NOT_RECOGNISED
        })?;
    if pk.update_credential(&res) == Some(true) {
        let json = serde_json::to_vec(&pk).map_err(|_| NOT_RECOGNISED)?;
        state
            .store
            .update_credential(pk.cred_id().as_ref(), &json)?;
    }
    signed_in_response(&state, user)
}

pub async fn passkey_start(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> Result<Response, ApiError> {
    let exclude: Vec<CredentialID> = state.store.credential_ids(user)?;
    let (ccr, reg) = registration(&state, user, Some(exclude))?;
    let cookie = begin(&state, &Ceremony::AddPasskey { user, state: reg })?;
    Ok(([(header::SET_COOKIE, cookie)], Json(ccr)).into_response())
}

pub async fn passkey_finish(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Ceremony::AddPasskey {
        user: owner,
        state: reg,
    } = take(&state, &headers)?
    else {
        return Err(EXPIRED);
    };
    if owner != user {
        return Err(EXPIRED);
    }
    let pk = finish_registration(&state, &body, &reg)?;
    state
        .store
        .add_credential(user, pk.cred_id().as_ref(), &passkey_json(&pk)?)
        .map_err(duplicate_to_400)?;
    Ok((
        [(header::SET_COOKIE, ceremony_clear_cookie(&state))],
        Json(json!({ "redirect": "/account" })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct UnlockStart {
    pub purpose: UnlockPurpose,
}

/// What the unlock is for: `Connect` may use any of the user's passkeys (a
/// wrap is about to be made for it); `Use` only those that already wrap the
/// Garmin key.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum UnlockPurpose {
    Connect,
    Use,
}

/// A verified unlock. Deliberately no Debug: `prf` is key material.
pub struct Unlocked {
    pub cred_id: Vec<u8>,
    pub prf: vault::Prf,
}

/// `POST /garmin/unlock/start`: request options for a passkey assertion
/// limited to the passkeys that fit `purpose`. The browser adds the PRF
/// extension itself.
pub async fn unlock_start(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
    Json(body): Json<UnlockStart>,
) -> Result<Response, ApiError> {
    let ids = match body.purpose {
        UnlockPurpose::Connect => state.store.credential_ids(user)?,
        UnlockPurpose::Use => state.store.garmin_wrapped_credentials(user)?,
    };
    let mut passkeys = Vec::with_capacity(ids.len());
    for id in &ids {
        // A wrap can outlive its passkey; only offer passkeys that still exist.
        let Some((owner, json)) = state.store.credential(id)? else {
            continue;
        };
        if owner != user {
            continue;
        }
        let pk: Passkey = serde_json::from_slice(&json).map_err(|e| {
            tracing::error!("stored passkey does not decode: {e}");
            INTERNAL
        })?;
        passkeys.push(pk);
    }
    if passkeys.is_empty() {
        return Err(match body.purpose {
            UnlockPurpose::Connect => NO_PASSKEY,
            UnlockPurpose::Use => NOT_CONNECTED,
        });
    }
    let (rcr, auth) = state
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| {
            tracing::error!("start unlock: {e}");
            INTERNAL
        })?;
    let cookie = begin(&state, &Ceremony::Unlock { user, state: auth })?;
    Ok(([(header::SET_COOKIE, cookie)], Json(rcr)).into_response())
}

/// Takes the Unlock ceremony from `headers`, verifies `assertion_json` for
/// `user`, updates the counter, decodes `prf_b64` (base64url, exactly 32 bytes).
///
/// The PRF value cannot be checked here (the authenticator encrypts it to the
/// browser); a wrong one just fails to unwrap later.
pub fn verify_unlock(
    state: &AppState,
    headers: &HeaderMap,
    user: Id,
    assertion_json: &str,
    prf_b64: &str,
) -> Result<Unlocked, ApiError> {
    let Ceremony::Unlock {
        user: owner,
        state: auth,
    } = take(state, headers)?
    else {
        return Err(EXPIRED);
    };
    if owner != user {
        return Err(EXPIRED);
    }
    let cred: PublicKeyCredential =
        serde_json::from_str(assertion_json).map_err(|_| NOT_RECOGNISED)?;
    let res = state
        .webauthn
        .finish_passkey_authentication(&cred, &auth)
        .map_err(|e| {
            tracing::info!("unlock failed: {e}");
            NOT_RECOGNISED
        })?;
    let cred_id = res.cred_id().to_vec();
    let (cred_owner, pk_json) = state.store.credential(&cred_id)?.ok_or(NOT_RECOGNISED)?;
    if cred_owner != user {
        return Err(NOT_RECOGNISED);
    }
    let mut pk: Passkey = serde_json::from_slice(&pk_json).map_err(|_| NOT_RECOGNISED)?;
    if pk.update_credential(&res) == Some(true) {
        let json = serde_json::to_vec(&pk).map_err(|_| INTERNAL)?;
        state.store.update_credential(&cred_id, &json)?;
    }
    Ok(Unlocked {
        cred_id,
        prf: decode_prf(prf_b64)?,
    })
}

fn decode_prf(b64: &str) -> Result<vault::Prf, ApiError> {
    use base64::Engine as _;
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| BAD_PRF)?,
    );
    let mut prf: vault::Prf = Zeroizing::new([0; 32]);
    if bytes.len() != prf.len() {
        return Err(BAD_PRF);
    }
    prf.copy_from_slice(&bytes);
    Ok(prf)
}

pub async fn signup_page() -> Html {
    page(
        "Create account",
        Nav::None,
        html! {
            h1 { "Create an account" }
            p { "Your account is just a passkey: no email, no password, no name." }
            p { strong { "There is no recovery." } " If you lose every passkey, the account and its data are gone. "
                "Passkeys usually sync across your devices; you can add more passkeys later from the account page." }
            label for="invite" { "Invite code" }
            input #invite name="invite" type="text" autocomplete="off" autocapitalize="off" required;
            button.primary type="button" data-passkey="signup" { "Create account with passkey" }
            p role="alert" {}
            p { "Already have an account? " a href="/signin" { "Sign in" } }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> (AppState, tempfile::NamedTempFile) {
        let f = tempfile::NamedTempFile::new().unwrap();
        let store = crate::store::Store::open(f.path()).unwrap();
        (
            super::super::new_state(store, "http://localhost:8080", "x").unwrap(),
            f,
        )
    }

    /// An unlock state for a freshly registered software passkey.
    fn unlock_state(st: &AppState, user: Id) -> PasskeyAuthentication {
        use webauthn_authenticator_rs::WebauthnAuthenticator;
        use webauthn_authenticator_rs::softpasskey::SoftPasskey;
        let (mut ccr, reg) = registration(st, user, None).unwrap();
        // The soft token can't do resident keys; irrelevant here.
        let sel = ccr.public_key.authenticator_selection.as_mut().unwrap();
        sel.resident_key = Some(ResidentKeyRequirement::Discouraged);
        sel.require_resident_key = false;
        let cred = SoftPasskey::new(true)
            .do_registration(st.config.origin.clone(), ccr)
            .unwrap();
        let pk = st
            .webauthn
            .finish_passkey_registration(&cred, &reg)
            .unwrap();
        st.webauthn.start_passkey_authentication(&[pk]).unwrap().1
    }

    /// A stored ceremony must decode again; a failure here shows up to the
    /// user as "sign-in expired".
    #[test]
    fn every_ceremony_kind_roundtrips_through_the_store() {
        let (st, _f) = state();
        let user = u128::MAX - 7; // large ids are the normal case (random 128-bit)
        let (_, reg) = registration(&st, user, None).unwrap();
        let (_, auth) = st.webauthn.start_discoverable_authentication().unwrap();
        let unlock = unlock_state(&st, user);
        let ceremonies = [
            Ceremony::Register {
                user,
                state: reg.clone(),
            },
            Ceremony::Login { state: auth },
            Ceremony::AddPasskey { user, state: reg },
            Ceremony::Unlock {
                user,
                state: unlock,
            },
        ];
        for c in &ceremonies {
            let cookie = begin(&st, c).unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                cookie.split(';').next().unwrap().parse().unwrap(),
            );
            let back = take(&st, &headers)
                .map_err(|e| e.1)
                .expect("ceremony decodes");
            match (c, back) {
                (Ceremony::Register { user: a, .. }, Ceremony::Register { user: b, .. })
                | (Ceremony::AddPasskey { user: a, .. }, Ceremony::AddPasskey { user: b, .. })
                | (Ceremony::Unlock { user: a, .. }, Ceremony::Unlock { user: b, .. }) => {
                    assert_eq!(*a, b)
                }
                (Ceremony::Login { .. }, Ceremony::Login { .. }) => {}
                _ => panic!("wrong ceremony kind"),
            }
        }
    }
}
