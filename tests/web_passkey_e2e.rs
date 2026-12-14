//! Full passkey ceremonies against the real endpoints, using webauthn-rs's
//! software authenticator. It can't make discoverable credentials or return
//! a user handle, so the test relaxes the resident-key flag on the options it
//! receives and fills in `userHandle` afterwards; the user handle is not
//! covered by the signature, so the server still verifies a real signature.

mod web_common;

use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use url::Url;
use web_common::*;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs_proto::{CreationChallengeResponse, RequestChallengeResponse};

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn cookie_pair(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .find(|c| c.starts_with(&format!("{name}=")) && !c.contains("Max-Age=0"))
        .map(|c| c.split(';').next().unwrap().to_string())
}

/// Runs a registration ceremony (`start`/`finish` paths) with `token`.
/// Returns the finish response and the new credential's raw id.
async fn register(
    t: &TestApp,
    token: &mut SoftPasskey,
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

async fn sign_in(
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

#[tokio::test]
async fn register_sign_in_and_add_passkey_end_to_end() {
    let t = test_app();
    let mut phone = SoftPasskey::new(true);

    // Sign up.
    let invite = format!(r#"{{"invite":"{INVITE}"}}"#);
    let (st, h, body, cred) = register(
        &t,
        &mut phone,
        "/auth/register/start",
        "/auth/register/finish",
        &invite,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "register finish: {body}");
    assert!(body.contains(r#""redirect":"/""#), "{body}");
    let login = cookie_pair(&h, "aj_login").expect("signed in after sign-up");
    assert_eq!(t.store.user_count().unwrap(), 1);
    let (user, _) = t
        .store
        .credential(&cred)
        .unwrap()
        .expect("credential stored");
    let (st, _, _) = send(&t.app, get("/", Some(&login))).await;
    assert_eq!(st, StatusCode::OK);

    // Sign in again with the same passkey.
    let (st, h, body) = sign_in(&t, &mut phone, &cred, user).await;
    assert_eq!(st, StatusCode::OK, "login finish: {body}");
    let login2 = cookie_pair(&h, "aj_login").expect("signed in");
    let (st, _, _) = send(&t.app, get("/", Some(&login2))).await;
    assert_eq!(st, StatusCode::OK);

    // Add a second passkey (another device) while signed in.
    let mut laptop = SoftPasskey::new(true);
    let (st, _, body, cred2) = register(
        &t,
        &mut laptop,
        "/auth/passkey/start",
        "/auth/passkey/finish",
        "",
        Some(&login2),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "add passkey: {body}");
    assert_eq!(t.store.credential_ids(user).unwrap().len(), 2);
    let (st, _, body) = sign_in(&t, &mut laptop, &cred2, user).await;
    assert_eq!(st, StatusCode::OK, "login with second passkey: {body}");

    // A signature from the wrong user's handle is refused.
    let (st, h, _) = sign_in(&t, &mut phone, &cred, user ^ 1).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(cookie_pair(&h, "aj_login").is_none());
}
