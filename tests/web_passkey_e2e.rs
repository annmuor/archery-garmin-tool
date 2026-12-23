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
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::{AuthenticatorBackend, WebauthnAuthenticator};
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

// ---------- unlock (passkey + PRF) ----------

use archery_journal::store::GarminRec;
use archery_journal::vault;
use archery_journal::web::auth::{self, ApiError};

/// What a browser would report as the PRF output. The server cannot check it
/// against anything, by design; it only passes it on.
const FAKE_PRF: [u8; 32] = [7; 32];

struct Account {
    user: u128,
    login: String,
    cred: Vec<u8>,
}

async fn sign_up(t: &TestApp, token: &mut impl AuthenticatorBackend) -> Account {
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
async fn unlock_start(t: &TestApp, a: &Account, purpose: &str) -> (HeaderMap, serde_json::Value) {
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
fn sign(token: &mut impl AuthenticatorBackend, opts: &serde_json::Value, cred_id: &[u8]) -> String {
    let mut v = opts.clone();
    v["publicKey"]["allowCredentials"] =
        serde_json::json!([{ "type": "public-key", "id": b64(cred_id) }]);
    let rcr: RequestChallengeResponse = serde_json::from_value(v).unwrap();
    let assertion = token
        .do_authentication(Url::parse(ORIGIN).unwrap(), rcr)
        .unwrap();
    serde_json::to_string(&assertion).unwrap()
}

fn allowed(opts: &serde_json::Value) -> Vec<String> {
    opts["publicKey"]["allowCredentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect()
}

fn expect_err(r: Result<auth::Unlocked, ApiError>) -> ApiError {
    match r {
        Ok(_) => panic!("unlock unexpectedly succeeded"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn unlock_use_without_connection_is_409() {
    let t = test_app();
    let a = sign_up(&t, &mut SoftPasskey::new(true)).await;
    let (st, _, body) = send(
        &t.app,
        post_json(
            "/garmin/unlock/start",
            Some(&a.login),
            r#"{"purpose":"use"}"#,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(body.contains("Garmin is not connected"), "{body}");
}

#[tokio::test]
async fn unlock_requires_sign_in() {
    let t = test_app();
    let (st, h, _) = send(
        &t.app,
        post_json("/garmin/unlock/start", None, r#"{"purpose":"connect"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn unlock_connect_then_verify_returns_prf() {
    let t = test_app();
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (headers, opts) = unlock_start(&t, &a, "connect").await;
    assert_eq!(allowed(&opts), vec![b64(&a.cred)]);
    let assertion = sign(&mut phone, &opts, &a.cred);
    let Ok(u) = auth::verify_unlock(&t.state, &headers, a.user, &assertion, &b64(&FAKE_PRF)) else {
        panic!("unlock failed");
    };
    assert_eq!(u.cred_id, a.cred);
    assert_eq!(*u.prf, FAKE_PRF);
}

#[tokio::test]
async fn unlock_use_offers_only_wrapped_passkeys() {
    let t = test_app();
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (st, _, body, laptop_cred) = register(
        &t,
        &mut SoftPasskey::new(true),
        "/auth/passkey/start",
        "/auth/passkey/finish",
        "",
        Some(&a.login),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let dek = vault::new_dek();
    let rec = GarminRec {
        blob: vault::seal_blob(&dek, a.user, b"token"),
        needs_reconnect: false,
        connected_unix: 0,
    };
    let wrap = vault::wrap_dek(&FAKE_PRF, a.user, &a.cred, &dek);
    t.store
        .put_garmin(a.user, &rec, &[(a.cred.clone(), wrap)])
        .unwrap();

    let (headers, opts) = unlock_start(&t, &a, "use").await;
    assert_eq!(allowed(&opts), vec![b64(&a.cred)]);
    assert_ne!(laptop_cred, a.cred);
    let assertion = sign(&mut phone, &opts, &a.cred);
    let Ok(u) = auth::verify_unlock(&t.state, &headers, a.user, &assertion, &b64(&FAKE_PRF)) else {
        panic!("unlock failed");
    };
    assert_eq!(u.cred_id, a.cred);
}

#[tokio::test]
async fn unlock_is_single_use() {
    let t = test_app();
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    let (headers, opts) = unlock_start(&t, &a, "connect").await;
    let assertion = sign(&mut phone, &opts, &a.cred);
    let prf = b64(&FAKE_PRF);
    assert!(auth::verify_unlock(&t.state, &headers, a.user, &assertion, &prf).is_ok());
    let e = expect_err(auth::verify_unlock(
        &t.state, &headers, a.user, &assertion, &prf,
    ));
    assert_eq!(e, auth::EXPIRED);
}

#[tokio::test]
async fn unlock_rejects_other_users_credential() {
    let t = test_app();
    let mut phone_a = SoftPasskey::new(true);
    let mut phone_b = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone_a).await;
    let b = sign_up(&t, &mut phone_b).await;
    let (headers, opts) = unlock_start(&t, &a, "connect").await;
    let assertion = sign(&mut phone_b, &opts, &b.cred);
    let e = expect_err(auth::verify_unlock(
        &t.state,
        &headers,
        a.user,
        &assertion,
        &b64(&FAKE_PRF),
    ));
    assert_eq!(e, auth::NOT_RECOGNISED);
}

#[tokio::test]
async fn unlock_ceremony_is_bound_to_its_user() {
    let t = test_app();
    let mut phone_a = SoftPasskey::new(true);
    let mut phone_b = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone_a).await;
    let b = sign_up(&t, &mut phone_b).await;
    let (headers, opts) = unlock_start(&t, &a, "connect").await;
    let assertion = sign(&mut phone_a, &opts, &a.cred);
    let e = expect_err(auth::verify_unlock(
        &t.state,
        &headers,
        b.user,
        &assertion,
        &b64(&FAKE_PRF),
    ));
    assert_eq!(e, auth::EXPIRED);
}

#[tokio::test]
async fn prf_must_be_32_bytes() {
    let t = test_app();
    let mut phone = SoftPasskey::new(true);
    let a = sign_up(&t, &mut phone).await;
    for bad in [
        b64(&[7; 31]),
        b64(&[7; 33]),
        "not base64!".to_string(),
        String::new(),
    ] {
        let (headers, opts) = unlock_start(&t, &a, "connect").await;
        let assertion = sign(&mut phone, &opts, &a.cred);
        let e = expect_err(auth::verify_unlock(
            &t.state, &headers, a.user, &assertion, &bad,
        ));
        assert_eq!(e.status(), StatusCode::BAD_REQUEST);
        assert_eq!(e, auth::BAD_PRF);
    }
}

/// A browser asked for PRF turns it into CTAP `hmac-secret`, so a real
/// authenticator's signed authenticator data carries an extension output.
/// webauthn-rs must still accept the assertion.
#[tokio::test]
async fn unlock_accepts_hmac_secret_in_authenticator_data() {
    let t = test_app();
    let mut key = HmacSecretPasskey::default();
    let a = sign_up(&t, &mut key).await;
    let (headers, opts) = unlock_start(&t, &a, "connect").await;
    let assertion = sign(&mut key, &opts, &a.cred);
    let Ok(u) = auth::verify_unlock(&t.state, &headers, a.user, &assertion, &b64(&FAKE_PRF)) else {
        panic!("assertion with hmac-secret output was rejected");
    };
    assert_eq!(*u.prf, FAKE_PRF);
}

/// Minimal software authenticator: "none" attestation on create, and an
/// `hmac-secret` output (ED flag + CBOR extension map) in every assertion.
#[derive(Default)]
struct HmacSecretPasskey {
    keys: std::collections::HashMap<Vec<u8>, crypto_glue::ecdsa_p256::EcdsaP256PrivateKey>,
    counter: u32,
}

mod hmac_secret_passkey {
    use super::HmacSecretPasskey;
    use crypto_glue::ecdsa_p256::{
        self, EcdsaP256PublicSec1Point, EcdsaP256Signature, EcdsaP256SigningKey,
    };
    use crypto_glue::traits::Signer;
    use serde_cbor_2::Value;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use webauthn_authenticator_rs::AuthenticatorBackendHashedClientData;
    use webauthn_authenticator_rs::error::WebauthnCError;
    use webauthn_rs_proto::{
        AuthenticationExtensionsClientOutputs, AuthenticatorAssertionResponseRaw,
        AuthenticatorAttestationResponseRaw, PublicKeyCredential,
        PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions,
        RegisterPublicKeyCredential, RegistrationExtensionsClientOutputs,
    };

    fn text(s: &str) -> Value {
        Value::Text(s.to_string())
    }

    impl AuthenticatorBackendHashedClientData for HmacSecretPasskey {
        fn perform_register(
            &mut self,
            _client_data_hash: Vec<u8>,
            options: PublicKeyCredentialCreationOptions,
            _timeout_ms: u32,
        ) -> Result<RegisterPublicKeyCredential, WebauthnCError> {
            let key = ecdsa_p256::new_key();
            let point = EcdsaP256PublicSec1Point::from(key.public_key());
            let cose = Value::Map(BTreeMap::from([
                (Value::Integer(1), Value::Integer(2)),
                (Value::Integer(3), Value::Integer(-7)),
                (Value::Integer(-1), Value::Integer(1)),
                (
                    Value::Integer(-2),
                    Value::Bytes(point.x().unwrap().to_vec()),
                ),
                (
                    Value::Integer(-3),
                    Value::Bytes(point.y().unwrap().to_vec()),
                ),
            ]));
            let cred_id: Vec<u8> = rand::random::<[u8; 32]>().to_vec();
            let mut auth_data = Sha256::digest(options.rp.id.as_bytes()).to_vec();
            auth_data.push(0x45); // AT | UV | UP
            auth_data.extend_from_slice(&0u32.to_be_bytes());
            auth_data.extend_from_slice(&[0; 16]); // aaguid
            auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
            auth_data.extend_from_slice(&cred_id);
            auth_data.extend(serde_cbor_2::to_vec(&cose).unwrap());
            let ao = Value::Map(BTreeMap::from([
                (text("fmt"), text("none")),
                (text("attStmt"), Value::Map(BTreeMap::new())),
                (text("authData"), Value::Bytes(auth_data)),
            ]));
            self.keys.insert(cred_id.clone(), key);
            Ok(RegisterPublicKeyCredential {
                id: super::b64(&cred_id),
                raw_id: cred_id,
                response: AuthenticatorAttestationResponseRaw {
                    attestation_object: serde_cbor_2::to_vec(&ao).unwrap(),
                    client_data_json: Vec::new(),
                    transports: None,
                },
                type_: "public-key".to_string(),
                extensions: RegistrationExtensionsClientOutputs::default(),
            })
        }

        fn perform_auth(
            &mut self,
            client_data_hash: Vec<u8>,
            options: PublicKeyCredentialRequestOptions,
            _timeout_ms: u32,
        ) -> Result<PublicKeyCredential, WebauthnCError> {
            let (cred_id, key) = options
                .allow_credentials
                .iter()
                .find_map(|c| {
                    let id: &[u8] = c.id.as_ref();
                    self.keys.get(id).map(|k| (id.to_vec(), k))
                })
                .ok_or(WebauthnCError::Internal)?;
            self.counter += 1;
            let ext = Value::Map(BTreeMap::from([(
                text("hmac-secret"),
                Value::Bytes(vec![0xa5; 48]), // encrypted output: salt1 (32) + IV (16)
            )]));
            let mut auth_data = Sha256::digest(options.rp_id.as_bytes()).to_vec();
            auth_data.push(0x85); // ED | UV | UP
            auth_data.extend_from_slice(&self.counter.to_be_bytes());
            auth_data.extend(serde_cbor_2::to_vec(&ext).unwrap());
            let signed: Vec<u8> = auth_data.iter().chain(&client_data_hash).copied().collect();
            let sig: EcdsaP256Signature = EcdsaP256SigningKey::from(key)
                .try_sign(&signed)
                .map_err(|_| WebauthnCError::CryptographyEcdsaSignature)?;
            Ok(PublicKeyCredential {
                id: super::b64(&cred_id),
                raw_id: cred_id,
                response: AuthenticatorAssertionResponseRaw {
                    authenticator_data: auth_data,
                    client_data_json: Vec::new(),
                    signature: sig.to_der().to_bytes().to_vec(),
                    user_handle: None,
                },
                type_: "public-key".to_string(),
                extensions: AuthenticationExtensionsClientOutputs::default(),
            })
        }
    }
}
