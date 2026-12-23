//! Garmin Connect client: sign-in, token refresh and .FIT upload.
//!
//! Sign-in paths, in order of preference:
//! 1. Mobile-app flow (as in the community `garth` / `python-garminconnect`
//!    projects): SSO `/sso/signin` form (CSRF + cookies) -> service ticket ->
//!    OAuth1 `preauthorized` -> OAuth2 `exchange/user/2.0`. Refreshing repeats
//!    the exchange with the long-lived OAuth1 token, so no password is kept.
//! 2. Fallback only when path 1 reports `Blocked` or `Protocol`: the web
//!    portal's JSON login (`/portal/api/login`), whose ticket is fed into the
//!    same OAuth1/OAuth2 exchange. Its MFA step is not implemented.
//!
//! Gate status: not yet run against a live account (see the design spec's
//! "Gate result"); this module is only exercised offline by its tests.
//!
//! The OAuth consumer key/secret and the mobile user agent are the public
//! values the community projects ship: garth fetches the consumer from
//! <https://thegarth.s3.amazonaws.com/oauth_consumer.json>; the user agents
//! are `GCM-iOS-5.7.2.1` (SSO pages) and `com.garmin.android.apps.connectmobile`
//! (connectapi). They identify the app, they are not user secrets.
//!
//! Secrets (password, tickets, tokens) are never logged and never appear in
//! error or Debug output.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, LOCATION};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const CONSUMER_KEY: &str = "fc3e99d2-118c-44b8-8ae3-03370dde24c0";
const CONSUMER_SECRET: &str = "E08WAR897WEy2knn7aFBrvegVAf0AFdWBBF";
const UA_SSO: &str = "GCM-iOS-5.7.2.1";
const UA_API: &str = "com.garmin.android.apps.connectmobile";

const SSO: &str = "https://sso.garmin.com/sso";
const SSO_EMBED: &str = "https://sso.garmin.com/sso/embed";
const API: &str = "https://connectapi.garmin.com";
const PORTAL_LOGIN: &str = "https://sso.garmin.com/portal/api/login";

const TIMEOUT: Duration = Duration::from_secs(30);
const REFRESH_MARGIN_S: i64 = 60;
const POLL_TRIES: usize = 5;

#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct GarminTokens {
    pub oauth1_token: String,
    pub oauth1_secret: String,
    pub access_token: String,
    pub refresh_token: String,
    /// Unix seconds.
    pub access_expires_at: i64,
    /// Unix seconds.
    pub refresh_expires_at: i64,
}

impl GarminTokens {
    pub fn needs_refresh(&self, now_unix: i64) -> bool {
        now_unix >= self.access_expires_at - REFRESH_MARGIN_S
    }
}

impl fmt::Debug for GarminTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GarminTokens")
            .field("secrets", &"<redacted>")
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

pub enum SignIn {
    Done(GarminTokens),
    NeedsMfa(MfaPending),
}

/// Sign-in state kept between the password step and the 2FA code.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MfaPending {
    #[zeroize(skip)]
    client: reqwest::Client, // holds the SSO session cookies
    csrf: String,
}

impl fmt::Debug for MfaPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MfaPending(<redacted>)")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum UploadOutcome {
    Uploaded { activity_id: Option<String> },
    Duplicate { activity_id: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GarminError {
    Transient,
    AuthRejected,
    BadCredentials,
    Blocked,
    Protocol,
}

impl fmt::Display for GarminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Transient => "Garmin is temporarily unreachable; try again later.",
            Self::AuthRejected => "Garmin rejected the saved sign-in; sign in again.",
            Self::BadCredentials => "Garmin rejected the email or password.",
            Self::Blocked => "Garmin blocked the sign-in (bot check or captcha).",
            Self::Protocol => "Garmin answered in an unexpected way.",
        })
    }
}

impl std::error::Error for GarminError {}

pub trait GarminApi: Send + Sync + 'static {
    fn sign_in<'a>(
        &'a self,
        email: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<SignIn, GarminError>>;
    fn submit_mfa<'a>(
        &'a self,
        pending: MfaPending,
        code: &'a str,
    ) -> BoxFuture<'a, Result<GarminTokens, GarminError>>;
    fn refresh<'a>(
        &'a self,
        t: &'a GarminTokens,
    ) -> BoxFuture<'a, Result<GarminTokens, GarminError>>;
    fn upload<'a>(
        &'a self,
        t: &'a GarminTokens,
        file_name: &'a str,
        fit: Vec<u8>,
    ) -> BoxFuture<'a, Result<UploadOutcome, GarminError>>;
}

// ---------------------------------------------------------------- parsers

#[derive(Debug, PartialEq)]
pub enum PortalLogin {
    Ticket(String),
    NeedsMfa,
}

#[derive(Debug, PartialEq)]
pub enum UploadParse {
    Pending { status_url: String },
    Done(UploadOutcome),
}

fn id_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// Parse the JSON body of `POST /portal/api/login`.
pub fn parse_portal_login(body: &str) -> Result<PortalLogin, GarminError> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| GarminError::Protocol)?;
    if !v["customerMfaInfo"].is_null() {
        return Ok(PortalLogin::NeedsMfa);
    }
    match v["responseStatus"]["type"].as_str() {
        Some("SUCCESSFUL") => v["serviceTicketId"]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(|t| PortalLogin::Ticket(t.to_string()))
            .ok_or(GarminError::Protocol),
        // Not captured in the HAR; names are the community's best guess.
        Some("INVALID_USERNAME_PASSWORD") => Err(GarminError::BadCredentials),
        Some("CAPTCHA_REQUIRED") => Err(GarminError::Blocked),
        _ => Err(GarminError::Protocol),
    }
}

fn status_error(status: u16) -> Option<GarminError> {
    match status {
        401 | 403 => Some(GarminError::AuthRejected),
        429 | 500..=599 => Some(GarminError::Transient),
        _ => None,
    }
}

/// Interpret the upload response. `location` is the `Location` header.
pub fn parse_upload(
    status: u16,
    location: Option<&str>,
    body: &str,
) -> Result<UploadParse, GarminError> {
    if let Some(e) = status_error(status) {
        return Err(e);
    }
    let json =
        || serde_json::from_str::<serde_json::Value>(body).map_err(|_| GarminError::Protocol);
    match status {
        202 => location
            .filter(|l| !l.is_empty())
            .map(|l| UploadParse::Pending {
                status_url: l.to_string(),
            })
            .ok_or(GarminError::Protocol),
        200 | 201 => {
            let r = &json()?["detailedImportResult"];
            if r["failures"].as_array().is_some_and(|f| !f.is_empty()) {
                return Err(GarminError::Protocol);
            }
            Ok(UploadParse::Done(UploadOutcome::Uploaded {
                activity_id: id_string(&r["successes"][0]["internalId"]),
            }))
        }
        409 => {
            let f = &json()?["detailedImportResult"]["failures"][0];
            if f["messages"][0]["code"].as_i64() == Some(202) {
                Ok(UploadParse::Done(UploadOutcome::Duplicate {
                    activity_id: id_string(&f["internalId"]),
                }))
            } else {
                Err(GarminError::Protocol)
            }
        }
        _ => Err(GarminError::Protocol),
    }
}

/// Parse the body of the 201 status poll: the new activity's id.
pub fn parse_upload_status(body: &str) -> Result<Option<String>, GarminError> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| GarminError::Protocol)?;
    let r = &v["detailedImportResult"];
    if r.is_null() || r["failures"].as_array().is_some_and(|f| !f.is_empty()) {
        return Err(GarminError::Protocol);
    }
    Ok(id_string(&r["successes"][0]["internalId"]))
}

pub fn is_cloudflare_challenge(status: u16, headers: &HeaderMap) -> bool {
    matches!(status, 403 | 429 | 503)
        && headers
            .get("cf-mitigated")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"challenge"))
}

fn looks_like_challenge_page(body: &str) -> bool {
    body.contains("/cdn-cgi/challenge-platform") || body.contains("Just a moment...")
}

pub fn html_title(html: &str) -> Option<String> {
    let s = html.find("<title>")? + "<title>".len();
    let e = html[s..].find("</title>")?;
    Some(html[s..s + e].trim().to_string())
}

/// The `_csrf` hidden input's value.
pub fn parse_csrf(html: &str) -> Option<String> {
    let i = html.find("name=\"_csrf\"")?;
    let rest = &html[i..];
    let v = rest.find("value=\"")? + "value=\"".len();
    let end = rest[v..].find('"')?;
    Some(rest[v..v + end].to_string())
}

/// The service ticket in the legacy sign-in success page.
pub fn parse_ticket(html: &str) -> Option<String> {
    let i = html.find("ticket=ST-")? + "ticket=".len();
    let t: String = html[i..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    (t.len() > 3).then_some(t)
}

/// Decide what a legacy `/sso/signin` (or MFA) response page means.
pub fn classify_signin(html: &str) -> Result<PortalLogin, GarminError> {
    let title = html_title(html).unwrap_or_default();
    if title == "Success" {
        return parse_ticket(html)
            .map(PortalLogin::Ticket)
            .ok_or(GarminError::Protocol);
    }
    if title.contains("MFA") {
        return Ok(PortalLogin::NeedsMfa);
    }
    if html.to_ascii_lowercase().contains("captcha") || looks_like_challenge_page(html) {
        return Err(GarminError::Blocked);
    }
    // The form is served again when the credentials are wrong.
    if parse_csrf(html).is_some() && title.contains("Authentication") {
        return Err(GarminError::BadCredentials);
    }
    Err(GarminError::Protocol)
}

fn is_garmin_https(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str()
                .is_some_and(|h| h == "garmin.com" || h.ends_with(".garmin.com"))
    })
}

// ----------------------------------------------------------------- OAuth1

/// RFC 3986 percent-encoding as OAuth1 requires.
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn oauth1_base_string(method: &str, url: &str, params: &[(String, String)]) -> String {
    let mut enc: Vec<(String, String)> = params.iter().map(|(k, v)| (pct(k), pct(v))).collect();
    enc.sort();
    let joined = enc
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    format!(
        "{}&{}&{}",
        method.to_ascii_uppercase(),
        pct(url),
        pct(&joined)
    )
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// `Authorization` header value. `params` are the query and form-body
/// parameters that take part in the signature.
fn oauth1_header(
    method: &str,
    url: &str,
    params: &[(String, String)],
    token: Option<(&str, &str)>,
) -> String {
    let nonce: [u8; 16] = rand::random();
    let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let ts = chrono::Utc::now().timestamp().to_string();
    oauth1_header_with(method, url, params, token, &nonce, &ts)
}

fn oauth1_header_with(
    method: &str,
    url: &str,
    params: &[(String, String)],
    token: Option<(&str, &str)>,
    nonce: &str,
    ts: &str,
) -> String {
    let mut oauth: Vec<(String, String)> = vec![
        ("oauth_consumer_key".into(), CONSUMER_KEY.into()),
        ("oauth_nonce".into(), nonce.into()),
        ("oauth_signature_method".into(), "HMAC-SHA1".into()),
        ("oauth_timestamp".into(), ts.into()),
        ("oauth_version".into(), "1.0".into()),
    ];
    if let Some((t, _)) = token {
        oauth.push(("oauth_token".into(), t.into()));
    }
    let mut all = oauth.clone();
    all.extend_from_slice(params);
    let base = oauth1_base_string(method, url, &all);
    let key = format!(
        "{}&{}",
        pct(CONSUMER_SECRET),
        pct(token.map_or("", |t| t.1))
    );
    let sig = base64::engine::general_purpose::STANDARD
        .encode(hmac_sha1(key.as_bytes(), base.as_bytes()));
    oauth.push(("oauth_signature".into(), sig));
    let fields = oauth
        .iter()
        .map(|(k, v)| format!("{}=\"{}\"", pct(k), pct(v)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("OAuth {fields}")
}

// ----------------------------------------------------------------- client

/// Which sign-in flow to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInPath {
    Mobile,
    Portal,
    /// Mobile, then portal if the mobile sign-in page was unusable.
    Auto,
}

/// A failure and the stage it happened at (for non-secret diagnostics).
type Staged = (&'static str, GarminError);

fn at(stage: &'static str) -> impl Fn(GarminError) -> Staged {
    move |e| (stage, e)
}

fn at_signin(stage: &'static str) -> impl Fn(GarminError) -> Staged {
    move |e| {
        let e = if e == GarminError::AuthRejected {
            GarminError::Protocol
        } else {
            e
        };
        (stage, e)
    }
}

pub struct GarminClient {
    http: reqwest::Client,
}

struct Resp {
    status: u16,
    headers: HeaderMap,
    body: String,
}

fn build_http(cookies: bool) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(TIMEOUT)
        .cookie_store(cookies)
        .build()
}

/// Send, read the body, and turn bot-check pages into `Blocked`.
async fn fetch(req: reqwest::RequestBuilder) -> Result<Resp, GarminError> {
    let r = req.send().await.map_err(|_| GarminError::Transient)?;
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    let body = r.text().await.map_err(|_| GarminError::Transient)?;
    if is_cloudflare_challenge(status, &headers)
        || (status != 200 && looks_like_challenge_page(&body))
    {
        return Err(GarminError::Blocked);
    }
    Ok(Resp {
        status,
        headers,
        body,
    })
}

fn ok_or_status(r: Resp) -> Result<Resp, GarminError> {
    if (200..300).contains(&r.status) {
        Ok(r)
    } else {
        Err(status_error(r.status).unwrap_or(GarminError::Protocol))
    }
}

fn with_params(base: &str, params: &[(&str, &str)]) -> String {
    url::Url::parse_with_params(base, params)
        .expect("static base url")
        .to_string()
}

fn signin_params() -> [(&'static str, &'static str); 7] {
    [
        ("id", "gauth-widget"),
        ("embedWidget", "true"),
        ("gauthHost", SSO_EMBED),
        ("service", SSO_EMBED),
        ("source", SSO_EMBED),
        ("redirectAfterAccountLoginUrl", SSO_EMBED),
        ("redirectAfterAccountCreationUrl", SSO_EMBED),
    ]
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

impl GarminClient {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            http: build_http(false).map_err(|e| format!("cannot build HTTP client: {e}"))?,
        })
    }

    /// Sign in the way the trait does: mobile flow, falling back to the portal
    /// only if the mobile sign-in page itself was unusable.
    async fn sign_in_impl(&self, email: &str, password: &str) -> Result<SignIn, GarminError> {
        self.sign_in_via(SignInPath::Auto, email, password, &mut Vec::new())
            .await
    }

    /// Sign in via a chosen path. `trace` gets one non-secret line per
    /// attempt: `path: stage: outcome`.
    pub async fn sign_in_via(
        &self,
        path: SignInPath,
        email: &str,
        password: &str,
        trace: &mut Vec<String>,
    ) -> Result<SignIn, GarminError> {
        let mut note = |p: &str, r: &Result<SignIn, Staged>| {
            trace.push(match r {
                Ok(_) => format!("{p}: ok"),
                Err((stage, e)) => format!("{p}: {stage}: {e}"),
            })
        };
        if path != SignInPath::Portal {
            let r = self.sign_in_mobile(email, password).await;
            note("mobile", &r);
            match r {
                Ok(s) => return Ok(s),
                // Fall back only while the password has not been sent yet.
                Err((stage, GarminError::Blocked | GarminError::Protocol))
                    if path == SignInPath::Auto && matches!(stage, "embed" | "signin-page") => {}
                Err((_, e)) => return Err(e),
            }
        }
        let r = self.sign_in_portal(email, password).await;
        note("portal", &r);
        r.map_err(|(_, e)| e)
    }

    async fn sign_in_mobile(&self, email: &str, password: &str) -> Result<SignIn, Staged> {
        let http = build_http(true).map_err(|_| ("client", GarminError::Protocol))?;
        let embed = with_params(
            SSO_EMBED,
            &[
                ("id", "gauth-widget"),
                ("embedWidget", "true"),
                ("gauthHost", SSO),
            ],
        );
        let r = fetch(http.get(embed).header("User-Agent", UA_SSO))
            .await
            .map_err(at("embed"))?;
        ok_or_status(r).map_err(at("embed"))?;
        let url = with_params(&format!("{SSO}/signin"), &signin_params());
        let page = fetch(http.get(&url).header("User-Agent", UA_SSO))
            .await
            .map_err(at("signin-page"))?;
        let page = ok_or_status(page).map_err(at("signin-page"))?;
        let csrf = parse_csrf(&page.body).ok_or(("signin-page", GarminError::Protocol))?;
        let body = Zeroizing::new(form_body(&[
            ("username", email),
            ("password", password),
            ("embed", "true"),
            ("_csrf", &csrf),
        ]));
        let resp = fetch(
            http.post(&url)
                .header("User-Agent", UA_SSO)
                .header("Referer", &url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(String::clone(&body)),
        )
        .await;
        drop(body);
        let resp =
            ok_or_status_html(resp.map_err(at("credentials"))?).map_err(at("credentials"))?;
        match classify_signin(&resp.body).map_err(at("credentials"))? {
            PortalLogin::Ticket(t) => Ok(SignIn::Done(self.tokens_from_ticket(&t).await?)),
            PortalLogin::NeedsMfa => {
                let csrf = parse_csrf(&resp.body).ok_or(("credentials", GarminError::Protocol))?;
                Ok(SignIn::NeedsMfa(MfaPending { client: http, csrf }))
            }
        }
    }

    /// Alternative: the web portal's JSON login, then the same ticket exchange.
    async fn sign_in_portal(&self, email: &str, password: &str) -> Result<SignIn, Staged> {
        let http = build_http(true).map_err(|_| ("client", GarminError::Protocol))?;
        let url = with_params(
            PORTAL_LOGIN,
            &[
                ("clientId", "GarminConnect"),
                ("locale", "en-US"),
                ("service", SSO_EMBED),
            ],
        );
        let body = Zeroizing::new(
            serde_json::json!({
                "username": email, "password": password, "rememberMe": true, "captchaToken": ""
            })
            .to_string(),
        );
        let resp = fetch(
            http.post(url)
                .header("Origin", "https://sso.garmin.com")
                .header(
                    "Referer",
                    "https://sso.garmin.com/portal/sso/en-US/sign-in?clientId=GarminConnect",
                )
                .header("Content-Type", "application/json")
                .body(String::clone(&body)),
        )
        .await;
        drop(body);
        let resp =
            ok_or_status_html(resp.map_err(at("portal-login"))?).map_err(at("portal-login"))?;
        match parse_portal_login(&resp.body).map_err(at("portal-login"))? {
            PortalLogin::Ticket(t) => Ok(SignIn::Done(self.tokens_from_ticket(&t).await?)),
            // The portal's MFA endpoint was never captured.
            PortalLogin::NeedsMfa => Err(("portal-login", GarminError::Protocol)),
        }
    }

    async fn submit_mfa_impl(
        &self,
        pending: MfaPending,
        code: &str,
    ) -> Result<GarminTokens, GarminError> {
        let url = with_params(
            &format!("{SSO}/verifyMFA/loginEnterMfaCode"),
            &signin_params(),
        );
        let body = form_body(&[
            ("mfa-code", code),
            ("embed", "true"),
            ("_csrf", &pending.csrf),
            ("fmt", "form"),
        ]);
        let resp = fetch(
            pending
                .client
                .post(&url)
                .header("User-Agent", UA_SSO)
                .header("Referer", &url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body),
        )
        .await?;
        let resp = ok_or_status_html(resp)?;
        match classify_signin(&resp.body) {
            Ok(PortalLogin::Ticket(t)) => self.tokens_from_ticket(&t).await.map_err(|(_, e)| e),
            // Wrong code serves the MFA page again.
            Ok(PortalLogin::NeedsMfa) | Err(GarminError::BadCredentials) => {
                Err(GarminError::BadCredentials)
            }
            Err(e) => Err(e),
        }
    }

    /// Ticket -> OAuth1 -> OAuth2 during sign-in. A 401/403 here is a broken
    /// request on our side (signature, consumer), not stale saved tokens, so
    /// it is `Protocol`, never `AuthRejected`.
    async fn tokens_from_ticket(&self, ticket: &str) -> Result<GarminTokens, Staged> {
        let params = [
            ("ticket", ticket),
            ("login-url", SSO_EMBED),
            ("accepts-mfa-tokens", "true"),
        ];
        let base = format!("{API}/oauth-service/oauth/preauthorized");
        let owned: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let auth = oauth1_header("GET", &base, &owned, None);
        let r = fetch(
            self.http
                .get(with_params(&base, &params))
                .header("User-Agent", UA_API)
                .header("Authorization", auth),
        )
        .await
        .and_then(ok_or_status)
        .map_err(at_signin("preauthorized"))?;
        let (mut token, mut secret) = (None, None);
        for (k, v) in url::form_urlencoded::parse(r.body.as_bytes()) {
            match k.as_ref() {
                "oauth_token" => token = Some(v.into_owned()),
                "oauth_token_secret" => secret = Some(v.into_owned()),
                _ => {}
            }
        }
        let (token, secret) = token
            .zip(secret)
            .ok_or(("preauthorized", GarminError::Protocol))?;
        self.exchange(&token, &secret)
            .await
            .map_err(at_signin("exchange"))
    }

    /// OAuth1 token -> fresh OAuth2 tokens.
    async fn exchange(&self, token: &str, secret: &str) -> Result<GarminTokens, GarminError> {
        let url = format!("{API}/oauth-service/oauth/exchange/user/2.0");
        let auth = oauth1_header("POST", &url, &[], Some((token, secret)));
        let r = ok_or_status(
            fetch(
                self.http
                    .post(&url)
                    .header("User-Agent", UA_API)
                    .header("Authorization", auth)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(""),
            )
            .await?,
        )?;
        #[derive(Deserialize)]
        struct Oauth2 {
            access_token: String,
            refresh_token: String,
            expires_in: i64,
            #[serde(default)]
            refresh_token_expires_in: i64,
        }
        let o: Oauth2 = serde_json::from_str(&r.body).map_err(|_| GarminError::Protocol)?;
        let t = now();
        Ok(GarminTokens {
            oauth1_token: token.to_string(),
            oauth1_secret: secret.to_string(),
            access_token: o.access_token,
            refresh_token: o.refresh_token,
            access_expires_at: t + o.expires_in,
            refresh_expires_at: t + o.refresh_token_expires_in,
        })
    }

    async fn upload_impl(
        &self,
        t: &GarminTokens,
        file_name: &str,
        fit: Vec<u8>,
    ) -> Result<UploadOutcome, GarminError> {
        let part = reqwest::multipart::Part::bytes(fit)
            .file_name(file_name.to_string())
            .mime_str("application/octet-stream")
            .map_err(|_| GarminError::Protocol)?;
        let form = reqwest::multipart::Form::new().part("file", part);
        let r = fetch(
            self.http
                .post(format!("{API}/upload-service/upload/.fit"))
                .header("User-Agent", UA_API)
                .bearer_auth(&t.access_token)
                .multipart(form),
        )
        .await?;
        let loc = r.headers.get(LOCATION).and_then(|v| v.to_str().ok());
        match parse_upload(r.status, loc, &r.body)? {
            UploadParse::Done(o) => Ok(o),
            UploadParse::Pending { status_url } => {
                if !is_garmin_https(&status_url) {
                    return Err(GarminError::Protocol);
                }
                for _ in 0..POLL_TRIES {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let p = fetch(
                        self.http
                            .get(&status_url)
                            .header("User-Agent", UA_API)
                            .bearer_auth(&t.access_token),
                    )
                    .await?;
                    match p.status {
                        202 => continue,
                        201 => {
                            return Ok(UploadOutcome::Uploaded {
                                activity_id: parse_upload_status(&p.body)?,
                            });
                        }
                        s => return Err(status_error(s).unwrap_or(GarminError::Protocol)),
                    }
                }
                Ok(UploadOutcome::Uploaded { activity_id: None })
            }
        }
    }
}

/// Like `ok_or_status` but for SSO pages, where 403 means a bot check.
fn ok_or_status_html(r: Resp) -> Result<Resp, GarminError> {
    if r.status == 403 {
        return Err(GarminError::Blocked);
    }
    ok_or_status(r)
}

impl GarminApi for GarminClient {
    fn sign_in<'a>(
        &'a self,
        email: &'a str,
        password: &'a str,
    ) -> BoxFuture<'a, Result<SignIn, GarminError>> {
        Box::pin(self.sign_in_impl(email, password))
    }
    fn submit_mfa<'a>(
        &'a self,
        pending: MfaPending,
        code: &'a str,
    ) -> BoxFuture<'a, Result<GarminTokens, GarminError>> {
        Box::pin(async move { self.submit_mfa_impl(pending, code).await })
    }
    fn refresh<'a>(
        &'a self,
        t: &'a GarminTokens,
    ) -> BoxFuture<'a, Result<GarminTokens, GarminError>> {
        Box::pin(self.exchange(&t.oauth1_token, &t.oauth1_secret))
    }
    fn upload<'a>(
        &'a self,
        t: &'a GarminTokens,
        file_name: &'a str,
        fit: Vec<u8>,
    ) -> BoxFuture<'a, Result<UploadOutcome, GarminError>> {
        Box::pin(self.upload_impl(t, file_name, fit))
    }
}

/// Scripted stand-in for Garmin, for tests (integration tests can't see
/// `cfg(test)` items, so this is always compiled).
///
/// Each call takes the next scripted result for its method; a call with
/// nothing scripted returns `Err(GarminError::Protocol)`. Every call is
/// recorded so tests can check what reached "Garmin".
#[doc(hidden)]
pub mod fake {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::{
        BoxFuture, GarminApi, GarminError, GarminTokens, MfaPending, SignIn, UploadOutcome,
    };

    /// A scripted `sign_in` result. `NeedsMfa` makes a dummy [`MfaPending`].
    pub enum FakeSignIn {
        Done(GarminTokens),
        NeedsMfa,
    }

    /// One recorded `upload` call.
    #[derive(Clone, Debug, PartialEq)]
    pub struct FakeUpload {
        /// `access_token` of the tokens it was called with.
        pub access_token: String,
        pub file_name: String,
        pub fit: Vec<u8>,
    }

    #[derive(Default)]
    struct Script {
        sign_in: VecDeque<Result<FakeSignIn, GarminError>>,
        mfa: VecDeque<Result<GarminTokens, GarminError>>,
        refresh: VecDeque<Result<GarminTokens, GarminError>>,
        upload: VecDeque<Result<UploadOutcome, GarminError>>,
        sign_ins: Vec<(String, String)>,
        mfa_codes: Vec<String>,
        refreshes: Vec<String>,
        uploads: Vec<FakeUpload>,
    }

    #[derive(Default)]
    pub struct FakeGarmin {
        s: Mutex<Script>,
    }

    impl FakeGarmin {
        pub fn new() -> Self {
            Self::default()
        }

        /// Tokens whose every secret field contains `tag`, expiring in a year.
        pub fn tokens(tag: &str) -> GarminTokens {
            let far = super::now() + 365 * 24 * 3600;
            GarminTokens {
                oauth1_token: format!("{tag}-oauth1-token"),
                oauth1_secret: format!("{tag}-oauth1-secret"),
                access_token: format!("{tag}-access-token"),
                refresh_token: format!("{tag}-refresh-token"),
                access_expires_at: far,
                refresh_expires_at: far,
            }
        }

        fn script(&self) -> std::sync::MutexGuard<'_, Script> {
            self.s.lock().unwrap_or_else(|e| e.into_inner())
        }

        pub fn push_sign_in(&self, r: Result<FakeSignIn, GarminError>) {
            self.script().sign_in.push_back(r);
        }
        pub fn push_mfa(&self, r: Result<GarminTokens, GarminError>) {
            self.script().mfa.push_back(r);
        }
        pub fn push_refresh(&self, r: Result<GarminTokens, GarminError>) {
            self.script().refresh.push_back(r);
        }
        pub fn push_upload(&self, r: Result<UploadOutcome, GarminError>) {
            self.script().upload.push_back(r);
        }

        /// `(email, password)` of each `sign_in` call.
        pub fn sign_ins(&self) -> Vec<(String, String)> {
            self.script().sign_ins.clone()
        }
        /// Code of each `submit_mfa` call.
        pub fn mfa_codes(&self) -> Vec<String> {
            self.script().mfa_codes.clone()
        }
        /// `access_token` of the tokens each `refresh` call got.
        pub fn refreshes(&self) -> Vec<String> {
            self.script().refreshes.clone()
        }
        pub fn uploads(&self) -> Vec<FakeUpload> {
            self.script().uploads.clone()
        }
    }

    impl GarminApi for FakeGarmin {
        fn sign_in<'a>(
            &'a self,
            email: &'a str,
            password: &'a str,
        ) -> BoxFuture<'a, Result<SignIn, GarminError>> {
            let r = {
                let mut s = self.script();
                s.sign_ins.push((email.to_string(), password.to_string()));
                s.sign_in.pop_front().unwrap_or(Err(GarminError::Protocol))
            };
            Box::pin(async move {
                match r? {
                    FakeSignIn::Done(t) => Ok(SignIn::Done(t)),
                    FakeSignIn::NeedsMfa => Ok(SignIn::NeedsMfa(MfaPending {
                        client: reqwest::Client::new(),
                        csrf: "fake-csrf".into(),
                    })),
                }
            })
        }

        fn submit_mfa<'a>(
            &'a self,
            _pending: MfaPending,
            code: &'a str,
        ) -> BoxFuture<'a, Result<GarminTokens, GarminError>> {
            let r = {
                let mut s = self.script();
                s.mfa_codes.push(code.to_string());
                s.mfa.pop_front().unwrap_or(Err(GarminError::Protocol))
            };
            Box::pin(async move { r })
        }

        fn refresh<'a>(
            &'a self,
            t: &'a GarminTokens,
        ) -> BoxFuture<'a, Result<GarminTokens, GarminError>> {
            let r = {
                let mut s = self.script();
                s.refreshes.push(t.access_token.clone());
                s.refresh.pop_front().unwrap_or(Err(GarminError::Protocol))
            };
            Box::pin(async move { r })
        }

        fn upload<'a>(
            &'a self,
            t: &'a GarminTokens,
            file_name: &'a str,
            fit: Vec<u8>,
        ) -> BoxFuture<'a, Result<UploadOutcome, GarminError>> {
            let r = {
                let mut s = self.script();
                s.uploads.push(FakeUpload {
                    access_token: t.access_token.clone(),
                    file_name: file_name.to_string(),
                    fit,
                });
                s.upload.pop_front().unwrap_or(Err(GarminError::Protocol))
            };
            Box::pin(async move { r })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    const LOGIN_OK: &str = include_str!("../tests/fixtures/garmin/sso_login_success.json");
    const ACCEPTED: &str = include_str!("../tests/fixtures/garmin/upload_accepted_202.json");
    const STATUS_201: &str = include_str!("../tests/fixtures/garmin/upload_status_201.json");
    const DUP_409: &str = include_str!("../tests/fixtures/garmin/upload_duplicate_409.json");

    // Synthetic: hand-written minimal sample of the legacy /sso/signin success page.
    const LEGACY_OK: &str = r#"<html><head><title>Success</title></head><body>
<script>var response_url = 'https:\/\/sso.garmin.com\/sso\/embed?ticket=ST-0123456-abcDEF-cas';</script></body></html>"#;
    // Synthetic: hand-written minimal sign-in form carrying a CSRF token.
    const SIGNIN_FORM: &str = r#"<html><head><title>GARMIN Authentication Application</title></head>
<body><form><input type="hidden" name="_csrf" value="CSRF-123" /></form></body></html>"#;

    #[test]
    fn portal_login_ticket() {
        assert_eq!(
            parse_portal_login(LOGIN_OK),
            Ok(PortalLogin::Ticket("ST-REDACTED-1".into()))
        );
    }

    #[test]
    fn portal_login_mfa() {
        let body = LOGIN_OK.replace(
            r#""customerMfaInfo": null"#,
            r#""customerMfaInfo": {"mfaLastMethodUsed":"email"}"#,
        );
        assert_eq!(parse_portal_login(&body), Ok(PortalLogin::NeedsMfa));
    }

    #[test]
    fn portal_login_unknown_type_is_protocol() {
        let body = LOGIN_OK.replace("SUCCESSFUL", "SOMETHING_NEW");
        assert_eq!(parse_portal_login(&body), Err(GarminError::Protocol));
        assert_eq!(parse_portal_login("not json"), Err(GarminError::Protocol));
    }

    #[test]
    fn upload_accepted_gives_status_url() {
        let loc = "https://connectapi.garmin.com/activity-service/activity/status/1/u";
        assert_eq!(
            parse_upload(202, Some(loc), ACCEPTED),
            Ok(UploadParse::Pending {
                status_url: loc.into()
            })
        );
        assert_eq!(
            parse_upload(202, None, ACCEPTED),
            Err(GarminError::Protocol)
        );
    }

    #[test]
    fn upload_status_gives_activity_id() {
        assert_eq!(parse_upload_status(STATUS_201), Ok(Some("222".to_string())));
        assert_eq!(parse_upload_status(ACCEPTED), Ok(None));
    }

    #[test]
    fn upload_duplicate() {
        assert_eq!(
            parse_upload(409, None, DUP_409),
            Ok(UploadParse::Done(UploadOutcome::Duplicate {
                activity_id: Some("333".into())
            }))
        );
        // A 409 that is not "duplicate" is not a duplicate.
        assert_eq!(parse_upload(409, None, "{}"), Err(GarminError::Protocol));
    }

    #[test]
    fn upload_status_codes_map_to_errors() {
        assert_eq!(parse_upload(401, None, ""), Err(GarminError::AuthRejected));
        assert_eq!(parse_upload(403, None, ""), Err(GarminError::AuthRejected));
        assert_eq!(parse_upload(429, None, ""), Err(GarminError::Transient));
        assert_eq!(parse_upload(502, None, ""), Err(GarminError::Transient));
        assert_eq!(parse_upload(418, None, ""), Err(GarminError::Protocol));
    }

    #[test]
    fn cloudflare_challenge_detected() {
        let mut h = HeaderMap::new();
        h.insert("cf-mitigated", HeaderValue::from_static("challenge"));
        assert!(is_cloudflare_challenge(403, &h));
        assert!(!is_cloudflare_challenge(403, &HeaderMap::new()));
        assert!(!is_cloudflare_challenge(200, &HeaderMap::new()));
    }

    #[test]
    fn legacy_ticket_and_csrf() {
        assert_eq!(
            parse_ticket(LEGACY_OK).as_deref(),
            Some("ST-0123456-abcDEF-cas")
        );
        assert_eq!(parse_ticket(SIGNIN_FORM), None);
        assert_eq!(parse_csrf(SIGNIN_FORM).as_deref(), Some("CSRF-123"));
        assert_eq!(html_title(LEGACY_OK).as_deref(), Some("Success"));
    }

    #[test]
    fn legacy_signin_classification() {
        assert_eq!(
            classify_signin(LEGACY_OK),
            Ok(PortalLogin::Ticket("ST-0123456-abcDEF-cas".into()))
        );
        assert_eq!(
            classify_signin(SIGNIN_FORM),
            Err(GarminError::BadCredentials)
        );
        assert_eq!(
            classify_signin("<html><title>GARMIN Authentication Application</title>captcha</html>"),
            Err(GarminError::Blocked)
        );
        assert_eq!(
            classify_signin("<title>MFA</title>"),
            Ok(PortalLogin::NeedsMfa)
        );
        assert_eq!(
            classify_signin("<title>Weird</title>"),
            Err(GarminError::Protocol)
        );
    }

    fn tokens() -> GarminTokens {
        GarminTokens {
            oauth1_token: "t".into(),
            oauth1_secret: "s".into(),
            access_token: "a".into(),
            refresh_token: "r".into(),
            access_expires_at: 1000,
            refresh_expires_at: 5000,
        }
    }

    #[test]
    fn needs_refresh_window() {
        let t = tokens();
        assert!(!t.needs_refresh(939));
        assert!(t.needs_refresh(940));
        assert!(t.needs_refresh(2000));
    }

    #[test]
    fn debug_redacts_secrets() {
        let s = format!("{:?}", tokens());
        assert!(
            !s.contains("oauth1_secret\": \"s") && !s.contains("\"a\"") && !s.contains("\"r\"")
        );
        assert!(s.contains("redacted"));
    }

    #[test]
    fn errors_display_fixed_sentences() {
        for e in [
            GarminError::Transient,
            GarminError::AuthRejected,
            GarminError::BadCredentials,
            GarminError::Blocked,
            GarminError::Protocol,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn oauth1_percent_encoding_and_base_string() {
        assert_eq!(pct("a b/c~d-e_f.g!"), "a%20b%2Fc~d-e_f.g%21");
        let base = oauth1_base_string(
            "GET",
            "https://x.test/p",
            &[("b".into(), "2 3".into()), ("a".into(), "1".into())],
        );
        assert_eq!(base, "GET&https%3A%2F%2Fx.test%2Fp&a%3D1%26b%3D2%25203");
    }

    #[test]
    fn oauth1_signature_is_deterministic_hmac_sha1() {
        // HMAC-SHA1 test vector (RFC 2202 #2): key "Jefe", data "what do ya want for nothing?"
        use base64::Engine;
        let raw = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(raw),
            "7/zfauXrL6LSdBbV8YTfnCWafHk="
        );
    }

    #[test]
    fn signin_stage_errors_never_auth_rejected() {
        assert_eq!(
            at_signin("x")(GarminError::AuthRejected),
            ("x", GarminError::Protocol)
        );
        assert_eq!(
            at_signin("x")(GarminError::Blocked),
            ("x", GarminError::Blocked)
        );
        assert_eq!(
            at("y")(GarminError::AuthRejected),
            ("y", GarminError::AuthRejected)
        );
    }

    #[test]
    fn status_url_must_be_garmin_https() {
        assert!(is_garmin_https("https://connectapi.garmin.com/a/b"));
        assert!(!is_garmin_https("http://connectapi.garmin.com/a"));
        assert!(!is_garmin_https("https://evil.example/a"));
        assert!(!is_garmin_https("https://garmin.com.evil.example/a"));
    }
}
