# Garmin Auto-Upload Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Saving a session uploads it to Garmin Connect at once, using a Garmin token that is encrypted with a key only the user's passkey (WebAuthn PRF) can produce.

**Architecture:** A Garmin client (`src/garmin.rs`) behind a trait, proven first by a CLI gate against the real account. Then a small crypto module (`src/vault.rs`: DEK seals the token blob, a PRF-derived KEK wraps the DEK per passkey), new redb tables, a passkey "unlock" ceremony that returns the PRF output, connect/disconnect on the account page, and an in-memory upload worker fed by the save handler.

**Tech Stack:** Rust 2024, axum 0.8, maud, redb 5, webauthn-rs 0.6; new: `reqwest` (rustls, cookies, json, multipart), `aes-gcm`, `hkdf`, `zeroize`, plus whatever OAuth1 signing the gate needs.

**Spec:** `docs/superpowers/specs/2026-12-23-garmin-auto-upload-design.md`

## Global Constraints

- Garmin password is never stored; dropped right after sign-in (and after the 2FA step).
- Password, Garmin tokens, PRF output and DEK never appear in logs, error messages, the DB in plaintext, or on disk.
- Saving a session never fails because of Garmin, the unlock, or the worker.
- Blob: AES-256-GCM under DEK, AAD = `b"aj garmin blob v1" || user_id (u128 BE)`.
- Wrap: AES-256-GCM under KEK, AAD = `b"aj garmin wrap v1" || user_id (u128 BE) || credential_id`.
- KEK = HKDF-SHA256(ikm = PRF output, salt = none, info = `b"aj garmin kek v1"`).
- PRF input = `SHA-256(b"archery-journal garmin v1")`, sent as `extensions.prf.eval.first`.
- New tables: `garmin_v1`, `garmin_wraps_v1`. `Session.garmin` is `#[serde(default)]`.
- Garmin HTTP: 30 s timeout per request; honour `HTTPS_PROXY`/`ALL_PROXY` (reqwest default; do not call `.no_proxy()`); never log Garmin response bodies.
- Retry backoff: 30 s, 2 min, 10 min, 30 min, then give up.
- Sign-in uses the Garmin Connect mobile-app OAuth flow (owner-approved).
- Single user: no server-wide switch, no throttling.
- Gate first: Tasks 2–7 do not start until Task 1's gate passes and the owner confirms.

## Review Focus

1. **The same unlock is submitted twice** (double-tap Save, browser resubmits). The ceremony is single-use: the second save succeeds as a normal session and is marked not sent; it never errors. → test in Task 7.
2. **Disconnect or account deletion while an upload job is queued.** The worker must not recreate the Garmin record or the session; it drops the job. → test in Task 6.
3. **Token refreshed during an upload.** The new tokens are stored re-encrypted with the same DEK, so the next save still unlocks. → test in Task 6.
4. **Server restart while a session shows "Sending…".** At startup it becomes "Not sent" (Interrupted), so the Send button shows up. → test in Task 3 (store) and Task 6 (startup call).
5. **Save with a passkey that has no wrap, or a wrong or garbage PRF value.** The session is saved with "Not sent" and the "this passkey isn't linked" hint, not a 500 error. → test in Task 7.

---

### Task 1: Garmin client and gate (STOP after this task)

**Files:**
- Create: `src/garmin.rs`, `tests/fixtures/garmin/` (sanitised response bodies)
- Modify: `src/lib.rs` (add `pub mod garmin;`), `src/main.rs` (subcommand `GarminGate`), `Cargo.toml`
- Modify: `docs/superpowers/specs/2026-12-23-garmin-auto-upload-design.md` ("Gate result")

**Interfaces:**
- Produces (used by Tasks 5–7):
  ```rust
  pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

  #[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
  pub struct GarminTokens { /* oauth1 token+secret, oauth2 access/refresh, expiries (unix s) */ }
  impl GarminTokens { pub fn needs_refresh(&self, now_unix: i64) -> bool; }

  pub enum SignIn { Done(GarminTokens), NeedsMfa(MfaPending) }
  pub struct MfaPending { /* opaque: cookies/state needed to finish; Zeroize on drop */ }

  pub enum UploadOutcome { Uploaded { activity_id: Option<String> }, Duplicate }

  #[derive(Debug, Clone, Copy, PartialEq)]
  pub enum GarminError { Transient, AuthRejected, BadCredentials, Blocked, Protocol }
  // Display gives a short fixed English sentence; never wraps Garmin text.

  pub trait GarminApi: Send + Sync + 'static {
      fn sign_in<'a>(&'a self, email: &'a str, password: &'a str) -> BoxFuture<'a, Result<SignIn, GarminError>>;
      fn submit_mfa<'a>(&'a self, pending: MfaPending, code: &'a str) -> BoxFuture<'a, Result<GarminTokens, GarminError>>;
      fn refresh<'a>(&'a self, t: &'a GarminTokens) -> BoxFuture<'a, Result<GarminTokens, GarminError>>;
      fn upload<'a>(&'a self, t: &'a GarminTokens, file_name: &'a str, fit: Vec<u8>) -> BoxFuture<'a, Result<UploadOutcome, GarminError>>;
  }
  pub struct GarminClient { /* reqwest::Client, 30 s timeout */ }
  impl GarminClient { pub fn new() -> Result<Self, String>; }
  impl GarminApi for GarminClient { … }
  ```
- Error mapping: network/timeout/5xx/429 → `Transient`; 401/403 on API with valid-looking tokens → `AuthRejected`; wrong password at SSO → `BadCredentials`; captcha or bot-check page → `Blocked`; anything unparseable → `Protocol`.

- [ ] **Step 1: Read the HAR captures** the owner provides (path outside the repo; never copy them into the repo). Note the SSO endpoints, the ticket parameter, the 2FA form, the upload URL, and the upload success/duplicate responses. Compare these with the community flow (garth: SSO `signin` → ticket → OAuth1 `preauthorized` → OAuth2 `exchange`; upload with `POST /upload-service/upload/.fit` multipart). Write the differences down in a "Protocol notes" section in `src/garmin.rs` module docs.
- [ ] **Step 2: Save sanitised fixtures.** Put the sign-in page with the CSRF token, the success page with the ticket, the 2FA page, the upload success JSON and the upload duplicate (409) JSON in `tests/fixtures/garmin/`. Replace every secret value (cookies, tokens, email, ticket) with `REDACTED-n` placeholders.
- [ ] **Step 3: Write failing parser tests** in `src/garmin.rs` `#[cfg(test)]`, one per fixture. Use the parser names below and give each test a matching name, e.g. `parses_csrf`:
  - `parse_csrf(html) == Some("REDACTED-1")`
  - `parse_ticket(success_html) == Some("REDACTED-2")`
  - `is_mfa_page(mfa_html) == true`, and `false` for the success page
  - `parse_upload(201/202 body) == Ok(UploadOutcome::Uploaded { activity_id: Some(..) })` (or `None` if Garmin answers before processing)
  - `parse_upload(409 body) == Ok(UploadOutcome::Duplicate)`
  - `GarminTokens::needs_refresh` is true 60 s before the access token expires and false before that
- [ ] **Step 4: Run** `cargo test garmin::`. Expected: FAIL (functions not defined).
- [ ] **Step 5: Implement** the parsers, `GarminClient` and `impl GarminApi`. Use `reqwest` with rustls, a cookie jar per sign-in attempt, `.timeout(30 s)`, and the mobile-app user agent and OAuth consumer from the community projects. Add a module-level constant comment saying where they come from.
- [ ] **Step 6: Run** `cargo test garmin::`. Expected: PASS.
- [ ] **Step 7: Add the `garmin-gate` subcommand** in `src/main.rs`. It reads the email from `--email`, reads the password with no echo (`rpassword`, or reading stdin when it isn't a TTY), and asks for the 2FA code on stdin if Garmin requests it. It then signs in, runs `refresh` once, and uploads the file given by `--fit` (default `gate-archery.fit`). It prints only `signed in`, `refreshed`, `uploaded (activity N)`/`duplicate`, or the `GarminError` Display. It writes the tokens to the file given by `--save-tokens <path>` only when that flag is set (for repeat gate runs), and that file must be outside the repo.
- [ ] **Step 8: Gate (owner runs it):** `cargo run -- garmin-gate --email <theirs>`. Expected: `signed in`, `refreshed`, `uploaded`. The activity appears in Garmin Connect as Archery with the same calories as a manual import. A second run reports `duplicate`.
- [ ] **Step 9: Record the gate result** in the spec's "Gate result" line, with the date and what was seen. Then run `bd remember` with the protocol facts.
- [ ] **Step 10: Commit.** Run `git add src/garmin.rs src/lib.rs src/main.rs Cargo.toml Cargo.lock tests/fixtures/garmin docs/superpowers/specs/2026-12-23-garmin-auto-upload-design.md` and then `git commit -m "feat: Garmin Connect client and sign-in/upload gate"`.
- [ ] **Step 11: STOP.** Report the gate result to the owner. Continue only if it passed and the owner says so. If the result is `Blocked`, or sign-in only works with a manual step, go back to the owner with what you saw.

### Task 2: Vault (key scheme)

**Files:**
- Create: `src/vault.rs`
- Modify: `src/lib.rs`, `Cargo.toml` (`aes-gcm`, `hkdf`, `zeroize`)

**Interfaces:**
- Produces:
  ```rust
  pub type Prf = Zeroizing<[u8; 32]>;
  pub struct Dek(Zeroizing<[u8; 32]>);          // no Debug/Display
  #[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
  pub struct Sealed { pub nonce: [u8; 12], pub ct: Vec<u8> }
  pub fn prf_input() -> [u8; 32];
  pub fn new_dek() -> Dek;
  pub fn seal_blob(dek: &Dek, user: Id, plain: &[u8]) -> Sealed;
  pub fn open_blob(dek: &Dek, user: Id, s: &Sealed) -> Option<Zeroizing<Vec<u8>>>;
  pub fn wrap_dek(prf: &[u8; 32], user: Id, cred_id: &[u8], dek: &Dek) -> Sealed;
  pub fn unwrap_dek(prf: &[u8; 32], user: Id, cred_id: &[u8], s: &Sealed) -> Option<Dek>;
  ```
  Nonces are random 96-bit values, a fresh one for every seal.

- [ ] **Step 1: Write the failing tests** in `src/vault.rs`:
  - `prf_input_is_sha256_of_label`: `prf_input() == Sha256::digest(b"archery-journal garmin v1")`
  - `blob_roundtrip`: `open_blob(&d, 7, &seal_blob(&d, 7, b"x")) == Some(b"x")`
  - `blob_bound_to_user`: opening as user 8 → `None`
  - `wrap_roundtrip_and_bindings`: unwrapping with the same prf/user/cred gives a DEK that opens a blob sealed with the original. A different prf, user or `cred_id` each gives `None`.
  - `tampered_ciphertext_fails`: flipping one byte of `ct` → `None`
  - `nonces_differ`: sealing the same input twice gives a different `nonce`
- [ ] **Step 2: Run** `cargo test vault::`. Expected: FAIL.
- [ ] **Step 3: Implement** with `aes_gcm::Aes256Gcm` (AAD exactly as in Global Constraints, user id as 16 bytes big-endian) and `hkdf::Hkdf::<Sha256>::new(None, prf).expand(b"aj garmin kek v1", ..)`.
- [ ] **Step 4: Run** `cargo test vault::`. Expected: PASS.
- [ ] **Step 5: Commit** with `git commit -m "feat: vault — DEK sealing and PRF-derived wraps"`.

### Task 3: Storage and session status

**Files:**
- Modify: `src/store.rs`, `src/model.rs`, the three `exported_unix: None` construction sites (`grep -rn "exported_unix: None" src tests`)

**Interfaces:**
- Consumes: `vault::Sealed`.
- Produces:
  ```rust
  // model.rs
  #[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
  #[serde(tag = "state", rename_all = "snake_case")]
  pub enum GarminStatus { Sending { since_unix: i64 }, Sent { at_unix: i64, activity_id: Option<String> }, NotSent { reason: NotSentReason } }
  #[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
  #[serde(rename_all = "snake_case")]
  pub enum NotSentReason { NoUnlock, PasskeyNotLinked, GaveUp, NeedsReconnect, Interrupted }
  // Session gains: #[serde(default)] pub garmin: Option<GarminStatus>,

  // store.rs
  #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
  pub struct GarminRec { pub blob: Sealed, pub needs_reconnect: bool, pub connected_unix: i64 }
  impl Store {
      pub fn put_garmin(&self, user: Id, rec: &GarminRec, wraps: &[(Vec<u8>, Sealed)]) -> Result<()>; // replaces record and ALL wraps atomically
      pub fn garmin(&self, user: Id) -> Result<Option<GarminRec>>;
      pub fn garmin_wrap(&self, user: Id, cred_id: &[u8]) -> Result<Option<Sealed>>;
      pub fn garmin_wrapped_credentials(&self, user: Id) -> Result<Vec<Vec<u8>>>;
      pub fn update_garmin_blob(&self, user: Id, blob: &Sealed) -> Result<bool>;      // false if no record (disconnected)
      pub fn set_garmin_needs_reconnect(&self, user: Id) -> Result<bool>;             // false if no record
      pub fn delete_garmin(&self, user: Id) -> Result<()>;                            // record + wraps
      pub fn set_session_garmin(&self, user: Id, session: Id, st: &GarminStatus) -> Result<bool>; // false if the session is gone; on Sent also sets exported_unix if None
      pub fn mark_interrupted_uploads(&self) -> Result<usize>;                       // every Sending → NotSent{Interrupted}
  }
  ```
  The `GarminStatus` tagged enum only holds `i64`/`String`, so serde's u128 limitation doesn't apply.

- [ ] **Step 1: Write the failing tests** in `store.rs` tests:
  - `garmin_put_get_replace`: put with wraps for creds A and B, then put again with only C. Afterwards `garmin_wrapped_credentials == [C]` and `garmin_wrap(A) == None`.
  - `garmin_update_after_delete_is_noop`: after `delete_garmin`, `update_garmin_blob` and `set_garmin_needs_reconnect` return `Ok(false)` and `garmin()` stays `None`.
  - `delete_user_cascades` (extend the existing test): the Garmin record and wraps are gone.
  - `set_session_garmin_sent_sets_exported_once`: the first Sent sets `exported_unix`, and a second Sent doesn't change it. A missing session returns `Ok(false)`.
  - `mark_interrupted_uploads`: two Sending and one Sent → returns 2, and both become `NotSent{Interrupted}`.
  - `old_session_json_decodes`: a session JSON literal without a `garmin` key decodes with `garmin == None`.
- [ ] **Step 2: Run** `cargo test store::`. Expected: FAIL.
- [ ] **Step 3: Implement.** Add `garmin: None` at the construction sites. `set_session_garmin` reads and writes in one write transaction. `gc` is unchanged.
- [ ] **Step 4: Run** `cargo test`. Expected: all PASS.
- [ ] **Step 5: Commit** with `git commit -m "feat: store Garmin connection, wraps and per-session status"`.

### Task 4: Unlock ceremony (passkey + PRF)

**Files:**
- Modify: `src/web/auth.rs`, `src/web/mod.rs` (route), `assets/app.js`
- Test: `tests/web_passkey_e2e.rs`

**Interfaces:**
- Consumes: `Store::garmin_wrapped_credentials`, `Store::credential`, `Store::update_credential`.
- Produces:
  ```rust
  // auth.rs
  Ceremony::Unlock { #[serde(with = "id_hex_serde")] user: Id, state: PasskeyAuthentication }
  #[derive(Deserialize)] pub struct UnlockStart { pub purpose: UnlockPurpose }   // body of POST /garmin/unlock/start
  #[derive(Deserialize, Clone, Copy)] #[serde(rename_all = "snake_case")] pub enum UnlockPurpose { Connect, Use }
  pub async fn unlock_start(State, CurrentUser, Json<UnlockStart>) -> Result<Response, ApiError>; // Connect: all user creds; Use: wrapped creds only (none → 409 "Garmin is not connected")
  pub struct Unlocked { pub cred_id: Vec<u8>, pub prf: vault::Prf }
  /// Takes the Unlock ceremony from `headers`, verifies `assertion_json` for `user`, updates the counter, decodes `prf_b64` (base64url, exactly 32 bytes).
  pub fn verify_unlock(state: &AppState, headers: &HeaderMap, user: Id, assertion_json: &str, prf_b64: &str) -> Result<Unlocked, ApiError>;
  ```
  Route: `POST /garmin/unlock/start`.
- JS: `async function unlock(purpose)` resolves to `{ assertion: <assertionJSON string>, prf: <b64url> }`. It adds `extensions.prf.eval.first = <prf_input bytes>` to the request options and reads `cred.getClientExtensionResults().prf?.results?.first`. If that is missing, it throws `Error('This passkey can't protect Garmin sign-in (no PRF support).')`. The PRF input is hardcoded in JS as the hex of `prf_input()`, and a Rust test asserts the JS constant matches (it greps `APP_JS`).

- [ ] **Step 1: Write the failing tests** in `tests/web_passkey_e2e.rs`, using a SoftPasskey-registered user:
  - `unlock_use_without_connection_is_409`
  - `unlock_connect_then_verify_returns_prf`: start with `{"purpose":"connect"}`, sign with SoftPasskey, then call `verify_unlock` through a tiny test-only route, or (preferred) through Task 5's connect endpoint with a fake Garmin. Until Task 5 exists, test `verify_unlock` directly by building an `AppState` from `TestApp`. Expect `Ok` with `prf` equal to the fake 32 bytes.
  - `unlock_is_single_use`: the same cookie and assertion a second time → `EXPIRED`.
  - `unlock_rejects_other_users_credential`: user B's assertion against user A's ceremony → `NOT_RECOGNISED`.
  - `prf_must_be_32_bytes`: 31 bytes → 400.
  - `js_prf_constant_matches` (unit test in `web/mod.rs`).
- [ ] **Step 2: Run** `cargo test --test web_passkey_e2e unlock`. Expected: FAIL.
- [ ] **Step 3: Implement.** Use `webauthn.start_passkey_authentication(&passkeys)` (deserialize stored `Passkey`s for the chosen cred ids) and `finish_passkey_authentication`. If webauthn-rs rejects authenticator data that carries an `hmac-secret` extension output, handle it here and add a test with such authData.
- [ ] **Step 4: Run** `cargo test`. Expected: PASS.
- [ ] **Step 5: Commit** with `git commit -m "feat: passkey unlock ceremony returning PRF output"`.

### Task 5: Connect, 2FA and disconnect (account page)

**Files:**
- Create: `src/web/garmin.rs` (handlers and account-page section)
- Modify: `src/web/mod.rs` (`AppState.garmin: Arc<dyn GarminApi>`, `AppState.mfa: Arc<Mutex<HashMap<Id, PendingMfa>>>`, `new_state_with(store, origin, invite, garmin)`; `new_state` keeps its signature and uses `GarminClient::new()`), `src/web/account.rs` (render section), `src/main.rs`, `assets/app.js`, `tests/web_common/mod.rs` (`FakeGarmin`, scripted)
- Test: `tests/web_garmin.rs`

**Interfaces:**
- Consumes: Task 1 trait, Task 2 vault, Task 3 store, Task 4 `verify_unlock`.
- Produces:
  - `POST /garmin/connect` takes JSON `{ email, password, assertion, prf }`. It responds `{ "redirect": "/account" }`, or `{ "mfa": true }` with cookie `aj_mfa` (hex id, 5 min, Strict).
  - `POST /garmin/mfa` takes JSON `{ code }` and needs the `aj_mfa` cookie. It responds `{ "redirect": "/account" }`.
  - `POST /garmin/disconnect` is a plain form post that redirects to `/account`.
  - `struct PendingMfa { user: Id, cred_id: Vec<u8>, prf: Prf, pending: MfaPending, expires_unix: i64 }`. Expired entries are dropped on access and by the hourly gc tick.
  - `fn finish_connect(state, user, cred_id, prf, tokens) -> Result<(), ApiError>` creates a new DEK, seals the tokens JSON, wraps the DEK for `cred_id`, and calls `put_garmin`.
- Copy on the account page. When off: "Garmin auto-upload sends each session to Garmin Connect when you save it. Your Garmin password is not stored; the sign-in token is encrypted with your passkey, and each save asks for a passkey tap. This uses Garmin's unofficial app sign-in." When on: "Garmin auto-upload: on" with a Disconnect button. When it needs reconnecting: "Garmin signed you out. Sign in again to resume auto-upload." plus the form.
- GarminError → user message: `BadCredentials` → "Garmin rejected the email or password."; `Blocked` → "Garmin asked for a check we can't do automatically. Try again later."; others → "Couldn't reach Garmin. Try again."

- [ ] **Step 1: Write the failing tests** in `tests/web_garmin.rs`, with FakeGarmin plus the SoftPasskey helpers moved into `web_common`:
  - `connect_stores_encrypted_tokens`: after connect, `store.garmin(user)` exists, and its `blob.ct` does not contain the fake token string or the password.
  - `connect_with_mfa`: the fake returns `NeedsMfa`. The first call responds `{"mfa":true}` with no record yet. `POST /garmin/mfa` with the right code creates the record. A second `/garmin/mfa` gives 400 "expired".
  - `connect_bad_password_shows_message_and_stores_nothing`.
  - `disconnect_removes_record_and_wraps`.
  - `reconnect_replaces_wraps`.
  - `secrets_never_logged`: install a capturing `tracing` subscriber for the test, run a connect that ends in a Garmin error, and assert the captured output contains neither the password, the fake token, nor the PRF b64.
  - `account_page_states`: shows the off, on and needs-reconnect copy for each state.
- [ ] **Step 2: Run** `cargo test --test web_garmin`. Expected: FAIL.
- [ ] **Step 3: Implement.** The JS connect button runs `unlock('connect')`, then posts. If it gets `{mfa:true}`, it reveals the code input and posts to `/garmin/mfa`.
- [ ] **Step 4: Run** `cargo test`. Expected: PASS.
- [ ] **Step 5: Commit** with `git commit -m "feat: connect and disconnect Garmin on the account page"`.

### Task 6: Upload worker

**Files:**
- Create: `src/web/uploader.rs`
- Modify: `src/web/mod.rs` (`AppState.uploader: Uploader`), `src/main.rs` (call `store.mark_interrupted_uploads()` before serving)
- Test: unit tests in `uploader.rs` with `FakeGarmin` (move it to `src/garmin.rs` under `#[cfg(any(test, feature = "test-fake"))]`, or duplicate the small fake; builder's choice)

**Interfaces:**
- Consumes: `GarminApi`, `vault::{Dek, open_blob, seal_blob}`, `Store::{garmin, update_garmin_blob, set_garmin_needs_reconnect, set_session_garmin, session}`, `export::activity`, `fit::encode`.
- Produces:
  ```rust
  pub struct Job { pub user: Id, pub session: Id, pub dek: Dek }
  #[derive(Clone)] pub struct Uploader { tx: mpsc::UnboundedSender<Job> }
  impl Uploader {
      pub fn spawn(store: Store, garmin: Arc<dyn GarminApi>, backoff: Vec<Duration>) -> Uploader; // prod: [30s, 2m, 10m, 30m]
      pub fn enqueue(&self, job: Job);   // caller has already set Sending
  }
  ```
- One job at a time per process (single user). File name for upload: `archery-<session id hex>.fit`.
- Loop for each attempt: load the record (if missing, drop the job silently, since the user disconnected). Open the blob (if that fails, set `NotSent{PasskeyNotLinked}`). If `needs_refresh`, refresh and then call `update_garmin_blob` with a fresh seal (if it returns false, drop the job). Load the session (if it's missing, drop the job). Encode and upload. `Uploaded`/`Duplicate` → `Sent`. `Transient` → sleep for the next backoff, or `GaveUp` once they're used up. `AuthRejected` (on refresh, or on upload after one refresh retry) → `set_garmin_needs_reconnect` and `NotSent{NeedsReconnect}`. `BadCredentials`/`Blocked`/`Protocol` → `GaveUp`. The DEK is dropped when the job ends.

- [ ] **Step 1: Write the failing tests** (tokio, zero-length backoffs `[0ms, 0ms]`):
  - `uploads_and_marks_sent`: status is `Sent` with the activity id and `exported_unix` is set. The fake received the session's FIT bytes (equal to `fit::encode(&export::activity(&s))`).
  - `duplicate_counts_as_sent`
  - `transient_then_success`, and `gives_up_after_backoff` → `NotSent{GaveUp}`
  - `refresh_persists_new_tokens` (Review Focus 3): set the token to expired. After the job, opening the stored blob with the same DEK shows the refreshed token.
  - `auth_rejected_sets_needs_reconnect`
  - `disconnected_mid_queue_drops_job` (Review Focus 2): delete the Garmin record before the job runs. Afterwards there is no record, there was no upload, and the session status is unchanged.
  - `deleted_user_mid_queue_is_noop`: after `delete_user`, the session and record are still absent once the job has run.
  - `startup_marks_interrupted` (Review Focus 4): covered by Task 3's store test. Add a check in `tests/cli.rs` or the `serve` path that `mark_interrupted_uploads` is called (a startup helper fn `prepare_store(&Store)` tested directly).
- [ ] **Step 2: Run** `cargo test uploader`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`. Expected: PASS.
- [ ] **Step 5: Commit** with `git commit -m "feat: background Garmin upload worker with retries"`.

### Task 7: Upload on save, Send to Garmin, status UI, docs

**Files:**
- Modify: `src/web/sessions.rs` (`SessionForm` gets `unlock: String`, `prf: String`; `create`; detail and list chips; new `send_to_garmin`), `src/web/mod.rs` (route `POST /sessions/{id}/garmin`), `assets/app.js`, `assets/app.css`, `README.md`, `docs/superpowers/specs/2026-12-14-archery-journal-design.md`
- Test: `tests/web_sessions.rs`, `tests/web_garmin.rs`

**Interfaces:**
- Consumes: `verify_unlock`, `vault::unwrap_dek`, `Store::garmin_wrap`, `Uploader::enqueue`, `Store::set_session_garmin`.
- Produces: `fn start_upload(state: &AppState, headers: &HeaderMap, user: Id, session: Id, unlock: &str, prf: &str) -> GarminStatus`. It never errors. It returns `Sending` after enqueueing, or `NotSent{NoUnlock | PasskeyNotLinked | NeedsReconnect}`. The caller stores the result.
- `create`: after `add_session` succeeds, and if `store.garmin(user)` is `Some`, run `start_upload` and then `set_session_garmin`. Every error after the save is logged without secrets and swallowed. The redirect is unchanged.
- `POST /sessions/{id}/garmin` takes a form `{unlock, prf}`, runs the same `start_upload`, and redirects to the session page.
- Log form: when connected, add `data-garmin` on the form plus hidden inputs `unlock` and `prf`, and `p.hint` "Saving also sends to Garmin (passkey tap)." JS on submit (when `data-garmin` is set): `preventDefault`, `try { const u = await unlock('use'); fill hidden fields } catch {}`, then `form.submit()`. A cancelled tap still saves.
- Chips (list and detail): "Sent to Garmin" / "Sending…" / "Not sent". For not sent, the detail page adds a reason hint: PasskeyNotLinked → "This passkey isn't linked to Garmin. Reconnect Garmin from this device on the account page."; NeedsReconnect → "Garmin signed you out — reconnect on the account page."; others → none. When connected, the detail page also shows a "Send to Garmin" button that runs the unlock in JS.
- README: replace "no … Garmin credentials" with "no Garmin password. If you turn on auto-upload, the Garmin sign-in token is stored encrypted with your passkey and is readable only while you save." Add a short "Garmin auto-upload" section covering PRF support, the per-save tap and the `HTTPS_PROXY` note. In the original design doc, mark the non-goal and the rejection as superseded by the 2026-12-23 design, and link to it.

- [ ] **Step 1: Write the failing tests:**
  - `save_with_unlock_sends` (web_garmin, FakeGarmin, real Uploader with zero backoff): POST `/sessions` with valid unlock and prf → 303 to the session page. After the worker finishes, the status is `Sent`.
  - `save_without_unlock_marks_no_unlock`
  - `save_not_connected_has_no_status`: `garmin == None`, which matches existing behaviour.
  - `save_with_unlinked_passkey_or_bad_prf_saves_and_hints` (Review Focus 5): a garbage 32-byte prf → 303, the session exists, `NotSent{PasskeyNotLinked}`, and the detail page shows the hint.
  - `save_twice_with_same_unlock` (Review Focus 1): the second POST → 303, a second session exists with `NotSent{NoUnlock}`, and there is no 4xx/5xx.
  - `garmin_failure_never_fails_save`: the fake always returns `Protocol` → 303 and the session is saved.
  - `send_to_garmin_button_retries`: a NotSent session plus a valid unlock → `Sent`.
  - `detail_and_list_show_chips`
- [ ] **Step 2: Run** `cargo test`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test && cargo clippy --all-targets -- -D warnings`. Expected: PASS, no warnings.
- [ ] **Step 5: Manual check on a phone** (owner): connect Garmin, then log a session (Face ID tap), and confirm it appears in Garmin Connect within a minute and the chip shows "Sent to Garmin". Cancel the tap on the next save: the session is saved and shows "Not sent" with a Send button, and pressing it sends the session.
- [ ] **Step 6: Commit** with `git commit -m "feat: send sessions to Garmin on save; status and docs"`.
