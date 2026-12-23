# Automatic upload to Garmin Connect — design

Date: 2026-12-23. Extends `2026-12-14-archery-journal-design.md`.

## Why

The archer logs sessions on a phone on the field. The manual step today —
download `.FIT`, open Garmin Connect, Import Data — is the friction. With this
feature, saving a session sends it to Garmin Connect straight away; nothing
else to do.

## What changes from the original design

The original design ruled out unofficial Garmin endpoints and storing Garmin
credentials (password handling, Garmin's terms). The owner has reversed that,
**as an opt-in per account**, under these terms:

- The Garmin **password is never stored**. It is used once, during "Connect
  Garmin", to obtain Garmin's long-lived login token, then dropped.
- The stored token is encrypted with a key that only the user's passkey can
  produce (WebAuthn PRF). The server cannot read it while the user is away:
  not from the database, not from memory between requests.
- Using unofficial Garmin endpoints may break Garmin's terms; that is the
  user's choice to opt in, and the Connect page says so in one line.
- The server signs in the way Garmin's own mobile app does (the app's OAuth
  consumer key/secret and user agent, as published by community projects),
  because only that flow yields a token lasting about a year. Owner approved
  this explicitly (2026-12-23).

## Users and deployment

Single user today (the owner). No server-wide switch and no cross-user
throttling in v1. If more users are invited later, the owner will route
outbound Garmin traffic through a proxy; the HTTP client must honour the
standard `HTTPS_PROXY` / `ALL_PROXY` environment variables (no extra flag).

README and the original design doc are updated to match (the "no Garmin
credentials" line becomes "no Garmin password; Garmin login token only
encrypted with your passkey, if you turn on auto-upload").

## Goals

- Optional "Connect Garmin" on the account page.
- When connected, saving a session uploads it to Garmin Connect at once.
- Retries are automatic and invisible; the user sees only a status per session
  (sent / sending / not sent).
- The Garmin token is unreadable by the server except during a request that
  the user authorised with their passkey.

## Non-goals

- Uploading while the user is away (e.g. a nightly sync). Impossible by
  design: no key exists then.
- Uploading sessions logged before connecting (they can be sent one by one
  with "Send to Garmin" on the session page; no bulk backfill in v1).
- Editing or deleting activities in Garmin when a session is changed or
  deleted here.
- Supporting passkeys/browsers without PRF. They keep the manual flow.

## Anti-goals (a failure even if it works)

- The password, token, PRF output or data key ever appears in logs, error
  messages, the database in plaintext, or on disk.
- A Garmin failure blocks or loses a session. Saving always succeeds first;
  upload is a consequence, never a precondition.
- The user is asked to type the Garmin password again routinely (only when
  Garmin revokes the token).
- Duplicate activities in Garmin from retries.

## Approaches considered

Where the unlock key lives when the user presses Save:

- **A. Passkey tap on every save (chosen).** Save triggers a passkey assertion
  with the PRF extension; the server unwraps, uploads, forgets. Cost: one
  biometric tap per session. Key exists only for that request (plus the
  retry window below).
- B. Unlock once at sign-in, keep key in server memory. No tap at save, but
  a usable key sits in server memory for the 90-day login lifetime; little
  better than plaintext. Rejected.
- C. Unlock at sign-in, keep key in browser storage. No server-side key, but
  exposed to any script injection, and mobile browsers clear storage
  unpredictably so uploads silently stop. Rejected.

Owner chose A.

## Key scheme

- **Data key (DEK)**: random 32 bytes per Garmin connection.
- **Garmin blob**: the Garmin token material (whatever the protocol needs:
  OAuth tokens, expiry times), JSON, encrypted with DEK using AES-256-GCM,
  AAD = `"aj garmin blob v1" || user_id`.
- **Wrap per passkey**: for each credential that can unlock, the DEK is
  encrypted with a KEK, AES-256-GCM, AAD = `"aj garmin wrap v1" || user_id ||
  credential_id`.
- **KEK** = HKDF-SHA256(ikm = PRF output, salt = none, info = `"aj garmin kek
  v1"`), 32 bytes.
- **PRF input**: constant `SHA-256("archery-journal garmin v1")`, sent as
  `extensions.prf.eval.first` in the assertion request.
- Browser sends the raw 32-byte PRF output to the server (TLS) alongside the
  assertion; all crypto happens in Rust. The PRF output is not signed by the
  authenticator, so it is only trusted after the assertion itself verifies;
  a wrong value just fails to decrypt.
- Secrets in memory use `zeroize` types and are dropped as soon as the upload
  job finishes or gives up.

### Which passkeys can unlock

My call, for simplicity: the passkey used during "Connect Garmin" gets a
wrap. Synced passkeys (iCloud, Google, 1Password) are the same credential on
every device, which covers the normal case. If the user saves with a passkey
that has no wrap, the session is saved and marked "not sent", with a hint:
"This passkey isn't linked to Garmin. Reconnect Garmin from this device on the
account page." Reconnecting creates a new token and DEK and replaces all
wraps. Adding wraps for further passkeys without reconnecting is left for
later.

## Flows

### Unlock ceremony (shared)

New ceremony kind `Unlock { user, state: PasskeyAuthentication }`, stored like
the existing ones (single use, 5-minute TTL).

- `POST /garmin/unlock/start` (signed in): `start_passkey_authentication` over
  the user's credentials that have a wrap (during Connect: all the user's
  credentials). Returns request options. JS adds
  `extensions: { prf: { eval: { first: <constant> } } }`.
- JS calls `navigator.credentials.get`, reads
  `getClientExtensionResults().prf.results.first`. If missing, PRF is not
  supported by this passkey: tell the user and stop (Connect) or save
  without upload (Save).
- The assertion JSON plus `prf` (base64url, separate field, not inside
  `extensions`) go with the next request. Server verifies the assertion
  against the ceremony, checks the credential belongs to the user, updates
  the passkey counter as login does, then uses the PRF output.

### Connect Garmin (account page)

1. Account page shows "Garmin auto-upload: off — Connect". Page explains: one
   passkey tap on each save; password not stored; unofficial Garmin
   endpoints.
2. User enters Garmin email and password, presses Connect. JS runs the unlock
   ceremony first (tap), then posts email, password and the assertion.
3. Server verifies the assertion, signs in to Garmin, obtains tokens, drops
   the password. If Garmin asks for a 2FA code, the server keeps the pending
   Garmin sign-in state in memory (keyed by a new ceremony, 5-minute TTL) and
   the page asks for the code; the verified PRF output is kept with that
   pending state only until the code is submitted or it expires.
4. Server generates DEK, encrypts the blob, wraps the DEK for the credential
   used, stores both (replacing any previous connection), and shows
   "Garmin auto-upload: on".
5. "Disconnect" deletes blob and wraps. Account deletion deletes them too.

### Save a session

1. On the log form, when the account is connected (`data-garmin` on the form),
   JS intercepts submit: runs the unlock ceremony, then submits the form with
   two hidden fields (`unlock` = assertion JSON, `prf`).
2. If the tap is cancelled or PRF is missing, the form still submits, without
   those fields.
3. Server saves the session exactly as today. Then, if unlock fields are
   present and verify, it unwraps the DEK and enqueues an upload job. Any
   failure here never fails the save; the session is just "not sent".
4. Redirect to the session page as today, showing "Sending to Garmin…".

### Send to Garmin (session page)

For a "not sent" session when connected: a button that runs the same unlock
ceremony and posts to `/sessions/{id}/garmin`, which enqueues the job.

### Upload worker (hidden queue)

- One tokio task with an in-memory channel. Job = { user, session id, DEK }.
- Decrypt blob; refresh the Garmin access token if expired (re-encrypt and
  store the updated blob with the same DEK); encode the FIT with the existing
  `export::activity` + `fit::encode`; upload.
- Success, or Garmin's "duplicate activity" response: set the session's
  Garmin status to sent (time, Garmin activity id if returned) and set
  `exported_unix` if empty, so the pending-ZIP export skips it.
- Transient failure (network, 5xx, 429): retry with backoff (e.g. 30 s, 2
  min, 10 min, 30 min), then give up → "not sent". The DEK lives in memory
  only for that window.
- Token rejected by Garmin and refresh fails: mark the connection as "needs
  reconnect" (stored flag, not secret), session "not sent"; account page and
  session page say "Reconnect Garmin".
- Server restart drops queued jobs; affected sessions show "not sent" (status
  `sending` older than the retry window, or at startup, is shown as not sent).

## Storage

New tables (versioned names, JSON values like the rest of `store.rs`):

- `garmin_v1`: user_id → { blob_nonce, blob_ciphertext, needs_reconnect,
  connected_unix }.
- `garmin_wraps_v1`: (user_id, credential_id) → { nonce, ciphertext }.

`Session` gains `garmin: Option<GarminStatus>` with `#[serde(default)]`
(old rows decode unchanged): `Sending { since_unix }`, `Sent { at_unix,
activity_id: Option<String> }`, `NotSent { reason }` where reason is a short
fixed enum (no Garmin error text stored verbatim).

`delete_user` removes the new tables' rows.

## Garmin protocol

Unknown in detail and unofficial; it is settled by a **gate before any other
work** (crypto, storage, ceremony, worker, UI all wait), the same way the FIT
format was:

1. Start from the published community flow (garth / python-garminconnect:
   SSO sign-in with ticket → OAuth1 token, ~1 year → OAuth2 access token via
   exchange, refreshed from the OAuth1 token; upload to the upload-service
   endpoint). Owner supplies HAR captures (web sign-in incl. 2FA, a manual
   Import Data upload) to check endpoints, headers and the upload/duplicate
   responses against what Garmin does today.
2. Write a minimal Garmin client module (`src/garmin.rs`): sign-in (with 2FA
   step) → long-lived token, token refresh, FIT upload, duplicate detection.
3. Gate: a CLI subcommand (e.g. `archery-journal garmin-gate`, prompts for
   credentials, prints nothing secret) proves sign-in, refresh and upload of
   `gate-archery.fit` against the real account.

**Gate result (2026-12-23): passed.** The mobile-app flow (`--path auto`, first attempt `mobile: ok`) signed in, refreshed the OAuth2 token from the OAuth1 token, and uploaded a fresh FIT (activity created). No 2FA on the owner's account, so the 2FA path is only covered by the fake. Duplicate handling is taken from the HAR (409, code 202).

Before the gate ran: If Garmin's sign-in proves impossible to automate
reliably (captcha, bot checks), stop and come back to the owner before
building the rest.

The HTTP client (likely `reqwest` with rustls and a cookie jar) and any OAuth
signing crate are the builder's choice once the protocol is known. All
Garmin requests time out (e.g. 30 s); no Garmin response body is logged.

## UI summary

- Account page: Garmin section — off (form: email, password, Connect),
  on (Disconnect), needs reconnect (form again). One-line note on terms and
  the per-save passkey tap.
- Log form: unchanged visually; when connected, a small line under Save:
  "Saving also sends to Garmin (passkey tap)".
- Session list and page: status chip — Sent to Garmin / Sending… / Not sent
  (+ "Send to Garmin" button on the page when connected). The manual
  Download .FIT stays.

## Testing

- Crypto: round-trip, wrong PRF fails, AAD binds user and credential (blob of
  user A can't be opened as user B).
- Store: new tables, `delete_user` clears them, old session JSON decodes.
- Unlock ceremony: extend `tests/web_passkey_e2e.rs`. `SoftPasskey` likely has
  no PRF; tests supply a fixed fake PRF value next to a real assertion (the
  server can't tell, by design).
- Worker: Garmin client behind a trait; fake client covers success,
  duplicate, transient-then-success, give-up, token revoked. Save never fails
  when Garmin does.
- Logging: a test that the password and PRF never appear in captured tracing
  output for the connect flow.
- Real Garmin only in the gate, never in CI.

## Left to the builder

- Exact Garmin client implementation (after the HAR gate).
- Crate choices (AES-GCM, HKDF, zeroize, HTTP client).
- Backoff numbers, chip styling, wording.
- Whether webauthn-rs accepts the PRF-bearing assertion as is (authenticator
  data may carry an `hmac-secret` extension output); if not, strip or handle
  it, with a test.
