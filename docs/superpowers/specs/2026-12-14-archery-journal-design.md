# Archery Journal — Design

Date: 2026-12-14
Status: approved 2026-12-14

## Intent

Archery is mostly static effort: drawing and holding a bow under load. A Garmin
watch estimates effort from heart rate, which badly understates it. This app lets
an archer record a shooting session (bow, date/time, number of shots). It
calculates the calories and training load that come from the bow work, and
produces a `.FIT` activity file that the archer imports into Garmin Connect. The
watch is worn while shooting, so Garmin already counts base and standing
calories. The app adds **only the bow work** on top.

## Goals

- Multi-user web app, mobile-first (sessions are logged on a phone at the range).
- Bow profiles with the parameters needed for the calculation.
- Log a session in a few taps, with a live calorie and load preview.
- Produce a valid `.FIT` activity that Garmin Connect accepts and that shows the
  calculated calories.
- Show training-load figures that archers understand.
- Store no personal data: no email, no name, no body weight, no Garmin
  credentials. (Since the
  [2026-12-23 auto-upload design](2026-12-23-garmin-auto-upload-design.md):
  no Garmin password; an opted-in account's Garmin token is stored encrypted
  under its passkey.)
- One Rust binary with an embedded key-value database. Copy one file and run it.

## Non-goals

- ~~Direct sync with Garmin.~~ **Superseded** by the
  [2026-12-23 auto-upload design](2026-12-23-garmin-auto-upload-design.md),
  which adds opt-in upload with the password never stored and the token
  encrypted under the passkey. Original text: There is no official third-party
  upload API. Unofficial endpoints need the user's Garmin password and break
  Garmin's terms, so they are ruled out. Garmin Connect's partner program might
  be added later as another export backend; it is not part of this design.
- Login with Garmin (it needs Garmin business-program approval, and it is
  pointless without upload access).
- Offline logging. The range has mobile signal; an offline queue can be added
  later.
- Full-session calories (base metabolic rate, walking to the target). The watch
  covers those.
- Influencing Garmin's own "Training Load" metric. Garmin calculates it from
  heart rate, and an imported file can't set it. The app shows its own load figures.
- Scoring, arrow plotting, or a training plan.

## Anti-goals (a failure even if it works)

- Collecting any personal data beyond what passkey authentication needs.
- Any third-party request from the page (CDN fonts or scripts, analytics).
- Becoming a multi-service deployment (separate frontend build, external DB).

## Approaches considered

How sessions get into Garmin:
1. **FIT file and manual import (chosen).** Works today, needs no approval from
   Garmin, and needs no personal data. Costs one manual import step.
2. Garmin developer program: blocked on approval, and no documented upload
   capability.
3. Connect IQ on-watch app: a different project (Monkey C), not a web app.

Unofficial Garmin endpoints were rejected (password handling, terms of service,
fragility). **Superseded** by the
[2026-12-23 auto-upload design](2026-12-23-garmin-auto-upload-design.md): the
owner reversed this as an opt-in per account.

Authentication:
1. **Passkeys (chosen).** The server stores only a random user id and public
   keys; passkeys sync across the user's devices.
2. A secret key or link: if lost, the data is gone, and a leaked link means a
   stolen account.
3. No accounts with browser-only storage: profiles don't follow the user between
   devices.

App structure:
1. **Server-rendered HTML (chosen):** `axum` + compiled templates + `redb`, about
   100 lines of plain JS (passkey ceremonies and live preview). All assets are
   embedded in the binary.
2. Rust JSON API plus a separate web app in the browser: offline-capable, but two
   codebases and a build pipeline for four screens.
3. Leptos full-stack: its own build tooling and framework churn; too heavy.

## Calculation model

All values are per shot, in SI units internally. Constants live in one module so
they can be tuned.

```
F_peak   = peak draw weight            [N]
F_hold   = holding weight              [N]   (= F_peak for recurve)
m_rig    = full rig mass incl. stabilizers and weights [kg]
L        = draw length                 [m]   (default 28" = 0.711 m)
B        = brace height                [m]   (constant per type:
                                              recurve 8.5", compound 7")
t_hold   = hold time per shot          [s]   (default 15 s)

E_draw   = k_type × F_peak × (L − B) / η
           k_recurve = 0.5, k_compound = 0.75   (shape of draw-force curve)
           η = 0.25                             (muscle efficiency)
E_hold   = c × (F_hold + R × m_rig × g) × t_hold
           c = 0.15 W/N (isometric cost coefficient, rough estimate)
           R = 2        (lever factor: rig held at arm's length)
           g = 9.81

kcal     = shots × (E_draw + E_hold) / 4184
```

Sanity anchors (should hold in unit tests, within rounding):
- 40 lb recurve, 28", 15 s, rig 0 kg: ≈ 0.14 kcal per shot.
- 60 lb compound, 80% let-off (12 lb holding weight), 28", 15 s, 4 kg rig:
  ≈ 0.17 kcal per shot; 120 shots ≈ 21 kcal.
- 40 lb recurve, 28", 15 s, 2.5 kg rig: ≈ 0.16 kcal per shot.

`c` and `R` are estimates, not established values; the UI should not suggest
more precision than they have (round kcal to whole numbers).

Load figures (shown in the app, stored with the session):
- **Total drawn:** shots × peak weight (lb), e.g. 120 × 40 lb = 4,800 lb.
- **Hold under draw:** shots × t_hold seconds at the holding weight.
- **Rig held:** shots × t_hold seconds at the rig weight.

## Data the user enters

Bow profile:
- name (free text)
- type: recurve | compound
- peak draw weight (lb)
- holding weight (lb). Hidden for recurve and set equal to peak. For compound,
  the user enters it directly (they measure it); let-off % is shown, derived from it.
- draw length (inches, default 28)
- rig weight (kg or lb, chosen per field; stored in kg)
- hold time per shot (s, default 15)
- last used end size (remembered automatically)

Session:
- bow (one per session)
- start date and time (defaults to now, in the browser's local time zone)
- end size: 3, 6, 12 or custom (defaults to the bow's last used end size)
- shots: number field with ± buttons that step by the end size, and can be typed
  directly
- duration (defaults to shots × 1 min; editable)

## Screens (mobile-first)

1. **Sign in / sign up:** primary button "Sign in with passkey" (discoverable
   credentials, so no username field). A cancelled or failed sign-in never creates
   an account. A secondary link "New here? Create an account" leads to a page that
   warns there is no recovery without a passkey, asks for the invite code, then
   runs registration. *(My
   call, from the reviewer's question: a silent sign-up after a cancelled sign-in
   would leave returning users in an empty account.)*
2. **Log session:** home screen. Bow picker, when, end-size chips, shots with ±,
   duration, live preview (kcal + total lb drawn), Save.
3. **Session saved / detail:** numbers, "Download .FIT", count of "not yet in
   Garmin".
4. **Sessions list:** newest first, with a "not exported" filter and
   "Download all pending (.zip)". Downloading marks a session exported; it can
   also be marked or unmarked by hand. Sessions can be deleted.
5. **Bows:** list, add, edit, delete.
6. **Account:** add another passkey, sign out, delete the account and all its data.

Plain HTML forms post to the server. JS is used only for the WebAuthn calls and
the live preview (the formula is duplicated in JS; the server value is the
authoritative one).

## Architecture

- Single binary: `axum` (HTTP), compiled templates (`askama` or `maud`, builder's
  choice), `redb` (storage), `webauthn-rs` (passkeys), `zip` (bulk export).
  Static CSS and JS embedded in the binary.
- Configuration through command-line flags or environment variables: listen
  address, database path, WebAuthn relying-party id and origin (public domain),
  invite code.
- Deployed behind a TLS reverse proxy (passkeys require HTTPS). Local development
  uses `localhost`, which browsers allow without TLS.

### Storage (redb tables)

- `users`: user_id (random 128-bit) → { created_at }
- `credentials`: credential_id → { user_id, passkey (serialized webauthn-rs
  `Passkey`) }
- `user_credentials`: (user_id, credential_id) → ()
- `bows`: (user_id, bow_id) → Bow
- `sessions`: (user_id, session_id) → Session
- `auth_sessions`: token hash → { user_id, expires_at } (login cookie)
- `webauthn_state`: short-lived ceremony state, keyed by a random id held in a
  cookie, expires after 5 min.

Ids are random (128-bit). Values are serialized with `serde` (format is the
builder's choice; it must be versioned so stored data can be migrated).

**Sessions store a snapshot of the bow parameters** and the computed results, so
editing or deleting a bow never changes past sessions or their FIT files.

Session record: { bow snapshot, bow_id, start (UTC) + UTC offset in minutes,
duration, end size, shots, kcal, load figures, created_at, exported_at? }.

### Auth

- WebAuthn with discoverable credentials (resident keys) and user verification
  preferred. The user handle is the random user_id. The passkey's display name is
  generic ("Archery Journal"); no username is ever collected.
- Login cookie: a random token. Only its hash is stored. `HttpOnly`, `Secure`
  (outside localhost), `SameSite=Lax`, 90-day expiry.
- POST forms are protected against cross-site request forgery: `SameSite=Lax`
  cookies plus an `Origin` header check.
- **Sign-up is invite-only.** The audience is the owner and a few friends.
  Registration needs an invite code set in server configuration (one shared code,
  changeable by restarting with a new value). Sign-in needs no code. No rate limits
  or per-user caps beyond that.
- Recovery: none by design. Losing every passkey means losing the account. Sign-up
  says so, and the account screen offers "add another passkey".

### FIT export

A hand-written minimal FIT encoder (Rust FIT crates are read-oriented). It writes:
- `file_id`: type = activity; manufacturer = development (255); the creation time
- `event` timer start, then `record` messages at the start and the end
- `event` timer stop
- `lap` and `session`: sport = archery (79, FIT SDK 21.200+), sub_sport = generic, start time,
  total elapsed and timer time = duration, **total_calories = kcal**
- `activity`: timestamp, local_timestamp from the stored UTC offset,
  num_sessions = 1

The header and file CRCs are correct. The file is **deterministic per session**:
`time_created` = the session's created_at, and the serial number comes from the
session id. Different sessions never collide, and downloading the same session
twice gives an identical file, so Garmin's duplicate check stops a double import.
*(My call.)*

File name: `archery-YYYYMMDD-HHMM.fit`.

**Risks to check first (step 1 of the plan, before building screens):**
1. Garmin Connect accepts the minimal file through Import Data.
2. The activity shows the given calories.
3. How Garmin adds an imported activity's calories to the daily total while the
   watch was worn at the same time (double counting is unlikely, since the
   calories are bow-only, but check what Garmin shows).
4. Whether a sport other than `training` displays better.

If the minimal file is rejected, add fields (device_info, more records) until it
is accepted.

**Gate result (2026-12-14): passed.** Garmin Connect accepted the minimal file,
showed total_calories as given (21 / 17 kcal), the duration and the local start
time correctly, added the calories to the daily total, and flagged a re-import as
a duplicate. sport = training showed as "Strength Training"; sport = 79 shows as
"Archery", so the encoder uses 79.

**This step is a go/no-go gate.** The app's screens are planned only after the
real import shows the calories being added. The user has tested custom activities
before: Garmin adds their calories and does not replace the watch's calories
for that period. If the test somehow shows otherwise, the decision is to accept
the gap (no body weight, no extra input).

## Privacy

- Stored per user: a random id, passkey public keys, bows, sessions. Nothing else.
- No IP addresses or user agents in logs. Request logs show method, path template
  and status only.
- No third-party assets, fonts or analytics.
- Account deletion removes every key for that user.

## Testing

- Unit tests for the calculation (the sanity anchors above, recurve vs compound,
  rig term).
- FIT encoder tests: decode the output with the `fitparser` crate
  (dev-dependency) and check the message types, calories, timestamps and CRCs.
- Storage tests against a temporary redb file (CRUD, user isolation, cascade
  delete).
- Handler tests for auth guards: one user can never read or touch another user's
  bows or sessions.
- Manual: passkey sign-up and login on iOS Safari and Android Chrome, and one
  real import into Garmin Connect.

## Left to the builder

- Template engine, serialization format, crate versions, CSS approach (keep it
  small and hand-written).
- Exact layout and styling within the screens above.
- Garbage collection of expired ceremony and login records.
