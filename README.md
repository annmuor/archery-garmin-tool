# Archery Journal

A small self-hosted web app for archers who wear a Garmin watch. Heart rate
badly understates the static work of drawing and holding a bow, so this app
estimates the calories and load from the **bow work itself** and gives you a
`.fit` activity to import into Garmin Connect. Garmin adds those calories on top
of what the watch already counted. The activity shows as "Archery".

- One Rust binary, one embedded database file (`redb`); CSS and JS are built in.
- Sign-in with passkeys only. Sign-up needs an invite code.
- No personal data: no email, name, body weight or Garmin password. If you turn
  on auto-upload, the Garmin sign-in token is stored encrypted with your passkey
  and is readable only while you save, during the background retry window after
  a save (up to about 45 minutes) and during a pending 2FA step (5 minutes).
  The server stores a random user id, passkey public keys, bows and sessions.

Design: `docs/superpowers/specs/2026-12-14-archery-journal-design.md`.

## Build

```bash
cargo build --release
# binary: target/release/archery-journal
```

## Run

```bash
archery-journal serve \
  --listen 127.0.0.1:8080 \
  --db /var/lib/archery-journal/aj.redb \
  --origin https://archery.example.org \
  --invite-code 'something-only-friends-know'
```

Each flag can also be set from the environment: `AJ_LISTEN`, `AJ_DB`,
`AJ_ORIGIN`, `AJ_INVITE_CODE`. To change the invite code, restart with a new
value. Existing accounts are not affected.

For local testing, `--origin http://localhost:8080` works without TLS (browsers
allow passkeys on `localhost`).

### Reverse proxy and TLS

Passkeys require HTTPS. Put the server behind a TLS reverse proxy (Caddy,
nginx…) and set `--origin` to the **exact public URL** browsers use (scheme and
host; include the port if it isn't 443). Sign-in fails if it doesn't match.
The passkey relying-party id is that host name, so changing the domain later
invalidates existing passkeys.

Example Caddyfile:

```
archery.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

### Logs

Request logs contain method, route template, status and latency only: no IP
addresses, headers, query strings or ids.

### Backup

The whole state is the one `.redb` file. Stop the server and copy it, or copy
it while running only if your filesystem supports atomic snapshots.

## Using it

1. Create an account (invite code + passkey) and add your bows: type, peak and
   holding weight, draw length, rig weight with stabilizers and weights, hold
   time per shot.
2. After shooting, log the session: bow, time, arrows per end and shots.
3. Download the `.fit` file (or "Download all pending" as a zip) and import it at
   Garmin Connect → Import Data. Importing the same session twice is rejected
   as a duplicate by Garmin.

## Garmin auto-upload

Optional, per account: on the account page, "Connect Garmin" signs in to Garmin
once (email, password and, if Garmin asks, a 2FA code). The password is not
stored. The resulting sign-in token is encrypted with a key that only your
passkey can produce, so the passkey must support the WebAuthn PRF extension.
Passkeys or browsers without PRF keep the manual `.fit` download.

After that, every Save on the log form asks for a passkey tap, and the session
is sent to Garmin Connect in the background. The session page shows "Sent to
Garmin", "Sending…" or "Not sent". If you cancel the tap the session is still
saved, and the session page offers a "Send to Garmin" button. This uses
Garmin's unofficial mobile-app sign-in, which may break Garmin's terms; it is
opt-in for that reason.

Outbound Garmin traffic honours the usual proxy variables: set `HTTPS_PROXY`
or `ALL_PROXY` (including `socks5://` / `socks5h://` URLs) in the server's
environment to route it through a proxy.

Design: `docs/superpowers/specs/2026-12-23-garmin-auto-upload-design.md`.

## The calculation

For each shot: drawing work (`k × peak × power stroke ÷ muscle efficiency`) plus
isometric holding (`c × (holding weight + 2 × rig weight) × hold time`). The
constants are estimates and live in `src/calc.rs`. See the design doc for
details and worked examples.

## Other commands

```bash
# Write a test .fit file without the web app
archery-journal fit-test --type compound --peak-lb 60 --holding-lb 12 --rig-kg 4 \
  --shots 120 --start 2026-12-14T10:30:00+02:00 --out test.fit
```

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
