'use strict';

// ---------- passkeys ----------

const b64urlToBuf = (s) => {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)).buffer;
};

const bufToB64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: body === undefined ? '' : JSON.stringify(body),
    credentials: 'same-origin',
  });
  if (res.redirected && res.url.endsWith('/signin')) throw new Error('Please sign in again.');
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function creationOptions(json) {
  const pk = structuredClone(json.publicKey);
  pk.challenge = b64urlToBuf(pk.challenge);
  pk.user.id = b64urlToBuf(pk.user.id);
  pk.excludeCredentials = (pk.excludeCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
  return { publicKey: pk };
}

function requestOptions(json) {
  const pk = structuredClone(json.publicKey);
  pk.challenge = b64urlToBuf(pk.challenge);
  pk.allowCredentials = (pk.allowCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
  return { publicKey: pk };
}

function registrationJSON(cred) {
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    extensions: {},
    response: {
      attestationObject: bufToB64url(cred.response.attestationObject),
      clientDataJSON: bufToB64url(cred.response.clientDataJSON),
      transports: cred.response.getTransports ? cred.response.getTransports() : undefined,
    },
  };
}

function assertionJSON(cred) {
  const r = cred.response;
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    extensions: {},
    response: {
      authenticatorData: bufToB64url(r.authenticatorData),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      signature: bufToB64url(r.signature),
      userHandle: r.userHandle ? bufToB64url(r.userHandle) : null,
    },
  };
}

// ---------- unlock (passkey + PRF, for the Garmin key) ----------

// Must equal vault::prf_input() (SHA-256 of "archery-journal garmin v1");
// a Rust test checks it.
const PRF_INPUT_HEX = 'c1af6f1bf1c5f1fb006326cb4a8075e65337534430c7749147db68b15c7b398d';

const hexToBuf = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16)).buffer;

// purpose: 'connect' (any passkey) or 'use' (one that already protects the
// Garmin key). Resolves to { assertion: <JSON string>, prf: <base64url> };
// both go to the endpoint that needs the unlock. The PRF output is sent as
// its own field, never inside the assertion.
async function unlock(purpose) {
  const opts = await postJSON('/garmin/unlock/start', { purpose });
  const req = requestOptions(opts);
  req.publicKey.extensions = {
    ...(req.publicKey.extensions || {}),
    prf: { eval: { first: hexToBuf(PRF_INPUT_HEX) } },
  };
  const cred = await navigator.credentials.get(req);
  const first = cred.getClientExtensionResults().prf?.results?.first;
  if (!first) throw new Error("This passkey can't protect Garmin sign-in (no PRF support).");
  return { assertion: JSON.stringify(assertionJSON(cred)), prf: bufToB64url(first) };
}

const flows = {
  async signin() {
    const opts = await postJSON('/auth/login/start');
    const cred = await navigator.credentials.get(requestOptions(opts));
    return postJSON('/auth/login/finish', assertionJSON(cred));
  },
  async signup() {
    const invite = document.querySelector('[name=invite]').value.trim();
    if (!invite) throw new Error('Enter the invite code.');
    const opts = await postJSON('/auth/register/start', { invite });
    const cred = await navigator.credentials.create(creationOptions(opts));
    return postJSON('/auth/register/finish', registrationJSON(cred));
  },
  async add() {
    const opts = await postJSON('/auth/passkey/start');
    const cred = await navigator.credentials.create(creationOptions(opts));
    return postJSON('/auth/passkey/finish', registrationJSON(cred));
  },
};

function friendly(err) {
  if (err && err.name === 'NotAllowedError') return 'Cancelled, or no passkey for this site on this device.';
  if (err && err.name === 'InvalidStateError') return 'This passkey is already registered.';
  return (err && err.message) || 'Something went wrong.';
}

for (const btn of document.querySelectorAll('[data-passkey]')) {
  btn.addEventListener('click', async () => {
    const alert = document.querySelector('[role=alert]');
    if (alert) alert.textContent = '';
    if (!window.PublicKeyCredential) {
      if (alert) alert.textContent = 'This browser does not support passkeys.';
      return;
    }
    btn.disabled = true;
    try {
      const { redirect } = await flows[btn.dataset.passkey]();
      location.assign(redirect || '/');
    } catch (err) {
      if (alert) alert.textContent = friendly(err);
    } finally {
      btn.disabled = false;
    }
  });
}

// ---------- Garmin connect (account page) ----------

// Step 1: email + password, then a passkey tap (unlock) that protects the
// token; both go in one request and the password is dropped server-side.
// Step 2, only if Garmin asks: the 2FA code.
for (const form of document.querySelectorAll('[data-garmin-connect]')) {
  const alert = form.querySelector('[role=alert]');
  const creds = form.querySelector('[data-creds]');
  const mfa = form.querySelector('[data-mfa]');
  let stage = 'creds';
  const show = (s) => {
    stage = s;
    creds.hidden = s !== 'creds';
    mfa.hidden = s !== 'mfa';
  };
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    alert.textContent = '';
    const buttons = form.querySelectorAll('button');
    buttons.forEach((b) => { b.disabled = true; });
    try {
      let res;
      if (stage === 'creds') {
        const email = form.email.value.trim(), password = form.password.value;
        if (!email || !password) throw new Error('Enter your Garmin email and password.');
        if (!window.PublicKeyCredential) throw new Error('This browser does not support passkeys.');
        const { assertion, prf } = await unlock('connect');
        res = await postJSON('/garmin/connect', { email, password, assertion, prf });
        form.password.value = '';
        if (res.mfa) {
          show('mfa');
          form.code.value = '';
          form.code.focus();
          return;
        }
      } else {
        const code = form.code.value.trim();
        if (!code) throw new Error('Enter the code from Garmin.');
        try {
          res = await postJSON('/garmin/mfa', { code });
        } catch (err) {
          show('creds'); // the pending sign-in is used up; start again
          throw err;
        }
      }
      location.assign(res.redirect || '/account');
    } catch (err) {
      alert.textContent = friendly(err);
    } finally {
      buttons.forEach((b) => { b.disabled = false; });
    }
  });
}

// ---------- Garmin unlock on save, and "Send to Garmin" ----------

// The log form (data-garmin, connected users) and the Send button
// (data-garmin="send") ask for a passkey tap, put the unlock in the hidden
// fields and submit. On the log form a failed or cancelled tap still saves
// (the session shows "Not sent"); the Send button just shows the error.
for (const form of document.querySelectorAll('form[data-garmin]')) {
  const sendOnly = form.dataset.garmin === 'send';
  const alert = form.querySelector('[role=alert]');
  const buttons = form.querySelectorAll('button[type=submit]');
  let busy = false;
  const idle = () => {
    busy = false;
    buttons.forEach((b) => { b.disabled = false; });
  };
  // Coming back with the browser's Back button must not leave it stuck.
  window.addEventListener('pageshow', idle);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    buttons.forEach((b) => { b.disabled = true; });
    if (alert) alert.textContent = '';
    form.unlock.value = '';
    form.prf.value = '';
    try {
      if (!window.PublicKeyCredential) throw new Error('This browser does not support passkeys.');
      const u = await unlock('use');
      form.unlock.value = u.assertion;
      form.prf.value = u.prf;
    } catch (err) {
      if (sendOnly) {
        if (alert) alert.textContent = friendly(err);
        idle();
        return;
      }
    }
    form.submit();
  });
}

// ---------- bow form ----------

const num = (v) => {
  const n = parseFloat(String(v).replace(',', '.'));
  return Number.isFinite(n) ? n : NaN;
};

for (const form of document.querySelectorAll('[data-bow-form]')) {
  const only = form.querySelector('[data-compound-only]');
  const letOff = form.querySelector('[data-let-off]');
  const update = () => {
    const compound = form.querySelector('[name=bow_type]:checked')?.value === 'compound';
    only.hidden = !compound;
    const peak = num(form.peak_lb.value), hold = num(form.holding_lb.value);
    letOff.textContent = compound && peak > 0 && hold >= 0 && hold <= peak
      ? `Let-off ${Math.round((1 - hold / peak) * 100)} %` : '';
  };
  form.addEventListener('input', update);
  update();
}

// ---------- session form ----------

// Same model as src/calc.rs; the server's number is the one that is stored.
const LB_TO_N = 4.448221615, INCH_TO_M = 0.0254, G = 9.81;
function perShotJoules(p) {
  const recurve = p.bow_type === 'recurve';
  const [k, brace] = recurve ? [0.5, 8.5] : [0.75, 7.0];
  const stroke = Math.max((p.draw_length_in - brace) * INCH_TO_M, 0);
  const draw = (k * p.peak_lb * LB_TO_N * stroke) / 0.25;
  const holdLb = recurve ? p.peak_lb : p.holding_lb;
  const hold = 0.15 * (holdLb * LB_TO_N + 2 * p.rig_kg * G) * p.hold_s;
  return draw + hold;
}

const pad = (n) => String(n).padStart(2, '0');
const localInputValue = (d) =>
  `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;

for (const form of document.querySelectorAll('[data-session-form]')) {
  const start = form.start, offset = form.utc_offset_min, shots = form.shots;
  const preview = form.querySelector('[data-preview]');
  if (start.hasAttribute('data-default-now')) start.value = localInputValue(new Date());

  const syncOffset = () => {
    const d = new Date(start.value);
    if (!isNaN(d)) offset.value = String(-d.getTimezoneOffset());
  };
  const endSize = () => {
    const v = form.querySelector('[name=end_size]:checked')?.value;
    const n = parseInt(v === 'custom' ? form.end_size_custom.value : v, 10);
    return n > 0 ? n : 1;
  };
  const params = () => JSON.parse(form.bow_id.selectedOptions[0]?.dataset.params || 'null');
  const update = () => {
    syncOffset();
    const p = params(), n = parseInt(shots.value, 10);
    if (!p || !(n > 0)) { preview.textContent = ''; return; }
    const kcal = Math.round((n * perShotJoules(p)) / 4184);
    preview.textContent = `≈ ${kcal} kcal · ${Math.round(n * p.peak_lb)} lb drawn`;
  };

  for (const b of form.querySelectorAll('[data-step]')) {
    b.addEventListener('click', () => {
      const cur = parseInt(shots.value, 10) || 0;
      shots.value = String(Math.max(0, cur + Number(b.dataset.step) * endSize()));
      update();
    });
  }
  form.end_size_custom.addEventListener('focus', () => {
    form.querySelector('[name=end_size][value=custom]').checked = true;
  });
  form.bow_id.addEventListener('change', () => {
    const size = form.bow_id.selectedOptions[0]?.dataset.endSize;
    const chip = form.querySelector(`[name=end_size][value="${size}"]`);
    if (chip) chip.checked = true;
    else if (size) {
      form.querySelector('[name=end_size][value=custom]').checked = true;
      form.end_size_custom.value = size;
    }
  });
  form.addEventListener('input', update);
  form.addEventListener('change', update);
  form.addEventListener('submit', syncOffset);
  update();
}
