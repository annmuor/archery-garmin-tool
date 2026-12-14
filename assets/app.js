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
