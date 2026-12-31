// Hearth passkey (WebAuthn) — eval-free vanilla JS module.
//
// Replaces Alpine.js passkeyLogin / passkeyManager / passkeyRow so the
// CSP can drop 'unsafe-eval' (HEA-849, parent: HEA-824).
//
// Dynamic config is read from data-* attributes on root elements;
// server-rendered text content is the default initial state.
// All authenticated POST calls include X-CSRF-Token from the layout
// <meta name="csrf"> tag.

(function () {
  'use strict';

  // ── Shared helpers ──────────────────────────────────────────────────

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf"]');
    return meta ? meta.content : '';
  }

  function b64urlEncode(buf) {
    return btoa(String.fromCharCode.apply(null, new Uint8Array(buf)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64urlDecode(str) {
    var base64 = str.replace(/-/g, '+').replace(/_/g, '/');
    return Uint8Array.from(atob(base64), function (c) { return c.charCodeAt(0); });
  }

  // The client extension outputs a registration sends to the server: only
  // `largeBlob.supported`, which the realm's attestation policy reads. Every
  // other output stays in the browser.
  function registrationExtensionResults(cred) {
    var out = {};
    var ext = (cred && typeof cred.getClientExtensionResults === 'function')
      ? cred.getClientExtensionResults() : null;
    if (ext && ext.largeBlob && typeof ext.largeBlob.supported === 'boolean') {
      out.largeBlob = { supported: ext.largeBlob.supported };
    }
    return out;
  }

  // ── passkeyLogin ────────────────────────────────────────────────────
  //
  // Drives the "Sign in with passkey" button on login.html.
  // Reads config from data-* on #passkey-login-root; shows/hides
  // #passkey-section when PublicKeyCredential is available.

  function initPasskeyLogin() {
    var root = document.getElementById('passkey-login-root');
    if (!root || !root.dataset.beginUrl) return;

    var ds = root.dataset;
    var beginUrl      = ds.beginUrl;
    var completeUrl   = ds.completeUrl   || '';
    var unavailableMsg = ds.unavailableMsg || 'Passkey sign-in is not available on this device.';
    var cancelledMsg  = ds.cancelledMsg  || 'Sign-in cancelled.';
    var failedMsg     = ds.failedMsg     || 'Passkey sign-in failed.';
    var authenticatingText = ds.authenticatingLabel || 'Authenticating\u2026';
    var signInText         = ds.signInLabel         || 'Sign in with a passkey';

    var errorEl     = document.getElementById('passkey-error');
    var errorLiveEl = document.getElementById('passkey-error-live');
    var sectionEl   = document.getElementById('passkey-section');
    var btn         = document.getElementById('passkey-btn');
    var spinner     = document.getElementById('passkey-spinner');
    var icon        = document.getElementById('passkey-icon');
    var labelEl     = document.getElementById('passkey-label');

    function showError(msg) {
      // Announce to screen readers via the persistent aria-live region.
      if (errorLiveEl) errorLiveEl.textContent = msg;
      // Show the visual banner.
      if (errorEl) {
        errorEl.textContent = msg;
        errorEl.hidden = false;
        errorEl.removeAttribute('aria-hidden');
      }
    }

    function clearError() {
      if (errorLiveEl) errorLiveEl.textContent = '';
      if (errorEl) {
        errorEl.textContent = '';
        errorEl.hidden = true;
        errorEl.setAttribute('aria-hidden', 'true');
      }
    }

    function setAuthenticating(v) {
      if (btn)     btn.disabled = v;
      if (spinner) spinner.hidden = !v;
      if (icon)    icon.hidden = v;
      if (labelEl) labelEl.textContent = v ? authenticatingText : signInText;
    }

    function fetchBeginOptions() {
      if (!beginUrl) return Promise.resolve(null);
      return fetch(beginUrl, { credentials: 'same-origin' }).then(function (resp) {
        if (!resp.ok) return null;
        return resp.json().then(function (data) {
          return {
            challenge:        b64urlDecode(data.challenge),
            rpId:             data.rpId,
            userVerification: data.userVerification || 'preferred',
            timeout:          data.timeout || 300000,
          };
        });
      }).catch(function () { return null; });
    }

    function completeAuthentication(assertion) {
      var body = {
        credential_id:      b64urlEncode(assertion.rawId),
        client_data_json:   b64urlEncode(assertion.response.clientDataJSON),
        authenticator_data: b64urlEncode(assertion.response.authenticatorData),
        signature:          b64urlEncode(assertion.response.signature),
      };
      if (assertion.response.userHandle && assertion.response.userHandle.byteLength > 0) {
        body.user_handle = b64urlEncode(assertion.response.userHandle);
      }
      // A challenged caller's login page carries the CAPTCHA widget, which
      // writes its token into a `captcha_token` field.
      var captchaInput = document.querySelector('input[name="captcha_token"]');
      if (captchaInput && captchaInput.value) {
        body.captcha_token = captchaInput.value;
      }
      // The login form's `return_to` (for example an OIDC authorize URL):
      // the sign-in ends there, as it does for the password form.
      var returnToInput = document.querySelector('input[name="return_to"]');
      if (returnToInput && returnToInput.value) {
        body.return_to = returnToInput.value;
      }
      return fetch(completeUrl, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken(),
        },
        body: JSON.stringify(body),
      }).then(function (resp) {
        if (resp.status === 403) {
          return resp.clone().json().then(function (result) {
            // Challenged: reload so the page shows the CAPTCHA widget.
            if (result && result.error_code === 'HEARTH_ABUSE_CHALLENGE_REQUIRED') {
              window.location.reload();
              return;
            }
            throw new Error(failedMsg);
          }, function () {
            return resp.text().then(function (t) { throw new Error(t || failedMsg); });
          });
        }
        if (!resp.ok) {
          return resp.text().then(function (t) { throw new Error(t || 'Authentication failed'); });
        }
        return resp.json().then(function (result) {
          if (result.error) { showError(result.error); return; }
          if (result.redirect) window.location.href = result.redirect;
        });
      });
    }

    // The autofill request that waits in the background. A browser allows one
    // passkey request at a time, so the button ends this one first.
    var waiting = null;

    function stopWaiting() {
      if (waiting) waiting.abort();
      waiting = null;
    }

    function tryConditionalMediation() {
      if (!PublicKeyCredential.isConditionalMediationAvailable) return;
      if (!document.querySelector('input[autocomplete~="webauthn"]')) return;
      stopWaiting();
      var controller = new AbortController();
      waiting = controller;
      PublicKeyCredential.isConditionalMediationAvailable().then(function (available) {
        if (!available || controller.signal.aborted) return null;
        return fetchBeginOptions();
      }).then(function (opts) {
        if (!opts || controller.signal.aborted) return null;
        return navigator.credentials.get({
          publicKey: opts, mediation: 'conditional', signal: controller.signal,
        });
      }).then(function (assertion) {
        if (!assertion) return null;
        return completeAuthentication(assertion).catch(function (e) {
          showError(e.message || failedMsg);
        });
      }).catch(function (e) {
        if (e.name !== 'NotAllowedError' && e.name !== 'AbortError') {
          console.debug('Conditional mediation unavailable:', e);
        }
      });
    }

    if (!window.PublicKeyCredential) {
      if ('onlyWay' in ds) showError(unavailableMsg);
      return;
    }
    if (sectionEl) sectionEl.hidden = false;
    tryConditionalMediation();

    if (!btn) return;
    btn.addEventListener('click', function () {
      clearError();
      stopWaiting();
      setAuthenticating(true);
      fetchBeginOptions().then(function (opts) {
        if (!opts) { showError(unavailableMsg); return; }
        return navigator.credentials.get({ publicKey: opts }).then(function (assertion) {
          if (!assertion) { showError(cancelledMsg); return; }
          return completeAuthentication(assertion);
        });
      }).catch(function (e) {
        if (e.name !== 'NotAllowedError') showError(e.message || failedMsg);
        tryConditionalMediation();
      }).then(function () {
        setAuthenticating(false);
      });
    });
  }

  // Runs a WebAuthn assertion with an existing passkey and returns it as a
  // step-up proof. Mints no session \u2014 the server reads it as proof only.
  function assertionProof() {
    return fetch('/ui/account/passkeys/step-up-begin', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': csrfToken() },
    })
      .then(function (resp) {
        if (!resp.ok) throw new Error('Could not start the passkey check');
        return resp.json();
      })
      .then(function (opts) {
        var request = {
          challenge: b64urlDecode(opts.challenge),
          rpId: opts.rpId,
          userVerification: opts.userVerification,
          timeout: opts.timeout,
          allowCredentials: (opts.allowCredentials || []).map(function (c) {
            return { type: 'public-key', id: b64urlDecode(c.id) };
          }),
        };
        return navigator.credentials.get({ publicKey: request });
      })
      .then(function (cred) {
        if (!cred) throw new Error('Passkey check cancelled');
        return {
          assertion: {
            credential_id: b64urlEncode(cred.rawId),
            client_data_json: b64urlEncode(cred.response.clientDataJSON),
            authenticator_data: b64urlEncode(cred.response.authenticatorData),
            signature: b64urlEncode(cred.response.signature),
            user_handle: cred.response.userHandle
              ? b64urlEncode(cred.response.userHandle)
              : null,
          },
        };
      });
  }

  // The server says what is missing: a code, a passkey, or a new sign-in.
  function stepUpRefusal(resp) {
    return resp.json().then(
      function (body) { return new Error(body.error_description); },
      function () { return new Error('Could not confirm it is you'); }
    );
  }

  // ── passkeyProof ────────────────────────────────────────────────────
  //
  // Fills a form's hidden [data-passkey-proof] field with an assertion before
  // the form is sent, unless the user typed a code. Runs in the capture phase,
  // ahead of the loading indicator.

  function initPasskeyProof() {
    document.addEventListener('submit', function (ev) {
      var form = ev.target;
      var field = form.querySelector('input[data-passkey-proof]');
      var code = form.querySelector('input[name="totp_code"]');
      if (!field || field.value || (code && code.value.trim())) return;
      var errorEl = form.querySelector('[data-passkey-proof-error]');
      ev.preventDefault();
      ev.stopImmediatePropagation();
      if (errorEl) errorEl.hidden = true;
      assertionProof().then(function (p) {
        field.value = JSON.stringify(p.assertion);
        form.requestSubmit();
      }).catch(function (e) {
        if (!errorEl) return;
        errorEl.textContent = e.name === 'NotAllowedError'
          ? 'Your passkey did not confirm you. Try again, or sign in again first.'
          : e.message;
        errorEl.hidden = false;
      });
    }, true);
  }

  // ── passkeyManager ──────────────────────────────────────────────────
  //
  // Drives the "Register a passkey" button on account/index.html.
  // Root element is #passkey-manager.

  function initPasskeyManager() {
    var root = document.getElementById('passkey-manager');
    if (!root) return;

    var btn      = document.getElementById('passkey-register-btn');
    var spinner  = document.getElementById('passkey-register-spinner');
    var labelEl  = document.getElementById('passkey-register-label');
    var errorEl  = document.getElementById('passkey-register-error');
    var secretEl = document.getElementById('passkey-step-up-secret');
    var existingBtn = document.getElementById('passkey-step-up-existing');

    // Which proof the next enrolment sends. The button flips it to 'assertion'.
    // Without a secret field, a passkey is the only proof there is to give.
    var defaultMode = secretEl || !existingBtn ? 'secret' : 'assertion';
    var proofMode = defaultMode;
    if (existingBtn) {
      existingBtn.addEventListener('click', function () {
        proofMode = 'assertion';
        if (btn) btn.click();
      });
    }

    function setRegistering(v) {
      if (btn)     btn.disabled = v;
      if (spinner) spinner.hidden = !v;
      if (labelEl) labelEl.textContent = v ? 'Registering\u2026' : 'Register a passkey';
    }

    function showError(msg) {
      if (!errorEl) return;
      errorEl.textContent = msg;
      errorEl.hidden = false;
    }

    // Builds the step-up body. A 6-digit value is an authenticator code: the
    // password floor is 12 characters, so the two can never collide.
    function secretProof() {
      var value = secretEl ? secretEl.value.trim() : '';
      if (!value) return {};
      if (/^[0-9]{6}$/.test(value)) return { totp_code: value };
      return { password: value };
    }

    // Removing a passkey needs the same step-up as adding one (GA audit 3
    // D-6). The secret field is sent when filled; otherwise an enrolled
    // passkey is asked for an assertion.
    var deleteForms = document.querySelectorAll('form[data-passkey-delete]');
    Array.prototype.forEach.call(deleteForms, function (form) {
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (errorEl) errorEl.hidden = true;
        var secret = secretEl ? secretEl.value.trim() : '';
        var proof = secret || !existingBtn
          ? Promise.resolve({ step_up_secret: secret })
          : assertionProof().then(function (p) {
              return { step_up_assertion: JSON.stringify(p.assertion) };
            });
        proof
          .then(function (fields) {
            var data = new URLSearchParams(new FormData(form));
            Object.keys(fields).forEach(function (k) { data.set(k, fields[k]); });
            return fetch(form.action, {
              method: 'POST',
              credentials: 'same-origin',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: data.toString(),
            });
          })
          .then(function (resp) {
            if (resp.status === 403 || resp.status === 409) {
              return stepUpRefusal(resp).then(function (e) { throw e; });
            }
            if (!resp.ok) throw new Error('Could not remove the passkey');
            window.location.reload();
          })
          .catch(function (e) {
            if (e.name !== 'NotAllowedError') showError(e.message || 'Could not remove the passkey');
          });
      });
    });

    if (!btn) return;
    btn.addEventListener('click', function () {
      if (btn.disabled) return;
      var mode = proofMode;
      proofMode = defaultMode;

      setRegistering(true);
      if (errorEl) errorEl.hidden = true;

      var proof = mode === 'assertion'
        ? assertionProof()
        : Promise.resolve(secretProof());

      proof
        .then(function (body) {
          return fetch('/ui/account/passkeys/register-begin', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              'X-CSRF-Token': csrfToken(),
            },
            body: JSON.stringify(body),
          });
        })
        .then(function (resp) {
          if (resp.status === 403) return stepUpRefusal(resp).then(function (e) { throw e; });
          if (!resp.ok) throw new Error('Failed to start registration');
          if (secretEl) secretEl.value = '';
          return resp.json();
        })
        .then(function (opts) {
          opts.challenge = b64urlDecode(opts.challenge);
          opts.user.id  = b64urlDecode(opts.user.id);
          return navigator.credentials.create({ publicKey: opts });
        })
        .then(function (cred) {
          if (!cred) throw new Error('Registration cancelled');
          var credName = prompt('Give this passkey a name (optional):', '') || '';
          return fetch('/ui/account/passkeys/register-complete', {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              'X-CSRF-Token': csrfToken(),
            },
            body: JSON.stringify({
              client_data_json:   b64urlEncode(cred.response.clientDataJSON),
              attestation_object: b64urlEncode(cred.response.attestationObject),
              name: credName.trim() || null,
              client_extension_results: registrationExtensionResults(cred),
            }),
          });
        })
        .then(function (resp) {
          if (!resp.ok) throw new Error('Registration failed');
          window.location.assign('/ui/account?factor_added=1');
        })
        .catch(function (e) {
          if (e.name !== 'NotAllowedError') showError(e.message || 'Registration failed');
        })
        .then(function () {
          setRegistering(false);
        });
    });
  }

  // ── passkeyRow ──────────────────────────────────────────────────────
  //
  // Per-credential inline-edit on account/index.html.
  // Targets every <tr data-passkey-row="<credId>"> in the table.

  function initPasskeyRows() {
    var rows = document.querySelectorAll('tr[data-passkey-row]');
    for (var i = 0; i < rows.length; i++) {
      initRow(rows[i]);
    }
  }

  function initRow(row) {
    var credId = row.dataset.passkeyRow;
    var raw    = row.dataset.initialName || '';
    var _name  = raw || null;
    var displayName = raw || (credId.substring(0, 16) + '\u2026');

    var nameSpan    = row.querySelector('.passkey-name');
    var viewMode    = row.querySelector('.passkey-view-mode');
    var editMode    = row.querySelector('.passkey-edit-mode');
    var input       = row.querySelector('.passkey-edit-input');
    var startEditBtn = row.querySelector('.passkey-start-edit');
    var saveBtn     = row.querySelector('.passkey-save');
    var cancelBtn   = row.querySelector('.passkey-cancel');

    if (nameSpan) nameSpan.textContent = displayName;

    function showView() {
      if (viewMode) viewMode.hidden = false;
      if (editMode) editMode.hidden = true;
    }

    function showEdit() {
      if (input) input.value = _name || '';
      if (viewMode) viewMode.hidden = true;
      if (editMode) {
        editMode.hidden = false;
        if (input) setTimeout(function () { input.focus(); }, 0);
      }
    }

    function saveEdit() {
      var name = input ? input.value.trim() : '';
      fetch('/ui/account/passkeys/' + credId + '/rename', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken(),
        },
        body: JSON.stringify({ name: name }),
      }).then(function (resp) {
        if (!resp.ok) throw new Error('Rename failed');
        _name = name || null;
        displayName = name || (credId.substring(0, 16) + '\u2026');
        if (nameSpan) nameSpan.textContent = displayName;
        showView();
      }).catch(function (e) {
        alert(e.message || 'Rename failed');
      });
    }

    if (startEditBtn) startEditBtn.addEventListener('click', showEdit);
    if (saveBtn)      saveBtn.addEventListener('click', saveEdit);
    if (cancelBtn)    cancelBtn.addEventListener('click', showView);
    if (input) {
      input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter')  { e.preventDefault(); saveEdit(); }
        if (e.key === 'Escape') { showView(); }
      });
    }
  }

  // ── initLoginFormLoadingState ───────────────────────────────────────
  //
  // Disables the submit button and sets aria-busy="true" on first submit
  // to prevent double-submit and signal in-flight state to assistive tech.
  // Applies to both the password form and the inline TOTP form.

  function initLoginFormLoadingState() {
    var root = document.getElementById('passkey-login-root');
    if (!root) return;
    root.addEventListener('submit', function (e) {
      var form = e.target;
      var btn = e.submitter || form.querySelector('button[type="submit"]');
      if (!btn || btn.disabled) return;
      btn.disabled = true;
      btn.setAttribute('aria-busy', 'true');
    });
  }

  // ── passkeySecondFactor ─────────────────────────────────────────────
  //
  // Drives /ui/mfa-passkey-challenge: after a first factor (password, magic
  // link, federated login), the user proves the passkey their account holds.
  // The server binds the challenge to the pending login, so only that user's
  // own credentials are offered and accepted.

  function initPasskeySecondFactor() {
    var root = document.getElementById('passkey-mfa-root');
    if (!root) return;
    var beginUrl = root.dataset.beginUrl || '';
    var completeUrl = root.dataset.completeUrl || '';
    var btn = document.getElementById('passkey-mfa-btn');
    var errorEl = document.getElementById('passkey-mfa-error');
    var errorLiveEl = document.getElementById('passkey-mfa-error-live');

    function showError(msg) {
      if (errorLiveEl) errorLiveEl.textContent = msg;
      if (errorEl) {
        errorEl.textContent = msg;
        errorEl.hidden = false;
        errorEl.removeAttribute('aria-hidden');
      }
    }

    function run() {
      if (!window.PublicKeyCredential) {
        showError('Passkeys are not available in this browser.');
        return;
      }
      if (btn) btn.disabled = true;
      fetch(beginUrl, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken() },
        body: '{}',
      })
        .then(function (resp) {
          if (!resp.ok) throw new Error('Could not start the passkey check.');
          return resp.json();
        })
        .then(function (opts) {
          return navigator.credentials.get({
            publicKey: {
              challenge: b64urlDecode(opts.challenge),
              rpId: opts.rpId,
              userVerification: opts.userVerification || 'preferred',
              timeout: opts.timeout || 300000,
              allowCredentials: (opts.allowCredentials || []).map(function (c) {
                return { type: 'public-key', id: b64urlDecode(c.id) };
              }),
            },
          });
        })
        .then(function (cred) {
          if (!cred) throw new Error('Passkey check cancelled.');
          return fetch(completeUrl, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken() },
            body: JSON.stringify({
              credential_id: b64urlEncode(cred.rawId),
              client_data_json: b64urlEncode(cred.response.clientDataJSON),
              authenticator_data: b64urlEncode(cred.response.authenticatorData),
              signature: b64urlEncode(cred.response.signature),
            }),
          });
        })
        .then(function (resp) {
          return resp.json().catch(function () { return {}; }).then(function (result) {
            if (result.redirect) { window.location.href = result.redirect; return; }
            throw new Error(result.error || 'Passkey check failed.');
          });
        })
        .catch(function (e) {
          if (e && e.name === 'NotAllowedError') { showError('Passkey check cancelled.'); return; }
          showError((e && e.message) || 'Passkey check failed.');
        })
        .then(function () {
          if (btn) btn.disabled = false;
        });
    }

    if (btn) btn.addEventListener('click', run);
  }

  // ── requiredPasskeyEnrol ────────────────────────────────────────────
  //
  // Login-time passkey registration on /required-action/enroll-mfa when the
  // realm requires a passkey. Reads the endpoints from data-* on
  // #ra-passkey-root. The X-CSRF-Token is the layout's csrf meta, which on
  // /required-action pages is bound to the required-action session cookie.
  // User verification is required; the server refuses a touch-only
  // credential. On success the server answers {"next": url} and has set the
  // cookies that continue the login.

  function initRequiredPasskeyEnrol() {
    var root = document.getElementById('ra-passkey-root');
    if (!root) return;
    var btn = document.getElementById('ra-passkey-btn');
    var labelEl = document.getElementById('ra-passkey-label');
    var errorEl = document.getElementById('ra-passkey-error');
    var beginUrl = root.dataset.beginUrl;
    var completeUrl = root.dataset.completeUrl;

    function showError(msg) {
      if (!errorEl) return;
      errorEl.textContent = msg;
      errorEl.hidden = false;
    }

    function setBusy(v) {
      if (btn) btn.disabled = v;
      if (labelEl) labelEl.textContent = v ? 'Waiting for your passkey…' : 'Register a passkey';
    }

    if (!window.PublicKeyCredential) {
      showError('This browser cannot register a passkey. Use a browser or device with passkey support.');
      if (btn) btn.disabled = true;
      return;
    }

    function post(url, body) {
      return fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken(),
        },
        body: JSON.stringify(body),
      });
    }

    function run() {
      if (btn && btn.disabled) return;
      setBusy(true);
      if (errorEl) errorEl.hidden = true;
      post(beginUrl, {})
        .then(function (resp) {
          if (!resp.ok) throw new Error('This page has expired. Reload it and try again.');
          return resp.json();
        })
        .then(function (opts) {
          opts.challenge = b64urlDecode(opts.challenge);
          opts.user.id = b64urlDecode(opts.user.id);
          return navigator.credentials.create({ publicKey: opts });
        })
        .then(function (cred) {
          if (!cred) throw new Error('Registration cancelled');
          return post(completeUrl, {
            client_data_json: b64urlEncode(cred.response.clientDataJSON),
            attestation_object: b64urlEncode(cred.response.attestationObject),
            client_extension_results: registrationExtensionResults(cred),
          });
        })
        .then(function (resp) {
          if (resp.status === 429) {
            return resp.text().then(function (t) { throw new Error(t); });
          }
          if (!resp.ok) {
            throw new Error('That passkey could not be registered. Try again or use another one. It must be able to confirm you with a PIN, fingerprint or face.');
          }
          return resp.json();
        })
        .then(function (result) {
          window.location.assign(result.next || '/ui');
        })
        .catch(function (e) {
          if (!e || e.name !== 'NotAllowedError') {
            showError((e && e.message) || 'Registration failed');
          }
          setBusy(false);
        });
    }

    if (btn) btn.addEventListener('click', run);
  }

  // ── Passkey prompt after a sign-in ──────────────────────────────────
  //
  // The ticket in the page stands in for a second password entry, once. After
  // a cancelled or failed try the page loads again and carries a new one.

  function initPasskeyPrompt() {
    var root = document.getElementById('passkey-prompt-root');
    if (!root) return;
    var create = document.getElementById('passkey-prompt-create');
    var label = document.getElementById('passkey-prompt-label');
    var leave = document.getElementById('passkey-prompt-leave');
    var outcome = document.getElementById('passkey-prompt-outcome');

    function onlyContinue(reason) {
      document.getElementById(reason).hidden = false;
      create.hidden = true;
      leave.disabled = false;
      leave.textContent = 'Continue';
      outcome.value = 'unsupported';
    }

    if (!window.PublicKeyCredential) {
      onlyContinue('passkey-prompt-unsupported');
      return;
    }
    create.hidden = false;
    var codeNote = document.getElementById('passkey-prompt-code-note');
    if (codeNote) codeNote.hidden = false;

    function post(url, body, headers) {
      return fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: Object.assign(
          { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken() },
          headers
        ),
        body: JSON.stringify(body),
      }).then(function (resp) {
        if (resp.ok) return resp;
        throw new Error(resp.status === 403 ? 'too late' : 'refused');
      });
    }

    create.addEventListener('click', function () {
      if (root.dataset.codeUrl) {
        window.location.assign(root.dataset.codeUrl);
        return;
      }
      create.disabled = true;
      leave.disabled = true;
      label.textContent = 'Waiting for your passkey…';
      post('/ui/account/passkeys/register-begin', {}, { 'X-Passkey-Ticket': root.dataset.ticket })
        .then(function (resp) { return resp.json(); })
        .then(function (opts) {
          opts.challenge = b64urlDecode(opts.challenge);
          opts.user.id = b64urlDecode(opts.user.id);
          return navigator.credentials.create({ publicKey: opts });
        })
        .then(function (cred) {
          if (!cred) throw new Error('cancelled');
          return post('/ui/account/passkeys/register-complete', {
            client_data_json: b64urlEncode(cred.response.clientDataJSON),
            attestation_object: b64urlEncode(cred.response.attestationObject),
            client_extension_results: registrationExtensionResults(cred),
          });
        })
        .then(function () {
          outcome.value = 'enrolled';
          document.getElementById('passkey-prompt-form').submit();
        })
        .catch(function (err) {
          if (err.message === 'too late') {
            onlyContinue('passkey-prompt-ended');
            return;
          }
          window.location.replace(root.dataset.retryUrl);
        });
    });
  }

  // ── Boot ────────────────────────────────────────────────────────────

  function init() {
    initPasskeyLogin();
    initPasskeyManager();
    initPasskeyProof();
    initPasskeyRows();
    initLoginFormLoadingState();
    initPasskeySecondFactor();
    initRequiredPasskeyEnrol();
    initPasskeyPrompt();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
