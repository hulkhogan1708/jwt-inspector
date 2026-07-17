/*
 * app.js — DOM wiring for JWT Inspector. Uses globals JWTCore, JWTInspect,
 * JWTSamples (loaded as prior classic scripts). No network, no dependencies.
 *
 * UX model (matches the flow jwt.io users miss):
 *   - Paste/edit the ENCODED token  → decode into the editors.
 *   - Edit HEADER/PAYLOAD           → re-encode (and re-sign if a key is available).
 *   - Enter a SECRET/KEY            → VERIFY the existing signature (does NOT re-sign).
 * This distinction matters: entering a secret must *check* a pasted token, not
 * silently regenerate it into looking valid.
 */
(function () {
  'use strict';

  // ---- Config (edit at publish time) ----
  var CONFIG = {
    repo: 'https://github.com/hulkhogan1708/jwt-inspector',
    contact: 'https://github.com/hulkhogan1708/jwt-inspector/issues/new/choose'
  };

  var Core = window.JWTCore, Inspect = window.JWTInspect, Samples = window.JWTSamples || {};
  var $ = function (id) { return document.getElementById(id); };

  var el = {};
  // stale = the current token's signature was kept from before an edit (the
  // header/payload were changed without a key to re-sign), so it won't verify.
  var state = { lastSig: '', verifySeq: 0, timeClaims: {}, stale: false };

  document.addEventListener('DOMContentLoaded', init);

  function init() {
    [ 'token-input','token-segments','token-error','header-editor','payload-editor',
      'header-error','payload-error','alg-badge','verify-status','key-input','key-label',
      'base64-wrap','base64-secret','privkey-details','privkey-input','claims-card',
      'claims-table','inspector','inspector-empty','risk-badge','sample-select',
      'btn-clear','btn-copy-token','btn-theme','gh-link','gh-link-2','hire-link'
    ].forEach(function (id) { el[camel(id)] = $(id); });

    // Links
    el.ghLink.href = el.ghLink2.href = CONFIG.repo;
    el.hireLink.href = CONFIG.contact;

    // Samples dropdown
    Object.keys(Samples).forEach(function (k) {
      var o = document.createElement('option');
      o.value = k; o.textContent = Samples[k].label;
      el.sampleSelect.appendChild(o);
    });

    // Events
    el.tokenInput.addEventListener('input', function () { refreshFromToken(); });
    el.headerEditor.addEventListener('input', debounce(function () { refreshFromEditors(); }, 120));
    el.payloadEditor.addEventListener('input', debounce(function () { refreshFromEditors(); }, 120));
    el.keyInput.addEventListener('input', debounce(onKeyChanged, 120));
    el.privkeyInput.addEventListener('input', debounce(onKeyChanged, 120));
    el.base64Secret.addEventListener('change', onKeyChanged);
    el.sampleSelect.addEventListener('change', onSample);
    el.btnClear.addEventListener('click', onClear);
    el.btnCopyToken.addEventListener('click', onCopy);
    el.btnTheme.addEventListener('click', cycleTheme);

    initTheme();
    setInterval(tickCountdowns, 1000);
    registerSW();

    // Optional prefill from the URL *fragment* (#token=…). We deliberately do
    // NOT read location.search: a query string is sent to (and logged by) the
    // host in the request line before any JS runs. A fragment is never sent to
    // the server. We also strip it from the address bar immediately so a secret
    // doesn't linger in history.
    try {
      var pre = new URLSearchParams(location.hash.slice(1)).get('token');
      if (pre) {
        el.tokenInput.value = pre;
        history.replaceState(null, '', location.pathname + location.search);
        refreshFromToken();
      }
    } catch (_) { /* no-op */ }
  }

  // ---- Sync: token → editors --------------------------------------------
  function refreshFromToken() {
    state.stale = false; // a pasted/typed token's signature is authoritative as-is
    var tok = el.tokenInput.value.trim();
    var parsed = Core.parse(tok);
    // Fill editors from the decoded parts (only here — never in commonUpdate).
    if (parsed.header != null) el.headerEditor.value = safeStringify(parsed.header);
    else el.headerEditor.value = '';
    if (parsed.payload != null) el.payloadEditor.value = safeStringify(parsed.payload);
    else el.payloadEditor.value = '';
    el.headerError.textContent = '';
    el.payloadError.textContent = '';
    commonUpdate();
  }

  // ---- Sync: editors → token (re-encode / re-sign) ----------------------
  function refreshFromEditors() {
    var header = tryParseJson(el.headerEditor.value, el.headerError, 'Header');
    var payload = tryParseJson(el.payloadEditor.value, el.payloadError, 'Payload');
    if (header === undefined || payload === undefined) { return; } // invalid JSON; keep old token
    var alg = header && header.alg != null ? String(header.alg) : null;
    var info = Core.algInfo(alg);
    var encH = Core.jsonToB64u(header), encP = Core.jsonToB64u(payload);

    if (info && info.family === 'none') {
      state.stale = false; // unsigned by design
      el.tokenInput.value = encH + '.' + encP + '.';
      commonUpdate();
      return;
    }
    var keyInput = buildKeyInput(alg);
    var canSign = info && ((info.family === 'HMAC' && keyInput.secret) ||
                           (info.family !== 'HMAC' && keyInput.privateKey));
    if (canSign) {
      Core.sign(header, payload, keyInput).then(function (tok) {
        state.stale = false; // freshly re-signed with the provided key
        el.tokenInput.value = tok;
        commonUpdate();
      }).catch(function () {
        state.stale = true; // couldn't sign; the old signature no longer matches
        el.tokenInput.value = encH + '.' + encP + '.' + state.lastSig;
        commonUpdate();
      });
    } else {
      // No key to re-sign with: keep the old signature, but it no longer matches
      // the edited header/payload. Mark stale so we message this honestly (and so
      // supplying a key later triggers a re-sign, not a "forged" alarm).
      state.stale = true;
      el.tokenInput.value = encH + '.' + encP + '.' + state.lastSig;
      commonUpdate();
    }
  }

  // A key/secret was entered or changed. If the current token is stale (edited
  // without re-signing), re-sign it now that a key may be available; otherwise
  // just verify the existing (pasted) token — never silently re-sign it.
  function onKeyChanged() {
    if (state.stale) refreshFromEditors();
    else commonUpdate();
  }

  // ---- Common update: segments, alg UI, verify, inspect, claims ----------
  function commonUpdate() {
    var tok = el.tokenInput.value.trim();
    var parsed = Core.parse(tok);
    state.lastSig = parsed.parts ? parsed.parts.signature : '';

    renderSegments(parsed);
    el.tokenError.textContent = parsed.errors.join(' ');

    // alg badge + adaptive key UI
    var alg = parsed.alg;
    var info = Core.algInfo(alg);
    el.algBadge.textContent = alg || '—';
    updateKeyUI(info);

    verifyAndInspect(parsed);
    renderClaims(parsed);
  }

  function updateKeyUI(info) {
    var fam = info ? info.family : null;
    if (fam === 'HMAC') {
      el.keyLabel.textContent = 'HMAC secret';
      el.keyInput.placeholder = 'your-256-bit-secret';
      el.base64Wrap.style.display = '';
      el.privkeyDetails.style.display = 'none';
    } else if (fam === 'none') {
      el.keyLabel.textContent = 'No key needed (unsigned)';
      el.base64Wrap.style.display = 'none';
      el.privkeyDetails.style.display = 'none';
    } else if (fam) {
      el.keyLabel.textContent = 'Public key (PEM / JWK / JWKS)';
      el.keyInput.placeholder = '-----BEGIN PUBLIC KEY----- …   or   { "kty": … }   or a JWKS';
      el.base64Wrap.style.display = 'none';
      el.privkeyDetails.style.display = '';
    } else {
      el.keyLabel.textContent = 'Secret / key';
      el.base64Wrap.style.display = '';
      el.privkeyDetails.style.display = 'none';
    }
  }

  function buildKeyInput(alg) {
    var info = Core.algInfo(alg);
    var keyText = el.keyInput.value.trim();
    var ki = {};
    if (info && info.family === 'HMAC') {
      ki.secret = el.keyInput.value; // keep as-typed (whitespace can be significant)
      ki.base64Secret = el.base64Secret.checked;
    } else {
      ki.publicKey = keyText;
      var pk = el.privkeyInput.value.trim();
      if (pk) ki.privateKey = pk;
      // also allow HMAC-style secret fallback if someone typed one
      if (keyText) ki.secret = el.keyInput.value;
    }
    return ki;
  }

  function verifyAndInspect(parsed) {
    var seq = ++state.verifySeq;
    if (!parsed.ok || !parsed.header) {
      setStatus('idle', '•', parsed.errors[0] || 'Paste a token to begin.');
      renderInspector(parsed, { verifyStatus: undefined });
      return;
    }
    var alg = parsed.alg;
    var info = Core.algInfo(alg);
    var keyInput = buildKeyInput(alg);

    Core.verify(parsed, keyInput).then(function (res) {
      if (seq !== state.verifySeq) return; // superseded by a newer verify
      var keyLooksAsymmetric = info && info.family === 'HMAC' && !!keyInput.secret &&
        (Core.looksLikePem(keyInput.secret) || Core.looksLikeJwk(keyInput.secret));

      if (state.stale && res.status === 'invalid') {
        // Not forged — the user edited the token and it hasn't been re-signed.
        setStatus('unverified', '✎', 'You edited this token but haven’t re-signed it. Provide the ' +
          (info && info.family === 'HMAC' ? 'secret' : 'private key') + ' to generate a valid signature.');
      } else if (res.status === 'valid' && keyLooksAsymmetric) {
        // Technically verifies, but this IS the algorithm-confusion attack.
        setStatus('insecure', '⚠', 'Verifies — but via algorithm confusion (HS verified with a public key). See the inspector.');
      } else {
        applyStatus(res);
      }

      var opts = {
        verifyStatus: (state.stale && res.status === 'invalid') ? 'unverified' : res.status,
        nowMs: Date.now(),
        skewSec: 60,
        keyLooksAsymmetric: keyLooksAsymmetric,
        kidMismatch: !!(res.details && res.details.kidMismatch),
        kid: res.details && res.details.tokenKid,
        secretByteLength: (info && info.family === 'HMAC' && keyInput.secret)
          ? secretBytes(keyInput.secret, keyInput.base64Secret) : undefined
      };
      renderInspector(parsed, opts);
    }).catch(function (e) {
      if (seq !== state.verifySeq) return;
      setStatus('error', '!', 'Verification error: ' + e.message);
      renderInspector(parsed, { verifyStatus: 'error', nowMs: Date.now() });
    });
  }

  function secretBytes(secret, b64) {
    try {
      if (b64) return Core.b64uToBytes(String(secret).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')).length;
      return Core.textToBytes(String(secret)).length;
    } catch (_) { return String(secret).length; }
  }

  function applyStatus(res) {
    var map = {
      valid:      ['valid', '✓', res.reason || 'Signature verified.'],
      invalid:    ['invalid', '✗', res.reason || 'Signature does not match.'],
      insecure:   ['insecure', '⚠', res.reason || 'Unsigned token (alg=none).'],
      unverified: ['unverified', '?', res.reason || 'Provide a key to verify.'],
      error:      ['error', '!', res.reason || 'Verification error.']
    };
    var m = map[res.status] || ['idle', '•', res.reason || ''];
    setStatus(m[0], m[1], m[2]);
  }

  function setStatus(kind, icon, text) {
    el.verifyStatus.className = 'verify-status status-' + kind;
    el.verifyStatus.querySelector('.vs-icon').textContent = icon;
    el.verifyStatus.querySelector('.vs-text').textContent = text;
  }

  // ---- Rendering --------------------------------------------------------
  function renderSegments(parsed) {
    var c = el.tokenSegments;
    c.textContent = '';
    if (!parsed.parts || !parsed.parts.header) { return; }
    var frag = document.createDocumentFragment();
    frag.appendChild(labeledSeg('seg-h', 'H', parsed.parts.header));
    frag.appendChild(span('dot', '.'));
    frag.appendChild(labeledSeg('seg-p', 'P', parsed.parts.payload));
    frag.appendChild(span('dot', '.'));
    var sSpan = labeledSeg('seg-s', 'S', parsed.parts.signature || '');
    if (state.stale) {
      sSpan.classList.add('seg-stale');
      sSpan.title = 'This signature was NOT recomputed after your edit — it no longer matches the header/payload.';
    }
    frag.appendChild(sSpan);
    c.appendChild(frag);
  }
  // A colored token segment prefixed with a tiny non-color label (H/P/S) so the
  // header/payload/signature split is not conveyed by hue alone (a11y).
  function labeledSeg(cls, letter, text) {
    var wrap = document.createElement('span');
    wrap.className = cls;
    var tag = document.createElement('span'); tag.className = 'seg-tag'; tag.textContent = letter;
    tag.setAttribute('aria-hidden', 'true');
    wrap.appendChild(tag);
    wrap.appendChild(document.createTextNode(text));
    return wrap;
  }

  function renderInspector(parsed, opts) {
    var result = Inspect.inspect(parsed, opts || {});
    var findings = result.findings.slice();
    // Surface non-fatal parser warnings (e.g. non-JSON payload) as info notes.
    if (parsed && parsed.warnings && parsed.warnings.length) {
      parsed.warnings.forEach(function (w) { findings.push({ level: 'info', code: 'parse-warning', title: 'Note', detail: w }); });
    }
    var list = el.inspector;
    list.textContent = '';
    if (!findings.length) {
      el.inspectorEmpty.style.display = '';
      el.riskBadge.hidden = true;
      return;
    }
    el.inspectorEmpty.style.display = 'none';
    el.riskBadge.hidden = false;
    el.riskBadge.className = 'risk-badge risk-' + result.risk;
    el.riskBadge.textContent = riskLabel(result.risk);

    var order = { critical: 0, warn: 1, ok: 2, info: 3 };
    findings.sort(function (a, b) { return order[a.level] - order[b.level]; })
      .forEach(function (f) {
        var li = document.createElement('li');
        li.className = 'finding level-' + f.level;
        var icon = document.createElement('span');
        icon.className = 'f-icon'; icon.textContent = iconFor(f.level); icon.setAttribute('aria-hidden', 'true');
        var body = document.createElement('div');
        var t = document.createElement('div'); t.className = 'f-title'; t.textContent = f.title;
        var d = document.createElement('div'); d.className = 'f-detail'; d.textContent = f.detail;
        body.appendChild(t); body.appendChild(d);
        li.appendChild(icon); li.appendChild(body);
        list.appendChild(li);
      });
  }

  function renderClaims(parsed) {
    var p = parsed.payload;
    state.timeClaims = {};
    if (!p || typeof p !== 'object' || Array.isArray(p)) { el.claimsCard.hidden = true; return; }
    var rows = [];
    [['iss', 'Issuer'], ['sub', 'Subject'], ['aud', 'Audience'], ['jti', 'JWT ID']].forEach(function (pair) {
      if (p[pair[0]] != null) rows.push({ k: pair[0], label: pair[1], v: String(fmtVal(p[pair[0]])) });
    });
    [['iat', 'Issued at'], ['nbf', 'Not before'], ['exp', 'Expires']].forEach(function (pair) {
      var key = pair[0];
      if (typeof p[key] === 'number') {
        state.timeClaims[key] = p[key];
        rows.push({ k: key, label: pair[1], time: true });
      }
    });
    if (!rows.length) { el.claimsCard.hidden = true; return; }
    el.claimsCard.hidden = false;
    el.claimsTable.textContent = '';
    rows.forEach(function (r) {
      var k = document.createElement('div'); k.className = 'k'; k.textContent = r.k;
      var v = document.createElement('div'); v.className = 'v';
      if (r.time) { v.setAttribute('data-time', r.k); }
      else { v.textContent = r.v; }
      el.claimsTable.appendChild(k); el.claimsTable.appendChild(v);
    });
    tickCountdowns();
  }

  function tickCountdowns() {
    var now = Date.now();
    Object.keys(state.timeClaims).forEach(function (key) {
      var secs = state.timeClaims[key];
      var cell = el.claimsTable ? el.claimsTable.querySelector('[data-time="' + key + '"]') : null;
      if (!cell) return;
      var isMs = secs > 1e11;
      var ms = isMs ? secs : secs * 1000;
      var abs = Inspect.fmtDate(ms);
      cell.textContent = '';
      var main = document.createElement('span');
      if (key === 'exp') {
        if (ms < now) { cell.className = 'v countdown-expired'; main.textContent = 'EXPIRED ' + Inspect.humanDelta(now - ms) + ' ago'; }
        else { cell.className = 'v countdown-live'; main.textContent = 'in ' + Inspect.humanDelta(ms - now); }
      } else if (key === 'nbf') {
        cell.className = 'v';
        main.textContent = ms > now ? ('valid in ' + Inspect.humanDelta(ms - now)) : 'active';
      } else {
        cell.className = 'v';
        main.textContent = Inspect.humanDelta(now - ms) + ' ago';
      }
      var sub = document.createElement('span'); sub.className = 'sub';
      sub.textContent = abs + (isMs ? '  ⚠ looks like milliseconds' : '');
      cell.appendChild(main); cell.appendChild(sub);
    });
  }

  // ---- Toolbar handlers -------------------------------------------------
  function onSample() {
    var s = Samples[el.sampleSelect.value];
    if (!s) return;
    el.tokenInput.value = s.token;
    el.keyInput.value = s.key.secret || s.key.publicKey || '';
    el.privkeyInput.value = '';
    el.base64Secret.checked = false;
    refreshFromToken();
  }
  function onClear() {
    el.tokenInput.value = ''; el.keyInput.value = ''; el.privkeyInput.value = '';
    el.sampleSelect.value = ''; el.base64Secret.checked = false;
    refreshFromToken();
  }
  function onCopy() {
    var t = el.tokenInput.value;
    if (!t.trim()) { flash(el.btnCopyToken, 'Nothing to copy'); return; }
    var done = function () { flash(el.btnCopyToken, 'Copied!'); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(t).then(done, function () { legacyCopy(t); done(); });
    } else { legacyCopy(t); done(); }
  }
  function legacyCopy(t) { el.tokenInput.focus(); el.tokenInput.select(); try { document.execCommand('copy'); } catch (_) {} }
  function flash(btn, msg) { var o = btn.textContent; btn.textContent = msg; setTimeout(function () { btn.textContent = o; }, 1200); }

  // ---- Theme ------------------------------------------------------------
  function initTheme() {
    var saved = safeLS('get', 'jwti-theme') || 'auto';
    document.documentElement.setAttribute('data-theme', saved);
    updateThemeBtn(saved);
  }
  function cycleTheme() {
    var order = ['auto', 'light', 'dark'];
    var cur = document.documentElement.getAttribute('data-theme') || 'auto';
    var next = order[(order.indexOf(cur) + 1) % order.length];
    document.documentElement.setAttribute('data-theme', next);
    safeLS('set', 'jwti-theme', next);
    updateThemeBtn(next);
  }
  function updateThemeBtn(t) {
    var label = 'Theme: ' + t + ' (click to change)';
    el.btnTheme.title = label;
    el.btnTheme.setAttribute('aria-label', label);
    el.btnTheme.textContent = t === 'dark' ? '🌙' : t === 'light' ? '☀' : '◐';
  }

  // ---- helpers ----------------------------------------------------------
  function span(cls, text) { var s = document.createElement('span'); s.className = cls; s.textContent = text; return s; }
  function iconFor(level) { return level === 'critical' ? '!' : level === 'warn' ? '!' : level === 'ok' ? '✓' : 'i'; }
  function riskLabel(r) { return r === 'ok' ? 'Looks OK' : r === 'info' ? 'Notes' : r === 'warn' ? 'Warnings' : 'Critical'; }
  function safeStringify(v) { try { return JSON.stringify(v, null, 2); } catch (_) { return String(v); } }
  function fmtVal(v) { return typeof v === 'object' ? JSON.stringify(v) : v; }
  function tryParseJson(text, errEl, name) {
    if (text.trim() === '') { errEl.textContent = ''; return {}; }
    try { var o = JSON.parse(text); errEl.textContent = ''; return o; }
    catch (e) { errEl.textContent = name + ' is not valid JSON: ' + e.message; return undefined; }
  }
  function debounce(fn, ms) { var t; return function () { clearTimeout(t); t = setTimeout(fn, ms); }; }
  function camel(id) { return id.replace(/-([a-z0-9])/g, function (_, c) { return c.toUpperCase(); }); }
  function safeLS(op, k, v) { try { if (op === 'get') return localStorage.getItem(k); if (op === 'set') localStorage.setItem(k, v); } catch (_) { return null; } }
  function registerSW() {
    // Only over http(s); service workers don't run from file://. Never blocks the app.
    if ('serviceWorker' in navigator && /^https?:$/.test(location.protocol)) {
      navigator.serviceWorker.register('sw.js').catch(function () { /* offline enhancement only */ });
    }
  }
})();
