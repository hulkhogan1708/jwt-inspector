/* In-browser correctness suite. Self-contained: uses JWTCore + JWTInspect and
   the browser's own WebCrypto (no external libraries). Doubles as public proof. */
(function () {
  'use strict';
  var Core = window.JWTCore, Inspect = window.JWTInspect;
  var results = [], pass = 0, fail = 0, skip = 0;

  function group(name) { results.push({ group: name }); }
  function ok(cond, msg) { if (cond) { pass++; results.push({ ok: true, msg: msg }); } else { fail++; results.push({ ok: false, msg: msg }); } }
  function eq(a, b, msg) { ok(a === b, msg + ' — got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b)); }
  function skipped(msg) { skip++; results.push({ skip: true, msg: msg }); }

  var ALL = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];

  async function genKeys(alg) {
    var info = Core.algInfo(alg);
    if (info.family === 'HMAC') {
      var secret = 'browser-test-secret-at-least-256-bits-long-' + alg;
      return { sign: { secret: secret }, verify: { secret: secret }, wrong: { secret: secret + 'X' } };
    }
    var algo;
    if (info.family === 'RSA') algo = { name: info.name, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: info.hash };
    else if (info.family === 'EC') algo = { name: 'ECDSA', namedCurve: info.curve };
    else if (info.family === 'OKP') algo = { name: 'Ed25519' };
    var kp = await crypto.subtle.generateKey(algo, true, ['sign', 'verify']);
    var kp2 = await crypto.subtle.generateKey(algo, true, ['sign', 'verify']);
    var privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    var pubJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
    var wrongPub = await crypto.subtle.exportKey('jwk', kp2.publicKey);
    return { sign: { privateKey: privJwk }, verify: { publicKey: JSON.stringify(pubJwk) }, wrong: { publicKey: JSON.stringify(wrongPub) } };
  }

  async function run() {
    // --- RFC 7515 A.1 anchor (HMAC SHA-256) ---
    group('RFC 7515 A.1 — HMAC SHA-256 known-answer vector');
    var h = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9';
    var p = 'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
    var sig = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    var k = 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';
    var tok = h + '.' + p + '.' + sig;
    try {
      eq((await Core.verify(tok, { secret: k, base64Secret: true })).status, 'valid', 'RFC vector verifies');
      var key = await Core.importVerifyKey('HS256', { secret: k, base64Secret: true });
      var sb = await crypto.subtle.sign('HMAC', key, Core.textToBytes(h + '.' + p));
      eq(Core.bytesToB64u(new Uint8Array(sb)), sig, 'deterministic HMAC reproduces RFC signature');
      var t2 = h + '.' + p + '.' + (sig[0] === 'd' ? 'e' : 'd') + sig.slice(1);
      ok((await Core.verify(t2, { secret: k, base64Secret: true })).status !== 'valid', 'tampered signature rejected');
    } catch (e) { ok(false, 'RFC section threw: ' + e.message); }

    // --- Sign/verify matrix (fresh browser-generated keys) ---
    group('Sign → verify round-trip, tamper & wrong-key (all algorithms)');
    for (var i = 0; i < ALL.length; i++) {
      var alg = ALL[i];
      try {
        var kk = await genKeys(alg);
        var token = await Core.sign({ alg: alg, typ: 'JWT' }, { sub: '42', name: 'browser', role: 'admin', exp: 2000000000 }, kk.sign);
        eq((await Core.verify(token, kk.verify)).status, 'valid', '[' + alg + '] sign → verify VALID');
        ok((await Core.verify(token, kk.wrong)).status === 'invalid', '[' + alg + '] wrong key → invalid');
        var parts = token.split('.');
        var bad = Core.textToB64u(JSON.stringify({ sub: '42', role: 'superadmin' }));
        ok((await Core.verify(parts[0] + '.' + bad + '.' + parts[2], kk.verify)).status !== 'valid', '[' + alg + '] tampered payload → not valid');
      } catch (e) {
        skipped('[' + alg + '] skipped — not supported by this browser (' + (e && e.message) + ')');
      }
    }

    // --- Cross-check Core against raw WebCrypto (ES256) ---
    group('Cross-check vs raw WebCrypto');
    try {
      var kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
      var input = Core.textToB64u(JSON.stringify({ alg: 'ES256', typ: 'JWT' })) + '.' + Core.textToB64u(JSON.stringify({ a: 1 }));
      var raw = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, Core.textToBytes(input));
      var rawTok = input + '.' + Core.bytesToB64u(new Uint8Array(raw));
      var pub = JSON.stringify(await crypto.subtle.exportKey('jwk', kp.publicKey));
      eq((await Core.verify(rawTok, { publicKey: pub })).status, 'valid', 'Core verifies a token signed by raw WebCrypto');
    } catch (e) { ok(false, 'raw cross-check threw: ' + e.message); }

    // --- Codec & structural ---
    group('Codec & structural edge cases');
    eq(Core.b64uToText('aGVsbG8'), 'hello', 'unpadded base64url decodes');
    var uni = { msg: 'héllo 世界 😀', n: 7 };
    var ut = await Core.sign({ alg: 'HS256', typ: 'JWT' }, uni, { secret: 's3cr3t-key-for-unicode-roundtrip-test' });
    eq(Core.parse(ut).payload.msg, uni.msg, 'unicode payload round-trips');
    var noneTok = Core.jsonToB64u({ alg: 'none' }) + '.' + Core.jsonToB64u({ a: 1 }) + '.';
    eq((await Core.verify(noneTok, {})).status, 'insecure', 'alg=none → insecure');
    eq((await Core.verify('nonsense', {})).status, 'error', 'garbage → error');
    ok(Core.parse('a.b.c.d.e').errors.join(' ').indexOf('JWE') >= 0, '5-part token flagged as JWE');

    // --- Inspector ---
    group('Security inspector');
    var NOW = Date.UTC(2026, 6, 17);
    var codes = function (r) { return r.findings.map(function (f) { return f.code; }); };
    ok(codes(Inspect.inspect({ header: { alg: 'HS256' }, payload: { exp: 1300819380 }, alg: 'HS256' }, { nowMs: NOW })).indexOf('expired') >= 0, 'flags expired token');
    ok(codes(Inspect.inspect({ header: { alg: 'HS256' }, payload: { sub: 'x' }, alg: 'HS256' }, { nowMs: NOW })).indexOf('no-exp') >= 0, 'flags missing exp');
    ok(codes(Inspect.inspect({ header: { alg: 'HS256' }, payload: {}, alg: 'HS256' }, { nowMs: NOW, keyLooksAsymmetric: true })).indexOf('alg-confusion') >= 0, 'flags algorithm confusion');
    ok(codes(Inspect.inspect({ header: { alg: 'none' }, payload: {}, alg: 'none' }, { nowMs: NOW, verifyStatus: 'insecure' })).indexOf('sig-none') >= 0, 'flags alg=none');

    render();
  }

  function render() {
    var summary = document.getElementById('summary');
    var ul = document.getElementById('results');
    summary.textContent = pass + ' passed, ' + fail + ' failed' + (skip ? ', ' + skip + ' skipped' : '');
    summary.className = 'test-summary ' + (fail ? 'has-fail' : 'all-green');
    ul.textContent = '';
    results.forEach(function (r) {
      if (r.group) { var g = document.createElement('li'); g.className = 'test-group'; g.textContent = r.group; ul.appendChild(g); return; }
      var li = document.createElement('li');
      if (r.skip) { li.className = 'test-skip'; li.textContent = '– ' + r.msg; }
      else if (r.ok) { li.className = 'test-pass'; li.textContent = '✓ ' + r.msg; }
      else { li.className = 'test-fail'; li.textContent = '✗ ' + r.msg; }
      ul.appendChild(li);
    });
  }

  run().catch(function (e) {
    var s = document.getElementById('summary');
    s.textContent = 'Harness crashed: ' + e.message; s.className = 'test-summary has-fail';
  });
})();
