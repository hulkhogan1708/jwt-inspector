/*
 * Correctness harness for jwt-core.js.
 *
 * Strategy (three independent oracles):
 *   1. RFC 7515 Appendix A.1 known-answer vector (HMAC SHA-256) — anchors us to
 *      the standard, independent of any library. Also checked for internal
 *      consistency against `jose` so a typo in the vector can't pass silently.
 *   2. Cross-oracle matrix vs the `jose` library across ALL algorithms:
 *      jose-sign → we-verify, and we-sign → jose-verify, plus tamper/wrong-key
 *      negatives. This proves our verify AND sign agree with a battle-tested impl.
 *   3. Structural / codec / security edge cases.
 *
 * Exits non-zero on any failure.
 */
'use strict';
const Core = require('../src/jwt-core.js');
const Inspect = require('../src/inspect.js');

let pass = 0, fail = 0;
const failures = [];
function ok(cond, msg) {
  if (cond) { pass++; }
  else { fail++; failures.push(msg); console.error('  ✗ FAIL: ' + msg); }
}
function eq(a, b, msg) { ok(a === b, `${msg} (got ${JSON.stringify(a)}, want ${JSON.stringify(b)})`); }
async function section(name, fn) {
  console.log('\n=== ' + name + ' ===');
  try { await fn(); } catch (e) { fail++; failures.push(name + ': threw ' + e.stack); console.error('  ✗ THREW: ' + e.stack); }
}

(async () => {
  const jose = await import('jose');
  const enc = new TextEncoder();

  // -------------------------------------------------------------------------
  await section('RFC 7515 A.1 — HMAC SHA-256 known-answer vector', async () => {
    const header = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9';
    const payload = 'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
    const sig = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const token = `${header}.${payload}.${sig}`;
    const k = 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow';
    const rawKey = Core.b64uToBytes(k);

    // (a) Internal consistency: jose (signature-only, ignore expired exp) agrees.
    await jose.compactVerify(token, rawKey).then(
      () => ok(true, 'jose compactVerify confirms the RFC vector signature'),
      (e) => ok(false, 'jose rejected the RFC vector signature — vector is mistyped: ' + e.message)
    );

    // (b) Our parse.
    const p = Core.parse(token);
    ok(p.ok, 'parse ok');
    eq(p.alg, 'HS256', 'parsed alg');
    eq(p.header.typ, 'JWT', 'parsed header.typ');
    eq(p.payload.iss, 'joe', 'parsed payload.iss');

    // (c) Our verify with the RFC key.
    const v = await Core.verify(token, { secret: k, base64Secret: true });
    eq(v.status, 'valid', 'our verify(RFC vector) is valid');

    // (d) Deterministic HMAC: signing the exact input reproduces the RFC sig.
    const key = await Core.importVerifyKey('HS256', { secret: k, base64Secret: true });
    const sigBuf = await crypto.subtle.sign('HMAC', key, Core.textToBytes(`${header}.${payload}`));
    eq(Core.bytesToB64u(new Uint8Array(sigBuf)), sig, 'deterministic HMAC matches RFC signature');

    // (e) Tamper → not valid. Flip the FIRST sig char (the last base64url char
    // only carries don't-care padding bits, so flipping it wouldn't change bytes).
    const tampered = `${header}.${payload}.${sig[0] === 'd' ? 'e' : 'd'}${sig.slice(1)}`;
    const vt = await Core.verify(tampered, { secret: k, base64Secret: true });
    ok(vt.status !== 'valid', 'tampered signature does not verify (' + vt.status + ')');
  });

  // -------------------------------------------------------------------------
  const ALL = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512',
    'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];

  await section('Cross-oracle matrix vs jose (sign/verify, tamper, wrong-key)', async () => {
    for (const alg of ALL) {
      const info = Core.algInfo(alg);
      const isHmac = info.family === 'HMAC';
      const claims = { sub: '1234567890', name: 'Ada', iat: 1516239022, role: 'admin' };

      let joeSignKey, myVerifyKeyInput, mySignKeyInput, joeVerifyKey, wrongVerifyInput;
      if (isHmac) {
        const secret = 'correct-horse-battery-staple-' + alg;
        joeSignKey = enc.encode(secret);
        joeVerifyKey = enc.encode(secret);
        myVerifyKeyInput = { secret };
        mySignKeyInput = { secret };
        wrongVerifyInput = { secret: secret + 'X' };
      } else {
        const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
        joeSignKey = privateKey;
        joeVerifyKey = publicKey;
        const pubJwk = await jose.exportJWK(publicKey);
        const privPem = await jose.exportPKCS8(privateKey);
        myVerifyKeyInput = { publicKey: JSON.stringify(pubJwk) };
        mySignKeyInput = { privateKey: privPem };
        // wrong key = a different freshly generated public key
        const other = await jose.generateKeyPair(alg, { extractable: true });
        wrongVerifyInput = { publicKey: JSON.stringify(await jose.exportJWK(other.publicKey)) };
      }

      // jose signs → we verify (valid)
      const joeToken = await new jose.SignJWT(claims).setProtectedHeader({ alg }).sign(joeSignKey);
      const v1 = await Core.verify(joeToken, myVerifyKeyInput);
      eq(v1.status, 'valid', `[${alg}] jose-sign → we-verify VALID`);

      // we verify with wrong key → invalid
      const v2 = await Core.verify(joeToken, wrongVerifyInput);
      ok(v2.status === 'invalid', `[${alg}] wrong key → invalid (${v2.status})`);

      // tamper payload → not valid
      const parts = joeToken.split('.');
      const badPayload = Core.textToB64u(JSON.stringify({ ...claims, role: 'superadmin' }));
      const tampered = `${parts[0]}.${badPayload}.${parts[2]}`;
      const v3 = await Core.verify(tampered, myVerifyKeyInput);
      ok(v3.status !== 'valid', `[${alg}] tampered payload → not valid (${v3.status})`);

      // we sign → jose verifies
      const header = { alg, typ: 'JWT' };
      const myToken = await Core.sign(header, claims, mySignKeyInput);
      try {
        const { payload } = await jose.jwtVerify(myToken, joeVerifyKey);
        eq(payload.name, 'Ada', `[${alg}] we-sign → jose-verify VALID`);
      } catch (e) {
        ok(false, `[${alg}] we-sign → jose-verify FAILED: ${e.message}`);
      }

      // and round-trip: we sign → we verify
      const v4 = await Core.verify(myToken, isHmac ? myVerifyKeyInput : myVerifyKeyInput);
      eq(v4.status, 'valid', `[${alg}] we-sign → we-verify VALID`);
    }
  });

  // -------------------------------------------------------------------------
  await section('Key formats: PEM (SPKI) and JWK both verify (RS256, ES256)', async () => {
    for (const alg of ['RS256', 'ES256', 'PS256', 'ES512']) {
      const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
      const token = await new jose.SignJWT({ hi: 'there' }).setProtectedHeader({ alg }).sign(privateKey);
      const pem = await jose.exportSPKI(publicKey);
      const jwk = await jose.exportJWK(publicKey);
      const vPem = await Core.verify(token, { publicKey: pem });
      eq(vPem.status, 'valid', `[${alg}] verify via PEM SPKI`);
      const vJwk = await Core.verify(token, { publicKey: JSON.stringify(jwk) });
      eq(vJwk.status, 'valid', `[${alg}] verify via JWK`);
    }
  });

  // -------------------------------------------------------------------------
  await section('JWKS selection by kid', async () => {
    const alg = 'RS256';
    const good = await jose.generateKeyPair(alg, { extractable: true });
    const decoy = await jose.generateKeyPair(alg, { extractable: true });
    const goodJwk = { ...(await jose.exportJWK(good.publicKey)), kid: 'key-good', alg, use: 'sig' };
    const decoyJwk = { ...(await jose.exportJWK(decoy.publicKey)), kid: 'key-decoy', alg, use: 'sig' };
    const jwks = { keys: [decoyJwk, goodJwk] };
    const token = await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg, kid: 'key-good' }).sign(good.privateKey);
    const v = await Core.verify(token, { publicKey: JSON.stringify(jwks) });
    eq(v.status, 'valid', 'JWKS picks the key matching kid and verifies');

    // token signed by a key NOT in the set → invalid
    const outsider = await jose.generateKeyPair(alg, { extractable: true });
    const badToken = await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg, kid: 'key-good' }).sign(outsider.privateKey);
    const v2 = await Core.verify(badToken, { publicKey: JSON.stringify(jwks) });
    ok(v2.status === 'invalid', 'JWKS rejects token signed by an unknown key (' + v2.status + ')');

    // token whose kid names NO key in the set, but a present key verifies → valid + kidMismatch flag (review fix)
    const misKid = await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg, kid: 'no-such-kid' }).sign(good.privateKey);
    const v3 = await Core.verify(misKid, { publicKey: JSON.stringify(jwks) });
    eq(v3.status, 'valid', 'JWKS: unknown-kid token still verifies against a present key');
    ok(v3.details && v3.details.kidMismatch === true, 'JWKS: kidMismatch flagged when kid names no key');
  });

  // -------------------------------------------------------------------------
  await section('Codec & structural edge cases', async () => {
    // Unicode round-trip through payload
    const uni = { msg: 'héllo 世界 😀 — ünïcödé', n: 42 };
    const t = await Core.sign({ alg: 'HS256', typ: 'JWT' }, uni, { secret: 's3cr3t' });
    const p = Core.parse(t);
    eq(p.payload.msg, uni.msg, 'unicode payload survives round-trip');

    // base64url with no padding decodes
    eq(Core.b64uToText('aGVsbG8'), 'hello', 'unpadded base64url decodes');

    // alg none → insecure
    const noneTok = Core.jsonToB64u({ alg: 'none', typ: 'JWT' }) + '.' + Core.jsonToB64u({ a: 1 }) + '.';
    const vn = await Core.verify(noneTok, {});
    eq(vn.status, 'insecure', 'alg=none reported as insecure');

    // garbage → error, empty → error
    eq((await Core.verify('not-a-jwt', {})).status, 'error', 'garbage → error');
    eq(Core.parse('').ok, false, 'empty parse not ok');
    eq(Core.parse('a.b').errors.length > 0, true, '2-part token → error');

    // 5-part (JWE) → helpful error
    const five = Core.parse('a.b.c.d.e');
    ok(/JWE|encrypted/.test(five.errors.join(' ')), 'JWE detected in error message');

    // no key for HMAC → unverified (not error)
    const someTok = await Core.sign({ alg: 'HS256', typ: 'JWT' }, { a: 1 }, { secret: 'k' });
    const vu = await Core.verify(someTok, { secret: '' });
    eq(vu.status, 'unverified', 'HMAC with empty secret → unverified');
  });

  // -------------------------------------------------------------------------
  await section('supportedAlgs() runtime probe', async () => {
    const s = await Core.supportedAlgs();
    for (const alg of ALL) ok(s[alg] === true, `[${alg}] supported in Node runtime`);
  });

  // -------------------------------------------------------------------------
  await section('Security & claims inspector', async () => {
    const NOW = Date.UTC(2026, 6, 17, 12, 0, 0); // fixed "now" for determinism
    const codes = (r) => r.findings.map((f) => f.code);
    const P = (header, payload, alg) => ({ header, payload, alg: alg || (header && header.alg) });

    // expired
    let r = Inspect.inspect(P({ alg: 'HS256' }, { exp: 1300819380 }), { nowMs: NOW });
    ok(codes(r).includes('expired'), 'flags expired token');
    eq(r.risk, 'critical', 'expired → critical risk');

    // no exp
    r = Inspect.inspect(P({ alg: 'HS256' }, { sub: 'x' }), { nowMs: NOW });
    ok(codes(r).includes('no-exp'), 'flags missing exp');

    // valid future exp
    r = Inspect.inspect(P({ alg: 'HS256' }, { exp: Math.floor(NOW / 1000) + 3600 }), { nowMs: NOW, verifyStatus: 'valid' });
    ok(codes(r).includes('exp-ok') && codes(r).includes('sig-valid'), 'not-expired + verified are OK findings');
    eq(r.risk, 'ok', 'valid, unexpired, verified → ok risk');

    // alg none insecure
    r = Inspect.inspect(P({ alg: 'none' }, { a: 1 }, 'none'), { nowMs: NOW, verifyStatus: 'insecure' });
    ok(codes(r).includes('sig-none'), 'flags alg=none');
    eq(r.risk, 'critical', 'alg=none → critical');

    // algorithm confusion
    r = Inspect.inspect(P({ alg: 'HS256' }, { a: 1 }), { nowMs: NOW, keyLooksAsymmetric: true });
    ok(codes(r).includes('alg-confusion'), 'flags HS+public-key confusion');

    // weak secret
    r = Inspect.inspect(P({ alg: 'HS256' }, { a: 1 }), { nowMs: NOW, secretByteLength: 8 });
    ok(codes(r).includes('weak-secret'), 'flags short HMAC secret');
    r = Inspect.inspect(P({ alg: 'HS256' }, { a: 1 }), { nowMs: NOW, secretByteLength: 40 });
    ok(!codes(r).includes('weak-secret'), 'strong secret not flagged');

    // iat in future / nbf future
    r = Inspect.inspect(P({ alg: 'HS256' }, { iat: Math.floor(NOW / 1000) + 999999 }), { nowMs: NOW });
    ok(codes(r).includes('iat-future'), 'flags future iat');
    r = Inspect.inspect(P({ alg: 'HS256' }, { nbf: Math.floor(NOW / 1000) + 999999 }), { nowMs: NOW });
    ok(codes(r).includes('not-yet-valid'), 'flags nbf not-yet-valid');

    // exp in ms
    r = Inspect.inspect(P({ alg: 'HS256' }, { exp: NOW /* ms, ~1.7e12 */ }), { nowMs: NOW });
    ok(codes(r).includes('exp-ms'), 'flags exp given in milliseconds');

    // crit headers
    r = Inspect.inspect(P({ alg: 'HS256', crit: ['b64'] }, { a: 1 }), { nowMs: NOW });
    ok(codes(r).includes('crit-headers'), 'flags crit headers');

    // sig invalid
    r = Inspect.inspect(P({ alg: 'RS256' }, { exp: Math.floor(NOW / 1000) + 3600 }), { nowMs: NOW, verifyStatus: 'invalid' });
    ok(codes(r).includes('sig-invalid') && r.risk === 'critical', 'invalid signature → critical');

    // exp before iat
    r = Inspect.inspect(P({ alg: 'HS256' }, { iat: 2000000000, exp: 1000000000 }), { nowMs: NOW });
    ok(codes(r).includes('exp-before-iat'), 'flags exp before iat');

    // alg:none case/whitespace variants → critical (review fix)
    r = Inspect.inspect(P({ alg: 'None' }, { a: 1 }, 'None'), { nowMs: NOW, verifyStatus: 'error' });
    ok(codes(r).includes('alg-none-variant') && r.risk === 'critical', 'disguised alg="None" → critical alg-none-variant');
    r = Inspect.inspect(P({ alg: ' none ' }, { a: 1 }, ' none '), { nowMs: NOW });
    ok(codes(r).includes('alg-none-variant'), 'whitespace alg=" none " → alg-none-variant');

    // kid mismatch surfaced (review fix)
    r = Inspect.inspect(P({ alg: 'RS256', kid: 'ghost' }, { a: 1 }), { nowMs: NOW, verifyStatus: 'valid', kidMismatch: true, kid: 'ghost' });
    ok(codes(r).includes('kid-mismatch'), 'flags JWKS kid mismatch');

    // string-typed NumericDate (review fix)
    r = Inspect.inspect(P({ alg: 'HS256' }, { exp: '1300819380' }), { nowMs: NOW });
    ok(codes(r).includes('expired') && codes(r).includes('numeric-date-string'), 'string exp still flagged expired + noted as string');
  });

  // -------------------------------------------------------------------------
  console.log(`\n──────────────────────────────────────────`);
  console.log(`RESULT: ${pass} passed, ${fail} failed`);
  if (fail) { console.error('\nFailures:\n - ' + failures.join('\n - ')); process.exit(1); }
  else console.log('ALL GREEN ✓');
})().catch((e) => { console.error('HARNESS CRASH:', e); process.exit(2); });
