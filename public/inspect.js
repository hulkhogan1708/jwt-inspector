/*
 * inspect.js — the security & claims inspector. This is JWT Inspector's
 * differentiator: beyond decode+verify, it flags the pitfalls that actually
 * bite people. Pure logic, no crypto, no DOM — fully testable.
 *
 * All checks are DEFENSIVE (debugging / hardening). Time is injected (nowMs) so
 * results are deterministic and testable.
 *
 * inspect(parsed, opts) -> { risk, findings: [{level, code, title, detail}] }
 *   level ∈ 'critical' | 'warn' | 'info' | 'ok'
 *   opts: { verifyStatus, nowMs, secretByteLength, keyLooksAsymmetric, skewSec }
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.JWTInspect = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const KNOWN_ALGS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512',
    'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
  const HMAC_MIN_BYTES = { HS256: 32, HS384: 48, HS512: 64 };
  const RANK = { critical: 3, warn: 2, info: 1, ok: 0 };

  function fmtDate(ms) {
    try { return new Date(ms).toISOString().replace('.000', ''); } catch (_) { return String(ms); }
  }
  function humanDelta(ms) {
    const s = Math.abs(Math.round(ms / 1000));
    const units = [['year', 31536000], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
    for (const [name, secs] of units) {
      if (s >= secs || name === 'second') {
        const n = Math.floor(s / secs);
        return `${n} ${name}${n === 1 ? '' : 's'}`;
      }
    }
    return s + 's';
  }

  function inspect(parsed, opts) {
    opts = opts || {};
    const now = opts.nowMs != null ? opts.nowMs : Date.now();
    const skewMs = (opts.skewSec != null ? opts.skewSec : 60) * 1000;
    const findings = [];
    const add = (level, code, title, detail) => findings.push({ level, code, title, detail });

    const header = parsed && parsed.header;
    const payload = parsed && parsed.payload;
    const alg = parsed && parsed.alg;

    // --- Signature status ---------------------------------------------------
    switch (opts.verifyStatus) {
      case 'valid':
        add('ok', 'sig-valid', 'Signature verified', 'The signature matches the key you provided.');
        break;
      case 'invalid':
        add('critical', 'sig-invalid', 'Signature does NOT match',
          'The signature failed verification against your key. The token may be forged, altered, or the wrong key/secret was used.');
        break;
      case 'insecure':
        add('critical', 'sig-none', 'Unsigned token (alg=none)',
          'This token carries no signature. Any server that accepts alg=none will trust attacker-forged tokens. Never accept it.');
        break;
      case 'unverified':
        add('info', 'sig-unchecked', 'Signature not checked yet',
          'Provide a secret or key to verify the signature.');
        break;
      case 'error':
        add('warn', 'sig-error', 'Could not verify', 'Verification could not be completed — check the key format and algorithm.');
        break;
      default: break;
    }

    // --- Header -------------------------------------------------------------
    if (header && typeof header === 'object') {
      const algNorm = alg == null ? null : String(alg).trim().toLowerCase();
      if (alg == null) {
        add('critical', 'alg-missing', 'No "alg" in header', 'Every JWS must declare its algorithm in the header.');
      } else if (alg === 'none') {
        // already covered by sig-none, but flag the header intent explicitly
      } else if (algNorm === 'none') {
        // Case/whitespace variant of "none" — a classic filter-bypass. Treat as critical.
        add('critical', 'alg-none-variant', `alg="${alg}" is a disguised "none"`,
          'This is a case- or whitespace-variant of the unsigned "none" algorithm — a classic verifier-bypass trick. Treat the token as UNSIGNED and never accept it.');
      } else if (KNOWN_ALGS.indexOf(alg) === -1) {
        add('warn', 'alg-unknown', `Unrecognized algorithm "${alg}"`, 'This tool does not recognize this algorithm; verify with care.');
      }

      // Algorithm-confusion (RS/ES public key used with an HS token)
      if (opts.keyLooksAsymmetric && /^HS/.test(String(alg))) {
        add('critical', 'alg-confusion', 'Algorithm-confusion risk (HS + public key)',
          'You are verifying an HMAC (HS*) token using material that looks like an RSA/EC PUBLIC key. If a server does the same, an attacker who knows the public key can forge tokens by signing them with HMAC. Pin the expected algorithm server-side.');
      }

      if (Array.isArray(header.crit) && header.crit.length) {
        add('warn', 'crit-headers', 'Critical extension headers present',
          `Header marks these as critical: ${header.crit.join(', ')}. A compliant verifier MUST understand every one or reject the token.`);
      }

      if (header.typ != null) {
        const t = String(header.typ).toLowerCase();
        if (['jwt', 'at+jwt', 'application/jwt', 'application/at+jwt'].indexOf(t) === -1) {
          add('info', 'typ-unusual', `Unusual "typ": ${header.typ}`, 'Not a fatal issue, but worth noting.');
        }
      }
      if (header.kid != null) add('info', 'kid', `Key ID: ${header.kid}`, 'The signer indicates which key was used.');
    }

    // --- JWKS kid mismatch (surfaced from verify details) -------------------
    if (opts.kidMismatch) {
      add('warn', 'kid-mismatch', 'Token "kid" matched no key in the JWKS',
        'The signature verified against a key in the set, but the token\'s declared "kid"' +
        (opts.kid ? ` ("${opts.kid}")` : '') + ' names no key in the JWKS. A correctly configured verifier would reject this — check your key routing / a stale kid.');
    }

    // --- Claims / time ------------------------------------------------------
    const isObj = payload && typeof payload === 'object' && !Array.isArray(payload);
    if (isObj) {
      const looksMs = (n) => n > 1e11; // seconds in 2026 are ~1.7e9
      // NumericDate should be a JSON number; tolerate stringly-typed digits (seen in the wild).
      const asDate = (v) => {
        if (typeof v === 'number') return { n: v, str: false };
        if (typeof v === 'string' && /^\d+$/.test(v)) return { n: Number(v), str: true };
        return null;
      };
      const exp = asDate(payload.exp), nbf = asDate(payload.nbf), iat = asDate(payload.iat);
      let stringDate = false;

      // exp
      if (payload.exp == null) {
        add('warn', 'no-exp', 'No expiration ("exp")', 'This token never expires. Stolen tokens stay valid forever. Add a short "exp".');
      } else if (exp) {
        stringDate = stringDate || exp.str;
        if (looksMs(exp.n)) {
          add('warn', 'exp-ms', '"exp" looks like milliseconds', 'JWT NumericDate is in SECONDS since the epoch, not milliseconds. This value is ~1000× too large.');
        } else {
          const expMs = exp.n * 1000;
          if (expMs < now) {
            add('critical', 'expired', 'Token has EXPIRED', `Expired ${fmtDate(expMs)} — ${humanDelta(now - expMs)} ago.`);
          } else {
            add('ok', 'exp-ok', 'Not expired', `Expires ${fmtDate(expMs)} — in ${humanDelta(expMs - now)}.`);
            if (iat && !looksMs(iat.n) && (expMs - iat.n * 1000) > 10 * 31536000000) {
              add('info', 'exp-long', 'Very long-lived token', 'Lifetime exceeds 10 years. Long-lived tokens are a bigger risk if leaked.');
            }
          }
        }
      }

      // nbf
      if (nbf) {
        stringDate = stringDate || nbf.str;
        if (!looksMs(nbf.n) && nbf.n * 1000 > now + skewMs) {
          add('warn', 'not-yet-valid', 'Not valid yet ("nbf")', `Becomes valid ${fmtDate(nbf.n * 1000)} — in ${humanDelta(nbf.n * 1000 - now)}.`);
        }
      }

      // iat
      if (iat) {
        stringDate = stringDate || iat.str;
        if (looksMs(iat.n)) {
          add('warn', 'iat-ms', '"iat" looks like milliseconds', 'JWT NumericDate is in seconds, not milliseconds.');
        } else if (iat.n * 1000 > now + skewMs) {
          add('warn', 'iat-future', '"iat" is in the future', `Issued-at is ${humanDelta(iat.n * 1000 - now)} ahead of now. Clock skew — or a forged token.`);
        }
      }

      // exp before iat
      if (exp && iat && !looksMs(exp.n) && !looksMs(iat.n) && exp.n < iat.n) {
        add('warn', 'exp-before-iat', '"exp" is before "iat"', 'The token expires before it was issued — nonsensical lifetime.');
      }

      // NumericDate given as a JSON string (non-compliant)
      if (stringDate) {
        add('info', 'numeric-date-string', 'Date claim is a JSON string', 'RFC 7519 NumericDate values (exp/nbf/iat) should be JSON numbers, not quoted strings. Some libraries reject string dates.');
      }
    }

    // --- HMAC secret strength ----------------------------------------------
    if (/^HS/.test(String(alg)) && typeof opts.secretByteLength === 'number' && opts.secretByteLength > 0) {
      const min = HMAC_MIN_BYTES[alg] || 32;
      if (opts.secretByteLength < min) {
        add('warn', 'weak-secret', 'HMAC secret is short',
          `Your secret is ${opts.secretByteLength} bytes; RFC 7518 requires at least ${min} bytes (the hash size) for ${alg}. Short secrets are brute-forceable.`);
      }
    }

    // overall risk = worst level present
    let risk = 'ok';
    for (const f of findings) if (RANK[f.level] > RANK[risk]) risk = f.level;

    return { risk, findings };
  }

  return { inspect, KNOWN_ALGS, HMAC_MIN_BYTES, fmtDate, humanDelta };
});
