/*
 * jwt-core.js — the correctness-critical heart of JWT Inspector.
 *
 * Design goals:
 *  - ISOMORPHIC: uses only web-standard globals (crypto.subtle, atob/btoa,
 *    TextEncoder/TextDecoder) so the EXACT same code runs in the browser and
 *    under Node for testing against RFC 7515 vectors and the `jose` library.
 *  - ZERO runtime dependencies. No DOM access here — pure logic.
 *  - Cryptography is delegated to WebCrypto; we never hand-roll primitives.
 *
 * Exposed as a global `JWTCore` in the browser and as module.exports in Node.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.JWTCore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // base64url helpers (RFC 4648 §5, no padding)
  // ---------------------------------------------------------------------------
  const B64URL_RE = /^[A-Za-z0-9_-]*$/;

  function b64uToBytes(s) {
    if (typeof s !== 'string' || !B64URL_RE.test(s)) {
      throw new Error('not valid base64url');
    }
    let t = s.replace(/-/g, '+').replace(/_/g, '/');
    const pad = t.length % 4;
    if (pad === 1) throw new Error('invalid base64url length');
    if (pad) t += '='.repeat(4 - pad);
    const bin = atob(t); // throws on malformed input
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64u(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  const enc = new TextEncoder();
  function textToBytes(t) { return enc.encode(t); }
  function bytesToText(b) { return new TextDecoder('utf-8', { fatal: false }).decode(b); }
  function b64uToText(s) { return bytesToText(b64uToBytes(s)); }
  function textToB64u(t) { return bytesToB64u(textToBytes(t)); }
  function jsonToB64u(obj) { return textToB64u(JSON.stringify(obj)); }

  // ---------------------------------------------------------------------------
  // Algorithm registry
  // ---------------------------------------------------------------------------
  // Maps a JWS `alg` header value to enough info to import a key and verify.
  const ALGS = {
    HS256: { family: 'HMAC', hash: 'SHA-256' },
    HS384: { family: 'HMAC', hash: 'SHA-384' },
    HS512: { family: 'HMAC', hash: 'SHA-512' },
    RS256: { family: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    RS384: { family: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' },
    RS512: { family: 'RSA', name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
    PS256: { family: 'RSA', name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 },
    PS384: { family: 'RSA', name: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 },
    PS512: { family: 'RSA', name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 },
    ES256: { family: 'EC', name: 'ECDSA', hash: 'SHA-256', curve: 'P-256' },
    ES384: { family: 'EC', name: 'ECDSA', hash: 'SHA-384', curve: 'P-384' },
    ES512: { family: 'EC', name: 'ECDSA', hash: 'SHA-512', curve: 'P-521' },
    EdDSA: { family: 'OKP', name: 'Ed25519' },
    none: { family: 'none' },
  };

  function algInfo(alg) { return ALGS[alg] || null; }

  // ---------------------------------------------------------------------------
  // Structural parse + decode (NO crypto). Never throws; collects errors.
  // ---------------------------------------------------------------------------
  function parse(token) {
    const result = {
      ok: false,
      raw: typeof token === 'string' ? token : '',
      parts: { header: '', payload: '', signature: '' },
      header: null,
      payload: null,
      alg: null,
      typ: null,
      errors: [],
      warnings: [],
    };
    if (typeof token !== 'string' || token.trim() === '') {
      result.errors.push('Empty token.');
      return result;
    }
    const compact = token.trim();
    const segs = compact.split('.');
    if (segs.length !== 3) {
      let msg = `A JWS compact token needs 3 dot-separated parts; found ${segs.length}.`;
      if (segs.length === 5) msg += ' This looks like a JWE (encrypted) token — not supported yet.';
      result.errors.push(msg);
      return result;
    }
    result.parts.header = segs[0];
    result.parts.payload = segs[1];
    result.parts.signature = segs[2];

    // Header
    try {
      const headerText = b64uToText(segs[0]);
      result.header = JSON.parse(headerText);
      if (result.header && typeof result.header === 'object') {
        result.alg = result.header.alg != null ? String(result.header.alg) : null;
        result.typ = result.header.typ != null ? String(result.header.typ) : null;
      }
    } catch (e) {
      result.errors.push('Header is not valid base64url-encoded JSON: ' + e.message);
    }

    // Payload
    try {
      const payloadText = b64uToText(segs[1]);
      try {
        result.payload = JSON.parse(payloadText);
      } catch (_) {
        // Payload need not be JSON per RFC 7519, but almost always is.
        result.payload = payloadText;
        result.warnings.push('Payload is valid base64url but not JSON — shown as raw text.');
      }
    } catch (e) {
      result.errors.push('Payload is not valid base64url: ' + e.message);
    }

    result.ok = result.errors.length === 0;
    return result;
  }

  // ---------------------------------------------------------------------------
  // Key import
  // ---------------------------------------------------------------------------
  function pemToDer(pem) {
    const body = String(pem)
      .replace(/-----BEGIN [^-]+-----/g, '')
      .replace(/-----END [^-]+-----/g, '')
      .replace(/\s+/g, '');
    if (!body) throw new Error('empty PEM body');
    // base64 (not url) → bytes
    const bin = atob(body.replace(/-/g, '+').replace(/_/g, '/'));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function looksLikePem(s) { return /-----BEGIN /.test(s); }
  function looksLikeJwk(s) {
    if (typeof s === 'object') return true;
    try { const o = JSON.parse(s); return o && typeof o === 'object' && (o.kty || o.keys); }
    catch (_) { return false; }
  }

  // Import a verification key appropriate for `alg` from user-supplied material.
  //   keyInput: { secret, base64Secret } for HMAC; or a PEM string; or a JWK/JWKS
  //             string/object; asymmetric verify uses public keys.
  //   jwk (already-selected) may be passed directly.
  async function importVerifyKey(alg, keyInput, jwk) {
    const info = algInfo(alg);
    if (!info || info.family === 'none') throw new Error('unsupported alg for key import: ' + alg);

    if (info.family === 'HMAC') {
      let keyBytes;
      const secret = keyInput && keyInput.secret != null ? keyInput.secret : '';
      if (keyInput && keyInput.base64Secret) {
        keyBytes = b64uToBytes(String(secret).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
      } else {
        keyBytes = textToBytes(String(secret));
      }
      return crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: info.hash }, false, ['verify', 'sign']);
    }

    // Asymmetric: accept an already-parsed JWK, a JWK/JWKS string, or a PEM.
    if (jwk) return importJwk(alg, jwk);
    if (keyInput && typeof keyInput === 'object' && keyInput.kty) return importJwk(alg, keyInput);

    const material = keyInput && keyInput.publicKey != null ? keyInput.publicKey
      : (typeof keyInput === 'string' ? keyInput : (keyInput && keyInput.secret) || '');
    const str = String(material).trim();
    if (looksLikePem(str)) {
      const der = pemToDer(str);
      const importAlgo = buildImportAlgo(alg);
      return crypto.subtle.importKey('spki', der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength), importAlgo, false, ['verify']);
    }
    if (looksLikeJwk(str)) {
      const obj = typeof str === 'string' ? JSON.parse(str) : str;
      if (obj.keys) throw new Error('This is a JWKS (key set); select a key first.');
      return importJwk(alg, obj);
    }
    throw new Error('Unrecognized key format. Provide a PEM public key or a JWK.');
  }

  function buildImportAlgo(alg) {
    const info = algInfo(alg);
    if (info.family === 'RSA') return { name: info.name, hash: info.hash };
    if (info.family === 'EC') return { name: 'ECDSA', namedCurve: info.curve };
    if (info.family === 'OKP') return { name: 'Ed25519' };
    throw new Error('no import algo for ' + alg);
  }

  async function importJwk(alg, jwk) {
    const importAlgo = buildImportAlgo(alg);
    // For EC JWK, WebCrypto derives the curve from the JWK's `crv`, but we pass
    // namedCurve too for engines that require it.
    return crypto.subtle.importKey('jwk', jwk, importAlgo, false, ['verify']);
  }

  // From a JWKS object + a token header, pick the matching JWK (by kid, else the
  // only key, else all candidates to try).
  function selectJwksCandidates(jwks, header) {
    const keys = (jwks && jwks.keys) || [];
    if (!keys.length) return [];
    if (header && header.kid) {
      const exact = keys.filter((k) => k.kid === header.kid);
      if (exact.length) return exact;
    }
    return keys;
  }

  // ---------------------------------------------------------------------------
  // Verify
  // ---------------------------------------------------------------------------
  // Returns { status, reason, alg, details }
  //   status ∈ 'valid' | 'invalid' | 'unverified' | 'error' | 'insecure'
  async function verify(token, keyInput) {
    const parsed = typeof token === 'string' ? parse(token) : token;
    if (!parsed.ok || !parsed.header) {
      return { status: 'error', reason: 'Token could not be parsed.', alg: parsed.alg };
    }
    const alg = parsed.alg;
    const info = algInfo(alg);
    if (!info) return { status: 'error', reason: 'Unknown algorithm "' + alg + '".', alg };
    if (info.family === 'none') {
      return { status: 'insecure', reason: 'alg=none: the token is unsigned and cannot be trusted.', alg };
    }

    const signingInput = parsed.parts.header + '.' + parsed.parts.payload;
    const data = textToBytes(signingInput);
    let sig;
    try { sig = b64uToBytes(parsed.parts.signature); }
    catch (e) { return { status: 'error', reason: 'Signature is not valid base64url.', alg }; }
    if (sig.length === 0) {
      return { status: 'insecure', reason: 'Signature is empty.', alg };
    }

    const verifyAlgo = buildVerifyAlgo(alg);

    // JWKS: try each candidate key.
    const rawStr = keyInput && keyInput.publicKey != null ? String(keyInput.publicKey).trim()
      : (typeof keyInput === 'string' ? keyInput.trim() : '');
    let jwksObj = null;
    if (info.family !== 'HMAC' && rawStr && looksLikeJwk(rawStr)) {
      try { const o = JSON.parse(rawStr); if (o.keys) jwksObj = o; } catch (_) {}
    } else if (keyInput && keyInput.keys) {
      jwksObj = keyInput;
    }

    try {
      if (jwksObj) {
        const cands = selectJwksCandidates(jwksObj, parsed.header);
        if (!cands.length) return { status: 'error', reason: 'JWKS contains no keys.', alg };
        const tokenKid = parsed.header.kid;
        const hasKid = tokenKid != null;
        const exactExists = hasKid && (jwksObj.keys || []).some((k) => k.kid === tokenKid);
        const kidMismatch = hasKid && !exactExists;
        let matchedKid = false;
        for (const jwk of cands) {
          try {
            const key = await importJwk(alg, jwk);
            const ok = await crypto.subtle.verify(verifyAlgo, key, sig, data);
            if (ok) {
              return {
                status: 'valid',
                reason: kidMismatch
                  ? `Signature verifies, but the token's kid "${tokenKid}" names no key in the JWKS.`
                  : 'Signature verified.',
                alg,
                details: { kid: jwk.kid, kidMismatch, tokenKid },
              };
            }
            if (hasKid && jwk.kid === tokenKid) matchedKid = true;
          } catch (_) { /* try next */ }
        }
        return {
          status: 'invalid',
          reason: matchedKid
            ? 'The key matching this token\'s `kid` did NOT verify the signature.'
            : 'No key in the JWKS verified the signature.',
          alg,
        };
      }

      const key = await importVerifyKey(alg, keyInput);
      const ok = await crypto.subtle.verify(verifyAlgo, key, sig, data);
      return ok
        ? { status: 'valid', reason: 'Signature verified.', alg }
        : { status: 'invalid', reason: 'Signature does NOT match this key.', alg };
    } catch (e) {
      // Distinguish "no key provided" from real errors so the UI can show "unverified".
      const empty = !keyInput || (info.family === 'HMAC'
        ? !(keyInput.secret)
        : !(rawStr || (keyInput && (keyInput.publicKey || keyInput.kty))));
      if (empty) return { status: 'unverified', reason: 'Provide a key to verify the signature.', alg };
      return { status: 'error', reason: 'Verification failed: ' + e.message, alg };
    }
  }

  function buildVerifyAlgo(alg) {
    const info = algInfo(alg);
    if (info.family === 'HMAC') return { name: 'HMAC' };
    if (info.name === 'RSASSA-PKCS1-v1_5') return { name: 'RSASSA-PKCS1-v1_5' };
    if (info.name === 'RSA-PSS') return { name: 'RSA-PSS', saltLength: info.saltLength };
    if (info.name === 'ECDSA') return { name: 'ECDSA', hash: info.hash };
    if (info.name === 'Ed25519') return { name: 'Ed25519' };
    throw new Error('no verify algo for ' + alg);
  }

  // ---------------------------------------------------------------------------
  // Sign (for live bidirectional editing). HMAC always; asymmetric only if a
  // private JWK/PEM is supplied (v1 focuses on HS; asymmetric signing optional).
  // ---------------------------------------------------------------------------
  async function sign(header, payload, keyInput) {
    const alg = header && header.alg ? String(header.alg) : null;
    const info = algInfo(alg);
    if (!info) throw new Error('Unknown alg "' + alg + '".');
    if (info.family === 'none') {
      return jsonToB64u(header) + '.' + jsonToB64u(payload) + '.';
    }
    const signingInput = jsonToB64u(header) + '.' + jsonToB64u(payload);
    const data = textToBytes(signingInput);

    let key, signAlgo;
    if (info.family === 'HMAC') {
      key = await importVerifyKey(alg, keyInput);
      signAlgo = { name: 'HMAC' };
    } else {
      // Requires a private key; caller supplies a private JWK/PEM (pkcs8).
      const material = keyInput && keyInput.privateKey ? keyInput.privateKey : null;
      if (!material) throw new Error('Signing ' + alg + ' needs a private key.');
      key = await importPrivateKey(alg, material);
      signAlgo = buildVerifyAlgo(alg);
    }
    const sigBuf = await crypto.subtle.sign(signAlgo, key, data);
    return signingInput + '.' + bytesToB64u(new Uint8Array(sigBuf));
  }

  async function importPrivateKey(alg, material) {
    const info = algInfo(alg);
    if (typeof material === 'object' && material.kty) {
      const importAlgo = buildImportAlgo(alg);
      return crypto.subtle.importKey('jwk', material, importAlgo, false, ['sign']);
    }
    const str = String(material).trim();
    if (looksLikePem(str)) {
      const der = pemToDer(str);
      const importAlgo = buildImportAlgo(alg);
      return crypto.subtle.importKey('pkcs8', der.buffer.slice(der.byteOffset, der.byteOffset + der.byteLength), importAlgo, false, ['sign']);
    }
    if (looksLikeJwk(str)) return crypto.subtle.importKey('jwk', JSON.parse(str), buildImportAlgo(alg), false, ['sign']);
    throw new Error('Unrecognized private key format.');
  }

  // ---------------------------------------------------------------------------
  // Feature detection — which algs can this runtime actually verify?
  // ---------------------------------------------------------------------------
  async function supportedAlgs() {
    // HMAC and RSA (RS*/PS*) are universally available anywhere WebCrypto exists,
    // so we assume them true and avoid slow RSA key generation on load. Only the
    // EC curves and Ed25519 genuinely vary by browser — probe those (fast). Note:
    // generating a key PAIR requires a private-key usage, hence ['sign','verify'].
    const supported = {};
    for (const alg of Object.keys(ALGS)) {
      const info = ALGS[alg];
      if (alg === 'none' || info.family === 'HMAC' || info.family === 'RSA') { supported[alg] = true; continue; }
      try {
        if (info.family === 'EC') {
          await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: info.curve }, false, ['sign', 'verify']);
        } else if (info.family === 'OKP') {
          await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
        }
        supported[alg] = true;
      } catch (_) { supported[alg] = false; }
    }
    return supported;
  }

  return {
    // codecs
    b64uToBytes, bytesToB64u, b64uToText, textToB64u, jsonToB64u, bytesToText, textToBytes,
    // core
    parse, verify, sign, algInfo, ALGS,
    // keys
    importVerifyKey, importJwk, importPrivateKey, pemToDer, selectJwksCandidates,
    looksLikePem, looksLikeJwk,
    // runtime
    supportedAlgs,
    buildVerifyAlgo, buildImportAlgo,
  };
});
