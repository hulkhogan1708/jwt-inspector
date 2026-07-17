/*
 * Headless smoke test of the REAL UI wiring (public/app.js) using jsdom + Node's
 * WebCrypto. Exercises the token→editors→token bidirectional flow, live verify,
 * re-signing on edit, and the inspector — the paths I can't click by hand.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const { JSDOM } = require('jsdom');

const pub = path.join(__dirname, '..', 'public');
const read = (f) => fs.readFileSync(path.join(pub, f), 'utf8');
const delay = (ms) => new Promise((r) => setTimeout(r, ms));

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; } else { fail++; console.error('  ✗ ' + m); } };

(async () => {
  const html = read('index.html').replace(/<script\b[^>]*><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', pretendToBeVisual: true, url: 'https://localhost/' });
  const { window } = dom;
  // jsdom ships crypto.getRandomValues but not subtle — graft Node's SubtleCrypto on.
  if (!window.crypto.subtle) {
    Object.defineProperty(window.crypto, 'subtle', { value: require('crypto').webcrypto.subtle, configurable: true });
  }
  if (!window.TextEncoder) { window.TextEncoder = TextEncoder; window.TextDecoder = TextDecoder; }

  for (const f of ['jwt-core.js', 'inspect.js', 'samples.js', 'app.js']) window.eval(read(f));
  ok(!!window.JWTCore && !!window.JWTInspect && !!window.JWTSamples, 'modules attached to window');

  window.document.dispatchEvent(new window.Event('DOMContentLoaded'));
  const $ = (id) => window.document.getElementById(id);
  const fire = (elm, type) => elm.dispatchEvent(new window.Event(type, { bubbles: true }));

  // sample dropdown populated
  ok($('sample-select').options.length > 1, 'sample dropdown populated');

  // --- Paste an HS256 token → editors decode ---
  const hs = window.JWTSamples.HS256;
  $('token-input').value = hs.token;
  fire($('token-input'), 'input');
  await delay(60);
  ok(/HS256/.test($('header-editor').value), 'header editor decoded (alg HS256)');
  ok(/Ada/.test($('payload-editor').value), 'payload editor decoded (name)');
  ok($('alg-badge').textContent === 'HS256', 'alg badge shows HS256');
  ok($('token-segments').querySelector('.seg-h') != null, 'colored segments rendered');

  // --- Enter the secret → verify VALID ---
  $('key-input').value = hs.key.secret;
  fire($('key-input'), 'input');
  await delay(250);
  ok(/status-valid/.test($('verify-status').className), 'HS256 verifies VALID with correct secret');

  // --- Wrong secret → not valid ---
  $('key-input').value = 'wrong-secret';
  fire($('key-input'), 'input');
  await delay(250);
  ok(/status-invalid/.test($('verify-status').className), 'wrong secret → INVALID');

  // --- Restore secret, then EDIT payload → token re-signs and stays valid ---
  $('key-input').value = hs.key.secret;
  fire($('key-input'), 'input');
  await delay(200);
  const before = $('token-input').value;
  const pay = JSON.parse($('payload-editor').value);
  pay.role = 'superadmin';
  $('payload-editor').value = JSON.stringify(pay, null, 2);
  fire($('payload-editor'), 'input');
  await delay(300);
  ok($('token-input').value !== before, 'editing payload re-encoded the token');
  ok(/status-valid/.test($('verify-status').className), 'edited token re-signed → still VALID');
  ok(/superadmin/.test(window.JWTCore.b64uToText($('token-input').value.split('.')[1])), 'edit reflected in token payload');

  // --- MUST-FIX regression: edit payload with NO key, then enter the correct
  //     secret → must re-sign to VALID, not throw a false "forged" alarm ---
  selectSample(window, 'HS256');
  await delay(250);
  $('key-input').value = '';                 // simulate: pasted token, secret not entered yet
  fire($('key-input'), 'input');
  await delay(200);
  var p2 = JSON.parse($('payload-editor').value); p2.role = 'editor';
  $('payload-editor').value = JSON.stringify(p2, null, 2);
  fire($('payload-editor'), 'input');
  await delay(300);
  ok(!/status-invalid/.test($('verify-status').className), 'edited-without-key shows stale, NOT a red "forged" alarm');
  $('key-input').value = window.JWTSamples.HS256.key.secret;   // now supply the correct secret
  fire($('key-input'), 'input');
  await delay(350);
  ok(/status-valid/.test($('verify-status').className), 'supplying the correct secret re-signs the edited token → VALID');

  // --- Expired sample → inspector flags it critical ---
  selectSample(window, 'expired');
  await delay(300);
  ok(/risk-critical/.test($('risk-badge').className), 'expired sample → critical risk badge');
  ok(/EXPIRED/.test($('claims-table').textContent), 'claims table shows EXPIRED countdown');
  ok(hasFindingText($, 'EXPIRED') || hasFindingText($, 'expired'), 'inspector lists an expiry finding');

  // --- alg:none sample → insecure ---
  selectSample(window, 'none');
  await delay(300);
  ok(/status-insecure/.test($('verify-status').className), 'alg:none → INSECURE status');

  // --- RS256 sample with public key → valid ---
  selectSample(window, 'RS256');
  await delay(400);
  ok(/status-valid/.test($('verify-status').className), 'RS256 sample verifies with its public key');

  // --- weak secret sample → warns ---
  selectSample(window, 'weak');
  await delay(300);
  ok(hasFindingText($, 'short') || hasFindingText($, 'secret'), 'weak secret → inspector warning');

  // --- Clear resets ---
  $('btn-clear').click ? $('btn-clear').click() : fire($('btn-clear'), 'click');
  await delay(120);
  ok($('token-input').value === '', 'clear empties the token');

  console.log(`\nUI smoke: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('SMOKE CRASH:', e); process.exit(2); });

function selectSample(window, key) {
  const sel = window.document.getElementById('sample-select');
  sel.value = key;
  sel.dispatchEvent(new window.Event('change', { bubbles: true }));
}
function hasFindingText($, text) {
  return new RegExp(text, 'i').test($('inspector').textContent);
}
