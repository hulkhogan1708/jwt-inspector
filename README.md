# JWT Inspector 🔒

**A private, fully-offline JWT decoder, signature verifier & security inspector. Your token never leaves your browser.**

👉 **Live tool: https://hulkhogan1708.github.io/jwt-inspector/**

JWT Inspector decodes, verifies and *security-inspects* JSON Web Tokens entirely in your browser. There is no backend, no upload, no tracking, and no account. **Your token cannot be uploaded:** a strict Content-Security-Policy (`connect-src 'none'`) blocks every outbound request — no `fetch`, XHR, WebSocket or beacon is possible. (The page loads its own files over the network, of course, but nothing you paste can leave it.) Open DevTools → Network and paste a token: no request carries it.

Tokens are secrets. You shouldn't have to paste them into a stranger's server to inspect them — so with JWT Inspector, you don't.

---

## Why another JWT tool?

- **Truly offline & private.** Everything runs locally. Enforced by CSP, not just promised. Installable as an offline PWA.
- **Complete signature verification** with your browser's native WebCrypto — `HS256/384/512`, `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, and `EdDSA` (Ed25519). Paste an **HMAC secret**, a **PEM public key**, a **JWK**, or a whole **JWKS** (auto-matched by `kid`).
- **A security inspector, not just a decoder.** It flags the things that actually bite you:
  - `alg: none` unsigned tokens
  - **algorithm-confusion** risk (an HS token “verified” against an RSA/EC public key)
  - **expired** / **not-yet-valid** tokens, with a live countdown
  - missing expiry, `exp`/`iat`/`nbf` given in milliseconds instead of seconds, `exp` before `iat`
  - **weak HMAC secrets** (shorter than the hash size, per RFC 7518)
- **Live, bidirectional editing.** Paste a token to decode it; edit the header or payload and the token re-encodes (and re-signs, if you supply a key) instantly.
- **Verifiably correct.** In the Node test suite, the actual verify/sign code is cross-checked against the [`jose`](https://github.com/panva/jose) reference library across all 13 algorithms and anchored to the **RFC 7515** known-answer vector (120 checks). The [in-browser test page](https://hulkhogan1708.github.io/jwt-inspector/tests.html) re-runs an independent suite live in your browser — anchoring to the RFC 7515 vector and cross-checking against your browser's own raw WebCrypto (no external libraries).
- **Zero runtime dependencies.** A handful of small, readable vanilla-JS files. No framework, no build step, no supply chain.

## Supported algorithms

| Family | Algorithms | Verify with |
|---|---|---|
| HMAC | HS256, HS384, HS512 | shared secret (raw or base64) |
| RSA PKCS#1 v1.5 | RS256, RS384, RS512 | PEM public key / JWK / JWKS |
| RSA-PSS | PS256, PS384, PS512 | PEM public key / JWK / JWKS |
| ECDSA | ES256, ES384, ES512 | PEM public key / JWK / JWKS |
| EdDSA | Ed25519 | PEM public key / JWK *(browser support varies)* |

## Privacy & security model

- **No network egress.** `Content-Security-Policy: default-src 'none'; connect-src 'none'; script-src 'self'; …`. The app can load only its own files and can make no outbound requests. Verify it in the Network tab.
- **No storage of secrets.** Your token and keys live only in the page's memory (and never in `localStorage` — only your light/dark theme preference is saved).
- **Open source (MIT).** Read every line. Nothing is minified or obfuscated.
- **Defensive by design.** The security checks are for debugging and hardening your own systems.

## Run it locally

It's just static files — no build required.

```bash
git clone https://github.com/hulkhogan1708/jwt-inspector.git
cd jwt-inspector/public
python3 -m http.server 8080   # then open http://localhost:8080
```

> **Serve it over http** (as above). The strict CSP can stop the app from loading its scripts under the `file://` protocol in some browsers, so opening `index.html` directly may show a blank page.

## Development & tests

The signing/verification logic lives in [`src/jwt-core.js`](src/jwt-core.js) and the inspector in [`src/inspect.js`](src/inspect.js). Both are isomorphic (browser + Node) so they can be tested against real cryptography.

```bash
npm install          # dev-only: jose (reference oracle) + jsdom (headless UI test)
npm test             # RFC 7515 vectors + cross-oracle matrix + inspector  (120 checks)
node test/ui-smoke.cjs   # headless UI wiring test via jsdom  (18 checks)
```

The shipped app itself has **no** dependencies; `jose` and `jsdom` are used only to *test* it.

## Contributing

Issues and PRs welcome — especially additional security checks and real-world token edge cases. Please keep the app dependency-free and the privacy guarantees intact (no new network calls, ever).

## Contact / Work with me

I'm an independent developer who builds **fast, private, security-minded web tools** — things like this: no backend, no tracking, provably local. If you need a custom developer tool, an internal utility, or help with JWT/auth plumbing, I'm available for freelance work.

- **Open an [issue](https://github.com/hulkhogan1708/jwt-inspector/issues/new/choose) or [discussion](https://github.com/hulkhogan1708/jwt-inspector/discussions)** on this repo — that's the quickest way to reach me.
- Bug reports and feature ideas are very welcome too.

## License

[MIT](LICENSE) © JWT Inspector contributors.
