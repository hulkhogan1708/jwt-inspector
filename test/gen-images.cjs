/* Rasterizes the OG share card + PWA PNG icons from SVG using resvg + a bundled
   font (dev-only). Outputs into public/. */
'use strict';
const fs = require('fs');
const path = require('path');
const { Resvg } = require('@resvg/resvg-js');

const root = path.join(__dirname, '..');
const pub = path.join(root, 'public');
const fontFiles = [path.join(root, '.fonts', 'DejaVuSans.ttf'), path.join(root, '.fonts', 'DejaVuSans-Bold.ttf')];
const fontOpts = { fontFiles, loadSystemFonts: false, defaultFontFamily: 'DejaVu Sans' };

const shield = (cx, cy, s, stroke) => `
  <g transform="translate(${cx},${cy}) scale(${s})">
    <path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z" fill="none" stroke="${stroke}" stroke-width="1.5"/>
    <path d="m9 12 2 2 4-4" fill="none" stroke="${stroke}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  </g>`;

// ---- OG card (1200x630) ----
const og = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#0b1020"/>
      <stop offset="1" stop-color="#161f3d"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bg)"/>
  <rect x="0" y="0" width="1200" height="8" fill="#7c83ff"/>
  ${shield(96, 150, 9.2, '#7c83ff')}
  <text x="300" y="250" font-family="DejaVu Sans" font-weight="bold" font-size="92" fill="#ffffff">JWT Inspector</text>
  <text x="304" y="312" font-family="DejaVu Sans" font-size="33" fill="#a4adca">Decode &#183; Verify &#183; Inspect &#8212; 100% in your browser</text>
  <text x="96" y="430" font-family="DejaVu Sans" font-weight="bold" font-size="34" fill="#e8ebf5">Your token never leaves the page.</text>
  <text x="96" y="480" font-family="DejaVu Sans" font-size="30" fill="#a4adca">No uploads. No tracking. Enforced by CSP (connect-src 'none').</text>
  <g font-family="DejaVu Sans" font-size="26" fill="#7c83ff">
    <text x="96" y="560">HS &#183; RS &#183; PS &#183; ES &#183; EdDSA</text>
    <text x="470" y="560" fill="#5b647d">|</text>
    <text x="500" y="560">Security inspector</text>
    <text x="800" y="560" fill="#5b647d">|</text>
    <text x="830" y="560">Open source (MIT)</text>
  </g>
</svg>`;

function renderTo(svg, outName, width) {
  const r = new Resvg(svg, { fitTo: { mode: 'width', value: width }, font: fontOpts, background: 'rgba(0,0,0,0)' });
  fs.writeFileSync(path.join(pub, outName), r.render().asPng());
  console.log('wrote', outName, `(${width}px)`);
}

renderTo(og, 'og.png', 1200);

// ---- PWA / apple-touch icons from the opaque maskable art ----
const maskable = fs.readFileSync(path.join(pub, 'icon-maskable.svg'), 'utf8');
renderTo(maskable, 'icon-192.png', 192);
renderTo(maskable, 'icon-512.png', 512);
renderTo(maskable, 'icon-180.png', 180);

console.log('images done');
