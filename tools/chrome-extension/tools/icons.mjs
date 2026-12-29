// icons/*.png from the site's favicon.svg, and the big ones of the installed site page
// (tools/site-app), without the hat. Those of tools/art/new-year are not made here: the small ones are drawn apart. Usage: node tools/icons.mjs favicon.svg [chrome]
import { chromium } from 'playwright-core'; import fs from 'node:fs';
const b = await chromium.launch({ executablePath: process.argv[3] }), src = fs.readFileSync(process.argv[2], 'utf8'), b64 = s => Buffer.from(s).toString('base64'), svg = b64(src);
for (const s of [16, 32, 48, 128]) { const p = await b.newPage({ viewport: { width: 400, height: 400 } }); await p.setContent(`<style>body{margin:0}img{display:block}</style><img width=${s} height=${s} src="data:image/svg+xml;base64,${svg}">`); await p.locator('img').evaluate(i => i.decode()); await p.screenshot({ path: `static/icons/${s}.png`, omitBackground: true, clip: { x: 0, y: 0, width: s, height: s } }); }
// "maskable": the system cuts its own shape, so there is no frame and the picture stays inside the middle 80 %.
for (const [name, s, pad] of [['192', 192, 0], ['512', 512, 0], ['maskable-512', 512, 64]]) {
  const p = await b.newPage({ viewport: { width: s, height: s } });
  await p.setContent(`<style>body{margin:0;${pad ? 'background:#1a1a20' : ''}}img{display:block;padding:${pad}px;box-sizing:border-box}</style><img width=${s} height=${s} src="data:image/svg+xml;base64,${pad ? b64(src.replace(/<rect [^>]*\/>/, '')) : svg}">`);
  await p.locator('img').evaluate(i => i.decode());
  await p.screenshot({ path: `tools/site-app/${name}.png`, omitBackground: !pad });
}
await b.close();
