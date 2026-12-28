// icons/*.png from the site's favicon.svg. Usage: node tools/icons.mjs favicon.svg [chrome]
import { chromium } from 'playwright-core'; import fs from 'node:fs';
const b = await chromium.launch({ executablePath: process.argv[3] }), svg = fs.readFileSync(process.argv[2]).toString('base64');
for (const s of [16, 32, 48, 128]) { const p = await b.newPage({ viewport: { width: 400, height: 400 } }); await p.setContent(`<style>body{margin:0}img{display:block}</style><img width=${s} height=${s} src="data:image/svg+xml;base64,${svg}">`); await p.locator('img').evaluate(i => i.decode()); await p.screenshot({ path: `static/icons/${s}.png`, omitBackground: true, clip: { x: 0, y: 0, width: s, height: s } }); }
await b.close();
