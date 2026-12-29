// The hat by the date: the header, the tab, the icons of a build.
// Usage: CHROME=… node test/t_season.mjs [picture]
import assert from 'node:assert'; import fs from 'node:fs'; import path from 'node:path';
import { chromium } from 'playwright-core'; import { festive } from '../src/season.js';
const day = (y, m, d, h = 12) => new Date(y, m - 1, d, h);
for (const y of [2026, 2027, 2040]) for (const [m, d, want] of [[12, 19, 0], [12, 20, 1], [12, 31, 1], [1, 1, 1], [1, 15, 1], [1, 16, 0], [7, 20, 0], [2, 1, 0]]) { assert.equal(+festive(day(y, m, d, 0)), want); assert.equal(+festive(day(y, m, d, 23)), want); }
const dist = path.resolve('dist'), prof = fs.mkdtempSync('/tmp/cpn-'), same = (a, b) => fs.readFileSync(a).equals(fs.readFileSync(b)), hat = same('dist/icons/128.png', 'tools/art/new-year/128.png');
for (const n of [16, 32, 48, 128]) assert(same(`dist/icons/${n}.png`, `${hat ? 'tools/art/new-year' : 'static/icons'}/${n}.png`));
const ctx = await chromium.launchPersistentContext(prof, { executablePath: process.env.CHROME, headless: true, args: ['--headless=new', `--disable-extensions-except=${dist}`, `--load-extension=${dist}`] });
try {
  const sw = ctx.serviceWorkers()[0] ?? await ctx.waitForEvent('serviceworker'), base = `chrome-extension://${new URL(sw.url()).host}/index.html`;
  await sw.evaluate(() => chrome.action.setIcon({ path: { 16: 'icons/plain-16.png', 32: 'icons/plain-32.png' } }));       // rejects if a file is missing
  await sw.evaluate(() => chrome.action.setIcon({ path: { 16: 'icons/hat-16.png', 32: 'icons/hat-32.png' } }));
  for (const url of [base, `file://${dist}/index.html`]) {
    const seen = {};
    for (const [n, at] of Object.entries({ dec19: day(2026, 12, 19), dec20: day(2026, 12, 20), jan15: day(2027, 1, 15, 23), jan16: day(2027, 1, 16, 0) })) {
      const p = await ctx.newPage(); await p.clock.install({ time: at }); await p.goto(url); const s = seen[n] = new Set();
      for (let k = 0; k < 8; k++) { s.add(await p.locator('header img').getAttribute('src')); await p.clock.runFor(61000); }
      s.tab = await p.locator('link[rel=icon]').getAttribute('href'); if (n === 'dec20' && process.argv[2]) await p.screenshot({ path: process.argv[2], clip: { x: 0, y: 0, width: 700, height: 300 } }); await p.close();
    }
    assert.deepEqual(Object.values(seen).map(s => s.size), [1, 2, 2, 1]); assert.equal(seen.dec19.tab, seen.jan16.tab); assert.equal(seen.dec20.tab, seen.jan15.tab); assert.notEqual(seen.dec19.tab, seen.dec20.tab); assert(![...seen.dec20].includes([...seen.dec19][0]));
  }
  // The season ends while the page is open.
  const p = await ctx.newPage(); await p.clock.install({ time: new Date(2027, 0, 15, 23, 59) }); await p.goto(base); const a = await p.locator('link[rel=icon]').getAttribute('href'); await p.clock.runFor(130000); assert.notEqual(await p.locator('link[rel=icon]').getAttribute('href'), a);
  console.log('icons of this build:', hat ? 'new year' : 'plain'); console.log('ALL OK');
} finally { await ctx.close(); fs.rmSync(prof, { recursive: true, force: true }); }
