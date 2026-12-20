// Real-time 1080p screen capture of the live demo, synced to timeline.json (CDP screencast).
import { chromium } from '../../cassell-era/node_modules/playwright-core/index.mjs';
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const HERE = resolve('.');
const TL = JSON.parse(readFileSync(join(HERE, 'timeline.json'), 'utf8'));
const W = 1920, H = 1080;
const rawDir = join(HERE, 'raw');
if (existsSync(rawDir)) rmSync(rawDir, { recursive: true, force: true });
mkdirSync(rawDir, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const browser = await chromium.launch({
  executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  headless: true,
  args: ['--use-angle=d3d11','--enable-gpu','--ignore-gpu-blocklist','--enable-gpu-rasterization','--hide-scrollbars','--force-device-scale-factor=1','--disable-background-timer-throttling'],
});
const context = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1 });
const page = await context.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });

const live = 'https://aetherj.xin/mcp-audit/';
try {
  await page.goto(live, { waitUntil: 'domcontentloaded', timeout: 45000 });
} catch (e) {
  console.log('live load failed, using local file:', e.message.split('\n')[0]);
  await page.goto(pathToFileURL(resolve(HERE, '../index.html')).href);
}
await page.waitForTimeout(600);
try { await page.waitForFunction(() => { const v = document.getElementById('verdictWord'); return v && v.textContent === 'FAIL'; }, null, { timeout: 9000 }); } catch (e) {}
await page.evaluate(() => window.scrollTo(0, 0));
await page.waitForTimeout(700);

// visible cursor + click ripple for the recording only
await page.evaluate(() => {
  window.__vc = (sel, click = true) => new Promise((resolve) => {
    const el = typeof sel === 'string' ? document.querySelector(sel) : sel;
    if (!el) { resolve(false); return; }
    const r = el.getBoundingClientRect();
    const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
    let cur = document.getElementById('__vcur');
    if (!cur) {
      cur = document.createElement('div'); cur.id = '__vcur';
      cur.style.cssText = 'position:fixed;left:0;top:0;width:20px;height:20px;margin:-10px 0 0 -10px;border-radius:50%;border:2px solid rgba(255,255,255,.95);background:rgba(159,230,255,.28);box-shadow:0 0 0 6px rgba(159,230,255,.14),0 8px 24px rgba(0,0,0,.55);z-index:2147483647;pointer-events:none;transition:transform .34s cubic-bezier(.22,1,.36,1),opacity .25s;opacity:1;transform:translate(960px,540px);';
      document.body.appendChild(cur);
    }
    cur.style.transform = 'translate(' + cx + 'px,' + cy + 'px)';
    setTimeout(() => {
      if (cur && cur.animate) cur.animate([{ boxShadow: '0 0 0 0 rgba(159,230,255,.7)' }, { boxShadow: '0 0 0 18px rgba(159,230,255,0)' }], { duration: 480 });
      if (click) el.click();
      setTimeout(() => resolve(true), 180);
    }, 400);
  });
});

const scrollTo = async (sel, off = 62) => {
  await page.evaluate(([s, o]) => {
    const el = document.querySelector(s); if (!el) return;
    window.scrollTo({ top: el.getBoundingClientRect().top + window.scrollY - o, behavior: 'smooth' });
  }, [sel, off]);
};
const scrollBy = async (dy) => { await page.evaluate((d) => window.scrollBy({ top: d, behavior: 'smooth' }), dy); };
const cursorClick = async (sel) => { try { await page.evaluate((s) => window.__vc(s, true), sel); } catch (e) { console.log('cursorClick err', sel, e.message); } };

const actions = {
  hero: async () => { await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'smooth' })); },
  'scanner-intro': async () => { await sleep(250); await scrollTo('.bench', 62); await sleep(950); await cursorClick('#scanBtn'); },
  'pro-declared': async () => { await sleep(200); await scrollTo('.bench', 62); },
  'pro-findings': async () => { await sleep(200); await scrollTo('#findingsList', 190); await sleep(5200); await scrollBy(300); await sleep(5200); await scrollBy(300); },
  safe: async () => { await sleep(150); await scrollTo('.bench', 62); await sleep(950); await cursorClick('.sample-tab[data-sample="notes-mcp"]'); await sleep(4000); await scrollTo('.receipt', 80); },
  unsafe: async () => { await sleep(150); await scrollTo('.bench', 62); await sleep(950); await cursorClick('.sample-tab[data-sample="unsafe-ops"]'); await sleep(4000); await scrollTo('#findingsList', 190); },
  attestation: async () => {
    await sleep(150); await scrollTo('.bench', 62); await sleep(950);
    await cursorClick('.sample-tab[data-sample="notes-mcp-pro"]'); await sleep(4100);
    await scrollTo('.receipt', 80); await sleep(6400);
    await page.evaluate(() => { const d = document.querySelector('details.raw'); if (d) d.open = true; });
    await sleep(600); await scrollBy(340);
  },
  lab: async () => {
    await sleep(150); await scrollTo('#lab', 62); await sleep(1000);
    await cursorClick('#labRun'); await sleep(4300);
    await cursorClick('#dNetwork'); await sleep(420);
    await cursorClick('#dShell'); await sleep(420);
    await cursorClick('#labRun'); await sleep(3800);
    await cursorClick('#labSafe'); await sleep(450);
    await cursorClick('#labRun');
  },
  how: async () => { await sleep(150); await scrollTo('#how', 62); await sleep(7200); await scrollTo('.flow', 130); await sleep(3800); await scrollBy(170); },
  limits: async () => { await sleep(150); await scrollTo('#limits', 62); await sleep(5400); await scrollBy(310); await sleep(5200); await scrollBy(300); },
  repro: async () => { await sleep(150); await scrollTo('.repro', 80); await sleep(6200); await scrollTo('#cta', 90); },
  outro: async () => { await sleep(150); await scrollTo('#cta', 70); await sleep(7000); await scrollBy(60); },
};

// ---------------- CDP screencast ----------------
const cdp = await context.newCDPSession(page);
await cdp.send('Page.enable');
const frames = [];
let fi = 0;
cdp.on('Page.screencastFrame', (ev) => {
  const name = `f_${String(fi).padStart(5, '0')}.jpg`;
  try { writeFileSync(join(rawDir, name), Buffer.from(ev.data, 'base64')); } catch (e) {}
  frames.push({ i: fi, ts: ev.metadata.timestamp, file: name });
  fi++;
  cdp.send('Page.screencastFrameAck', { sessionId: ev.sessionId }).catch(() => {});
});

await cdp.send('Page.startScreencast', { format: 'jpeg', quality: 86, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
const t0 = Date.now() / 1000;
const until = async (target) => { const w = (t0 + target) * 1000 - Date.now(); if (w > 0) await sleep(w); };
for (const seg of TL.segments) {
  await until(seg.start);
  const fn = actions[seg.action];
  if (fn) fn(seg).catch((e) => console.log('action error', seg.action, e.message));
}
await until(TL.total + 0.5);
await sleep(250);
await cdp.send('Page.stopScreencast').catch(() => {});
await sleep(500);
const tend = Date.now() / 1000;
writeFileSync(join(HERE, 'rec.json'), JSON.stringify({ t0, tend, frames }));
console.log('frames:', frames.length, 'dur:', (tend - t0).toFixed(1), 's', 'errors:', errors.length ? errors : 'none');
await context.close();
await browser.close();
