// Render docs/report/src/report.html to PDF with headless Chrome (puppeteer-core).
//
//   node render.mjs <out.pdf> <headings.json> [pages.json]
//
// 1. Inlines the <!-- include: path --> fragments of report.html.
// 2. In the page: numbers the headings (Part n -> n.m -> n.m.k), gives every heading an id,
//    and builds the clickable table of contents (links to #id).
// 3. With pages.json (from paginate.py, i.e. a previous pass) the TOC shows page numbers;
//    without it, placeholders of the same width keep the layout identical.
// 4. Writes the heading list (id, level, number, text) to headings.json for paginate/finalize.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath, pathToFileURL } from 'url';
import puppeteer from 'puppeteer-core';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, '../src');
const [, , outPdf, headingsOut, pagesJson] = process.argv;
if (!outPdf || !headingsOut) {
  console.error('usage: node render.mjs <out.pdf> <headings.json> [pages.json]');
  process.exit(2);
}

function assemble(file) {
  const text = fs.readFileSync(file, 'utf8');
  return text.replace(/<!--\s*include:\s*(\S+)\s*-->/g, (_, rel) => assemble(path.join(path.dirname(file), rel)));
}

let html = assemble(path.join(SRC, 'report.html'));
html = html.replace('<head>', `<head><base href="${pathToFileURL(SRC).href}/">`);
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybertron-report-'));
const tmpHtml = path.join(tmpDir, 'report.html');
fs.writeFileSync(tmpHtml, html);

const pages = pagesJson ? JSON.parse(fs.readFileSync(pagesJson, 'utf8')) : {};
const chrome =
  process.env.CHROME_PATH ||
  ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find((p) => fs.existsSync(p));
if (!chrome) {
  console.error('Chrome not found: set CHROME_PATH');
  process.exit(1);
}

const browser = await puppeteer.launch({ executablePath: chrome, headless: 'new', args: ['--allow-file-access-from-files'] });
const page = await browser.newPage();
const problems = [];
page.on('requestfailed', (r) => problems.push(`failed to load ${r.url()}`));
page.on('pageerror', (e) => problems.push(`page error: ${e.message}`));
await page.goto(pathToFileURL(tmpHtml).href, { waitUntil: 'networkidle0', timeout: 120000 });
await page.evaluate(() => document.fonts.ready);

const headings = await page.evaluate((pages) => {
  const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60);
  const used = new Set();
  const uid = (base) => {
    let id = base || 'sec';
    let k = 2;
    while (used.has(id) || (document.getElementById(id) && document.getElementById(id).dataset.claimed !== '1')) id = `${base}-${k++}`;
    used.add(id);
    return id;
  };
  const out = [];
  let part = null;
  let h2n = 0;
  let h3n = 0;
  for (const h of document.querySelectorAll('main h1.part, main h1.plain, main h2, main h3:not(.fi-mod):not(.nonum)')) {
    const text = h.textContent.trim();
    if (!h.id) h.id = uid(slug(text));
    h.dataset.claimed = '1';
    used.add(h.id);
    let level;
    let num = '';
    if (h.tagName === 'H1') {
      level = 1;
      part = h.dataset.num || null;
      h2n = 0;
      if (part) {
        const label = h.classList.contains('appendix') ? `Appendix ${part}` : `Part ${part}`;
        h.insertAdjacentHTML('afterbegin', `<span class="num">${label}</span>`);
        num = label;
      }
    } else if (h.tagName === 'H2') {
      level = 2;
      h2n += 1;
      h3n = 0;
      if (part && !h.classList.contains('nonum')) {
        const arabic = h.closest('[data-arabic]')?.dataset.arabic || part;
        num = `${arabic}.${h2n}`;
        h.insertAdjacentHTML('afterbegin', `<span class="num">${num}</span>`);
      }
    } else {
      level = 3;
      h3n += 1;
      if (part && h2n) {
        const arabic = h.closest('[data-arabic]')?.dataset.arabic || part;
        num = `${arabic}.${h2n}.${h3n}`;
        h.insertAdjacentHTML('afterbegin', `<span class="num">${num}</span>`);
      }
    }
    out.push({ id: h.id, level, num, text, part });
  }
  const toc = document.getElementById('toc-list');
  if (toc) {
    toc.innerHTML = out
      .filter((x) => x.level <= 2)
      .map((x) => {
        const pg = pages[x.id] != null ? String(pages[x.id]) : '000';
        const label = x.level === 1 && x.num ? `${x.num} · ${x.text}` : x.num ? `${x.num}  ${x.text}` : x.text;
        return `<li class="l${x.level}"><a href="#${x.id}"><span class="t">${label.replace(/</g, '&lt;')}</span><span class="dots"></span><span class="pg">${pg}</span></a></li>`;
      })
      .join('');
  }
  return out;
}, pages);

// Every internal link must point at an existing id.
const broken = await page.evaluate(() =>
  [...document.querySelectorAll('a[href^="#"]')].map((a) => a.getAttribute('href').slice(1)).filter((id) => id && !document.getElementById(id)),
);
if (broken.length) problems.push(`broken internal links: ${[...new Set(broken)].join(', ')}`);
const images = await page.evaluate(() => [...document.images].filter((i) => !i.complete || i.naturalWidth === 0).map((i) => i.getAttribute('src')));
if (images.length) problems.push(`images not loaded: ${images.join(', ')}`);

fs.writeFileSync(headingsOut, JSON.stringify(headings, null, 1));
await page.pdf({ path: outPdf, format: 'A4', printBackground: true, preferCSSPageSize: true, displayHeaderFooter: false, tagged: true });
await browser.close();
fs.rmSync(tmpDir, { recursive: true, force: true });
if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`rendered ${outPdf} (${headings.length} headings)`);
