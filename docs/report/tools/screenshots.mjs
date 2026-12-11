// Fresh dashboard screenshots for the technical report, against a MOCK API (no real data).
// Serves the production build (fe-dist) and answers /api/v1/* from fixtures below.
import puppeteer from 'puppeteer-core';
import http from 'http';
import fs from 'fs';
import path from 'path';

const [, , distDir, outDir] = process.argv;
fs.mkdirSync(outDir, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = Date.now();
const ago = (s) => new Date(now - s * 1000).toISOString();

const A1 = '11111111-1111-4111-8111-111111111111';
const A2 = '22222222-2222-4222-8222-222222222222';
const A3 = '33333333-3333-4333-8333-333333333333';
const agents = [
  { id: A1, name: 'Living room Pi', hostname: 'raspberrypi', os: 'Linux-6.6-aarch64 (Raspberry Pi OS)', agent_version: '0.3.0', key_prefix: 'ctk_Ab12Cd34', created_at: ago(86400 * 9), last_seen_at: ago(20), revoked_at: null, online: true, ips: ['192.168.1.20', 'fd00::20'],
    baseline: { status: 'active', eligible_flows: 8421, min_flows: 500, progress: 1, trained_at: ago(3 * 3600), version: 6 } },
  { id: A2, name: 'Family laptop', hostname: 'family-laptop', os: 'Linux-6.8-x86_64 (Ubuntu 24.04)', agent_version: '0.3.0', key_prefix: 'ctk_Ef56Gh78', created_at: ago(86400 * 2), last_seen_at: ago(35), revoked_at: null, online: true, ips: ['192.168.1.31'],
    baseline: { status: 'learning', eligible_flows: 312, min_flows: 500, progress: 0.624, trained_at: null, version: 0 } },
  { id: A3, name: 'Study desktop', hostname: 'study', os: 'Linux-6.8-x86_64 (Debian 12)', agent_version: '0.3.0', key_prefix: 'ctk_Ij90Kl12', created_at: ago(86400 * 20), last_seen_at: ago(3600 * 5), revoked_at: null, online: false, ips: ['192.168.1.42'],
    baseline: { status: 'active', eligible_flows: 15200, min_flows: 500, progress: 1, trained_at: ago(86400), version: 14 } },
];
const alerts = [
  { id: 'a0000001-0000-4000-8000-000000000001', agent_id: A1, flow_id: 901, created_at: ago(240), severity: 'high', verdict: 'malicious', confidence: 0.97, tier: 'ml', kind: 'brute_force', reason: 'ML: BruteForce (p=0.97)', src_ip: '198.51.100.23', dst_ip: '192.168.1.20', dst_port: 22, status: 'open' },
  { id: 'a0000001-0000-4000-8000-000000000002', agent_id: A2, flow_id: 902, created_at: ago(1500), severity: 'medium', verdict: 'suspicious', confidence: 0.8, tier: 'rules', kind: 'port_scan', reason: 'Port scan (vertical): 192.168.1.77 probed 21 distinct ports on 192.168.1.31 within 60s', src_ip: '192.168.1.77', dst_ip: '192.168.1.31', dst_port: 3389, status: 'open' },
  { id: 'a0000001-0000-4000-8000-000000000003', agent_id: A1, flow_id: 903, created_at: ago(4000), severity: 'low', verdict: 'suspicious', confidence: 0.55, tier: 'anomaly', kind: 'unusual_activity', reason: 'Unusual for this device (score=-0.71)', src_ip: '192.168.1.20', dst_ip: '203.0.113.80', dst_port: 443, status: 'open' },
  { id: 'a0000001-0000-4000-8000-000000000004', agent_id: A3, flow_id: 904, created_at: ago(86400 + 3000), severity: 'high', verdict: 'malicious', confidence: 1, tier: 'rules', kind: 'flagged_by_rule', reason: 'Matched user deny rule dst_ip=203.0.113.66: Promoted from alert', src_ip: '192.168.1.42', dst_ip: '203.0.113.66', dst_port: 80, status: 'resolved' },
  { id: 'a0000001-0000-4000-8000-000000000005', agent_id: A3, flow_id: 905, created_at: ago(86400 * 3), severity: 'high', verdict: 'malicious', confidence: 0.97, tier: 'ml', kind: 'dos', reason: 'ML: DoS (p=0.97)', src_ip: '198.51.100.9', dst_ip: '192.168.1.42', dst_port: 80, status: 'acknowledged' },
];
const flows = [];
const sites = [['142.250.74.110', 'www.google.com', 'TLS.Google', 443, 6], ['151.101.1.140', 'www.wikipedia.org', 'TLS', 443, 6], ['192.168.1.1', null, 'DNS', 53, 17], ['162.159.200.1', null, 'NTP', 123, 17], ['203.0.113.80', 'cdn.example.net', 'TLS', 443, 6]];
for (let i = 0; i < 18; i++) {
  const s = sites[i % sites.length];
  const ag = [A1, A2, A3][i % 3];
  const src = agents.find((a) => a.id === ag).ips[0];
  const flagged = i === 4;
  flows.push({ id: 1000 - i, agent_id: ag, flow_start: ago(30 + i * 37), flow_end: ago(20 + i * 37), src_ip: src, src_port: 40000 + i, dst_ip: s[0], dst_port: s[3], protocol: s[4], packets: 12 + i * 3, bytes: 3200 + i * 4100, duration_ms: 800 + i * 50, application: s[2], server_name: s[1], verdict: flagged ? 'suspicious' : 'benign', confidence: flagged ? 0.55 : 0.99, reason: flagged ? 'Unusual for this device (score=-0.71)' : 'ML: benign (p=0.99)', tier: flagged ? 'anomaly' : 'ml' });
}
const rules = [
  { id: 'r1', action: 'deny', field: 'dst_ip', value: '203.0.113.66', reason: 'Promoted from alert', source: 'promoted', enabled: true, created_at: ago(86400), global: false, agent_id: null },
  { id: 'r2', action: 'allow', field: 'server_name', value: '*.backup.example.com', reason: 'Nightly backup', source: 'manual', enabled: true, created_at: ago(86400 * 4), global: false, agent_id: A3 },
  { id: 'r3', action: 'deny', field: 'dst_port', value: '23', reason: null, source: 'manual', enabled: false, created_at: ago(86400 * 6), global: false, agent_id: null },
  { id: 'g1', action: 'deny', field: 'dst_ip', value: '203.0.113.66', reason: 'Demo blocklisted host (RFC 5737 TEST-NET-3)', source: 'manual', enabled: true, created_at: ago(86400 * 30), global: true, agent_id: null },
  { id: 'g2', action: 'deny', field: 'server_name', value: 'malware.testcategory.com', reason: 'Known malware test domain', source: 'manual', enabled: true, created_at: ago(86400 * 30), global: true, agent_id: null },
  { id: 'g3', action: 'deny', field: 'dst_port', value: '4444', reason: 'Default Metasploit reverse-shell port', source: 'manual', enabled: true, created_at: ago(86400 * 30), global: true, agent_id: null },
];
const model = { loaded: true, tiers: { ml: true, anomaly: true }, model_version: '2026.12.10-1', feature_version: '1', classifier: 'random_forest', classes: ['BENIGN', 'Bot', 'BruteForce', 'DDoS', 'DoS', 'PortScan', 'WebAttack'], thresholds: { malicious: 0.8, suspicious: 0.5, anomaly_score: -0.616555 },
  metrics: { macro_f1: 0.956164, attack_recall: 0.997825, benign_fpr: 0.01048, novel_detection_rate: 0.425532 }, trained_at: ago(3600 * 6), dataset: 'CIC-IDS2017 TrafficLabelling' };

let session = false;
function api(method, p) {
  const url = new URL(p, 'http://x');
  const r = url.pathname.replace('/api/v1', '');
  if (r === '/auth/me' && method === 'GET') return session ? [200, { id: 'u1', email: 'you@example.com', created_at: ago(86400 * 30) }] : [401, { detail: 'Not authenticated' }];
  if (r === '/auth/login') { session = true; return [200, { access_token: 'x', token_type: 'bearer' }]; }
  if (r === '/auth/registration') return [200, { open: false }];
  if (r === '/auth/invites' && method === 'POST') return [201, { code: 'cti_EXAMPLEINVITECODE', expires_at: new Date(now + 7 * 86400e3).toISOString(), invite_url: 'https://console.example.com/#/register?invite=cti_EXAMPLEINVITECODE' }];
  if (r === '/agents') return [200, agents];
  if (r === '/alerts') return [200, alerts];
  if (r === '/flows') return [200, flows];
  if (r === '/rules') return [200, rules];
  if (r === '/model') return [200, model];
  if (r === '/stats') return [200, { agents: 3, agents_online: 2, flows_24h: 18342, alerts_open: 3 }];
  if (r === '/console-info') return [200, { public_url: 'https://console.example.com', public_ips: ['203.0.113.10'] }];
  if (r === '/agents/enrollment-tokens') return [201, { token: 'cte_EXAMPLE', expires_at: new Date(now + 3600e3).toISOString(), install_command: 'curl -fsSL https://console.example.com/install.sh | sudo bash -s -- --console https://console.example.com --token cte_EXAMPLE…' }];
  return [404, { detail: 'not found' }];
}

const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2' };
const server = http.createServer((req, res) => {
  if (req.url.startsWith('/api/')) {
    const [code, body] = api(req.method, req.url);
    res.writeHead(code, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify(body));
  }
  let f = path.join(distDir, decodeURIComponent(req.url.split('?')[0]));
  if (!fs.existsSync(f) || fs.statSync(f).isDirectory()) f = path.join(distDir, 'index.html');
  res.writeHead(200, { 'Content-Type': types[path.extname(f)] || 'application/octet-stream' });
  fs.createReadStream(f).pipe(res);
});
await new Promise((r) => server.listen(4319, r));
const base = 'http://localhost:4319';

const browser = await puppeteer.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: 'new' });
const page = await browser.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
await page.setViewport({ width: 1200, height: 860, deviceScaleFactor: 2 });
await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'light' }]);

// login (signed out)
await page.goto(base + '/#/home', { waitUntil: 'networkidle0' });
await sleep(300);
await page.screenshot({ path: `${outDir}/login.png` });
// register with invite
await page.goto(base + '/?x=1#/register?invite=cti_EXAMPLEINVITECODE', { waitUntil: 'networkidle0' });
await sleep(400);
await page.screenshot({ path: `${outDir}/register-invite.png` });
session = true;
for (const v of ['home', 'devices', 'warnings', 'activity', 'rules']) {
  await page.goto(`${base}/?r=${Math.random()}#/${v}`, { waitUntil: 'networkidle0' });
  await sleep(500);
  await page.screenshot({ path: `${outDir}/${v}.png`, fullPage: true });
}
// home with numbers open
await page.goto(`${base}/?r=${Math.random()}#/home`, { waitUntil: 'networkidle0' });
await sleep(300);
const btns = await page.$$('.hero-actions .btn-quiet');
if (btns[0]) { await btns[0].click(); await sleep(500); }
await page.screenshot({ path: `${outDir}/home-numbers.png`, fullPage: true });
// warning expanded + tech
await page.goto(`${base}/?r=${Math.random()}#/warnings`, { waitUntil: 'networkidle0' });
await sleep(300);
const toggles = await page.$$('.alert-toggle');
await toggles[0].click(); await sleep(150);
await page.click('.alert-details .disclosure'); await sleep(200);
await page.screenshot({ path: `${outDir}/warning-expanded.png`, fullPage: true });
// promote deny on first alert
await page.goto(`${base}/?r=${Math.random()}#/warnings`, { waitUntil: 'networkidle0' });
await sleep(300);
let acts = await page.$$('.alert-actions .btn-secondary');
await acts[0].click(); await sleep(500);
await page.screenshot({ path: `${outDir}/promote-warn.png` });
await page.keyboard.press('Escape'); await sleep(200);
// promote allow on anomaly alert (third)
acts = await page.$$('.alert-actions .btn-secondary');
await acts[5].click(); await sleep(500);
await page.screenshot({ path: `${outDir}/promote-trust.png` });
await page.keyboard.press('Escape'); await sleep(200);
// activity technical table
await page.goto(`${base}/?r=${Math.random()}#/activity`, { waitUntil: 'networkidle0' });
await sleep(300);
const tb = await page.$$('.page-header .btn-quiet, .page-actions .btn-quiet');
for (const b of tb) { const t = await b.evaluate((n) => n.textContent); if (t.includes('technical')) { await b.click(); break; } }
await sleep(300);
await page.screenshot({ path: `${outDir}/activity-tech.png`, fullPage: true });
// enroll dialog
await page.goto(`${base}/?r=${Math.random()}#/devices`, { waitUntil: 'networkidle0' });
await sleep(300);
await page.click('.page-actions .btn-primary').catch(() => {});
await sleep(800);
await page.screenshot({ path: `${outDir}/enroll.png` });
await page.keyboard.press('Escape'); await sleep(200);
// add rule dialog
await page.goto(`${base}/?r=${Math.random()}#/rules`, { waitUntil: 'networkidle0' });
await sleep(300);
await page.click('.page-actions .btn-primary').catch(() => {});
await sleep(300);
await page.screenshot({ path: `${outDir}/addrule.png` });
await page.keyboard.press('Escape');
// dark mode home
await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'dark' }]);
await page.goto(`${base}/?r=${Math.random()}#/home`, { waitUntil: 'networkidle0' });
await sleep(400);
await page.screenshot({ path: `${outDir}/home-dark.png` });
// mobile
await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'light' }]);
await page.setViewport({ width: 390, height: 844, deviceScaleFactor: 2 });
await page.goto(`${base}/?r=${Math.random()}#/warnings`, { waitUntil: 'networkidle0' });
await sleep(400);
await page.screenshot({ path: `${outDir}/mobile-warnings.png` });
console.log(errors.length ? errors.join('\n') : 'NO ERRORS');
await browser.close();
server.close();
