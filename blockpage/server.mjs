// Pi-hole Plus: block page, home certificate and YouTube ad remover (ports 80/443, in front of Pi-hole's own web server).
//  * a blocked site that someone opens shows the block page instead of a browser error; on https this needs the home
//    certificate on the device (/ca explains how to install it). Certificates for blocked names are minted on demand.
//  * devices switched on under "Certificates" get YouTube's pages through here, without the list of ads.
//  * everything else that arrives under the server's own names is Pi-hole's interface.
// Settings: /etc/pihole-plus/blockpage.json, written by the Pi-hole Plus backend when the component is turned on.
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import zlib from 'node:zlib';
import { pipeline } from 'node:stream';
import { Resolver } from 'node:dns';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { Resolver as AsyncResolver } from 'node:dns/promises';

const run = promisify(execFile);
const CONF = JSON.parse(fs.readFileSync(process.env.PP_BLOCKPAGE_CONF || '/etc/pihole-plus/blockpage.json', 'utf8'));
const ADMIN_HOST = '127.0.0.1';
const ADMIN_PORT = Number(CONF.admin_port) || 8880;
const HTTP_PORT = Number(CONF.http_port) || 80, HTTPS_PORT = Number(CONF.https_port) || 443; // other ports only for tests
const DIR = CONF.dir || '/etc/pihole-plus/ca';
const CA_CERT_PATH = `${DIR}/ca-cert.pem`;
const CA_KEY_PATH = `${DIR}/ca-key.pem`;
const LEAF_KEY_PATH = `${DIR}/leaf-key.pem`;
const LEAF_CNF = `${DIR}/leaf.cnf`;
const CERT_DIR = `${DIR}/certs`;
const CERT_DAYS = 365;
const MAX_CTX = 1000;

const plainIp = (a) => String(a || '').replace(/^::ffff:/, '').replace(/%.*$/, '');
const hostOf = (h) => { const s = String(h || '').toLowerCase(); return s.startsWith('[') ? s.slice(1).split(']')[0] : s.split(':')[0]; };
// ---- this server's own addresses and names ----
const VIRTUAL = /^(tailscale|lo|docker|br-|veth|virbr|wg|tun)/;
let ownIps = new Set(), homeIps = [], nearby = null;
function readIps() {
  const all = new Set(['127.0.0.1', '::1']), home = [], near = new net.BlockList();
  for (const [a, n] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8], ['169.254.0.0', 16], ['100.64.0.0', 10]]) near.addSubnet(a, n, 'ipv4');
  for (const [a, n] of [['::1', 128], ['fe80::', 10], ['fc00::', 7]]) near.addSubnet(a, n, 'ipv6');
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const a of list || []) {
      const ip = plainIp(a.address).toLowerCase(); all.add(ip);
      // public addresses of this home: its IPv6 range (routers get a /56 or so and hand out /64 parts), or its public IPv4 subnet
      const bits = Number(String(a.cidr || '').split('/')[1]);
      if (/^[23][0-9a-f]{3}:/.test(ip)) near.addSubnet(ip, Math.min(bits || 64, 56), 'ipv6'); else if (ip.includes('.') && bits >= 16) near.addSubnet(ip, bits, 'ipv4');
      if (!VIRTUAL.test(name) && !a.internal && !/^(fe80|169\.254)/.test(ip)) home.push(ip);
    }
  }
  ownIps = all; homeIps = home; nearby = near;
}
readIps();
// Nothing here is meant for the internet: if the router lets outside connections in, they are dropped unanswered.
const fromHome = (sock) => {
  const ip = plainIp(sock.remoteAddress);
  if (CONF.allow_internet || !ip || nearby.check(ip, ip.includes(':') ? 'ipv6' : 'ipv4')) return true;
  sock.destroy(); return false;
};
const lanIp = () => (homeIps.includes(CONF.lan_ip) && CONF.lan_ip) || homeIps.find((a) => a.includes('.')) || '127.0.0.1';
// Pi-hole's secure name (webserver.domain, e.g. the Tailscale name) keeps its real certificate, so fingerprint login works
let SECURE_NAME = '';
try {
  const web = (`\n${fs.readFileSync('/etc/pihole/pihole.toml', 'utf8')}`.match(/\n\s*\[webserver\][^\n]*\n([\s\S]*?)(?=\n\s*\[)/) || [])[1] || '';
  SECURE_NAME = ((web.match(/^\s*domain\s*=\s*"([^"]*)"/m) || [])[1] || '').trim().toLowerCase();
} catch { /* none */ }
if (SECURE_NAME === 'pi.hole') SECURE_NAME = '';
const ADMIN_NAMES = new Set(['localhost', 'pi.hole', os.hostname().toLowerCase(), `${os.hostname().toLowerCase()}.local`, ...(CONF.names || []), ...(SECURE_NAME ? [SECURE_NAME] : [])]);
const isAdmin = (h) => ADMIN_NAMES.has(h) || ownIps.has(h);
// A short name for the certificate page. Pi-hole answers it with the address of the network the question came from
// (two records, home and Tailscale), so the same name works at home and over Tailscale.
const CA_HOST = String(CONF.ca_name || 'ca.pi.hole').toLowerCase();
const tailnet = (ip) => /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) || /^fd7a:115c:a1e0:/i.test(ip);
let secureCtx = null, secureMtime = 0;
function loadSecure() {
  if (!SECURE_NAME) return;
  try {
    const st = fs.statSync('/etc/pihole/tls.pem');
    if (st.mtimeMs === secureMtime) return;
    const pem = fs.readFileSync('/etc/pihole/tls.pem', 'utf8');
    const key = (pem.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----/) || [])[0];
    const certs = (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []).join('\n');
    if (key && certs) { secureCtx = tls.createSecureContext({ key, cert: certs }); secureMtime = st.mtimeMs; }
  } catch (e) { console.error('secure certificate not loaded:', e.message); }
}
loadSecure();
setInterval(loadSecure, 3600e3).unref();

const readIf = (f) => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } };
const caCert = fs.readFileSync(CA_CERT_PATH, 'utf8');
// Optional second root for iPhone / iPad (apple-root.pem) that also signed the home CA (ca-cross.pem): site certificates are
// then valid for devices that trust either one. A normal install has one root for everything.
const appleRoot = readIf(`${DIR}/apple-root.pem`) || caCert;
const chainCert = readIf(`${DIR}/ca-cross.pem`) || caCert;
const certName = (pem) => (new crypto.X509Certificate(pem).subject.match(/CN=(.+)/) || [])[1] || 'Pi-hole';
const CA_NAME = certName(caCert), APPLE_NAME = certName(appleRoot);
const appleDer = new crypto.X509Certificate(appleRoot).raw;
const finger = (pem) => new crypto.X509Certificate(pem).fingerprint256.split(':').slice(0, 8).join(':');
fs.mkdirSync(CERT_DIR, { recursive: true, mode: 0o700 });
if (!fs.existsSync(LEAF_KEY_PATH)) {
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', LEAF_KEY_PATH], { stdio: 'ignore' });
  fs.chmodSync(LEAF_KEY_PATH, 0o600);
}
fs.writeFileSync(LEAF_CNF, '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=leaf\n[leaf]\nbasicConstraints=critical,CA:FALSE\n' +
  'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n');
const leafKey = fs.readFileSync(LEAF_KEY_PATH, 'utf8');

// ---- certificates -------------------------------------------------------------------------------
const ctxCache = new Map(); // host -> SecureContext (Map order = LRU)
const inflight = new Map(); // host -> Promise<SecureContext>
let minting = 0;
const waiters = [];
const slot = () => (minting < 2 ? (minting++, Promise.resolve()) : new Promise((r) => waiters.push(r)).then(() => { minting++; }));
const release = () => { minting--; const w = waiters.shift(); if (w) w(); };

function cleanHost(name) {
  return String(name || '').toLowerCase().replace(/[^a-z0-9.\-]/g, '').replace(/^\.+|\.+$/g, '').slice(0, 253);
}
function remember(host, ctx) {
  ctxCache.delete(host);
  ctxCache.set(host, ctx);
  if (ctxCache.size > MAX_CTX) ctxCache.delete(ctxCache.keys().next().value);
  return ctx;
}
async function mint(host, san) {
  const file = `${CERT_DIR}/${host}.leaf.pem`;
  try {
    const st = await fsp.stat(file);
    if (Date.now() - st.mtimeMs < (CERT_DAYS - 30) * 86400e3) {
      return tls.createSecureContext({ key: leafKey, cert: await fsp.readFile(file, 'utf8') });
    }
  } catch { /* not cached yet */ }
  await slot();
  try {
    const { stdout } = await run('openssl', ['req', '-x509', '-new', '-key', LEAF_KEY_PATH, '-CA', CA_CERT_PATH, '-CAkey', CA_KEY_PATH,
      '-config', LEAF_CNF, '-extensions', 'leaf', '-subj', `/CN=${host.slice(0, 64)}`, '-addext', `subjectAltName=${san}`,
      '-days', String(CERT_DAYS), '-sha256'], { timeout: 15000 });
    const chain = stdout + chainCert;
    await fsp.writeFile(file, chain, { mode: 0o600 });
    return tls.createSecureContext({ key: leafKey, cert: chain });
  } finally {
    release();
  }
}
function getCtx(servername) {
  const host = cleanHost(servername);
  if (!host) return Promise.resolve(adminCert.ctx);
  const hit = ctxCache.get(host);
  if (hit) return Promise.resolve(remember(host, hit));
  if (inflight.has(host)) return inflight.get(host);
  const san = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? `IP:${host}` : `DNS:${host}`;
  const p = mint(host, san).then((ctx) => remember(host, ctx)).finally(() => inflight.delete(host));
  inflight.set(host, p);
  return p;
}

// the admin address itself (browsers send no SNI for an IP): one certificate for every local name
const adminCert = { names: '', ctx: null, pem: '' };
async function makeAdminCert() {
  const ips = new Set(['127.0.0.1', ...homeIps.filter((a) => a.includes('.'))]); // not VPN or Docker addresses: every visitor can read these
  const names = [...[...ips].sort().map((a) => `IP:${a}`), 'DNS:pi.hole', 'DNS:localhost'].join(',');
  if (names === adminCert.names) return false;
  const host = `admin-${crypto.createHash('sha256').update(names).digest('hex').slice(0, 12)}`;
  const ctx = await mint(host, names);
  Object.assign(adminCert, { names, ctx, pem: await fsp.readFile(`${CERT_DIR}/${host}.leaf.pem`, 'utf8') });
  return true;
}
await makeAdminCert();
// names whose certificate another program on this server reads from the certs folder
const mintExtra = async () => { for (const n of CONF.extra_certs || []) await mint(n, `DNS:${n}`).catch((e) => console.error('certificate for', n, 'failed:', e.message)); };
await mintExtra();
setInterval(mintExtra, 24 * 3600e3).unref();

// ---- block page ---------------------------------------------------------------------------------
function escapeHtml(str) {
  return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
// the language of the pages people see: fixed in the settings, or the browser's
const pageHe = (req) => {
  const q = ((req.url || '').match(/[?&]lang=(he|en)\b/) || [])[1];
  if (q && (isAdmin(hostOf(req.headers.host)) || hostOf(req.headers.host) === CA_HOST)) return q === 'he';
  return CONF.lang === 'he' || (CONF.lang !== 'en' && /^\s*(he|iw)\b/i.test(String(req.headers['accept-language'] || '')));
};
const ADMIN_URL = SECURE_NAME ? `https://${SECURE_NAME}/admin/` : 'http://pi.hole/admin/';
// own pictures can be put in <dir>/assets; otherwise Pi-hole's logo on a plain background
const readBin = (f) => { try { return fs.readFileSync(f); } catch { return null; } };
const ASSET_BG = readBin(`${DIR}/assets/bg.png`);
const ASSET_PI = readBin(`${DIR}/assets/pi.png`) || readBin('/var/www/html/admin/img/logo.svg');
const PI_TYPE = ASSET_PI && ASSET_PI[0] === 0x89 ? 'image/png' : 'image/svg+xml';
const PAGE_CSS = `
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 20px;
      font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; background: #060a12;
      background-image: radial-gradient(700px 420px at 80% 10%, rgba(244, 63, 94, 0.14), transparent 60%),
        radial-gradient(600px 400px at 15% 90%, rgba(34, 211, 238, 0.08), transparent 60%); color: #f1f5f9; }
    .card { width: 100%; max-width: 480px; background: #0d1422; border: 1px solid rgba(244, 63, 94, 0.35); border-radius: 20px;
      padding: 30px 24px; text-align: center; box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55); }
    .icon { width: 64px; height: 64px; margin: 0 auto 16px; border-radius: 18px; display: grid; place-items: center;
      background: rgba(244, 63, 94, 0.14); border: 1px solid rgba(244, 63, 94, 0.35); color: #fb7185; }
    h1 { margin: 0 0 10px; font-size: 1.7rem; font-weight: 800; }
    h2 { margin: 22px 0 8px; font-size: 1.05rem; }
    p { margin: 0 0 16px; color: #94a3b8; line-height: 1.6; font-size: 0.97rem; }
    .domain-pill { display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; direction: ltr;
      font-family: ui-monospace, monospace; font-size: 0.92rem; background: #060a12; border: 1px solid rgba(148, 163, 184, 0.2);
      color: #fb7185; padding: 8px 14px; border-radius: 10px; margin-bottom: 20px; }
    .actions { display: flex; gap: 10px; justify-content: center; flex-wrap: wrap; }
    .btn { border: 1px solid rgba(148, 163, 184, 0.25); background: #121c2f; color: #f1f5f9; padding: 10px 18px; border-radius: 10px;
      font-family: inherit; font-size: 0.92rem; font-weight: 600; cursor: pointer; text-decoration: none; display: inline-block; }
    .btn:hover { border-color: rgba(148, 163, 184, 0.5); }
    .btn.primary { background: linear-gradient(135deg, #7c6cff, #22d3ee); border: 0; color: #fff; }
    .btn:disabled { opacity: .6; cursor: default; }
    form { display: none; margin-top: 16px; gap: 8px; flex-direction: column; }
    form.open { display: flex; }
    textarea { width: 100%; min-height: 70px; resize: vertical; border-radius: 10px; border: 1px solid rgba(148, 163, 184, 0.25);
      background: #060a12; color: #f1f5f9; padding: 10px; font: inherit; }
    .msg { margin-top: 14px; font-weight: 600; }
    .msg.ok { color: #4ade80; } .msg.err { color: #fb7185; }
    .tip { margin-top: 20px; padding: 12px; border-radius: 12px; background: rgba(34, 211, 238, 0.07); border: 1px solid rgba(34, 211, 238, 0.2);
      font-size: 0.85rem; color: #94a3b8; line-height: 1.5; }
    .tip a, .foot a { color: #67e8f9; }
    .foot { margin-top: 18px; font-size: 0.78rem; color: #64748b; }
    ol { text-align: start; color: #cbd5e1; line-height: 1.7; padding-inline-start: 22px; margin: 0 0 6px; }
    details { text-align: start; background: #0a1120; border: 1px solid rgba(148, 163, 184, 0.15); border-radius: 12px; padding: 10px 14px; margin-top: 10px; }
    summary { cursor: pointer; font-weight: 700; }
    code { direction: ltr; unicode-bidi: embed; background: #060a12; padding: 1px 6px; border-radius: 6px; }`;

function blockReason(req, res, rawHost) {
  const lang = /[?&]lang=en\b/.test(req.url || '') ? 'en' : 'he';
  const none = () => { if (!res.headersSent) sendJson(res, 200, { ok: false, items: [] }); }; // the page keeps its general sentence
  const domain = cleanHost(rawHost), token = readPlusToken();
  if (!domain || !token) { none(); return; }
  const body = JSON.stringify({ domain, ip: req.socket.remoteAddress || '' });
  const r = http.request({ hostname: '127.0.0.1', port: 8095, path: '/block_why', method: 'POST', timeout: 8000, headers: {
    'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'X-Plus-Token': token, 'X-Orig-Method': 'POST', 'X-Lang': lang } }, (pr) => {
    const parts = []; pr.on('data', (c) => parts.push(c));
    pr.on('end', () => { try { const d = JSON.parse(Buffer.concat(parts).toString()); if (d.ok) sendJson(res, 200, d); else none(); } catch { none(); } });
  });
  r.on('timeout', () => r.destroy(new Error('timeout')));
  r.on('error', none);
  r.end(body);
}

function renderBlockPage(host, secure, he) {
  const shown = escapeHtml(hostOf(host).replace(/[^a-z0-9.-]/g, ''));
  return `<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex" />
  <title>הגישה לאתר נחסמה</title>
  <link rel="icon" href="/__pp/pi.png" />
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    html, body { height: 100%; margin: 0; font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }
    #bg {
      background-color: #1a1a1a;
      background-image: ${ASSET_BG ? "url('/__pp/bg.png')" : 'radial-gradient(700px 420px at 80% 10%, rgba(255, 82, 82, 0.16), transparent 60%), radial-gradient(600px 400px at 15% 90%, rgba(124, 108, 255, 0.12), transparent 60%)'};
      background-repeat: no-repeat;
      background-size: cover;
      background-position: center;
      background-attachment: fixed;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      justify-content: center;
      align-items: center;
      width: 100%;
      padding: 24px 16px;
      color: #e2e8f0;
    }
    @keyframes pi-pulse {
      0% { transform: scale(1); filter: drop-shadow(0 0 5px rgba(255, 255, 255, 0.1)); }
      50% { transform: scale(1.08); filter: drop-shadow(0 0 15px rgba(255, 255, 255, 0.22)); }
      100% { transform: scale(1); filter: drop-shadow(0 0 5px rgba(255, 255, 255, 0.1)); }
    }
    @keyframes fade-in {
      from { opacity: 0; transform: translateY(-4px); }
      to { opacity: 1; transform: translateY(0); }
    }
    #pi {
      pointer-events: none;
      margin-bottom: 22px;
      max-width: 90px;
      animation: pi-pulse 4s infinite ease-in-out;
      display: block;
    }
    .text-container {
      max-width: 550px;
      width: 100%;
      background: rgba(10, 10, 10, 0.88);
      padding: 42px 32px 30px;
      border-radius: 28px;
      box-shadow: 0 25px 60px rgba(0, 0, 0, 0.7);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      border: 1px solid rgba(255, 255, 255, 0.08);
      position: relative;
      transition: border-color 0.4s ease, box-shadow 0.4s ease;
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
    }
    .text-container:hover {
      border-color: rgba(255, 82, 82, 0.3);
      box-shadow: 0 25px 60px rgba(0, 0, 0, 0.8), 0 0 22px rgba(255, 82, 82, 0.12);
    }
    .lang-toggle {
      position: absolute;
      top: 18px;
      left: 18px;
      background: transparent;
      border: none;
      cursor: pointer;
      color: #64748b;
      transition: 0.3s;
      padding: 6px;
      z-index: 10;
    }
    .lang-toggle:hover { color: #fff; transform: rotate(15deg); }
    .lang-toggle svg { width: 22px; height: 22px; fill: currentColor; display: block; }
    h1 {
      font-weight: 800;
      font-size: 1.85rem;
      color: #ff5252;
      margin: 0 0 14px;
      text-align: center;
      width: 100%;
    }
    p {
      color: #d0d0d0;
      line-height: 1.65;
      text-align: center;
      margin: 0 auto 18px;
      font-size: 1.02rem;
    }
    .domain-pill {
      display: inline-block;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      direction: ltr;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.92rem;
      background: rgba(255, 255, 255, 0.04);
      border: 1px solid rgba(255, 82, 82, 0.28);
      color: #ff7b7b;
      padding: 7px 15px;
      border-radius: 12px;
      margin-bottom: 22px;
    }
    .actions {
      display: flex;
      gap: 10px;
      justify-content: center;
      flex-wrap: wrap;
      width: 100%;
    }
    .back-button {
      background-color: #333;
      color: #fff;
      padding: 13px 32px;
      text-decoration: none;
      border-radius: 50px;
      font-weight: 700;
      transition: all 0.25s cubic-bezier(0.175, 0.885, 0.32, 1.275);
      border: 1px solid rgba(255, 255, 255, 0.08);
      cursor: pointer;
      font-size: 0.98rem;
      font-family: inherit;
    }
    .back-button:hover {
      background-color: #444;
      transform: translateY(-2px);
      box-shadow: 0 8px 20px rgba(0, 0, 0, 0.4);
    }
    .req-button {
      background: rgba(255, 82, 82, 0.14);
      color: #ff8a8a;
      padding: 13px 24px;
      border-radius: 50px;
      font-weight: 700;
      transition: all 0.25s ease;
      border: 1px solid rgba(255, 82, 82, 0.35);
      cursor: pointer;
      font-size: 0.98rem;
      font-family: inherit;
    }
    .req-button:hover {
      background: rgba(255, 82, 82, 0.24);
      color: #fff;
      transform: translateY(-2px);
    }
    .req-button:disabled { opacity: 0.6; cursor: default; transform: none; }
    form { display: none; margin-top: 16px; gap: 8px; flex-direction: column; width: 100%; }
    form.open { display: flex; animation: fade-in 0.25s ease; }
    textarea {
      width: 100%;
      min-height: 70px;
      resize: vertical;
      border-radius: 12px;
      border: 1px solid rgba(255, 255, 255, 0.14);
      background: rgba(0, 0, 0, 0.45);
      color: #f1f5f9;
      padding: 10px 12px;
      font: inherit;
    }
    .msg { margin-top: 12px; font-weight: 600; font-size: 0.94rem; }
    .msg.ok { color: #4ade80; }
    .msg.err { color: #ff7b7b; }
    .info-button {
      background: transparent;
      color: #888;
      border: none;
      padding: 8px 16px;
      cursor: pointer;
      font-size: 0.9rem;
      transition: 0.25s;
      margin-top: 14px;
      text-decoration: underline;
      font-family: inherit;
    }
    .info-button:hover { color: #ccc; }
    #explanation {
      display: none;
      text-align: right;
      margin-top: 16px;
      padding: 18px 20px;
      background: rgba(255, 255, 255, 0.03);
      border-radius: 16px;
      font-size: 0.92rem;
      border-right: 4px solid #ff5252;
      color: #ccc;
      width: 100%;
      animation: fade-in 0.25s ease;
    }
    .lang-en #explanation {
      text-align: left;
      border-right: none;
      border-left: 4px solid #ff5252;
    }
    .reason-item { margin-bottom: 10px; display: flex; align-items: flex-start; gap: 10px; line-height: 1.5; }
    .reason-item:last-child { margin-bottom: 0; }
    .reason-bullet { color: #ff5252; font-weight: bold; }
    .tip {
      margin-top: 18px;
      padding: 11px 14px;
      border-radius: 12px;
      background: rgba(34, 211, 238, 0.07);
      border: 1px solid rgba(34, 211, 238, 0.2);
      font-size: 0.84rem;
      color: #94a3b8;
      line-height: 1.5;
      width: 100%;
    }
    .tip a, .foot a { color: #67e8f9; text-decoration: none; }
    .tip a:hover, .foot a:hover { text-decoration: underline; }
    .foot { margin-top: 18px; font-size: 0.78rem; color: #64748b; }
  </style>
</head>
<body id="bg">
  <img src="/__pp/pi.png" id="pi" width="90" alt="Pi-hole" onerror="this.style.display='none'" />
  <main id="container" class="text-container">
    <button class="lang-toggle" id="langBtn" title="Switch Language" aria-label="Switch Language">
      <svg viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z"/></svg>
    </button>
    <h1 id="mainTitle">הגישה לאתר נחסמה</h1>
    <p id="mainDesc">הגישה לאתר זה נחסמה על ידי מערכת הסינון הביתית (Pi-hole).</p>
    <div class="domain-pill">${shown}</div>
    <div class="actions">
      <button class="back-button" id="backBtn" onclick="history.length > 1 ? history.back() : location.replace('about:blank')">חזור למקום מבטחים</button>
      <button class="req-button" id="ask">בקש לפתוח את האתר</button>
    </div>
    <form id="f">
      <textarea id="note" maxlength="140" placeholder="למה צריך את האתר? (לא חובה)"></textarea>
      <button class="req-button" type="submit" id="sendBtn">שלח בקשה</button>
    </form>
    <div class="msg" id="msg" role="status"></div>
    <button class="info-button" id="infoBtn">מדוע האתר נחסם?</button>
    <div id="explanation">
      <div id="reasonTitle" style="margin-bottom: 10px; font-weight: bold; color: #fff;">פירוט סיבת החסימה:</div>
      <div id="reasonBody"><span style="color:#94a3b8">טוען פרטים...</span></div>
    </div>
    ${secure ? '' : `<div class="tip"><span id="tipText">כדי שהמסך הזה יופיע גם באתרים מאובטחים (https) במקום אזהרת אבטחה, צריך להתקין פעם אחת את תעודת הבית במכשיר:</span> <a id="tipLink" href="http://${lanIp()}/ca">הוראות התקנה</a></div>`}
  </main>
  <script>
    const f = document.getElementById('f'), msg = document.getElementById('msg'), ask = document.getElementById('ask');
    ask.onclick = () => { f.classList.add('open'); ask.style.display = 'none'; document.getElementById('note').focus(); };
    f.onsubmit = async (e) => {
      e.preventDefault();
      const b = f.querySelector('button'); b.disabled = true;
      try {
        const r = await fetch('/__pp/request', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ note: document.getElementById('note').value }) });
        const j = await r.json();
        if (j.ok) { f.classList.remove('open'); msg.className = 'msg ok'; msg.textContent = currentLang === 'he' ? 'הבקשה נשלחה ✓ תקבל גישה ברגע שתאושר' : 'Request sent ✓ Access will be granted once approved'; }
        else { msg.className = 'msg err'; msg.textContent = j.error || (currentLang === 'he' ? 'הבקשה לא נשלחה' : 'Request failed'); b.disabled = false; }
      } catch (err) { msg.className = 'msg err'; msg.textContent = currentLang === 'he' ? 'הבקשה לא נשלחה, נסה שוב' : 'Request failed, try again'; b.disabled = false; }
    };
    const exp = document.getElementById('explanation'), reasonBody = document.getElementById('reasonBody');
    const reasonCache = {};
    async function loadReason() {
      if (reasonCache[currentLang]) { renderReasons(reasonCache[currentLang]); return; }
      reasonBody.innerHTML = '<span style="color:#94a3b8">' + (currentLang === 'he' ? 'טוען פרטים...' : 'Loading details...') + '</span>';
      try {
        const r = await fetch('/__pp/reason?lang=' + currentLang);
        const j = await r.json();
        const items = (j && j.items && j.items.length) ? j.items : [{
          title: currentLang === 'he' ? 'סינון DNS' : 'DNS Filter',
          text: currentLang === 'he' ? 'הכתובת מופיעה ברשימות החסימה המוגדרות בבית.' : 'Address appears on your home blocklists.'
        }];
        reasonCache[currentLang] = items;
        renderReasons(items);
      } catch {
        renderReasons([{
          title: currentLang === 'he' ? 'סינון DNS' : 'DNS Filter',
          text: currentLang === 'he' ? 'הכתובת מופיעה ברשימות החסימה המוגדרות בבית.' : 'Address appears on your home blocklists.'
        }]);
      }
    }
    function renderReasons(items) {
      reasonBody.innerHTML = '';
      for (const it of items) {
        const row = document.createElement('div');
        row.className = 'reason-item';
        const b = document.createElement('span');
        b.className = 'reason-bullet';
        b.textContent = '!';
        const txt = document.createElement('span');
        const strong = document.createElement('b');
        strong.textContent = it.title + ': ';
        txt.appendChild(strong);
        txt.appendChild(document.createTextNode(it.text));
        row.appendChild(b);
        row.appendChild(txt);
        reasonBody.appendChild(row);
      }
    }
    document.getElementById('infoBtn').onclick = () => {
      const open = exp.style.display !== 'block';
      exp.style.display = open ? 'block' : 'none';
      if (open) loadReason();
    };
    let currentLang = 'he';
    const copy = {
      he: {
        dir: 'rtl', title: 'הגישה לאתר נחסמה',
        desc: 'הגישה לאתר זה נחסמה על ידי מערכת הסינון הביתית (Pi-hole).',
        back: 'חזור למקום מבטחים', ask: 'בקש לפתוח את האתר', info: 'מדוע האתר נחסם?',
        reasonTitle: 'פירוט סיבת החסימה:', note: 'למה צריך את האתר? (לא חובה)', send: 'שלח בקשה',
        tip: 'כדי שהמסך הזה יופיע גם באתרים מאובטחים (https) במקום אזהרת אבטחה, צריך להתקין פעם אחת את תעודת הבית במכשיר:', tipLink: 'הוראות התקנה'
      },
      en: {
        dir: 'ltr', title: 'Access to this site is blocked',
        desc: 'Access to this site was blocked by your home DNS filter (Pi-hole).',
        back: 'Return to Safety', ask: 'Request Access', info: 'Why was this site blocked?',
        reasonTitle: 'Block details:', note: 'Why do you need this site? (optional)', send: 'Send request',
        tip: 'To see this page on secure (https) sites too, instead of a security warning, install the home certificate on this device once:', tipLink: 'How to install'
      }
    };
    const setLang = (l) => {
      currentLang = l;
      const c = copy[currentLang];
      document.documentElement.lang = currentLang;
      document.documentElement.dir = c.dir;
      document.body.dir = c.dir;
      document.title = c.title;
      document.getElementById('mainTitle').textContent = c.title;
      document.getElementById('mainDesc').textContent = c.desc;
      document.getElementById('backBtn').textContent = c.back;
      ask.textContent = c.ask;
      document.getElementById('infoBtn').textContent = c.info;
      document.getElementById('reasonTitle').textContent = c.reasonTitle;
      document.getElementById('note').placeholder = c.note;
      document.getElementById('sendBtn').textContent = c.send;
      if (document.getElementById('tipText')) { document.getElementById('tipText').textContent = c.tip; document.getElementById('tipLink').textContent = c.tipLink; }
      document.getElementById('container').classList.toggle('lang-en', currentLang === 'en');
      if (exp.style.display === 'block') loadReason();
    };
    document.getElementById('langBtn').onclick = () => setLang(currentLang === 'he' ? 'en' : 'he');
    if (${!he}) setLang('en');
  </script>
</body>
</html>`;
}

// ---- a block page of one's own, uploaded in Pi-hole Plus ----
// {{domain}}, {{lang}} and {{dir}} are filled in; elements marked data-pp="domain|reason|request|back" are connected.
const PAGE = '/etc/pihole-plus/blockpage.html', PAGE_DRAFT = '/etc/pihole-plus/blockpage-draft.html', PAGE_META = '/etc/pihole-plus/blockpage-page.json';
const pageCache = new Map(); // file -> { stamp, text }
function readFresh(file) {
  let stamp;
  try { const s = fs.statSync(file); stamp = `${s.mtimeMs}:${s.size}:${s.ino}`; } catch { pageCache.delete(file); return ''; }
  const hit = pageCache.get(file);
  if (hit && hit.stamp === stamp) return hit.text;
  const text = readIf(file);
  pageCache.set(file, { stamp, text });
  return text;
}
function pageScript(opts) { // runs inside the uploaded page; touches only what is marked, and its own button
  const $ = (n) => [...document.querySelectorAll(`[data-pp="${n}"]`)];
  const t = opts.he
    ? { ask: 'בקש לפתוח את האתר', sent: 'הבקשה נשלחה ✓', fail: 'השליחה נכשלה, נסה שוב', demo: 'בתצוגה המקדימה לא נשלחת בקשה', reason: 'פרסומות ומעקב (דוגמה)' }
    : { ask: 'Ask for access', sent: 'Request sent ✓', fail: 'Could not send, try again', demo: 'The preview does not send requests', reason: 'Ads & tracking (example)' };
  $('domain').forEach((e) => { e.textContent = opts.domain; });
  $('back').forEach((e) => e.addEventListener('click', (ev) => { ev.preventDefault(); if (history.length > 1) history.back(); else location.href = 'about:blank'; }));
  let asks = $('request');
  if (!asks.length && opts.addAsk) {
    const host = document.createElement('div');
    host.style.cssText = 'position:fixed;inset:auto 0 16px 0;z-index:2147483647;text-align:center;pointer-events:none';
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = t.ask;
    b.style.cssText = 'all:initial;pointer-events:auto;cursor:pointer;font:600 15px system-ui,sans-serif;color:#fff;background:#111827;border:1px solid rgba(255,255,255,.35);border-radius:999px;padding:11px 20px;box-shadow:0 4px 18px rgba(0,0,0,.35)';
    b.addEventListener('focus', () => { b.style.outline = '3px solid #67e8f9'; }); b.addEventListener('blur', () => { b.style.outline = ''; });
    host.appendChild(b); document.body.appendChild(host); asks = [b];
  }
  asks.forEach((e) => e.addEventListener('click', async (ev) => {
    ev.preventDefault();
    if (opts.preview) { e.textContent = t.demo; return; }
    e.disabled = true;
    const note = document.querySelector('[data-pp="note"]');
    try {
      const j = await (await fetch('/__pp/request', { method: 'POST', body: JSON.stringify({ note: note ? note.value : '' }) })).json();
      e.textContent = j.ok ? t.sent : (j.error || t.fail); if (!j.ok) e.disabled = false;
    } catch { e.textContent = t.fail; e.disabled = false; }
  }));
  const why = $('reason');
  if (!why.length) return;
  const show = (s) => why.forEach((e) => { e.textContent = s; });
  if (opts.preview) { show(t.reason); return; }
  fetch(`/__pp/reason?lang=${opts.he ? 'he' : 'en'}`).then((r) => r.json()).then((j) => { if (j.items && j.items.length) show(j.items.map((i) => i.text).join(' ')); }).catch(() => {});
}
function ownPage(host, he, draft) { // '' = none, show the built-in page
  const text = readFresh(draft ? PAGE_DRAFT : PAGE);
  if (!text) return '';
  let meta = {};
  try { meta = JSON.parse(readFresh(PAGE_META) || '{}'); } catch { /* defaults */ }
  const domain = hostOf(host).replace(/[^a-z0-9.-]/g, '');
  const opts = { domain, he, preview: draft !== undefined, addAsk: meta.ask !== false && !text.includes('/__pp/request') };
  const script = `<script>(${pageScript})(${JSON.stringify(opts)})</script>`;
  const out = text.replace(/\{\{\s*(domain|lang|dir)\s*\}\}/g, (m, k) => ({ domain, lang: he ? 'he' : 'en', dir: he ? 'rtl' : 'ltr' }[k]));
  const last = [...out.matchAll(/<\/body\s*>/gi)].pop(), end = last ? last.index : -1;
  return end < 0 ? out + script : out.slice(0, end) + script + out.slice(end);
}

// ---- home certificate install page (so the block page shows on https sites instead of a warning) ----
function renderCaPage(he, lan, remote, via) {
  const t = (a, b) => (he ? a : b), go = he ? '←' : '→';
  const js = (v) => JSON.stringify(v).replace(/</g, '\\u003c');
  const apple = escapeHtml(APPLE_NAME), ca = escapeHtml(CA_NAME);
  return `<!DOCTYPE html>
<html lang="${t('he', 'en')}" dir="${t('rtl', 'ltr')}">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${t('התקנת תעודת הבית', 'Install the home certificate')}</title>
  <style>${PAGE_CSS} .card { border-color: rgba(34, 211, 238, 0.35); max-width: 560px; } .icon { color: #67e8f9; background: rgba(34, 211, 238, 0.12); border-color: rgba(34, 211, 238, 0.35); }
    .big { display: block; text-align: center; font-size: 1.1rem; padding: 15px; margin: 12px 0; background: #2563eb; border-color: #3b82f6; color: #fff; }</style>
</head>
<body>
  <main class="card">
    <div class="icon"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></div>
    <h1>${t('תעודת הבית', 'The home certificate')}</h1>
    <p>${t('התעודה מאפשרת לראות את מסך החסימה גם באתרים מאובטחים (https), ולהסיר פרסומות מיוטיוב בדפדפן אם הפעילו את זה למכשיר. מתקינים פעם אחת בכל מכשיר. בלי התעודה האתרים עדיין חסומים, אבל מופיעה אזהרת אבטחה.', 'The certificate lets this device show the block page on secure (https) sites too, and lets YouTube ads be removed in its browser if that is turned on for it. Install it once per device. Without it sites are still blocked, but you see a security warning instead.')}</p>
    <div class="tip" id="trust" style="font-size:1rem;margin-bottom:14px">${t('בודק אם התעודה מאושרת במכשיר הזה…', 'Checking if this device trusts the certificate…')}</div>
    <div id="ios-steps" hidden style="text-align:start;margin-bottom:16px"></div>
    <details id="d-ios"><summary>iPhone / iPad</summary><ol>
      <li>${t('פתח את הדף הזה ב-<b>Safari</b> ולחץ', 'Open this page in <b>Safari</b> and tap')} <a class="btn" href="/home-root.cer">${t('הורד תעודה', 'Download certificate')}</a></li>
      <li>${t(`הגדרות ${go} "פרופיל הורד" ${go} התקן (יבקש את קוד המכשיר).`, `Settings ${go} "Profile Downloaded" ${go} Install (asks for the device passcode).`)}</li>
      <li>${t(`הגדרות ${go} כללי ${go} אודות ${go} <b>הגדרות אמון באישורים</b> ${go} הפעל את`, `Settings ${go} General ${go} About ${go} <b>Certificate Trust Settings</b> ${go} turn on`)} <b dir="ltr">${apple}</b></li></ol></details>
    <details id="d-android"><summary>Android</summary><ol>
      <li><a class="btn" href="/ca.crt">${t('הורד תעודה', 'Download certificate')}</a></li>
      <li>${t(`הגדרות ${go} אבטחה ופרטיות ${go} הגדרות אבטחה נוספות ${go} <b>התקנה מאחסון</b> ${go} "אישור CA" ${go} בחר את הקובץ שהורד.`, `Settings ${go} Security &amp; privacy ${go} More security settings ${go} <b>Install from device storage</b> ${go} "CA certificate" ${go} pick the downloaded file.`)}</li>
      <li>${t('אם אין את זה: חפש בהגדרות "CA" או "תעודה".', 'Not there? Search the settings for "CA" or "certificate".')}</li></ol></details>
    <details id="d-win"><summary>Windows</summary>
      <p style="margin:0 0 6px">${t('סקריפט אחד מתקין את התעודה, בודק שהמחשב שואל את השרת ולא DNS חיצוני (כמו 1.1.1.1 או 8.8.8.8, או "DNS מאובטח" בדפדפן), ומתקן מה שצריך.', 'One script installs the certificate, checks that the computer asks this server and not an outside DNS (such as 1.1.1.1 or 8.8.8.8, or "secure DNS" in a browser), and fixes what it finds.')}</p><ol>
      <li>${t('לחץ על <b dir="ltr">⊞ Win + R</b> (נפתח החלון "הפעלה").', 'Press <b>⊞ Win + R</b> (the Run box opens).')}</li>
      <li>${t('הדבק את השורה הזאת ולחץ Enter:', 'Paste this line and press Enter:')}
        <code id="win-cmd" dir="ltr" style="display:block;text-align:left;padding:10px;margin:8px 0;overflow-wrap:anywhere;user-select:all">powershell -ep bypass -c "irm http://${via}/fix.ps1?l=${t('he', 'en')}|iex"</code>
        <button class="btn" id="win-copy" type="button">${t('העתק', 'Copy')}</button></li>
      <li>${t('Windows ישאל אם לאפשר שינויים: לחץ <b>כן</b>. בסוף נפתח חלון עם מה שנמצא ומה תוקן.', 'Windows asks whether to allow changes: choose <b>Yes</b>. A window then shows what was found and fixed.')}</li>
      <li>${t('סגור את כל חלונות הדפדפן, פתח מחדש וחזור לכאן.', 'Close every browser window, open it again and come back here.')}</li></ol>
      <p style="margin:10px 0 0">${t('אפשר להריץ אותו שוב בכל פעם שמשהו מפסיק לעבוד.', 'Run it again any time something stops working.')}</p></details>
    <details id="d-mac"><summary>Mac</summary><ol>
      <li><a class="btn" href="/ca.crt">${t('הורד תעודה', 'Download certificate')}</a> ${t('ופתח אותה (נפתח "גישה למחזיק מפתחות").', 'and open it (Keychain Access opens).')}</li>
      <li>${t('לחיצה כפולה על', 'Double-click')} <b dir="ltr">${ca}</b> ${go} ${t('"אמון" ← "בעת שימוש באישור זה": <b>תמיד לסמוך</b>.', '"Trust" → "When using this certificate": <b>Always Trust</b>.')}</li></ol></details>
    <div class="tip">${t('התעודה נוצרה בשרת הזה והמפתח שלה נשאר בו. מי ששולט בשרת יכול להשתמש בה כדי להתחזות לאתרים במכשיר, לכן התקן רק מרשת שאתה סומך עליה. טביעת אצבע:', 'The certificate was made on this server and its key stays here. Whoever controls the server could use it to impersonate sites on this device, so install it only from a network you trust. Fingerprint:')} <code id="finger">${finger(caCert)}</code></div>
    <p class="note" style="margin:14px 0 0;font-size:.9rem;opacity:.8">${t('הכתובת של הדף הזה:', 'This page\'s address:')} <b dir="ltr">http://${CA_HOST}</b> ${t('(עובדת בבית וגם דרך Tailscale)', '(works at home and over Tailscale)')}</p>
    <div class="foot"><a href="${ADMIN_URL}">${t('ניהול Pi-hole', 'Manage Pi-hole')}</a> · <a href="?lang=${t('en', 'he')}">${t('English', 'עברית')}</a></div>
  </main>
  <script>
    const S = ${js({
    ok: t('✅ התעודה מאושרת במכשיר הזה.', '✅ This device trusts the certificate.'),
    no: t('❌ התעודה עדיין לא מאושרת במכשיר הזה. ההוראות למטה.', '❌ This device doesn\'t trust the certificate yet. Instructions below.'),
    noDns: t('⚠️ התעודה מאושרת, אבל אתר חסום לא נפתח דרך השרת. ייתכן שהמכשיר לא משתמש ב-DNS של הבית.', '⚠️ The certificate is trusted, but a blocked site did not open through the server. This device may not be using the home DNS.'),
    noDnsWin: t('⚠️ התעודה מאושרת, אבל המחשב לא שואל את השרת על שמות אתרים (DNS חיצוני). הסקריפט ל-Windows למטה מתקן את זה.', '⚠️ The certificate is trusted, but this computer doesn\'t ask the server for site names (an outside DNS). The Windows script below fixes that.'),
    other: `${t('<p><b>הדף פתוח בדפדפן אחר.</b> תעודה אפשר להתקין רק דרך Safari. פתח שם את', '<p><b>This is not Safari.</b> Certificates can only be installed from Safari. Open this there:')} <span dir="ltr">http://${lan}/ca</span></p>`,
    got: t('🟡 התעודה הורדה ב-#. נשאר להתקין ולאשר אותה.', '🟡 Downloaded at #. Now install it and turn it on.'),
    none: t('❌ התעודה עוד לא הורדה למכשיר הזה.', '❌ Not downloaded to this device yet.'),
    next: `${t(`<ol><li>צא מ-Safari ופתח את <b>הגדרות</b>. למעלה, מתחת לשם שלך: <b>פרופיל הורד</b>. ודא שהשם הוא <b dir="ltr">${apple}</b> ${go} התקן ${go} קוד המכשיר ${go} התקן.</li><li>הגדרות ${go} כללי ${go} אודות ${go} השורה האחרונה ${go} הפעל את <b dir="ltr">${apple}</b> ${go} המשך.</li><li>חזור לכאן. הדף יבדוק לבד.</li></ol>`,
      `<ol><li>Leave Safari and open <b>Settings</b>. At the top, under your name: <b>Profile Downloaded</b>. Check that it is called <b>${apple}</b> ${go} Install ${go} passcode ${go} Install.</li><li>Settings ${go} General ${go} About ${go} last row ${go} turn on <b>${apple}</b> ${go} Continue.</li><li>Come back here. The page checks by itself.</li></ol>`)}<a class="btn" href="/home-root.cer">${t('הורד שוב', 'Download again')}</a>`,
    get: `<a class="btn big" href="/home-root.cer">${t('לחץ כאן להורדת התעודה', 'Tap here to download the certificate')}</a><p>${t('Safari ישאל אם לאפשר הורדת פרופיל. לחץ <b>אפשר</b>, ואז חזור לכאן לשלב הבא.', 'Safari asks whether to allow a profile download. Tap <b>Allow</b>, then come back here for the next step.')}</p>`,
    appleFinger: finger(appleRoot),
    copied: t('הועתק ✓', 'Copied ✓'),
    select: t('השורה סומנה, העתק אותה', 'The line is selected, copy it'),
  })};
    const ua = navigator.userAgent, id = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1) ? 'd-ios' : /Android/.test(ua) ? 'd-android' : /Windows/.test(ua) ? 'd-win' : /Macintosh/.test(ua) ? 'd-mac' : '';
    if (id === 'd-ios') document.getElementById('finger').textContent = S.appleFinger;
    const box = document.getElementById('trust'), say = (text, color) => { box.textContent = text; box.style.color = color; };
    const iosSteps = async (ok) => { // one step on screen at a time: iOS keeps a single downloaded profile
      const el = document.getElementById('ios-steps'); el.hidden = !!ok; document.getElementById('d-ios').hidden = !ok; if (ok) return;
      if (/CriOS|FxiOS|EdgiOS|OPiOS|GSA\\//.test(ua)) { el.innerHTML = S.other; return; }
      let at = ''; try { at = (await (await fetch('/ca-step', { cache: 'no-store' })).json()).at; } catch (e) { /* shown as step 1 */ }
      say(at ? S.got.replace('#', at) : S.none, at ? '#fbbf24' : '#fb7185');
      el.innerHTML = at ? S.next : S.get;
      const link = el.querySelector('a'); if (link) link.addEventListener('click', () => setTimeout(() => iosSteps(0), 2500));
    };
    const probe = (h) => new Promise((done) => { const i = new Image(); i.onload = () => done(1); i.onerror = () => done(0); setTimeout(() => done(0), 8000); i.src = 'https://' + h + '/ca-ok.gif?' + Date.now(); });
    const check = async () => {
      // over Tailscale the name (Pi-hole answers it with the Tailscale address) and no blocked-site test: blocked sites point at the home address
      const remote = ${remote ? 'true' : 'false'};
      const [a, b] = await Promise.all([probe(${js(remote ? CA_HOST : lan + (HTTPS_PORT === 443 ? '' : `:${HTTPS_PORT}`))}), remote ? 1 : probe('doubleclick.net')]);
      if (a && !b) say(id === 'd-win' ? S.noDnsWin : S.noDns, '#fbbf24'); else say(a ? S.ok : S.no, a ? '#4ade80' : '#fb7185');
      if (id === 'd-ios') iosSteps(a);
      // over https on the address itself a clicked-through warning would look like trust: don't report that
      if (location.protocol === 'http:' || location.hostname === ${js(SECURE_NAME)}) new Image().src = '/ca-report?a=' + a + '&b=' + b + '&t=' + Date.now();
    };
    document.getElementById('win-copy').onclick = (e) => { // the page is plain http, where browsers have no clipboard API
      const r = document.createRange(); r.selectNodeContents(document.getElementById('win-cmd'));
      const g = getSelection(); g.removeAllRanges(); g.addRange(r);
      e.target.textContent = document.execCommand('copy') ? S.copied : S.select;
    };
    check(); document.addEventListener('visibilitychange', () => { if (!document.hidden) check(); });
    if (id) { const d = document.getElementById(id); d.open = true; d.parentNode.insertBefore(d, document.querySelector('details')); }
  </script>
</body>
</html>`;
}

// ---- the Windows fix-it script (/fix.ps1, run from the certificate page) ----
// fix-windows.ps1 with this server's details on top: its addresses, what Pi-hole answers for a blocked name, the certificate.
const FIX_PS1 = readIf(fileURLToPath(new URL('./fix-windows.ps1', import.meta.url)));
const TEST_NAME = 'doubleclick.net';
const psq = (v) => `'${String(v).replace(/'/g, "''")}'`, psList = (a) => `@(${[...new Set(a)].map(psq).join(', ')})`;
async function stableV6() { // IPv6 addresses of this server that don't rotate (a DNS server written into a computer must stay)
  try {
    const { stdout } = await run('ip', ['-j', '-6', 'addr', 'show', 'scope', 'global'], { timeout: 5000 });
    const out = [];
    for (const i of JSON.parse(stdout)) {
      if (VIRTUAL.test(i.ifname)) continue;
      for (const a of i.addr_info || []) if (a.local && !a.temporary && !a.deprecated) out.push(a.local);
    }
    return out.sort((x, y) => Number(/^fd/i.test(y)) - Number(/^fd/i.test(x))); // home-only (fd..) addresses first: they survive a new provider prefix
  } catch { return homeIps.filter((a) => a.includes(':') && !/^fe80/i.test(a)); }
}
async function fixScript(req, res, lan, via, remote) {
  if (!FIX_PS1) { res.writeHead(404); res.end(); return; }
  const he = /[?&]l=he\b/.test(req.url || '') || (!/[?&]l=en\b/.test(req.url || '') && pageHe(req));
  const pi = new AsyncResolver({ timeout: 3000, tries: 1 }); pi.setServers(['127.0.0.1']);
  const answers = await Promise.all([pi.resolve4(TEST_NAME), pi.resolve6(TEST_NAME)].map((p) => p.catch(() => [])));
  const servers = [...ownIps].filter((a) => a !== '127.0.0.1' && a !== '::1' && !/^fe80/i.test(a));
  const head = [
    `$Lang = ${psq(he ? 'he' : 'en')}; $Self = ${psq(`http://${via.includes(':') ? `[${via}]` : via}/fix.ps1?l=${he ? 'he' : 'en'}`)}`,
    `$Server = ${psq(lan)}; $Via = ${psq(via)}; $Remote = ${remote ? '$true' : '$false'}; $CaHost = ${psq(CA_HOST)}; $Test = ${psq(TEST_NAME)}`,
    `$ServerIps = ${psList(servers)}`,
    `$BlockIps = ${psList([...servers, ...answers.flat(), '0.0.0.0', '::'])}`,
    `$V6 = ${psList(await stableV6())}`,
    `$CaDer = ${psq(new crypto.X509Certificate(caCert).raw.toString('base64'))}`,
  ].join('\r\n');
  console.log('Windows fix script sent to', plainIp(req.socket.remoteAddress));
  const body = Buffer.from(`${head}\r\n${FIX_PS1.replace(/\r?\n/g, '\r\n')}`, 'utf8');
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': body.length });
  res.end(body);
}

// ---- tell the Pi-hole Plus backend what is known about a device's certificate (shown under "Certificates") ----
const deviceOs = (ua) => (String(ua || '').match(/iPhone|iPad|Android|Windows|Macintosh/) || String(ua || '').match(/Linux/) || [''])[0].replace('Macintosh', 'Mac');
function certSeen(ip, what) {
  const body = JSON.stringify({ ip, ...what });
  const r = http.request({ hostname: '127.0.0.1', port: 8095, path: '/cert_seen', method: 'POST', timeout: 5000, headers: {
    'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'X-Plus-Token': readPlusToken(), 'X-Orig-Method': 'POST' } }, (pr) => pr.resume());
  r.on('timeout', () => r.destroy()); r.on('error', () => {}); r.end(body);
}

// ---- read-only numbers for Home Assistant (Scrape integration): only addresses in "ha_clients" may read them ----
const HA_CLIENTS = new Set(['127.0.0.1', '::1', ...(CONF.ha_clients || [])]);
function haSummary(req, res) {
  if (!HA_CLIENTS.has(plainIp(req.socket.remoteAddress))) { res.writeHead(403, { 'Content-Type': 'text/plain' }); res.end('forbidden'); return; }
  const token = readPlusToken();
  const br = http.request({ hostname: '127.0.0.1', port: 8095, path: '/ha_summary', method: 'POST', timeout: 15000, headers: {
    'Content-Type': 'application/json', 'Content-Length': 2, 'X-Plus-Token': token, 'X-Orig-Method': 'GET' } }, (pr) => {
    let out = ''; pr.on('data', (c) => { out += c; });
    pr.on('end', () => {
      let d = {}; try { d = JSON.parse(out); } catch { /* shown as empty */ }
      const rows = Object.entries(d).filter(([k]) => /^[a-z_]+$/.test(k)).map(([k, v]) => `<span id="${k}">${escapeHtml(String(v))}</span>`).join(' ');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Pi-hole summary</title></head><body>${rows}</body></html>`);
    });
  });
  br.on('timeout', () => br.destroy(new Error('timeout')));
  br.on('error', () => { if (!res.headersSent) { res.writeHead(503); res.end(); } });
  br.end('{}');
}

// ---- "please open this site" requests from the block page, passed to Pi-hole Plus ----
function blockRequest(req, res, host) {
  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 2048) req.destroy(); });
  req.on('end', () => {
    let note = '';
    try { note = String(JSON.parse(body || '{}').note || '').slice(0, 140); } catch { /* empty note */ }
    const token = readPlusToken();
    if (!token) { sendJson(res, 200, { error: pageHe(req) ? 'השירות לא זמין' : 'Service unavailable' }); return; }
    const payload = JSON.stringify({ domain: host, ip: req.socket.remoteAddress || '', note });
    const br = http.request({ hostname: '127.0.0.1', port: 8095, path: '/unblock_request', method: 'POST', timeout: 15000, headers: {
      'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload), 'X-Plus-Token': token, 'X-Lang': pageHe(req) ? 'he' : 'en', 'X-Orig-Method': 'POST' } }, (pr) => {
      let out = ''; pr.on('data', (c) => { out += c; }); pr.on('end', () => { try { sendJson(res, 200, JSON.parse(out)); } catch { sendJson(res, 200, { error: pageHe(req) ? 'השירות לא זמין' : 'Service unavailable' }); } });
    });
    br.on('timeout', () => br.destroy(new Error('timeout')));
    br.on('error', () => { if (!res.headersSent) sendJson(res, 200, { error: pageHe(req) ? 'השירות לא זמין' : 'Service unavailable' }); });
    br.end(payload);
  });
}

// ---- admin proxy --------------------------------------------------------------------------------
const agent = new http.Agent({ keepAlive: true, maxSockets: 32, keepAliveMsecs: 15000 });
const COMPRESSIBLE = /^(text\/|application\/(javascript|x-javascript|json|xml|manifest\+json)|image\/svg\+xml)/i;
const STATIC = /^\/admin\/(vendor|style|scripts\/js|img|plus)\/[^?]+\.(js|css|svg|woff2?|ttf|png|ico|json)(\?|$)/;
const gzCache = new Map(); // url|etag -> Buffer
let gzBytes = 0;

function proxyToPihole(req, res) {
  const headers = { ...req.headers };
  const acceptsGzip = /\bgzip\b/.test(headers['accept-encoding'] || '');
  delete headers['accept-encoding'];
  if (headers['if-none-match']) headers['if-none-match'] = headers['if-none-match'].replace(/W\//g, '');
  headers['x-forwarded-for'] = req.socket.remoteAddress || '';
  headers['x-forwarded-proto'] = req.socket.encrypted ? 'https' : 'http';
  const isStatic = req.method === 'GET' && STATIC.test(req.url || '');
  const versioned = isStatic && /[?&]v=/.test(req.url);

  const proxyReq = http.request({ hostname: ADMIN_HOST, port: ADMIN_PORT, path: req.url, method: req.method, headers, agent }, (pr) => {
    const h = { ...pr.headers };
    const csp = h['content-security-policy']; // lets the interface show the preview of a block page (Pi-hole's own pages still refuse frames)
    if (typeof csp === 'string' && !/frame-src/.test(csp)) h['content-security-policy'] = `${csp}; frame-src 'self'`;
    if (versioned && pr.statusCode === 200) h['cache-control'] = 'public, max-age=2592000, immutable';
    const type = h['content-type'] || '';
    const len = Number(h['content-length'] || 0);
    const gzip = acceptsGzip && req.method !== 'HEAD' && pr.statusCode === 200 && !h['content-encoding'] &&
      COMPRESSIBLE.test(type) && (!len || len > 1024);
    if (!gzip) {
      res.writeHead(pr.statusCode || 502, h);
      pipeline(pr, res, () => {});
      return;
    }
    delete h['content-length'];
    h['content-encoding'] = 'gzip';
    h.vary = h.vary ? `${h.vary}, Accept-Encoding` : 'Accept-Encoding';
    if (h.etag && !h.etag.startsWith('W/')) h.etag = `W/${h.etag}`;
    const key = isStatic && pr.headers.etag ? `${req.url}|${pr.headers.etag}` : null;
    if (key && gzCache.has(key)) {
      pr.resume();
      const buf = gzCache.get(key);
      h['content-length'] = String(buf.length);
      res.writeHead(200, h);
      res.end(buf);
      return;
    }
    if (key) { // compress once at the best level, then serve from memory
      const parts = [];
      pr.on('data', (c) => parts.push(c));
      pr.on('end', () => zlib.gzip(Buffer.concat(parts), { level: 9 }, (err, buf) => {
        if (err) { res.writeHead(502); res.end(); return; }
        if (gzBytes + buf.length < 48e6) { gzCache.set(key, buf); gzBytes += buf.length; }
        h['content-length'] = String(buf.length);
        res.writeHead(200, h);
        res.end(buf);
      }));
      pr.on('error', () => res.destroy());
      return;
    }
    res.writeHead(200, h);
    pipeline(pr, zlib.createGzip({ level: 5 }), res, () => {});
  });
  proxyReq.on('error', () => {
    if (res.headersSent) { res.destroy(); return; }
    res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Pi-hole admin upstream unavailable');
  });
  pipeline(req, proxyReq, () => {});
}

// ---- Pi-hole Plus API, served here instead of through Pi-hole's Lua page --------------------------
// FTL holds a lock while a Lua page runs that its own /api needs; with two Plus requests in flight the
// backend's API calls wait on the Lua pages that wait on the backend, and the whole web server stalls.
// Same checks as plus/api.lp: a valid Pi-hole session (sid cookie) and the matching CSRF token.
const authCache = new Map(); // sid -> { csrf, until }
let plusToken = '', plusTokenAt = 0;
function readPlusToken() {
  if (Date.now() - plusTokenAt > 60000) {
    try { plusToken = fs.readFileSync('/etc/pihole-plus/token', 'utf8').replace(/[^0-9a-f]/g, ''); plusTokenAt = Date.now(); } catch { plusToken = ''; }
  }
  return plusToken;
}
function ftlJson(path, headers) {
  return new Promise((resolve, reject) => {
    const r = http.request({ hostname: ADMIN_HOST, port: ADMIN_PORT, path, headers, agent, timeout: 10000 }, (pr) => {
      const parts = []; pr.on('data', (c) => parts.push(c));
      pr.on('end', () => { try { resolve(JSON.parse(Buffer.concat(parts).toString())); } catch (e) { reject(e); } });
    });
    r.on('timeout', () => r.destroy(new Error('timeout')));
    r.on('error', reject);
    r.end();
  });
}
async function sessionCsrf(sid) {
  const hit = authCache.get(sid);
  if (hit && hit.until > Date.now()) return hit.csrf;
  const j = await ftlJson('/api/auth', { cookie: `sid=${sid}` });
  const s = j && j.session;
  const csrf = s && s.valid && s.csrf ? s.csrf : null;
  if (authCache.size > 200) authCache.clear();
  authCache.set(sid, { csrf, until: Date.now() + (csrf ? 15000 : 3000) });
  return csrf;
}
function sendJson(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(typeof obj === 'string' ? obj : JSON.stringify(obj));
}
async function plusApi(req, res) {
  const u = new URL(req.url, 'http://x');
  const sid = (String(req.headers.cookie || '').match(/(?:^|;\s*)sid=([^;]+)/) || [])[1];
  let csrf = null;
  try { csrf = sid ? await sessionCsrf(decodeURIComponent(sid)) : null; } catch { return sendJson(res, 200, { error: 'service unavailable' }); }
  // a Pi-hole without a password has no sessions; a page of another site can't send the header
  if (!csrf && req.headers['x-csrf-token']) {
    const s = await ftlJson('/api/auth', {}).then((j) => j.session, () => null);
    if (s && s.valid && !s.sid) csrf = req.headers['x-csrf-token'];
  }
  if (!csrf) { res.writeHead(302, { Location: '/admin/login' }); res.end(); return; }
  if (req.headers['x-csrf-token'] !== csrf) return sendJson(res, 200, { error: 'csrf' });
  const ep = u.searchParams.get('ep') || '';
  if (!/^[a-z_]+$/.test(ep)) return sendJson(res, 200, { error: 'bad endpoint' });
  readPlusToken();
  let body = Buffer.from(u.searchParams.get('d') || '{}');
  if (req.method === 'POST') { // an uploaded page is too long for an address
    const parts = []; let size = 0;
    for await (const c of req) { size += c.length; if (size > 8e6) { sendJson(res, 200, { error: 'too large' }); req.destroy(); return; } parts.push(c); }
    body = Buffer.concat(parts);
  }
  const br = http.request({ hostname: '127.0.0.1', port: 8095, path: '/' + ep, method: 'POST', timeout: 170000, headers: {
    'Content-Type': 'application/json', 'Content-Length': body.length, 'X-Plus-Token': plusToken,
    'X-Lang': u.searchParams.get('lang') === 'en' ? 'en' : 'he', 'X-Orig-Method': req.method === 'POST' || u.searchParams.get('m') === 'p' ? 'POST' : 'GET' } }, (pr) => {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    pipeline(pr, res, () => {});
  });
  br.on('timeout', () => br.destroy(new Error('timeout')));
  br.on('error', () => { if (!res.headersSent) sendJson(res, 200, { error: 'service unavailable' }); else res.destroy(); });
  br.end(body);
}

const gotRoot = new Map(); // ip -> when it downloaded the Apple root
function serveRequest(req, res) {
  const rawHost = hostOf(req.headers.host), ip = plainIp(req.socket.remoteAddress);
  const urlPath = (req.url || '/').split('?')[0];
  if (urlPath === '/ca-report') { // what the certificate page found out on the device
    const q = new URL(req.url, 'http://x').searchParams, ok = q.get('a') === '1', dev = deviceOs(req.headers['user-agent']);
    console.log('certificate check from', ip, ok ? 'trusted' : 'NOT trusted', dev);
    certSeen(ip, { event: 'check', ok, blocked: q.get('b') === '1', os: dev });
    res.writeHead(204); res.end(); return;
  }
  if (urlPath === '/ca-ok.gif') { // the certificate page loads this over https: it arrives only when the device trusts the certificate
    res.writeHead(200, { 'Content-Type': 'image/gif', 'Cache-Control': 'no-store' });
    res.end(Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64')); return;
  }
  if (urlPath === '/ca-step') { // did this device already download the certificate?
    const at = gotRoot.get(ip);
    sendJson(res, 200, { at: at ? new Date(at).toLocaleTimeString('he-IL', { hour: '2-digit', minute: '2-digit' }) : '' }); return;
  }
  if (urlPath === '/ca.crt' || urlPath === '/home-root.cer') {
    const der = urlPath === '/home-root.cer', out = der ? appleDer : caCert;
    if (gotRoot.size > 300) gotRoot.clear(); gotRoot.set(ip, Date.now());
    console.log('certificate downloaded by', ip);
    certSeen(ip, { event: 'download', os: deviceOs(req.headers['user-agent']) });
    res.writeHead(200, { 'Content-Type': 'application/x-x509-ca-cert', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(out),
      'Content-Disposition': `attachment; filename="${der ? 'Home-Block-Page.cer' : 'Home-Pihole-CA.crt'}"` });
    res.end(out); return;
  }
  if (rawHost === CA_HOST && urlPath === '/' && req.method === 'GET') { res.writeHead(302, { Location: '/ca' }); res.end(); return; }
  if (urlPath === '/ca' || urlPath === '/ca/' || urlPath === '/fix.ps1') {
    const at = plainIp(req.socket.localAddress), lan = /^127\.|:/.test(at) || tailnet(at) ? lanIp() : at;
    // reached over Tailscale: straight to its address, or through "tailscale serve" on 443 (then it comes from 127.0.0.1)
    const remote = tailnet(ip) || tailnet(at) || req.socket.localPort === 8443;
    // the script and its command use the address that just worked for this device
    const tsIp = [...ownIps].find((a) => tailnet(a) && a.includes('.'));
    const via = rawHost === CA_HOST || (ownIps.has(rawHost) && !rawHost.includes(':') && rawHost !== '127.0.0.1') ? rawHost : remote ? tsIp || CA_HOST : lan;
    if (urlPath === '/fix.ps1') { fixScript(req, res, lan, via, remote).catch((e) => { console.error('fix script:', e.message); if (!res.headersSent) { res.writeHead(500); res.end(); } }); return; }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    res.end(renderCaPage(pageHe(req), lan, remote, via)); return;
  }
  if (urlPath === '/__pp/bg.png' && ASSET_BG) { res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=86400' }); res.end(ASSET_BG); return; }
  if (urlPath === '/__pp/pi.png' && ASSET_PI) { res.writeHead(200, { 'Content-Type': PI_TYPE, 'Cache-Control': 'public, max-age=86400' }); res.end(ASSET_PI); return; }
  if (isAdmin(rawHost)) {
    if (urlPath === '/' && req.method === 'GET') { res.writeHead(302, { Location: '/admin/' }); res.end(); return; } // just the address opens the interface
    if (urlPath === '/ha/pihole' && req.method === 'GET') { haSummary(req, res); return; }
    if (urlPath === '/__pp/preview' && req.method === 'GET') { // the sandbox keeps an uploaded page away from the interface and its login
      const q = new URL(req.url, 'http://x').searchParams, he = pageHe(req);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': 'sandbox allow-scripts' });
      res.end(ownPage('example.com', he, q.get('draft') === '1') || renderBlockPage('example.com', true, he)); return;
    }
    if (urlPath === '/admin/plus/api' && (req.method === 'GET' || req.method === 'POST')) { plusApi(req, res).catch(() => { if (!res.headersSent) sendJson(res, 200, { error: 'service unavailable' }); }); return; }
    proxyToPihole(req, res);
    return;
  }
  if (urlPath === '/__pp/reason' && req.method === 'GET') { blockReason(req, res, rawHost); return; }
  if (urlPath === '/__pp/request' && req.method === 'POST') { blockRequest(req, res, rawHost); return; }
  // blocked ads, scripts and images get an empty answer; only a page someone opened gets the block screen
  const accept = String(req.headers.accept || '');
  const dest = String(req.headers['sec-fetch-dest'] || '');
  if ((dest && dest !== 'document' && dest !== 'iframe') || (!dest && accept && !/text\/html|\*\/\*/.test(accept))) {
    // a background request (fetch) must fail in the browser as with any other blocker: an empty answer that loads looks like "not blocked"
    res.writeHead(204, { 'Cache-Control': 'no-store', ...(dest === 'empty' && { 'Cross-Origin-Resource-Policy': 'same-origin' }) }); res.end(); return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(ownPage(req.headers.host, pageHe(req)) || renderBlockPage(req.headers.host, !!req.socket.encrypted, pageHe(req)));
}

// ---- YouTube in the browser without ads (Pi-hole Plus > "Certificates") ---------------------
// Pi-hole sends www/m.youtube.com here only for devices that were switched on there. The pages pass through and the
// list of ads is taken out; the videos come straight from Google. Nothing is stored or logged.
const YT_HOSTS = new Set(['www.youtube.com', 'm.youtube.com']);
const ytResolver = new Resolver({ timeout: 3000, tries: 2 }); ytResolver.setServers(['1.1.1.1', '8.8.8.8']); // Pi-hole would point back here
const ytLookup = (h, o, cb) => ytResolver.resolve4(h, (e, a) => (e ? cb(e) : o.all ? cb(null, a.map((x) => ({ address: x, family: 4 }))) : cb(null, a[0], 4)));
const ytAgent = new https.Agent({ keepAlive: true, maxSockets: 64, lookup: ytLookup });
const YT_FILTER = /^\/(youtubei\/v1\/(player|get_watch|reel\/|next|browse|search)|watch|shorts|$|\?|feed|results|@|channel|playlist|embed)/;
const YT_CSS = '<style>ytd-ad-slot-renderer,ytd-in-feed-ad-layout-renderer,ytd-promoted-sparkles-web-renderer,ytd-companion-slot-renderer,#masthead-ad,#player-ads,ytm-promoted-sparkles-web-renderer,ad-slot-renderer{display:none!important}</style>';
const ytClean = (s) => s.replace(/(\\?["'])(adPlacements|adSlots|playerAds|adBreakHeartbeatParams)(\\?["'])(\s*:)/g, '$1x$2$3$4');
const ytClients = new Map(); // ip -> { on, until }
function ytAllowed(ip) {
  const hit = ytClients.get(ip);
  if (hit && hit.until > Date.now()) return Promise.resolve(hit.on);
  return new Promise((resolve) => {
    const body = JSON.stringify({ ip });
    const done = (on) => { if (ytClients.size > 300) ytClients.clear(); ytClients.set(ip, { on, until: Date.now() + 15000 }); resolve(on); };
    const r = http.request({ hostname: '127.0.0.1', port: 8095, path: '/youtube_client', method: 'POST', timeout: 5000, headers: {
      'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'X-Plus-Token': readPlusToken(), 'X-Orig-Method': 'GET' } }, (pr) => {
      let out = ''; pr.on('data', (c) => { out += c; }); pr.on('end', () => { try { done(JSON.parse(out).on === true); } catch { done(false); } });
    });
    r.on('timeout', () => r.destroy(new Error('timeout'))); r.on('error', () => done(false)); r.end(body);
  });
}
const ytTrusted = new Map(); // browsers refuse YouTube without a trusted certificate, so a page here proves the device has it
function ytProxy(req, res, host) {
  if (!req.socket.encrypted) { res.writeHead(301, { Location: `https://${host}${req.url}` }); res.end(); return; }
  const ip = plainIp(req.socket.remoteAddress);
  if (Date.now() - (ytTrusted.get(ip) || 0) > 3600e3) {
    if (ytTrusted.size > 300) ytTrusted.clear(); ytTrusted.set(ip, Date.now());
    certSeen(ip, { event: 'check', ok: true, blocked: true, os: deviceOs(req.headers['user-agent']) });
  }
  const filter = YT_FILTER.test(req.url || ''), headers = { ...req.headers, host };
  if (filter) headers['accept-encoding'] = 'gzip';
  const up = https.request({ host, servername: host, path: req.url, method: req.method, headers, agent: ytAgent }, (pr) => {
    const h = { ...pr.headers }; delete h['alt-svc']; delete h.connection; delete h['keep-alive'];
    const type = h['content-type'] || '', enc = h['content-encoding'] || '';
    if (!filter || req.method === 'HEAD' || !/json|html/.test(type) || (enc && enc !== 'gzip')) { res.writeHead(pr.statusCode, h); pipeline(pr, res, () => {}); return; }
    const parts = [], src = enc === 'gzip' ? pr.pipe(zlib.createGunzip()) : pr;
    pr.on('error', () => res.destroy()); if (src !== pr) src.on('error', () => res.destroy());
    src.on('data', (c) => parts.push(c));
    src.on('end', () => {
      let text = ytClean(Buffer.concat(parts).toString());
      if (/html/.test(type)) text = text.replace('</head>', YT_CSS + '</head>');
      zlib.gzip(text, { level: 4 }, (e, z) => {
        if (e) { res.destroy(); return; }
        delete h['transfer-encoding']; h['content-encoding'] = 'gzip'; h['content-length'] = String(z.length);
        res.writeHead(pr.statusCode, h); res.end(z);
      });
    });
  });
  up.setTimeout(60000, () => up.destroy(new Error('timeout')));
  up.on('error', () => { if (!res.headersSent) { res.writeHead(502, { 'Content-Type': 'text/plain' }); res.end('YouTube is not reachable'); } else res.destroy(); });
  pipeline(req, up, () => {});
}

function handleRequest(req, res) {
  const host = hostOf(req.headers.host);
  if (!YT_HOSTS.has(host)) { serveRequest(req, res); return; }
  ytAllowed(plainIp(req.socket.remoteAddress)).then((on) => (on ? ytProxy(req, res, host) : serveRequest(req, res)));
}

// ---- servers ------------------------------------------------------------------------------------
const told = new Map();
const tlsTrouble = (e, sock) => {
  const k = `${plainIp(sock.remoteAddress || sock._parent?.ppIp || sock.ppIp) || 'unknown'} ${e.code || e.message} ${e.reason || ''} ${sock.getProtocol?.() || ''}`;
  if (Date.now() - (told.get(k) || 0) < 600e3) return;
  if (told.size > 500) told.clear(); told.set(k, Date.now()); console.error('HTTPS refused by', k);
};
const tlsSeen = (sock) => { if (fromHome(sock)) sock.ppIp = sock.remoteAddress; };
const tlsOptions = {
  SNICallback: (servername, cb) => {
    const h = cleanHost(servername);
    if (h && h === SECURE_NAME && secureCtx) { cb(null, secureCtx); return; }
    if (isAdmin(h)) { cb(null, adminCert.ctx); return; }
    getCtx(h).then((ctx) => cb(null, ctx), (err) => { console.error('cert for', h, 'failed:', err.message); cb(null, adminCert.ctx); });
  },
  key: leafKey,
  cert: adminCert.pem,
};
const httpsServer = () => https.createServer({ ...tlsOptions, cert: adminCert.pem }, handleRequest).on('connection', tlsSeen).on('tlsClientError', tlsTrouble);

const web = http.createServer(handleRequest).on('connection', fromHome);
web.on('error', (e) => {
  if (e.code === 'EAFNOSUPPORT') { web.listen(HTTP_PORT, '0.0.0.0'); return; } // IPv6 switched off in the kernel
  console.error(`port ${HTTP_PORT}:`, e.code || e.message); process.exit(1);
});
web.listen({ port: HTTP_PORT, host: '::' }, () => console.log(`HTTP on port ${HTTP_PORT}`));
// "tailscale serve --tcp 443" can forward here, so the tailnet gets the block page and the secure name too
const local = CONF.https_port ? null : httpsServer().on('error', (e) => console.error('127.0.0.1:8443 not used:', e.code || e.message));
if (local) local.listen(8443, '127.0.0.1');
// One server per home address: Tailscale may hold port 443 on its own address, and addresses can change.
const servers = new Map();
async function bindAll() {
  readIps();
  try {
    if (await makeAdminCert()) for (const srv of [...servers.values(), local]) if (srv) srv.setSecureContext({ key: leafKey, cert: adminCert.pem });
  } catch (e) { console.error('admin certificate failed:', e.message); }
  const want = new Set(homeIps);
  for (const [addr, srv] of servers) if (!want.has(addr)) { srv.close(); servers.delete(addr); }
  for (const addr of want) {
    if (servers.has(addr)) continue;
    const srv = httpsServer();
    srv.on('error', (e) => { console.error('HTTPS on', addr, 'failed:', e.code || e.message); servers.delete(addr); });
    srv.listen({ port: HTTPS_PORT, host: addr }, () => console.log(`HTTPS on ${addr}`));
    servers.set(addr, srv);
  }
}
await bindAll();
setInterval(bindAll, 60e3).unref();
