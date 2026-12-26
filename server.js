'use strict';
/*
  Paperzo server. No packages to install. Needs Node.js 18 or newer.

  Start:   node server.js
  Open:    http://localhost:3000

  Settings (environment variables, all optional):
    PORT          port to listen on                          (default 3000)
    DATA_DIR      folder for the database and customer files (default ./data)
                  On a host, point this at a persistent disk, for example /var/data
    PUBLIC_URL    your real address, used inside QR codes    (example https://paperzo.in)
    TRUST_PROXY   set to 1 when running behind Render, Railway, Nginx, Cloudflare
                  so that the real visitor address is used for rate limits
    ADMIN_KEY     a secret password (12+ letters) for your admin page at /admin. Without it, /admin is off.
    MONTHLY_FEE   price shown to owners when their free days are over          (default 99)
    CONTACT_PHONE your phone number, shown to owners and on the legal pages   (example 9876543210)
    CONTACT_EMAIL your email, shown on the legal pages
    UPI_ID        your UPI id, shown to owners who need to pay you           (example name@upi)
    TRIAL_DAYS    free days given automatically to a new shop               (default 7, 0 = pay first)
    DEMO_PAYMENT  "on" (default): orders are accepted without real payment, for testing
                  "off": orders are refused until payment checking is added in verifyPayment()

*/
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const DEMO_PAYMENT = String(process.env.DEMO_PAYMENT || 'on').toLowerCase() !== 'off';
const PUBLIC_URL = String(process.env.PUBLIC_URL || '').replace(/\/+$/, '');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const ADMIN_KEY = String(process.env.ADMIN_KEY || '');
const MONTHLY_FEE = Number(process.env.MONTHLY_FEE) || 99;
const CONTACT_PHONE = String(process.env.CONTACT_PHONE || '').replace(/[^\d+ ]/g, '').slice(0, 20);
const CONTACT_EMAIL = String(process.env.CONTACT_EMAIL || '').replace(/[^\w.@+-]/g, '').slice(0, 80);
const UPI_ID = String(process.env.UPI_ID || '').replace(/[^\w.@-]/g, '').slice(0, 60);
const TRIAL_DAYS = process.env.TRIAL_DAYS === undefined || process.env.TRIAL_DAYS === '' ? 7 : Math.max(0, Math.min(60, Number(process.env.TRIAL_DAYS) || 0));
const SIGNUPS_PER_IP_DAY = Math.max(1, Number(process.env.SIGNUPS_PER_IP_DAY) || 3);   // stops one person from collecting many free trials
const DAY = 86400000;

const ROOT = __dirname;
const DATA = path.resolve(process.env.DATA_DIR || path.join(ROOT, 'data'));
const UPLOADS = path.join(DATA, 'uploads');
fs.mkdirSync(UPLOADS, { recursive: true });
const DB_FILE = path.join(DATA, 'db.json');

const MAX_FILE = 10 * 1024 * 1024;           // 10 MB per print file (keeps memory low)
const MAX_UPLOADS_AT_ONCE = 4;               // more than this wait: protects the small server
const KEEP_ORDER_DAYS = 90;                  // older orders are folded into daily totals
let uploadingNow = 0;
const UPI_ON = process.env.UPI_ENABLED === '1';   // UPI payments are switched off for now
const MAX_JSON = 600 * 1024;                 // shop details including the logo
const MAX_STORED_FILES_PER_SHOP = 300;       // stops one shop from filling the disk
const KEEP_UNPRINTED_HOURS = 72;             // files not printed in 3 days are deleted
const MAX_DEVICES = 10;                      // signed-in devices kept per shop
const FILE_TYPES = {
  pdf: 'application/pdf',
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
};
const PAPER = { A4: 1, A3: 2, A2: 4, A1: 8 };

/* ---------- database (one JSON file, written safely) ---------- */
let db = { shops: {}, orders: [], secret: '' };
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) { /* first run */ }
function save() {
  fs.writeFileSync(DB_FILE + '.tmp', JSON.stringify(db));
  fs.renameSync(DB_FILE + '.tmp', DB_FILE);
}
(function migrate() {
  let changed = false;
  if (!db.shops) db.shops = {};
  if (!db.orders) db.orders = [];
  if (!db.secret) { db.secret = crypto.randomBytes(32).toString('hex'); changed = true; }
  Object.values(db.shops).forEach(s => {
    if (!s.tokens) { s.tokens = s.tokenHash ? [s.tokenHash] : []; delete s.tokenHash; changed = true; }
    ['costBW', 'costColour', 'fixedMonthly', 'activeUntil'].forEach(k => { if (typeof s[k] !== 'number') { s[k] = 0; changed = true; } });
    if (!s.archive) { s.archive = {}; changed = true; }
    if (typeof s.upiId !== 'string') { s.upiId = ''; changed = true; }
  });
  if (changed) save();
})();

/* ---------- helpers ---------- */
class HttpError extends Error { constructor(status, msg, code) { super(msg); this.status = status; this.code = code || ''; } }

function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > limit) { req.resume(); return reject(new HttpError(413, 'File or data is too large', 'too_large')); }
    const chunks = []; let size = 0; let failed = false;
    req.on('data', c => {
      if (failed) return;
      size += c.length;
      if (size > limit) { failed = true; chunks.length = 0; return reject(new HttpError(413, 'File or data is too large', 'too_large')); }
      chunks.push(c);
    });
    req.on('end', () => { if (!failed) resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
  });
}
async function readJson(req) {
  const buf = await readBody(req, MAX_JSON);
  try { return JSON.parse(buf.toString('utf8') || '{}'); }
  catch (e) { throw new HttpError(400, 'Bad request data'); }
}

const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const hmac = s => crypto.createHmac('sha256', db.secret).update(String(s)).digest('hex');
function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function tryAuth(req, shopId) {
  const shop = db.shops[shopId];
  if (!shop) return null;
  const h = sha(String(req.headers['x-token'] || ''));
  let ok = false;
  for (const t of shop.tokens) if (safeEqual(h, t)) ok = true;
  return ok ? shop : null;
}
function authShop(req, shopId) {
  if (!db.shops[shopId]) throw new HttpError(404, 'Shop not found', 'no_shop');
  const s = tryAuth(req, shopId);
  if (!s) throw new HttpError(401, 'Not allowed', 'auth');
  return s;
}
function issueToken(shop) {
  const token = crypto.randomBytes(24).toString('hex');
  shop.tokens.push(sha(token));
  while (shop.tokens.length > MAX_DEVICES) shop.tokens.shift();
  return token;
}

/* simple rate limit, kept in memory */
const hits = new Map();
function clientIp(req) {
  if (TRUST_PROXY) { const f = req.headers['x-forwarded-for']; if (f) return String(f).split(',')[0].trim(); }
  return req.socket.remoteAddress || '?';
}
function rate(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) { hits.set(key, arr); throw new HttpError(429, 'Too many requests. Please try again later.', 'rate'); }
  arr.push(now); hits.set(key, arr);
}
function limit(req, key, max, windowMs) { rate(key + '|' + clientIp(req), max, windowMs); }
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.length || now - a[a.length - 1] > 3600e3) hits.delete(k); }, 600e3).unref();

/* ---------- shops ---------- */
function cleanMobile(v) {
  let m = String(v || '').replace(/\D/g, '');
  if (m.length === 12 && m.startsWith('91')) m = m.slice(2);
  if (m.length === 11 && m.startsWith('0')) m = m.slice(1);
  return m;
}
const validMobile = m => /^[6-9]\d{9}$/.test(m);
const findShopByMobile = m => Object.values(db.shops).find(s => s.mobile === m) || null;

const isActive = s => (s.activeUntil || 0) > Date.now();
function publicShop(s) {
  return { id: s.id, name: s.name, mobile: s.mobile, logo: s.logo || '', priceBW: s.priceBW, priceColour: s.priceColour, upiId: s.upiId || '', active: isActive(s) };
}
function ownerShop(s) {
  return Object.assign(publicShop(s), { costBW: s.costBW || 0, costColour: s.costColour || 0, fixedMonthly: s.fixedMonthly || 0, activeUntil: s.activeUntil || 0 });
}

/* ---------- owner PIN (4 digits, stored only as a salted hash) ---------- */
function cleanPin(v) {
  const p = String(v === undefined || v === null ? '' : v);
  if (!/^\d{4}$/.test(p)) throw new HttpError(400, 'PIN must be exactly 4 digits', 'bad_pin');
  return p;
}
function hashPin(pin, salt) { return crypto.scryptSync(pin, salt, 32).toString('hex'); }
function setPin(shop, pin) {
  shop.pinSalt = crypto.randomBytes(16).toString('hex');
  shop.pinHash = hashPin(pin, shop.pinSalt);
}
function checkPin(shop, pin) {
  const salt = shop && shop.pinSalt ? shop.pinSalt : '00000000000000000000000000000000';   // same work even if no shop, so timing does not reveal numbers
  const h = hashPin(String(pin || ''), salt);
  return !!(shop && shop.pinHash && safeEqual(h, shop.pinHash));
}
const loginFails = new Map();           // mobile -> times of wrong PINs

function money2(v, max, msg) {
  const n = Math.round(Number(v === undefined || v === '' || v === null ? 0 : v) * 100) / 100;
  if (!(n >= 0 && n <= max)) throw new HttpError(400, msg, 'bad_cost');
  return n;
}
function cleanShopInput(b) {
  const name = String(b.name || '').trim().replace(/\s+/g, ' ');
  if (name.length < 2 || name.length > 60) throw new HttpError(400, 'Shop name must be 2 to 60 letters', 'bad_name');

  const mobile = cleanMobile(b.mobile);
  if (!validMobile(mobile)) throw new HttpError(400, 'Enter a valid 10 digit mobile number', 'bad_mobile');

  const priceBW = Math.round(Number(b.priceBW) * 100) / 100;
  const priceColour = Math.round(Number(b.priceColour) * 100) / 100;
  if (!(priceBW > 0 && priceBW <= 1000)) throw new HttpError(400, 'Enter a valid black & white price', 'bad_price');
  if (!(priceColour > 0 && priceColour <= 1000)) throw new HttpError(400, 'Enter a valid colour price', 'bad_price');

  const costBW = money2(b.costBW, 1000, 'Costs must be numbers, zero or more');
  const costColour = money2(b.costColour, 1000, 'Costs must be numbers, zero or more');
  const fixedMonthly = money2(b.fixedMonthly, 10000000, 'Costs must be numbers, zero or more');

  const upiId = UPI_ON ? String(b.upiId || '').trim().toLowerCase() : '';
  if (upiId && !/^[a-z0-9._-]{2,64}@[a-z][a-z0-9]{1,30}$/.test(upiId)) throw new HttpError(400, 'Enter a valid UPI ID, like name@bank', 'bad_upi');

  let logo;                                  // undefined = leave unchanged
  if (b.logo !== undefined) {
    logo = String(b.logo || '');
    if (logo && (!/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(logo) || logo.length > 400000)) {
      throw new HttpError(400, 'Logo must be a PNG, JPG or WEBP picture', 'bad_logo');
    }
  }
  return { name, mobile, priceBW, priceColour, costBW, costColour, fixedMonthly, upiId, logo };
}

function calcPrice(shop, o) {
  const base = o.colour === 'colour' ? shop.priceColour : shop.priceBW;
  const rate = base * (o.sides === 'double' ? 0.8 : 1) * PAPER[o.paper];
  return Math.round(rate * o.pages * o.copies);
}
function calcCost(shop, o) {
  const base = o.colour === 'colour' ? (shop.costColour || 0) : (shop.costBW || 0);
  return Math.round(base * PAPER[o.paper] * o.pages * o.copies * 100) / 100;
}
function removeFile(order) {
  if (order.hasFile) {
    fs.unlink(path.join(UPLOADS, order.stored), () => {});
    order.hasFile = false;
  }
}

/*
  PAYMENT HOOK.
  When DEMO_PAYMENT=off, every order must pass through here before it is accepted.
  Add your payment provider check here (for example, verify a Razorpay payment id
  with the Razorpay server API) and return true only when the money has really arrived.
*/
function verifyPayment(/* order, req */) { return false; }

/* ---------- analytics ---------- */
function dayParts(ts, tz) { const d = new Date(ts + tz * 60000); return { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate() }; }
function monthStats(shop, ym, tz) {
  const [Y, M] = ym.split('-').map(Number);
  const dim = new Date(Date.UTC(Y, M, 0)).getUTCDate();
  const days = Array.from({ length: dim }, (_, i) => ({ d: i + 1, orders: 0, pages: 0, colour: 0, bw: 0, revenue: 0, cost: 0 }));
  const pm = M === 1 ? { y: Y - 1, m: 12 } : { y: Y, m: M - 1 };
  let prevRevenue = 0, prevOrders = 0;
  Object.keys(shop.archive || {}).forEach(k => {            // old orders, kept only as daily totals (days counted in India time)
    const a = shop.archive[k], y = Number(k.slice(0, 4)), mo = Number(k.slice(5, 7)), d = Number(k.slice(8, 10));
    if (y === Y && mo === M) {
      const x = days[d - 1]; if (!x) return;
      x.orders += a.orders; x.pages += a.pages; x.colour += a.colour; x.bw += a.bw; x.revenue += a.revenue; x.cost += a.cost;
    } else if (y === pm.y && mo === pm.m) { prevRevenue += a.revenue; prevOrders += a.orders; }
  });
  db.orders.forEach(o => {
    if (o.shopId !== shop.id || o.test) return;
    const p = dayParts(o.createdAt, tz);
    if (p.y === Y && p.m === M) {
      const x = days[p.d - 1];
      const pg = o.pages * o.copies; x.orders++; x.pages += pg; if (o.colour === 'colour') x.colour += pg; else x.bw += pg; x.revenue += o.price;
      x.cost += typeof o.cost === 'number' ? o.cost : calcCost(shop, o);
    } else if (p.y === pm.y && p.m === pm.m) { prevRevenue += o.price; prevOrders++; }
  });
  const t = { orders: 0, pages: 0, colour: 0, bw: 0, revenue: 0, cost: 0 };
  days.forEach(x => { x.cost = Math.round(x.cost * 100) / 100; t.orders += x.orders; t.pages += x.pages; t.colour += x.colour; t.bw += x.bw; t.revenue += x.revenue; t.cost += x.cost; });
  t.cost = Math.round(t.cost * 100) / 100;
  t.fixed = shop.fixedMonthly || 0;
  t.profit = Math.round((t.revenue - t.cost - t.fixed) * 100) / 100;
  return { month: ym, days, totals: t, prev: { revenue: prevRevenue, orders: prevOrders } };
}

/* ---------- API ---------- */
async function api(req, res, url) {
  const p = url.pathname, m = req.method;
  let r;

  if (m === 'GET' && p === '/api/config') return send(res, 200, { v: 8, upi: UPI_ON, maxFileMB: MAX_FILE / 1048576, trialDays: TRIAL_DAYS, demoPayment: DEMO_PAYMENT, publicUrl: PUBLIC_URL, monthlyFee: MONTHLY_FEE, contactPhone: CONTACT_PHONE, upiId: UPI_ID });

  // ----- sign in with mobile number + 4 digit PIN -----
  if (m === 'POST' && p === '/api/login') {
    limit(req, 'login', 60, 3600e3);
    const b = await readJson(req);
    const mobile = cleanMobile(b.mobile);
    const now = Date.now();
    const fails = (loginFails.get(mobile) || []).filter(t => now - t < 15 * 60e3);
    if (fails.length >= 5) throw new HttpError(429, 'Too many wrong PINs. Please wait 15 minutes.', 'locked');
    const found = findShopByMobile(mobile);
    if (!checkPin(found, b.pin)) {
      fails.push(now); loginFails.set(mobile, fails);
      throw new HttpError(401, 'Wrong mobile number or PIN', 'bad_login');
    }
    loginFails.delete(mobile);
    const token = issueToken(found); save();
    return send(res, 200, { shop: ownerShop(found), token });
  }

  // ----- create a shop -----
  if (m === 'POST' && p === '/api/shops') {
    limit(req, 'newshop', SIGNUPS_PER_IP_DAY, 86400e3);
    const b = await readJson(req);
    const c = cleanShopInput(b);
    const pin = cleanPin(b.pin);
    if (findShopByMobile(c.mobile)) throw new HttpError(409, 'This number already has a shop. Please sign in.', 'mobile_taken');
    if (Object.keys(db.shops).length >= 20000) throw new HttpError(503, 'Too many shops');
    const id = crypto.randomBytes(4).toString('hex');
    db.shops[id] = { id, name: c.name, mobile: c.mobile, logo: c.logo || '', priceBW: c.priceBW, priceColour: c.priceColour,
      costBW: c.costBW, costColour: c.costColour, fixedMonthly: c.fixedMonthly, upiId: c.upiId, archive: {}, tokens: [], nextOrder: 1, createdAt: Date.now(),
      activeUntil: TRIAL_DAYS > 0 ? Date.now() + TRIAL_DAYS * DAY : 0 };
    setPin(db.shops[id], pin);
    const token = issueToken(db.shops[id]);
    save();
    return send(res, 201, { shop: ownerShop(db.shops[id]), token });
  }

  // ----- one shop -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})$/))) {
    const id = r[1];
    if (m === 'GET') {
      const s = db.shops[id];
      if (!s) throw new HttpError(404, 'Shop not found', 'no_shop');
      const owner = tryAuth(req, id);
      return send(res, 200, owner ? { shop: ownerShop(s), owner: true } : { shop: publicShop(s), owner: false });
    }
    if (m === 'PUT') {
      const s = authShop(req, id);
      const body = await readJson(req);
      body.mobile = s.mobile;                 // the mobile number cannot be changed here
      const c = cleanShopInput(body);
      s.name = c.name; s.priceBW = c.priceBW; s.priceColour = c.priceColour;
      s.costBW = c.costBW; s.costColour = c.costColour; s.fixedMonthly = c.fixedMonthly; s.upiId = c.upiId;
      if (c.logo !== undefined) s.logo = c.logo;
      if (body.newPin) { setPin(s, cleanPin(body.newPin)); }
      save();
      return send(res, 200, { shop: ownerShop(s) });
    }
  }

  // ----- monthly analytics (owner) -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})\/stats$/)) && m === 'GET') {
    const shop = authShop(req, r[1]);
    const ym = String(url.searchParams.get('month') || '');
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(ym)) throw new HttpError(400, 'Bad month');
    let tz = Number(url.searchParams.get('tz'));
    if (!Number.isFinite(tz) || tz < -720 || tz > 840) tz = 330;
    return send(res, 200, monthStats(shop, ym, Math.round(tz)));
  }

  // ----- orders of a shop -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})\/orders$/))) {
    const id = r[1];

    if (m === 'GET') {                       // owner reads the live list
      authShop(req, id);
      const list = db.orders.filter(o => o.shopId === id).slice(-300).map(o => ({
        no: o.no, file: o.file, ext: o.ext, pages: o.pages, colour: o.colour, sides: o.sides,
        paper: o.paper, copies: o.copies, price: o.price, status: o.status,
        hasFile: !!o.hasFile, createdAt: o.createdAt, doneAt: o.doneAt || 0, test: !!o.test,
        pay: o.pay || 'cash', paidClaim: !!o.paidClaim, paidOk: !!o.paidOk
      }));
      return send(res, 200, { orders: list });
    }

    if (m === 'POST') {                      // customer places an order
      limit(req, 'order', 60, 3600e3);
      const shop = db.shops[id];
      if (!shop) throw new HttpError(404, 'Shop not found', 'no_shop');
      if (!isActive(shop)) throw new HttpError(403, 'This shop is not taking online orders right now.', 'inactive');
      let meta;
      try { meta = JSON.parse(decodeURIComponent(req.headers['x-order'] || '')); }
      catch (e) { throw new HttpError(400, 'Bad order data'); }

      let test = false;
      if (meta.test === true) { authShop(req, id); test = true; }   // only the signed-in owner can send test orders

      const ext = String(meta.ext || '').toLowerCase();
      if (!FILE_TYPES[ext]) throw new HttpError(400, 'This file type is not supported', 'bad_type');
      const o = {
        colour: meta.colour === 'colour' ? 'colour' : 'bw',
        sides: meta.sides === 'double' ? 'double' : 'single',
        paper: PAPER[meta.paper] ? meta.paper : null,
        copies: Math.floor(Number(meta.copies)),
        pages: Math.floor(Number(meta.pages))
      };
      if (!o.paper) throw new HttpError(400, 'Choose a paper size');
      if (!(o.copies >= 1 && o.copies <= 500)) throw new HttpError(400, 'Copies must be 1 to 500');
      if (!(o.pages >= 1 && o.pages <= 2000)) throw new HttpError(400, 'Pages must be 1 to 2000');
      if (!DEMO_PAYMENT && !verifyPayment(o, req)) throw new HttpError(402, 'Online payment is not available yet');
      const stored = db.orders.reduce((n, x) => n + (x.shopId === id && x.hasFile ? 1 : 0), 0);
      if (stored >= MAX_STORED_FILES_PER_SHOP) throw new HttpError(503, 'This shop has too many pending files. Please try later.');

      if (uploadingNow >= MAX_UPLOADS_AT_ONCE) { req.resume(); throw new HttpError(503, 'The shop is busy right now. Please try again in a few seconds.', 'busy'); }
      uploadingNow++;
      let buf;
      try { buf = await readBody(req, MAX_FILE); } finally { uploadingNow--; }
      if (!buf.length) throw new HttpError(400, 'Please upload a file');

      const no = shop.nextOrder++;
      const storedName = id + '-' + no + '.' + ext;
      fs.writeFileSync(path.join(UPLOADS, storedName), buf);
      const order = {
        shopId: id, no, code: crypto.randomBytes(8).toString('hex'),
        file: String(meta.file || 'file.' + ext).slice(0, 100), ext, stored: storedName, hasFile: true,
        pages: o.pages, colour: o.colour, sides: o.sides, paper: o.paper, copies: o.copies,
        price: calcPrice(shop, o), cost: calcCost(shop, o), status: 'wait', createdAt: Date.now(),
        pay: meta.pay === 'upi' && shop.upiId ? 'upi' : 'cash', paidClaim: false, paidOk: false
      };
      if (test) order.test = true;
      db.orders.push(order);
      save();
      return send(res, 201, { order: { no: order.no, price: order.price, code: order.code, pay: order.pay } });
    }
  }

  // ----- one order: customer checks the status (needs the secret code from the order) -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})\/orders\/(\d+)\/status$/)) && m === 'GET') {
    const order = db.orders.find(o => o.shopId === r[1] && o.no === Number(r[2]));
    const code = String(url.searchParams.get('code') || '');
    if (!order || !order.code || !safeEqual(code, order.code)) throw new HttpError(404, 'Order not found', 'no_order');
    const shop = db.shops[r[1]];
    return send(res, 200, { no: order.no, status: order.status, price: order.price, pay: order.pay || 'cash', paidClaim: !!order.paidClaim, paidOk: !!order.paidOk, shop: { name: shop.name, mobile: shop.mobile, upiId: shop.upiId || '' } });
  }

  // ----- one order: customer says 'I have paid by UPI' (needs the secret code) -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})\/orders\/(\d+)\/paid$/)) && m === 'POST') {
    limit(req, 'paid', 30, 3600e3);
    const order = db.orders.find(o => o.shopId === r[1] && o.no === Number(r[2]));
    const code = String(url.searchParams.get('code') || '');
    if (!order || !order.code || !safeEqual(code, order.code)) throw new HttpError(404, 'Order not found', 'no_order');
    if (order.pay !== 'upi') throw new HttpError(400, 'This order is paid at the counter');
    order.paidClaim = true; save();
    return send(res, 200, { ok: true });
  }

  // ----- one order: owner changes status -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})\/orders\/(\d+)$/)) && m === 'PATCH') {
    authShop(req, r[1]);
    const order = db.orders.find(o => o.shopId === r[1] && o.no === Number(r[2]));
    if (!order) throw new HttpError(404, 'Order not found');
    const body = await readJson(req);
    if (body.paid === true) { order.paidOk = true; save(); return send(res, 200, { ok: true }); }
    if (!['wait', 'done'].includes(body.status)) throw new HttpError(400, 'Bad status');
    order.status = body.status;
    if (order.status === 'done') { order.doneAt = Date.now(); removeFile(order); }   // customer file is deleted after the owner confirms it is printed
    else delete order.doneAt;
    save();
    return send(res, 200, { ok: true });
  }

  // ----- one order: owner downloads the file -----
  if ((r = p.match(/^\/api\/shops\/([a-f0-9]{8})\/orders\/(\d+)\/file$/)) && m === 'GET') {
    authShop(req, r[1]);
    const order = db.orders.find(o => o.shopId === r[1] && o.no === Number(r[2]));
    if (!order) throw new HttpError(404, 'Order not found');
    if (!order.hasFile) throw new HttpError(410, 'File was deleted after printing', 'gone');
    res.writeHead(200, {
      'Content-Type': FILE_TYPES[order.ext], 'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store', 'Content-Disposition': 'inline'
    });
    return fs.createReadStream(path.join(UPLOADS, order.stored)).pipe(res);
  }

  // ----- admin (you): list shops, activate for 30 days, reset a PIN -----
  if (p.startsWith('/api/admin/')) {
    if (ADMIN_KEY.length < 12) throw new HttpError(404, 'Not found');
    const sent = String(req.headers['x-admin-key'] || '');
    if (!safeEqual(sha(sent), sha(ADMIN_KEY))) { rate('adminfail|' + clientIp(req), 10, 3600e3); throw new HttpError(401, 'Wrong admin key', 'auth'); }
    if (m === 'GET' && p === '/api/admin/shops') {
      const list = Object.values(db.shops).map(s => {
        const os = db.orders.filter(o => o.shopId === s.id && !o.test);
        return { id: s.id, name: s.name, mobile: s.mobile, createdAt: s.createdAt, activeUntil: s.activeUntil || 0, active: isActive(s),
          orders: os.length, revenue: os.reduce((n, o) => n + o.price, 0), lastOrderAt: os.length ? os[os.length - 1].createdAt : 0 };
      }).sort((a, b) => b.createdAt - a.createdAt);
      return send(res, 200, { shops: list, monthlyFee: MONTHLY_FEE });
    }
    if ((r = p.match(/^\/api\/admin\/shops\/([a-f0-9]{8})\/(activate|deactivate|pin|delete)$/)) && m === 'POST') {
      const s = db.shops[r[1]]; if (!s) throw new HttpError(404, 'Shop not found', 'no_shop');
      const b = await readJson(req);
      if (r[2] === 'activate') {
        const days = Math.floor(Number(b.days));
        if (!(days >= 1 && days <= 3650)) throw new HttpError(400, 'Days must be 1 to 3650');
        s.activeUntil = Math.max(Date.now(), s.activeUntil || 0) + days * DAY;
      } else if (r[2] === 'deactivate') s.activeUntil = 0;
      else if (r[2] === 'pin') { setPin(s, cleanPin(b.pin)); s.tokens = []; loginFails.delete(s.mobile); }
      else {
        db.orders.filter(o => o.shopId === s.id).forEach(removeFile);
        db.orders = db.orders.filter(o => o.shopId !== s.id); delete db.shops[s.id];
      }
      save();
      return send(res, 200, { ok: true });
    }
  }

  throw new HttpError(404, 'Not found');
}

/* ---------- the page ---------- */
function baseUrl(req) {
  if (PUBLIC_URL) return PUBLIC_URL;
  const host = String(req.headers.host || 'localhost').replace(/[^\w.:-]/g, '');
  return (TRUST_PROXY ? 'https' : 'http') + '://' + host;
}
const SECURE_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' };
function html(res, code, body, extra) {
  res.writeHead(code, Object.assign({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }, SECURE_HEADERS, extra || {}));
  res.end(body);
}
function legalPage(title, body) {
  const contact = [CONTACT_PHONE && ('Phone: ' + CONTACT_PHONE), CONTACT_EMAIL && ('Email: ' + CONTACT_EMAIL)].filter(Boolean).join(' &middot; ') || 'Please use the contact details on our home page.';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} - Paperzo</title><meta name="robots" content="index,follow">
<style>body{font-family:Inter,system-ui,Arial,sans-serif;max-width:720px;margin:0 auto;padding:28px 18px;color:#0F172A;line-height:1.65;background:#F1F5F9}
h1{font-family:Poppins,Inter,Arial,sans-serif;color:#1E3A8A}h2{font-size:19px;margin-top:28px;color:#1E40AF}a{color:#1E40AF}.top{margin-bottom:20px;font-weight:700}
.card{background:#fff;border-radius:18px;padding:8px 26px 26px;box-shadow:0 8px 30px rgba(30,64,175,.08)}footer{text-align:center;color:#64748B;margin-top:26px;font-size:14px}</style></head>
<body><div class="top"><a href="/">&larr; Paperzo</a></div><div class="card"><h1>${title}</h1><p>Last updated: December 2026</p>${body}
<h2>Contact</h2><p>${contact}</p></div><footer>Created by Rajveer</footer></body></html>`;
}
const PRIVACY = `<h2>What Paperzo is</h2><p>Paperzo lets customers of print and photocopy shops send files to a shop by scanning a QR code.</p>
<h2>What we collect</h2><ul><li><b>Shop owners:</b> shop name, logo, mobile number, print prices, optional cost figures, and a 4 digit PIN (stored only as a salted hash, never as plain text).</li>
<li><b>Customers:</b> the file they send for printing, and the print choices (pages, colour, copies, paper size). We do not ask customers for their name or phone number.</li></ul>
<h2>How long we keep files</h2><p>A customer's file is deleted as soon as the shop marks the order as printed. A file that is never printed is deleted after 72 hours. Order totals (without the file) are kept so the shop can see its monthly reports.</p>
<h2>How we use data</h2><p>Only to run the service: to show the order to the right shop, to calculate prices, and to show reports to the shop owner. We do not sell personal data and we do not show ads inside the service.</p>
<h2>Who can see your data</h2><p>A customer's file can be opened only by the owner of the shop it was sent to. Our hosting provider stores the data on its servers on our behalf.</p>
<h2>Your choices</h2><p>Shop owners can ask us to delete their shop and all its data at any time. Customers can ask the shop to delete a file early. Use the contact details below.</p>
<p><i>This page is a simple plain-language policy. Have it checked by a lawyer before you rely on it.</i></p>`;
const TERMS = `<h2>The service</h2><p>Paperzo gives print shops a page where customers can send files, and a dashboard where the shop sees and prints them.</p>
<h2>Shop owners</h2><ul><li>A shop is switched on after Paperzo receives the monthly fee, and stays on for the days paid for.</li>
<li>You are responsible for keeping your PIN private and for the prices you set.</li>
<li>You are responsible for what you print. Do not print illegal material.</li>
<li>Payments from customers for printing are between the customer and the shop.</li></ul>
<h2>Customers</h2><p>Send only files you have the right to print. The shop decides whether to print your file and the shop sets the price.</p>
<h2>No guarantees</h2><p>We work to keep Paperzo running, but we cannot promise it will never be down. We are not responsible for losses caused by downtime, wrong files, or wrong prices.</p>
<h2>Fees and refunds</h2><p>The monthly fee is shown to the owner before paying. Fees already paid for days used are not refunded. If the service does not work for you, contact us and we will try to fix it or return the fee for the unused period.</p>
<p><i>This page is a simple plain-language draft. Have it checked by a lawyer before you rely on it.</i></p>`;

function servePage(req, res, p) {
  if (p === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
  if (p === '/robots.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/\nSitemap: ' + baseUrl(req) + '/sitemap.xml\n');
  }
  if (p === '/sitemap.xml') {
    const b = baseUrl(req);
    res.writeHead(200, { 'Content-Type': 'application/xml' });
    return res.end('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
      ['/', '/privacy', '/terms'].map(u => '  <url><loc>' + b + u + '</loc></url>').join('\n') + '\n</urlset>\n');
  }
  if (p === '/privacy') return html(res, 200, legalPage('Privacy Policy', PRIVACY));
  if (p === '/terms') return html(res, 200, legalPage('Terms of Use', TERMS));
  const file = p === '/admin' ? 'admin.html' : (p === '/' || p === '/index.html') ? 'index.html' : null;
  if (!file) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
  fs.readFile(path.join(ROOT, 'public', file), 'utf8', (err, data) => {
    if (err) { res.writeHead(500, { 'Content-Type': 'text/plain' }); return res.end('Page missing'); }
    html(res, 200, data.split('%%BASE%%').join(baseUrl(req)), file === 'admin.html' ? { 'X-Robots-Tag': 'noindex, nofollow' } : {});
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    return servePage(req, res, url.pathname);
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message, code: e.code });
    console.error(e);
    send(res, 500, { error: 'Something went wrong on the server' });
  }
});

// orders older than KEEP_ORDER_DAYS: keep only the daily totals, so the database stays small
function archiveOldOrders() {
  const cutoff = Date.now() - KEEP_ORDER_DAYS * DAY;
  let changed = false;
  const keep = [];
  db.orders.forEach(o => {
    if (o.createdAt >= cutoff) { keep.push(o); return; }
    changed = true;
    removeFile(o);
    const shop = db.shops[o.shopId];
    if (!shop || o.test) return;
    if (!shop.archive) shop.archive = {};
    const p = dayParts(o.createdAt, 330);
    const k = p.y + '-' + String(p.m).padStart(2, '0') + '-' + String(p.d).padStart(2, '0');
    const a = shop.archive[k] || (shop.archive[k] = { orders: 0, pages: 0, colour: 0, bw: 0, revenue: 0, cost: 0 });
    const pg = o.pages * o.copies; a.orders++; a.pages += pg; if (o.colour === 'colour') a.colour += pg; else a.bw += pg;
    a.revenue += o.price; a.cost = Math.round((a.cost + (typeof o.cost === 'number' ? o.cost : calcCost(shop, o))) * 100) / 100;
  });
  if (changed) db.orders = keep;
  return changed;
}
if (archiveOldOrders()) save();

// every hour: delete files that were never printed
setInterval(() => {
  const cutoff = Date.now() - KEEP_UNPRINTED_HOURS * 3600 * 1000;
  let changed = false;
  db.orders.forEach(o => { if (o.hasFile && o.createdAt < cutoff) { removeFile(o); changed = true; } });
  if (archiveOldOrders()) changed = true;
  if (changed) save();
}, 3600 * 1000).unref();

server.listen(PORT, () => {
  console.log('Paperzo is running on http://localhost:' + PORT);
  console.log('Data folder: ' + DATA);
  console.log(ADMIN_KEY.length >= 12 ? 'Admin page is ON: /admin' : 'Admin page is OFF. Set ADMIN_KEY (12+ letters) to turn it on.');
  console.log(TRIAL_DAYS ? 'New shops get ' + TRIAL_DAYS + ' free days.' : 'New shops stay locked until you activate them.');
  if (DEMO_PAYMENT) console.log('NOTE: demo payment mode. Orders are accepted without real payment.');
  else console.log('Payment mode: orders are refused until verifyPayment() is completed.');
});
