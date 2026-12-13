'use strict';
/*
 * Табло «Пирамида» — сервер.
 * Переменные окружения:
 *   PORT            порт (по умолчанию 8080)
 *   ADMIN_PASSWORD  пароль оператора (обязательно задайте!)
 *   SESSION_SECRET  секрет для подписи входа (необязательно)
 *   DATABASE_URL    postgresql://user:pass@host:5432/db?sslmode=require — постоянное хранение (рекомендуется)
 *   DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME, DB_SSLMODE — то же самое отдельными переменными
 *   DATABASE_CA     содержимое root.crt (необязательно, для проверки сертификата базы)
 *   DATA_DIR        папка для файлового хранения, если базы нет (по умолчанию ./data)
 *   PULSOID_CLIENT_ID  client_id приложения Pulsoid (пульс игроков, тариф ULTRA); можно задать и в админке
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = +process.env.PORT || 8080;
const PASSWORD = process.env.ADMIN_PASSWORD || 'admin';
const SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('tablo:' + PASSWORD).digest('hex');
const PUB = path.join(__dirname, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const MAX_BODY = 8 * 1024 * 1024;
const MAX_MEDIA = 40 * 1024 * 1024; // картинка или видео для заставки перерыва

/* ===================== storage ===================== */
const store = { kind: 'file', ready: null };
let mem = {};
function dbConfig() {
  const env = process.env;
  let cfg, sslmode;
  if (env.DATABASE_URL) {
    // sslmode / sslrootcert из строки убираем: pg иначе перекрывает ими наши настройки SSL
    const u = new URL(env.DATABASE_URL.trim());
    sslmode = u.searchParams.get('sslmode') || (u.searchParams.get('ssl') === 'true' ? 'require' : null);
    for (const k of ['sslmode', 'ssl', 'sslrootcert', 'sslcert', 'sslkey', 'uselibpqcompat']) u.searchParams.delete(k);
    cfg = { connectionString: u.toString() };
  } else if (env.DB_HOST) {
    // отдельные переменные — удобно, если в пароле есть символы вроде @ # / ?
    cfg = { host: env.DB_HOST, port: +env.DB_PORT || 5432, user: env.DB_USER, password: env.DB_PASSWORD, database: env.DB_NAME || 'default_db' };
    sslmode = env.DB_SSLMODE || null;
  } else return null;
  if (env.DB_SSLMODE) sslmode = env.DB_SSLMODE;
  if (sslmode && sslmode !== 'disable') {
    // Корневой сертификат Timeweb: содержимое root.crt в DATABASE_CA или путь к файлу в PGSSLROOTCERT
    let ca = env.DATABASE_CA ? env.DATABASE_CA.replace(/\\n/g, '\n') : null;
    if (!ca && env.PGSSLROOTCERT && fs.existsSync(env.PGSSLROOTCERT)) ca = fs.readFileSync(env.PGSSLROOTCERT, 'utf8');
    cfg.ssl = ca ? { ca, rejectUnauthorized: true, checkServerIdentity: sslmode === 'verify-full' ? undefined : () => undefined } : { rejectUnauthorized: false };
  } else cfg.ssl = false;
  return cfg;
}
const DB = dbConfig();
if (DB) {
  const { Pool } = require('pg');
  const pool = new Pool({ ...DB, max: 5, connectionTimeoutMillis: 15000 });
  pool.on('error', e => console.error('DB pool error:', e.message));
  store.kind = 'postgres';
  store.ready = (async () => {
    await pool.query('CREATE TABLE IF NOT EXISTS tablo_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated TIMESTAMPTZ DEFAULT now())');
    const r = await pool.query('SELECT k, v FROM tablo_kv');
    for (const row of r.rows) { try { mem[row.k] = JSON.parse(row.v); } catch (e) {} }
  })();
  const pending = new Map(); let timer = null;
  store.flush = async () => {
    timer = null; const items = [...pending]; pending.clear();
    for (const [k, del] of items) {
      try {
        if (del || mem[k] === undefined) await pool.query('DELETE FROM tablo_kv WHERE k=$1', [k]);
        else await pool.query('INSERT INTO tablo_kv(k,v,updated) VALUES($1,$2,now()) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v, updated=now()', [k, JSON.stringify(mem[k])]);
      } catch (e) { console.error('DB write failed', k, e.message); pending.set(k, del); }
    }
  };
  store.mark = (k, del) => { pending.set(k, !!del); if (!timer) timer = setTimeout(store.flush, 400); };
} else {
  const file = path.join(DATA_DIR, 'tablo.json');
  store.ready = (async () => {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    try { mem = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { mem = {}; }
  })();
  let timer = null;
  store.flush = async () => {
    timer = null;
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(mem)); fs.renameSync(tmp, file);
  };
  store.mark = () => { if (!timer) timer = setTimeout(store.flush, 500); };
}
const get = (k, d) => (mem[k] === undefined ? d : mem[k]);
const set = (k, v) => { mem[k] = v; store.mark(k, false); };
const del = (k) => { delete mem[k]; store.mark(k, true); };

/* ===================== helpers ===================== */
const uid = (n = 8) => crypto.randomBytes(n).toString('base64url').replace(/[^a-zA-Z0-9]/g, '').slice(0, n + 2) || uid(n);
const sign = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('base64url');
// роль в подписанной сессии: «a» — администратор, «c-<клуб>-<версия пароля>» — клуб
function makeToken(tag = 'a') { const p = Date.now().toString(36) + '.' + uid(6) + '.' + tag; return p + '.' + sign(p); }
function checkToken(t) {
  if (!t) return null;
  const i = t.lastIndexOf('.'); if (i < 0) return null;
  const p = t.slice(0, i), s = t.slice(i + 1);
  const exp = sign(p);
  if (s.length !== exp.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(exp))) return null;
  const parts = p.split('.'), ts = parseInt(parts[0], 36);
  if (!(Date.now() - ts < 1000 * 60 * 60 * 24 * 60)) return null; // 60 дней
  const tag = parts[2] || 'a'; // старые сессии (до клубов) — администратор
  if (tag === 'a') return { role: 'admin' };
  const m = /^c-([\w]+)-(\d+)$/.exec(tag); if (!m) return null;
  const c = clubById(m[1]); if (!c || String(c.ver || 0) !== m[2]) return null; // клуб удалён или сменили пароль
  return { role: 'club', club: c.id };
}
function cookies(req) {
  const o = {}; (req.headers.cookie || '').split(';').forEach(c => { const i = c.indexOf('='); if (i > 0) o[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim()); });
  return o;
}
const sess = (req) => checkToken(cookies(req).sid);
const authed = (req) => !!sess(req);
const isAdmin = (req) => { const x = sess(req); return !!x && x.role === 'admin'; };
// клуб, с данными которого работает запрос: у клуба — свой, у администратора — выбранный в админке (cookie «as»)
function clubOf(req) {
  const x = sess(req); if (!x) return null;
  if (x.role === 'club') return x.club;
  const a = cookies(req).as; return a && clubById(a) ? a : MAIN;
}
// писать в стол может администратор или клуб, которому стол принадлежит
const canTable = (req, id) => { const x = sess(req); return !!x && (x.role === 'admin' || tableClub.get(id) === x.club); };
function send(res, code, body, type = 'application/json; charset=utf-8', extra = {}) {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...extra });
  res.end(data);
}
const json = (res, body, code = 200) => send(res, code, body);
function readBody(req) {
  return new Promise((ok, no) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > MAX_BODY) { no(new Error('too big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { ok(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { no(e); } });
    req.on('error', no);
  });
}
function readRaw(req, max) {
  return new Promise((ok, no) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > max) { no(new Error('too big')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => ok(Buffer.concat(chunks)));
    req.on('error', no);
  });
}
const MIME = { '.webp': 'image/webp', '.jpg': 'image/jpeg', '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.woff2': 'font/woff2', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
function serveFile(res, rel, cache) {
  const f = path.normalize(path.join(PUB, rel));
  if (!f.startsWith(PUB)) return send(res, 404, 'Not found', 'text/plain');
  fs.readFile(f, (e, d) => {
    if (e) return send(res, 404, 'Not found', 'text/plain');
    res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'Cache-Control': cache ? 'public, max-age=604800' : 'no-cache' });
    res.end(d);
  });
}
const clean = (s, n = 80) => String(s == null ? '' : s).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n);
function savePhoto(dataUrl) {
  const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl || '');
  if (!m) return null;
  if (m[2].length > 6 * 1024 * 1024) return null;
  const id = uid(10); set('photo:' + id, { t: m[1], b: m[2] }); return id;
}

const INFO_KEYS = ['country', 'city', 'age', 'height', 'rank', 'club', 'cue'];
function setInfo(pl, b) { for (const k of INFO_KEYS) if (b[k] != null) pl[k] = clean(b[k], 60); }

function broadcastPoll(id) {
  const pl = get('poll:' + id, { open: false, votes: {} }), cnt = [0, 0];
  for (const v of Object.values(pl.votes)) cnt[v]++;
  const msg = JSON.stringify({ type: 'poll', open: pl.open, a: cnt[0], b: cnt[1], total: cnt[0] + cnt[1] });
  for (const c of clients) if (c.table === id && c.readyState === 1) c.send(msg);
}

function sidCookie(req, tag) {
  const secure = (req.headers['x-forwarded-proto'] || '').includes('https') ? '; Secure' : '';
  return [`sid=${makeToken(tag)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${60 * 60 * 24 * 60}${secure}`, 'as=; Path=/; Max-Age=0'];
}
/* login rate limit */
const tries = new Map();
function limited(ip, max = 10) {
  const now = Date.now(), t = (tries.get(ip) || []).filter(x => now - x < 10 * 60 * 1000);
  tries.set(ip, t); return t.length >= max;
}

/* ===================== клубы ===================== */
// данные первого клуба (ваш) лежат под прежними ключами — ссылки и история не меняются; у других клубов — с приставкой c:<id>:
const MAIN = 'main';
const K = (club, k) => (club === MAIN ? k : 'c:' + club + ':' + k);
const clubs = () => get('clubs', []);
const clubById = (id) => clubs().find(c => c.id === id);
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 32).toString('base64');
function setPw(c, pw) { c.salt = uid(12); c.hash = hashPw(pw, c.salt); c.ver = (c.ver || 0) + 1; }
function checkPw(c, pw) {
  if (!c.hash || !c.salt) return false;
  const a = Buffer.from(hashPw(pw, c.salt)), b = Buffer.from(c.hash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const pubClub = (c) => ({ wait: get('orders', []).filter(o => o.club === c.id && o.status === 'wait').length, id: c.id, name: c.name, login: c.login || '', tz: c.tz || 'Europe/Moscow', forever: !!c.forever, created: c.created, tables: tablesOf(c.id).length, self: !!c.self, phone: c.phone || '', person: c.person || '', city: c.city || '' });

// новый клуб: из админки или самостоятельная регистрация (self). Возвращает клуб или { error }
function createClub(b, maxTables, self) {
  const list = clubs(), login = clean(b.login, 40).toLowerCase();
  if (!clean(b.name)) return { error: 'Впишите название клуба' };
  if (!/^[a-z0-9_.-]{3,40}$/.test(login)) return { error: 'Логин: латиница, цифры, точка, дефис — от 3 символов' };
  if (login === 'admin' || list.some(c => (c.login || '').toLowerCase() === login)) return { error: 'Такой логин уже занят' };
  if (String(b.password || '').length < 6) return { error: 'Пароль — не короче 6 символов' };
  if (String(b.password).length > 200) return { error: 'Слишком длинный пароль' };
  let id; do id = uid(6).toLowerCase().replace(/[^a-z0-9]/g, ''); while (!id || clubById(id) || id === MAIN);
  const c = { id, name: clean(b.name), login, tz: TZ_OK(clean(b.tz, 60)), created: Date.now() };
  if (self) { c.self = true; c.agreedAt = Date.now(); c.phone = clean(b.phone, 40); c.person = clean(b.person, 60); c.city = clean(b.city, 60); }
  setPw(c, b.password); list.push(c); set('clubs', list);
  const n = Math.max(self ? 1 : 0, Math.min(maxTables, parseInt(b.tables) || 0)), tl = [];
  for (let k = 1; k <= n; k++) { indexTables(); tl.push({ id: newTableId(), name: 'Стол ' + k, createdAt: Date.now() }); tl.forEach(t => tableClub.set(t.id, id)); }
  setTables(id, tl);
  return c;
}
function TZ_OK(tz) { try { if (tz) { new Intl.DateTimeFormat('en', { timeZone: tz }); return tz; } } catch (e) {} return 'Europe/Moscow'; }
// настройки регистрации: открыта ли, сколько пробных дней и какого тарифа
function regCfg() { const st = get('settings', {}); return { open: st.regOpen !== false, trialDays: Math.max(0, Math.min(14, parseInt(st.trialDays) || 0)), trialTier: TIERS.includes(st.trialTier) ? st.trialTier : 'pro' }; }

/* ===================== тарифы по дням ===================== */
// цена за один стол на один игровой день; у ULTRA — пакетная скидка по числу столов в день и +5 п.п. за заказ на 2+ дня
// ULTRA PLUS = ULTRA + комментатор; скидки ULTRA действуют только на часть ULTRA, комментатор (COMM) — всегда полной ценой
const TIERS = ['basic', 'pro', 'ultra', 'uplus'];
const COMM = 7000;
const PRICE = { basic: 2500, pro: 5000, ultra: 20000, uplus: 20000 + COMM };
const PRO_TIERS = ['pro', 'ultra', 'uplus'];
const ultraDisc = (n) => (n >= 4 ? 20 : n === 3 ? 15 : n === 2 ? 10 : 0);
function priceOf(items) {
  let sum = 0; const uDays = new Map();
  for (const it of items) {
    if (it.tier === 'ultra' || it.tier === 'uplus') uDays.set(it.date, (uDays.get(it.date) || 0) + 1); else sum += PRICE[it.tier] || 0;
    if (it.tier === 'uplus') sum += COMM; // комментатор — без скидки
  }
  const extra = uDays.size >= 2 ? 5 : 0; let full = 0, uSum = 0;
  for (const n of uDays.values()) { const f = n * PRICE.ultra; full += f; uSum += Math.round(f * (100 - ultraDisc(n) - extra) / 100); }
  return { sum: sum + uSum, full: sum + full, save: full - uSum };
}
// игровой день — с 6:00 до 6:00 по местному времени клуба
const DAY_SHIFT = 6 * 3600 * 1000;
function gameDay(tz, t = Date.now()) {
  try { return new Intl.DateTimeFormat('en-CA', { timeZone: tz || 'Europe/Moscow', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(t - DAY_SHIFT)); }
  catch (e) { return new Date(t + 3 * 3600 * 1000 - DAY_SHIFT).toISOString().slice(0, 10); }
}
const daysOf = (club) => get(K(club, 'days'), {}); // { стол: { 'ГГГГ-ММ-ДД': тариф } }
function tierOf(tableId) {
  const club = tableClub.get(tableId), c = club && clubById(club); if (!c) return null;
  if (c.forever) return 'ultra';
  return (daysOf(club)[tableId] || {})[gameDay(c.tz)] || null;
}
function planOf(tableId) {
  const club = tableClub.get(tableId), c = club && clubById(club), tier = tierOf(tableId);
  return { tier, forever: !!(c && c.forever), day: c ? gameDay(c.tz) : null, contacts: tier ? undefined : contacts() };
}
// куда клуб пишет, чтобы оплатить: из админки «Контакты»; если пусто — телефон и почта оператора
const CONTACT_KEYS = ['tg', 'wa', 'max', 'vk', 'phone', 'email'];
const DEFAULT_CONTACTS = { phone: '+7 918 075-75-76', email: 'shop@abramov.shop' };
function contacts() {
  const st = get('settings', {}), o = {};
  for (const k of CONTACT_KEYS) o[k] = st[k] || '';
  if (!CONTACT_KEYS.some(k => o[k])) Object.assign(o, DEFAULT_CONTACTS);
  return o;
}
// ближайшие оплаченные дни стола (для кабинета клуба)
function upcoming(club, tableId) {
  const c = clubById(club); if (!c || c.forever) return [];
  const today = gameDay(c.tz), d = daysOf(club)[tableId] || {};
  return Object.keys(d).filter(k => k >= today).sort().slice(0, 14).map(k => ({ date: k, tier: d[k] }));
}
function applyDays(club, items, clear) {
  const all = daysOf(club);
  for (const it of items) { const m = all[it.table] || (all[it.table] = {}); if (clear) delete m[it.date]; else m[it.date] = it.tier; if (!Object.keys(m).length) delete all[it.table]; }
  set(K(club, 'days'), all);
  for (const id of new Set(items.map(i => i.table))) pushPlan(id);
}
function cleanItems(club, list) {
  const mine = new Set(tablesOf(club).map(t => t.id)), out = [], seen = new Set();
  for (const it of Array.isArray(list) ? list : []) {
    const table = String(it.table || ''), date = String(it.date || ''), tier = String(it.tier || '');
    if (!mine.has(table) || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !TIERS.includes(tier) || seen.has(table + date)) continue;
    seen.add(table + date); out.push({ table, date, tier });
  }
  return out.slice(0, 2000);
}

/* ===================== tables & live state ===================== */
const tablesOf = (club) => get(K(club, 'tables'), []);
const tableClub = new Map(); // id стола -> id клуба
function indexTables() { tableClub.clear(); for (const c of clubs()) for (const t of tablesOf(c.id)) tableClub.set(t.id, c.id); }
function setTables(club, list) { set(K(club, 'tables'), list); indexTables(); }
function newTableId() { let id; do id = uid(6).toLowerCase(); while (tableClub.has(id)); return id; }
const tableById = (id) => { const c = tableClub.get(id); return c ? tablesOf(c).find(t => t.id === id) : undefined; };
const live = new Map(); // id -> {state, rev, el, at}
function liveOf(id) {
  if (!live.has(id)) { const s = get('state:' + id, null); live.set(id, s ? s : { state: null, rev: 0, el: 0, at: Date.now() }); }
  return live.get(id);
}
function elNow(L) { return L.state && L.state.clock && L.state.clock.running ? L.el + (Date.now() - L.at) : L.el; }
function snapshot(id) { const L = liveOf(id); return { type: 'state', rev: L.rev, state: L.state, el: elNow(L), age: Date.now() - L.at, serverTime: Date.now(), plan: planOf(id) }; }
// тариф стола поменялся (оплата, конец игрового дня) — сообщить всем экранам этого стола
const lastTier = new Map();
function pushPlan(id) {
  const pl = planOf(id); lastTier.set(id, pl.tier);
  const msg = JSON.stringify({ type: 'plan', plan: pl });
  for (const c of clients) if (c.table === id && c.readyState === 1) c.send(msg);
}
setInterval(() => { const ids = new Set(); for (const c of clients) ids.add(c.table); for (const id of ids) if (lastTier.get(id) !== tierOf(id)) pushPlan(id); }, 30000);
function putState(id, state, el, from) {
  const L = liveOf(id);
  L.state = state; L.rev++; L.el = +el || 0; L.at = Date.now();
  set('state:' + id, L);
  const msg = JSON.stringify(snapshot(id));
  for (const c of clients) if (c.table === id && c !== from && c.readyState === 1) c.send(msg);
  pulseSoon();
  return L.rev;
}

/* ===================== пульс игроков (Pulsoid, тариф ULTRA) ===================== */
// Игрок один раз привязывает свой аккаунт Pulsoid (QR с пульта → «Разрешить»), токен хранится на сервере.
// Пока на столе ULTRA, включена галочка «Пульс» и открыто хоть одно табло — сервер держит WebSocket к Pulsoid
// и раз в секунду рассылает пульс экранам этого стола. Токены клиентам не отдаются.
const { WebSocket: WSClient } = require('ws');
const PULSOID_AUTH = (process.env.PULSOID_AUTH || 'https://pulsoid.net').replace(/\/$/, '');
const PULSOID_API = (process.env.PULSOID_API || 'https://dev.pulsoid.net').replace(/\/$/, '');
const PULSOID_WS = (process.env.PULSOID_WS || PULSOID_API.replace(/^http/, 'ws')).replace(/\/$/, '');
const ULTRA_TIERS = ['ultra', 'uplus'];
const PULSOID_DEFAULT_CLIENT = '12e7bd94-91ab-4ecc-b301-4c1b773f8cee'; // приложение «Billiard Base» на pulsoid.net (Client ID не секретный)
const pulseClient = () => (process.env.PULSOID_CLIENT_ID || get('settings', {}).pulsoidClient || PULSOID_DEFAULT_CLIENT).trim();
const pulseLinks = (club) => get(K(club, 'pulse'), []);
const clubUltra = (club) => { const c = clubById(club); return !!c && (c.forever || tablesOf(club).some(t => ULTRA_TIERS.includes(tierOf(t.id)))); };
const hrConn = new Map(); // 'клуб:привязка' -> {ws, bpm, at, fails, timer, token}
const hrStat = new Map(); // стол -> [{name, sum, n, max}, ...] — средний и максимальный пульс за встречу
function pulseNeed() { // какие привязки нужны прямо сейчас: стол ULTRA, галочка «Пульс», открыт хотя бы один экран
  const need = new Map(), open = new Set(); for (const c of clients) if (c.readyState === 1) open.add(c.table);
  for (const id of open) {
    const L = live.get(id), st = L && L.state; if (!st || !(st.cfg && st.cfg.pulse) || !ULTRA_TIERS.includes(tierOf(id))) continue;
    const club = tableClub.get(id);
    for (const pl of (st.players || []).slice(0, 2)) if (pl && pl.pulse) { const key = club + ':' + pl.pulse; if (!need.has(key)) need.set(key, []); need.get(key).push(id); }
  }
  return need;
}
function hrOpen(key) {
  const [club, lid] = key.split(':'), link = pulseLinks(club).find(l => l.id === lid);
  if (!link || link.bad) return;
  const c = hrConn.get(key) || { bpm: null, at: 0, fails: 0 }; hrConn.set(key, c);
  if (c.ws || c.timer) return;
  const ws = new WSClient(PULSOID_WS + '/api/v1/data/real_time?access_token=' + encodeURIComponent(link.token)); c.ws = ws;
  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch (e) { return; }
    const bpm = m && m.data ? +m.data.heart_rate : +m; if (!(bpm > 20 && bpm < 250)) return;
    c.bpm = Math.round(bpm); c.at = Date.now(); c.fails = 0;
    for (const id of pulseNeed().get(key) || []) pushHR(id);
  });
  ws.on('unexpected-response', (req, res) => { // 401/403 — игрок отозвал доступ или токен устарел
    if (res.statusCode === 401 || res.statusCode === 403) { const list = pulseLinks(club), l = list.find(x => x.id === lid); if (l) { l.bad = true; set(K(club, 'pulse'), list); } }
  });
  ws.on('error', () => {});
  ws.on('close', () => {
    c.ws = null; if (!pulseNeed().has(key)) return;
    c.fails++; c.timer = setTimeout(() => { c.timer = null; pulseSync(); }, Math.min(30000, 1000 * 2 ** Math.min(c.fails, 5)));
  });
}
function pulseSync() {
  const need = pulseNeed();
  for (const key of need.keys()) hrOpen(key);
  for (const [key, c] of hrConn) if (!need.has(key)) { if (c.timer) clearTimeout(c.timer); if (c.ws) try { c.ws.close(); } catch (e) {} hrConn.delete(key); }
}
let pulseT = null;
function pulseSoon() { if (!pulseT) pulseT = setTimeout(() => { pulseT = null; pulseSync(); }, 300); }
setInterval(pulseSync, 10000);
function hrOf(id) { // пульс игроков стола для экранов: [{bpm, avg, max} | null, ...]
  const L = live.get(id), st = L && L.state; if (!st || !(st.cfg && st.cfg.pulse) || !ULTRA_TIERS.includes(tierOf(id))) return [null, null];
  const club = tableClub.get(id), ps = (st.players || []).slice(0, 2), stat = hrStat.get(id) || [];
  const fr = ps.reduce((a, p) => a + (+(p && p.frames) || 0), 0);
  return [0, 1].map(i => {
    const pl = ps[i], c = pl && pl.pulse && hrConn.get(club + ':' + pl.pulse);
    if (!c || !c.bpm || Date.now() - c.at > 8000) return null;
    let s = stat[i]; if (!s || s.name !== pl.name || (fr === 0 && s.fr > 0)) s = stat[i] = { name: pl.name, sum: 0, n: 0, max: 0, last: 0, fr };
    if (c.at !== s.last) { s.last = c.at; s.sum += c.bpm; s.n++; s.max = Math.max(s.max, c.bpm); } s.fr = fr;
    hrStat.set(id, stat);
    return { bpm: c.bpm, avg: Math.round(s.sum / s.n), max: s.max };
  });
}
function pushHR(id) {
  const msg = JSON.stringify({ type: 'hr', hr: hrOf(id) });
  for (const c of clients) if (c.table === id && c.readyState === 1) c.send(msg);
}
// привязка аккаунта игрока: OAuth 2 Device Authorization Flow (QR → игрок жмёт «Разрешить» в Pulsoid)
const pulseFlows = new Map(); // id -> {club, name, playerId, status, link, ...}
async function pulseForm(url, data) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(data).toString() });
  let j = {}; try { j = await r.json(); } catch (e) {} return { ok: r.ok, status: r.status, j };
}
async function pulseValidate(token) {
  const r = await fetch(PULSOID_API + '/api/v1/token/validate', { headers: { Authorization: 'Bearer ' + token } });
  if (!r.ok) return null; const j = await r.json().catch(() => null);
  return j && (j.scopes || []).includes('data:heart_rate:read') ? j : null;
}
function pulseSave(club, name, playerId, token, profile) {
  const list = pulseLinks(club); let l = profile && list.find(x => x.profile === profile);
  if (!l) { l = { id: uid(6), at: Date.now() }; list.push(l); }
  Object.assign(l, { name: clean(name, 60) || l.name || 'Игрок', playerId: playerId || l.playerId || null, token, profile: profile || l.profile || null, bad: false, at: Date.now() });
  set(K(club, 'pulse'), list); return l;
}
const pubLink = (club, l) => { const c = hrConn.get(club + ':' + l.id); return { id: l.id, name: l.name, playerId: l.playerId, at: l.at, bad: !!l.bad, bpm: c && c.bpm && Date.now() - c.at < 8000 ? c.bpm : null }; };
async function pulseStart(club, name, playerId) {
  const r = await pulseForm(PULSOID_AUTH + '/oauth2/device_authorization', { client_id: pulseClient(), scope: 'data:heart_rate:read' });
  if (!r.ok || !r.j.device_code) throw new Error('Pulsoid не ответил (' + r.status + ')');
  const f = { id: uid(10), club, name, playerId, status: 'wait', url: r.j.verification_uri_complete || r.j.verification_uri, until: Date.now() + (r.j.expires_in || 600) * 1000 };
  pulseFlows.set(f.id, f);
  const every = Math.max(2, +r.j.interval || 3) * 1000;
  const poll = async () => {
    if (f.status !== 'wait') return;
    if (Date.now() > f.until) { f.status = 'expired'; return; }
    try {
      const t = await pulseForm(PULSOID_AUTH + '/oauth2/token', { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: r.j.device_code, client_id: pulseClient() });
      if (t.ok && t.j.access_token) {
        const v = await pulseValidate(t.j.access_token);
        const l = pulseSave(club, name, playerId, t.j.access_token, v && v.profile_id);
        f.status = 'ok'; f.link = pubLink(club, l); pulseSoon(); return;
      }
      const e = t.j.error;
      if (e === 'invalid_grant') { f.status = /grant/.test(t.j.error_description || '') && !/already/.test(t.j.error_description || '') ? 'denied' : 'error'; return; }
      if (e === 'expired_token') { f.status = 'expired'; return; }
    } catch (e) {}
    setTimeout(poll, every);
  };
  setTimeout(poll, every);
  setTimeout(() => pulseFlows.delete(f.id), 20 * 60 * 1000);
  return f;
}

/* ===================== matches ===================== */
const STAT_KEYS = ['frames', 'balls', 'foreign', 'own', 'luck', 'best', 'attacks', 'safeties', 'safFail', 'fouls', 'time', 'shots', 'breaks', 'breaksOk', 'fpts'];
function matchFrom(tableId, st, rs) {
  const t = tableById(tableId) || { name: '' };
  const players = (st.players || []).slice(0, 2).map(p => {
    const o = { name: clean(p.name), playerId: p.playerId || null, photoId: ((/\/photos\/([\w-]+)\.jpg/.exec(p.photo || '') || [])[1]) || null };
    STAT_KEYS.forEach(k => o[k] = +p[k] || 0); return o;
  });
  const race = +st.raceTo || 0;
  let winner = players.findIndex(p => race && p.frames >= race);
  if (winner < 0 && players.length === 2 && players[0].frames !== players[1].frames) winner = players[0].frames > players[1].frames ? 0 : 1;
  // счёт каждой партии / пирамиды: сыгранные + текущая (в длинной пирамиде)
  const long = st.game === 'long';
  const parts = (Array.isArray(st.frameLog) ? st.frameLog : []).slice(0, 300).map(f => ({ a: +f.a || 0, b: +f.b || 0, k: f.k === 'cut' ? 'cut' : (long ? 'full' : undefined) }));
  if (long && st.fs && Array.isArray(st.fs.sc) && players.length === 2) {
    const a = players[0].frames - (+st.fs.sc[0] || 0), b = players[1].frames - (+st.fs.sc[1] || 0);
    if (a || b) parts.push({ a, b, k: st.rk === 'cut' ? 'cut' : 'full' });
  }
  // матч на время: победителя решил оператор (или буллиты) — берём из пульта
  let tm = 0, so = null;
  if (rs && +rs.tm > 0) {
    tm = Math.min(600, Math.round(+rs.tm));
    if (rs.w === 0 || rs.w === 1) winner = rs.w;
    if (Array.isArray(rs.so) && rs.so.length === 2) so = rs.so.map(v => Math.max(0, Math.min(99, +v || 0)));
  }
  const o = { id: uid(8), at: Date.now(), tableId, tableName: t.name, title: clean(st.title, 120), subtitle: clean(st.subtitle, 120), raceTo: race, players, winner, game: long ? 'long' : 'classic', parts };
  if (tm) { o.tm = tm; if (so) o.so = so; }
  return o;
}
function csvEscape(v) { v = String(v == null ? '' : v); return /[",;\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }

/* ===================== tournament bracket ===================== */
const normName = (s) => String(s || '').toLowerCase().replace(/ё/g, 'е').replace(/\s+/g, ' ').trim();
const num = (v) => (v === '' || v == null || isNaN(+v) ? null : +v);
function cleanBracket(b) {
  const rounds = (Array.isArray(b && b.rounds) ? b.rounds : []).slice(0, 24).map(r => { const to = raceTo(r && r.to); return {
    name: clean(r && r.name, 40), to,
    side: ['upper', 'lower'].includes(r && r.side) ? r.side : '',
    matches: (Array.isArray(r && r.matches) ? r.matches : []).slice(0, 256).map(m => ({
      no: num(m && m.no), a: clean(m && m.a, 60), b: clean(m && m.b, 60),
      ca: clean(m && m.ca, 3).toLowerCase(), cb: clean(m && m.cb, 3).toLowerCase(),
      sa: num(m && m.sa), sb: num(m && m.sb),
      ta: clean(m && m.ta, 4), tb: clean(m && m.tb, 4),           // «ТП» — техническое поражение
      xa: !!(m && m.xa), xb: !!(m && m.xb),
      seedA: num(m && m.seedA), seedB: num(m && m.seedB),                       // «X» — пустое место (проход без игры)
      wTo: num(m && m.wTo), lTo: num(m && m.lTo),                 // куда идут победитель и проигравший (номер матча)
      table: clean(m && m.table, 30), time: clean(m && m.time, 30),
      fin: m && m.fin != null ? !!m.fin : null, to                 // fin: матч завершён (true/false, null — неизвестно); to — до скольки побед
    }))
  }; });
  const out = { title: clean(b && b.title, 120), rounds, updated: Date.now() };
  const src = b && b.src; const su = src && b4yUrl(src.url);
  if (su) out.src = { url: su, auto: !!src.auto, at: num(src.at) || 0 };
  return out;
}

/* ---- сетка с bill4you.ru по ссылке: берём HTML страницы /tournament/<id>/grid и разбираем матчи ---- */
function b4yUrl(u) { // только bill4you.ru, приводим к странице сетки
  const m = /^(?:https?:\/\/)?(?:www\.)?bill4you\.ru\/([\w-]+)\/tournament\/(\d+)/i.exec(String(u || '').trim());
  return m ? `https://bill4you.ru/${m[1]}/tournament/${m[2]}/grid` : null;
}
const unHtml = (t) => String(t || '').replace(/<[^>]*>/g, ' ').replace(/&nbsp;/g, ' ').replace(/&quot;/g, '"').replace(/&laquo;/g, '«').replace(/&raquo;/g, '»')
  .replace(/&#0?39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
const RN_B = (n) => n === 1 ? 'Финал' : n === 2 ? 'Полуфинал' : n === 4 ? 'Четвертьфинал' : `1/${n} финала`;
function parseB4Y(html) {
  const tm = /<title>([^<]*)<\/title>/i.exec(html), tt = unHtml(tm && tm[1]);
  const q = /«(.+)»/.exec(tt); const title = q ? q[1].trim() : '';
  const groups = []; const idNo = {};
  html.split('new-tournament-grid__round-wrapper').slice(1).forEach((ch) => {
    const h = /<h2 class="title">([\s\S]*?)<\/h2>/.exec(ch);
    const name = unHtml(h && h[1].replace(/<span class="bestof">[\s\S]*?<\/span>/, ''));
    const bo = /<span class="bestof">\s*BO\s*(\d+)/i.exec(ch); const to = boTo(bo ? +bo[1] : 0);
    const byS = {};
    ch.split(/<li id="/).slice(1).forEach((li) => {
      const at = (k) => { const r = new RegExp(k + '="([^"]*)"').exec(li); return r ? r[1] : ''; };
      const cl = /^\d+"\s*class="([^"]*)"/.exec(li), stt = cl ? cl[1] : '';
      const id = at('data-match-id'), side = at('data-grid-side') === 'lower' ? 'lower' : 'upper';
      const noM = /match-item__number">\s*#(\d+)/.exec(li); const no = noM ? +noM[1] : null;
      if (id && no != null) idNo[id] = no;
      const pl = (cls) => {
        const i = li.indexOf('match-item__participant ' + cls); if (i < 0) return {};
        const ends = ['score-details', 'match-item__participant second', 'match-item__info-footer'].map((k) => li.indexOf(k, i + 30)).filter((k) => k > 0);
        const b = li.slice(i, ends.length ? Math.min(...ends) : undefined);
        const nm = /participant__name">([\s\S]*?)<\/span>/.exec(b), sd = /participant__draft">([^<]*)</.exec(b);
        const fl = /flags\/flat\/ico\/([A-Za-z]{2})\./.exec(b), sc = /participant__score[^"]*">([^<]*)</.exec(b);
        const st = unHtml(sc && sc[1]);
        return { name: unHtml(nm && nm[1]), seed: sd && /^\d+$/.test(sd[1].trim()) ? +sd[1].trim() : null,
          x: /participant__unset/.test(b), cc: fl ? fl[1].toLowerCase() : '', s: /^\d+$/.test(st) ? +st : null, t: /тп|т\.п/i.test(st) ? 'ТП' : '' };
      };
      const A = pl('first'), B = pl('second');
      const tb = /match-item__table-name">([^<]*)</.exec(li), dt = /info-header__date">([^<]*)</.exec(li);
      const table = unHtml(tb && tb[1]);
      (byS[side] = byS[side] || []).push({ no, a: A.name || '', b: B.name || '', ca: A.cc || '', cb: B.cc || '', sa: A.s ?? null, sb: B.s ?? null,
        ta: A.t || '', tb: B.t || '', xa: !!A.x, xb: !!B.x, seedA: A.seed ?? null, seedB: B.seed ?? null,
        fin: /finished|canceled/.test(stt), _w: at('data-winner'), _l: at('data-loser'), table: /^стол\s*-?$/i.test(table) ? '' : table, time: unHtml(dt && dt[1]) });
    });
    for (const side of Object.keys(byS)) groups.push({ name, side, to, matches: byS[side] });
  });
  const hasLower = groups.some((g) => g.side === 'lower');
  groups.forEach((g) => {
    if (!hasLower) g.side = '';
    g.matches.forEach((m) => { m.wTo = idNo[m._w] ?? null; m.lTo = idNo[m._l] ?? null; delete m._w; delete m._l; });
    if (!g.name || /^раунд\s*-?\s*$/i.test(g.name)) g.name = RN_B(g.matches.length);
    g.name = g.name.replace(/^раунд\s*-\s*(1\/\d+)$/i, '$1 финала').replace(/^(.)/, (c) => c.toUpperCase());
  });
  const mn = (g) => Math.min(...g.matches.map((m) => m.no ?? 1e9));
  groups.sort((x, y) => mn(x) - mn(y));
  return { title, rounds: groups };
}
// результаты, сохранённые с пульта, не теряем, пока на bill4you их ещё нет
function keepLocal(nb, old) {
  if (!old || !old.rounds) return nb;
  const res = {}; old.rounds.forEach((r) => r.matches.forEach((m) => { if (m.sa != null || m.sb != null) res[normName(m.a) + '|' + normName(m.b)] = m; }));
  nb.rounds.forEach((r) => r.matches.forEach((m) => {
    if (m.fin === true || m.ta || m.tb || !m.a || !m.b) return;
    const o0 = res[normName(m.a) + '|' + normName(m.b)];
    if (o0 && o0.fin === true) { m.sa = o0.sa; m.sb = o0.sb; m.fin = true; return; } // матч сохранён с пульта, а bill4you ещё не обновился
    if (m.sa != null || m.sb != null) return;
    const o = res[normName(m.a) + '|' + normName(m.b)]; if (o) { m.sa = o.sa; m.sb = o.sb; m.fin = o.fin; }
  }));
  return nb;
}
const b4yBusy = new Set();
async function b4yImport(club, url, auto) {
  const r = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0 (BilliardBase scoreboard)', Accept: 'text/html' }, signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error(r.status === 404 ? 'На bill4you нет такой страницы' : 'bill4you ответил ошибкой ' + r.status);
  const html = await r.text(); if (html.length > 8e6) throw new Error('Страница слишком большая');
  const g = parseB4Y(html), total = g.rounds.reduce((n, x) => n + x.matches.length, 0);
  if (!total) throw new Error('На странице не нашлось сетки. Нужна ссылка на вкладку «Сетка» турнира с жеребьёвкой');
  const old = get(K(club, 'bracket'), null);
  const br = propagate(keepLocal(cleanBracket({ title: g.title || (old && old.title) || '', rounds: g.rounds, src: { url, auto, at: Date.now() } }), old));
  set(K(club, 'bracket'), br); return br;
}
function b4ySoon(club) { // автообновление: не чаще раза в минуту, когда сетку кто-то смотрит
  const br = get(K(club, 'bracket'), null);
  if (!br || !br.src || !br.src.auto || Date.now() - (br.src.at || 0) < 60000 || b4yBusy.has(club)) return;
  b4yBusy.add(club);
  b4yImport(club, br.src.url, true).catch((e) => { const b = get(K(club, 'bracket'), null); if (b && b.src) { b.src.at = Date.now(); b.src.err = clean(e.message, 120); set(K(club, 'bracket'), b); } })
    .finally(() => b4yBusy.delete(club));
}
// индекс победителя: 0 — первый игрок, 1 — второй, null — ещё не определён
// «до скольки побед»: 1..99
const raceTo = (v) => { const n = num(v); return n != null && n >= 1 && n <= 99 ? Math.round(n) : null; };
const boTo = (n) => (n >= 3 ? Math.ceil(n / 2) : null);     // BO13 → до 7 побед (BO1 обычно значит «не указано»)
function mWinIdx(m) {
  if (m.xa && m.b && !m.xb) return 1;
  if (m.xb && m.a && !m.xa) return 0;
  if (!m.a || !m.b) return null;
  if (/тп/i.test(m.ta) && !/тп/i.test(m.tb)) return 1;
  if (/тп/i.test(m.tb) && !/тп/i.test(m.ta)) return 0;
  if (m.sa == null || m.sb == null || m.sa === m.sb) return null;
  // матч ещё идёт — того, кто просто ведёт по партиям, дальше не продвигаем
  if (m.fin === false) return null;                                   // bill4you: матч ещё не завершён
  if (m.fin !== true && m.to && Math.max(m.sa, m.sb) < m.to) return null; // без статуса: ждём «до N побед»
  return m.sa > m.sb ? 0 : 1;
}
const mWinner = (m) => { const i = mWinIdx(m); return i == null ? null : (i ? m.b : m.a); };
function placeIn(t, name, pref) {
  if (!t || !name || t.a === name || t.b === name) return;
  const o = pref === 'b' ? 'a' : 'b';
  if (!t[pref] && !t['x' + pref]) t[pref] = name; else if (!t[o] && !t['x' + o]) t[o] = name;
}
// продвижение по сетке: явные переходы «победитель/проигравший на #N»,
// иначе в следующий раунд той же стороны: вдвое меньше матчей — матч k/2, столько же — матч k
function propagate(br) {
  const byNo = {}; br.rounds.forEach(r => r.matches.forEach(m => { if (m.no != null) byNo[m.no] = m; }));
  br.rounds.forEach((r, ri) => {
    let next = null; for (let j = ri + 1; j < br.rounds.length; j++) if (br.rounds[j].side === r.side) { next = br.rounds[j]; break; }
    r.matches.forEach((m, k) => {
      const wi = mWinIdx(m); if (wi == null) return;
      const w = wi ? m.b : m.a, l = wi ? m.a : m.b;
      if (m.wTo != null) placeIn(byNo[m.wTo], w, 'a');
      else if (next && next.matches.length * 2 === r.matches.length) placeIn(next.matches[k >> 1], w, k % 2 ? 'b' : 'a');
      else if (next && next.matches.length === r.matches.length) placeIn(next.matches[k], w, 'a');
      if (m.lTo != null && l) placeIn(byNo[m.lTo], l, 'a');
    });
  });
  return br;
}
function bracketResult(mt) {
  const club = tableClub.get(mt.tableId) || MAIN, br = get(K(club, 'bracket'), null); if (!br || mt.players.length < 2) return;
  const [p, q] = mt.players.map(x => normName(x.name));
  for (const r of br.rounds) for (const m of r.matches) {
    if (m.sa != null || m.sb != null || m.ta || m.tb) continue;
    const a = normName(m.a), b = normName(m.b);
    if (a === p && b === q) { m.sa = mt.players[0].frames; m.sb = mt.players[1].frames; m.fin = true; }
    else if (a === q && b === p) { m.sa = mt.players[1].frames; m.sb = mt.players[0].frames; m.fin = true; }
    else continue;
    br.updated = Date.now(); set(K(club, 'bracket'), propagate(br)); return;
  }
}

/* ===================== HTTP ===================== */
async function api(req, res, url) {
  const p = url.pathname, m = req.method;
  const need = () => { if (!authed(req)) { json(res, { error: 'auth' }, 401); return false; } return true; };

  if (p === '/api/login' && m === 'POST') {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    if (limited(ip)) return json(res, { error: 'Слишком много попыток. Подождите 10 минут.' }, 429);
    const b = await readBody(req);
    const login = clean(b.login, 60).toLowerCase();
    let tag = null;
    if (!login || login === 'admin') { // без логина — пароль администратора
      const a = Buffer.from(String(b.password || '')), e = Buffer.from(PASSWORD);
      if (a.length === e.length && crypto.timingSafeEqual(a, e)) tag = 'a';
    } else {
      const c = clubs().find(x => x.login && x.login.toLowerCase() === login);
      if (c && checkPw(c, b.password || '')) tag = 'c-' + c.id + '-' + (c.ver || 0);
    }
    if (!tag) { tries.get(ip).push(Date.now()); return json(res, { error: login ? 'Неверный логин или пароль' : 'Неверный пароль' }, 403); }
    return send(res, 200, { ok: true, admin: tag === 'a' }, undefined, { 'Set-Cookie': sidCookie(req, tag) });
  }
  // заявка «Турнир под ключ»: трансляция + статистика + комментатор, стоимость считает администратор
  if (p === '/api/leads' && m === 'POST') {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    if (limited('lead:' + ip, 5)) return json(res, { error: 'Слишком много заявок. Подождите 10 минут.' }, 429);
    const b = await readBody(req);
    if (b.website) return json(res, { error: 'bad' }, 400);
    if (b.agree !== true) return json(res, { error: 'Нужно согласие на обработку персональных данных' }, 400);
    const phone = clean(b.phone, 40);
    if ((phone.match(/\d/g) || []).length < 7) return json(res, { error: 'Укажите телефон для связи' }, 400);
    const d = v => (/^\d{4}-\d{2}-\d{2}$/.test(String(v || '')) ? String(v) : '');
    const sv = ['stream', 'stats', 'comm'].filter(k => Array.isArray(b.services) && b.services.includes(k));
    if (!sv.length) return json(res, { error: 'Отметьте, что нужно на турнире' }, 400);
    const x = sess(req), club = x && x.role === 'club' ? x.club : null;
    const L = { id: uid(8), created: Date.now(), status: 'new', club, title: clean(b.title, 100), from: d(b.from), to: d(b.to), tables: Math.max(0, Math.min(99, parseInt(b.tables) || 0)), place: clean(b.place, 120), services: sv, person: clean(b.person, 60), phone, comment: clean(b.comment, 1000), price: null, note: '', agreedAt: Date.now() };
    const list = get('leads', []); list.unshift(L); if (list.length > 2000) list.length = 2000; set('leads', list);
    (tries.get('lead:' + ip) || tries.set('lead:' + ip, []).get('lead:' + ip)).push(Date.now());
    console.log('lead', L.id, club || 'guest');
    return json(res, { ok: true, id: L.id, contacts: contacts() });
  }
  if (p === '/api/leads' && m === 'GET') { // клуб видит свои заявки и назначенную цену
    const x = sess(req); if (!x || x.role !== 'club') return json(res, []);
    return json(res, get('leads', []).filter(l => l.club === x.club).slice(0, 30).map(l => ({ id: l.id, created: l.created, status: l.status, title: l.title, from: l.from, to: l.to, tables: l.tables, services: l.services, price: l.price })));
  }
  // самостоятельная регистрация клуба
  if (p === '/api/register' && m === 'GET') { const r = regCfg(); return json(res, { open: r.open, trialDays: r.trialDays, trialTier: r.trialTier, price: PRICE, comm: COMM }); }
  if (p === '/api/register' && m === 'POST') {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
    const rc = regCfg(); if (!rc.open) return json(res, { error: 'Регистрация сейчас закрыта — напишите нам' }, 403);
    if (limited('reg:' + ip, 3)) return json(res, { error: 'Слишком много регистраций. Подождите 10 минут.' }, 429);
    const b = await readBody(req);
    if (b.website) return json(res, { error: 'bad' }, 400); // ловушка для ботов
    if (b.agree !== true) return json(res, { error: 'Нужно согласие на обработку персональных данных' }, 400);
    const phone = clean(b.phone, 40);
    if ((phone.match(/\d/g) || []).length < 7) return json(res, { error: 'Укажите телефон для связи' }, 400);
    const c = createClub(b, 10, true); if (c.error) return json(res, c, 400);
    (tries.get('reg:' + ip) || tries.set('reg:' + ip, []).get('reg:' + ip)).push(Date.now());
    if (rc.trialDays) { // пробные дни на все столы, начиная с сегодняшнего игрового дня
      const items = [], d0 = new Date(gameDay(c.tz) + 'T12:00:00Z');
      for (let k = 0; k < rc.trialDays; k++) { const d = new Date(d0.getTime() + k * 864e5).toISOString().slice(0, 10); for (const t of tablesOf(c.id)) items.push({ table: t.id, date: d, tier: rc.trialTier }); }
      applyDays(c.id, items);
    }
    console.log('register club', c.id, c.login);
    return send(res, 200, { ok: true, club: pubClub(c) }, undefined, { 'Set-Cookie': sidCookie(req, 'c-' + c.id + '-' + (c.ver || 0)) });
  }
  if (p === '/api/logout') return send(res, 200, { ok: true }, undefined, { 'Set-Cookie': ['sid=; Path=/; Max-Age=0', 'as=; Path=/; Max-Age=0'] });
  if (p === '/api/me') {
    const x = sess(req), c = x ? clubById(clubOf(req)) : null;
    return json(res, { auth: !!x, admin: !!x && x.role === 'admin', club: c ? { id: c.id, name: c.name, forever: !!c.forever } : null, storage: store.kind, defaultPassword: !!x && x.role === 'admin' && !process.env.ADMIN_PASSWORD, tour: c ? get('tour:' + c.id, {}) : {} });
  }
  // обучение: какие туры клуб уже прошёл (страница столов, пульт)
  if (p === '/api/tour' && m === 'POST') {
    if (!authed(req)) return json(res, { error: 'auth' }, 401);
    const b = await readBody(req), id = clubOf(req), k = String(b.k || '');
    if (!['dash', 'panel'].includes(k)) return json(res, { error: 'bad' }, 400);
    const t = get('tour:' + id, {}); t[k] = Date.now(); set('tour:' + id, t); return json(res, t);
  }

  // public read of a table state (polling fallback for overlay)
  let mm;
  if ((mm = /^\/api\/state\/([\w-]+)$/.exec(p))) {
    const id = mm[1]; if (!tableById(id)) return json(res, { error: 'Стол не найден' }, 404);
    if (m === 'GET') return json(res, snapshot(id));
    if (m === 'POST') { if (!canTable(req, id)) return json(res, { error: 'auth' }, 401); if (!tierOf(id)) return json(res, { error: 'Подписка закончилась', plan: planOf(id) }, 402); const b = await readBody(req); return json(res, { rev: putState(id, b.state, b.el, null) }); }
  }
  if ((mm = /^\/api\/table\/([\w-]+)$/.exec(p)) && m === 'GET') {
    const t = tableById(mm[1]); return t ? json(res, t) : json(res, { error: 'Стол не найден' }, 404);
  }

  if (p === '/api/bracket' && m === 'GET') { // табло читает сетку своего клуба по ?t=<стол>
    const t = url.searchParams.get('t'), club = (t && tableClub.get(t)) || clubOf(req) || MAIN;
    b4ySoon(club); return json(res, get(K(club, 'bracket'), null));
  }

  // опрос зрителей «Кто победит?»: голосовать может кто угодно по ссылке/QR, один голос с устройства
  if ((mm = /^\/api\/poll\/([\w-]+)$/.exec(p))) {
    const id = mm[1]; if (!tableById(id)) return json(res, { error: 'Стол не найден' }, 404);
    const pl = get('poll:' + id, { open: false, votes: {} }), cnt = [0, 0];
    for (const v of Object.values(pl.votes)) cnt[v]++;
    const out = (extra) => json(res, Object.assign({ open: pl.open, a: cnt[0], b: cnt[1], total: cnt[0] + cnt[1] }, extra || {}));
    if (m === 'GET') return out({ mine: pl.votes[cookies(req).vid] ?? null });
    if (m === 'POST') {
      const b = await readBody(req);
      if (b.action) { // управление — только оператор
        if (!canTable(req, id)) return json(res, { error: 'auth' }, 401);
        if (b.action === 'open') pl.open = true; else if (b.action === 'close') pl.open = false; else if (b.action === 'reset') pl.votes = {};
        set('poll:' + id, pl); broadcastPoll(id); return json(res, { ok: true });
      }
      if (!pl.open) return json(res, { error: 'Голосование закрыто' }, 400);
      const v = +b.v; if (v !== 0 && v !== 1) return json(res, { error: 'bad vote' }, 400);
      let vid = cookies(req).vid; const head = {};
      if (!vid || !/^[\w-]{6,30}$/.test(vid)) { vid = uid(12); head['Set-Cookie'] = `vid=${vid}; Path=/; Max-Age=${60 * 60 * 24 * 365}; SameSite=Lax`; }
      const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
      if (limited('poll:' + ip, 300)) return json(res, { error: 'Слишком часто' }, 429);
      (tries.get('poll:' + ip) || tries.set('poll:' + ip, []).get('poll:' + ip)).push(Date.now());
      pl.votes[vid] = v; set('poll:' + id, pl); broadcastPoll(id);
      cnt[0] = cnt[1] = 0; for (const x of Object.values(pl.votes)) cnt[x]++;
      return send(res, 200, { open: pl.open, a: cnt[0], b: cnt[1], total: cnt[0] + cnt[1], mine: v }, undefined, head);
    }
  }

  if (!need()) return;
  const C = clubOf(req), admin = isAdmin(req);
  const noAdmin = () => json(res, { error: 'Только для администратора' }, 403);

  /* ---- оплата из кабинета клуба: заявка → клуб пишет в мессенджер → администратор отмечает «Оплачено» ---- */
  if (p === '/api/billing' && m === 'GET') {
    const c = clubById(C); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
    return json(res, { club: { id: c.id, name: c.name, login: c.login || '', phone: c.phone || '', person: c.person || '' }, forever: !!c.forever, today: gameDay(c.tz), price: PRICE, comm: COMM, tables: tablesOf(C).map(t => ({ id: t.id, name: t.name })), days: daysOf(C), contacts: contacts(), orders: get('orders', []).filter(o => o.club === C).slice(0, 30) });
  }
  if (p === '/api/orders' && m === 'POST') {
    const c = clubById(C); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
    if (c.forever) return json(res, { error: 'У клуба бессрочный доступ' }, 400);
    const b = await readBody(req), today = gameDay(c.tz), last = new Date(Date.parse(today + 'T12:00:00Z') + 90 * 864e5).toISOString().slice(0, 10);
    const items = cleanItems(C, b.items).filter(it => it.date >= today && it.date <= last);
    if (!items.length) return json(res, { error: 'Выберите столы и дни' }, 400);
    const list = get('orders', []);
    if (list.filter(o => o.club === C && o.status === 'wait').length >= 10) return json(res, { error: 'Слишком много неоплаченных заявок — отмените лишние' }, 400);
    const pr = priceOf(items), o = { id: uid(8), club: C, items, sum: pr.sum, calc: pr.sum, note: 'заявка из кабинета', src: 'club', created: Date.now(), status: 'wait', paidAt: null };
    list.unshift(o); if (list.length > 5000) list.length = 5000; set('orders', list);
    console.log('order from club', C, o.id, o.sum);
    return json(res, o);
  }
  if ((mm = /^\/api\/orders\/([\w]+)$/.exec(p)) && m === 'DELETE') {
    const list = get('orders', []), o = list.find(x => x.id === mm[1] && x.club === C);
    if (!o) return json(res, { error: 'Заявка не найдена' }, 404);
    if (o.status !== 'wait') return json(res, { error: 'Оплаченную заявку отменить нельзя' }, 400);
    set('orders', list.filter(x => x !== o)); return json(res, { ok: true });
  }

  /* ---- админка: клубы ---- */
  if (p.startsWith('/api/admin/')) {
    if (!admin) return noAdmin();
    if (p === '/api/admin/clubs' && m === 'GET') return json(res, clubs().map(pubClub));
    if (p === '/api/admin/clubs' && m === 'POST') {
      const r = createClub(await readBody(req), 20);
      return r.error ? json(res, r, 400) : json(res, pubClub(r));
    }
    if ((mm = /^\/api\/admin\/clubs\/([\w]+)$/.exec(p))) {
      const list = clubs(), c = list.find(x => x.id === mm[1]); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
      if (m === 'PATCH') {
        const b = await readBody(req);
        if (b.name != null) c.name = clean(b.name) || c.name;
        if (b.tz != null) c.tz = clean(b.tz, 60) || c.tz;
        if (b.login != null) {
          const login = clean(b.login, 40).toLowerCase();
          if (login === '' && c.id === MAIN) delete c.login;
          else {
            if (!/^[a-z0-9_.-]{3,40}$/.test(login)) return json(res, { error: 'Логин: латиница, цифры, точка, дефис — от 3 символов' }, 400);
            if (login === 'admin' || list.some(x => x !== c && (x.login || '').toLowerCase() === login)) return json(res, { error: 'Такой логин уже есть' }, 400);
            if (login !== c.login) { c.login = login; c.ver = (c.ver || 0) + 1; }
          }
        }
        if (b.password) { if (String(b.password).length < 6) return json(res, { error: 'Пароль — не короче 6 символов' }, 400); setPw(c, b.password); }
        set('clubs', list); return json(res, pubClub(c));
      }
      if (m === 'DELETE') {
        if (c.id === MAIN) return json(res, { error: 'Свой клуб удалить нельзя' }, 400);
        for (const t of tablesOf(c.id)) { del('state:' + t.id); del('poll:' + t.id); live.delete(t.id); }
        for (const k of Object.keys(mem)) if (k.startsWith('c:' + c.id + ':')) del(k);
        set('clubs', list.filter(x => x !== c)); set('orders', get('orders', []).filter(o => o.club !== c.id)); indexTables(); return json(res, { ok: true });
      }
    }
    if ((mm = /^\/api\/admin\/clubs\/([\w]+)\/tables$/.exec(p)) && m === 'POST') {
      const c = clubById(mm[1]); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
      const b = await readBody(req), tl = tablesOf(c.id);
      const t = { id: newTableId(), name: clean(b.name) || ('Стол ' + (tl.length + 1)), createdAt: Date.now() };
      tl.push(t); setTables(c.id, tl); return json(res, t);
    }
    if (p === '/api/admin/as' && m === 'POST') { // войти в клуб: все разделы показывают его данные
      const b = await readBody(req), c = clubById(String(b.club || '')); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
      return send(res, 200, { ok: true }, undefined, { 'Set-Cookie': `as=${c.id}; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 60}` });
    }
    // дни и заказы клуба
    if ((mm = /^\/api\/admin\/clubs\/([\w]+)\/days$/.exec(p)) && m === 'GET') {
      const c = clubById(mm[1]); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
      return json(res, { club: pubClub(c), today: gameDay(c.tz), tables: tablesOf(c.id), days: daysOf(c.id), orders: get('orders', []).filter(o => o.club === c.id).slice(0, 100), price: PRICE });
    }
    if (p === '/api/admin/price' && m === 'POST') { const b = await readBody(req); return json(res, priceOf(cleanItems(String(b.club || ''), b.items))); }
    if (p === '/api/admin/orders' && m === 'POST') {
      const b = await readBody(req), c = clubById(String(b.club || '')); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
      const items = cleanItems(c.id, b.items); if (!items.length) return json(res, { error: 'Выберите столы и дни' }, 400);
      const pr = priceOf(items), sum = b.sum != null && b.sum !== '' && !isNaN(+b.sum) ? Math.max(0, Math.round(+b.sum)) : pr.sum;
      const o = { id: uid(8), club: c.id, items, sum, calc: pr.sum, note: clean(b.note, 200), created: Date.now(), status: b.paid ? 'paid' : 'wait', paidAt: b.paid ? Date.now() : null };
      const list = get('orders', []); list.unshift(o); if (list.length > 5000) list.length = 5000; set('orders', list);
      if (b.paid) applyDays(c.id, items);
      return json(res, o);
    }
    if ((mm = /^\/api\/admin\/orders\/([\w]+)(\/paid)?$/.exec(p))) {
      const list = get('orders', []), o = list.find(x => x.id === mm[1]); if (!o) return json(res, { error: 'Заказ не найден' }, 404);
      if (mm[2] && m === 'POST') { if (o.status !== 'paid') { o.status = 'paid'; o.paidAt = Date.now(); set('orders', list); applyDays(o.club, cleanItems(o.club, o.items)); } return json(res, o); }
      if (!mm[2] && m === 'DELETE') { // отмена: оплаченные дни этого заказа снимаются
        if (o.status === 'paid') { const all = daysOf(o.club); applyDays(o.club, o.items.filter(it => (all[it.table] || {})[it.date] === it.tier), true); }
        set('orders', list.filter(x => x !== o)); return json(res, { ok: true });
      }
    }
    if (p === '/api/admin/days' && m === 'POST') { // снять дни вручную (без заказа)
      const b = await readBody(req), c = clubById(String(b.club || '')); if (!c) return json(res, { error: 'Клуб не найден' }, 404);
      const items = (Array.isArray(b.items) ? b.items : []).map(it => ({ ...it, tier: 'basic' }));
      applyDays(c.id, cleanItems(c.id, items), true); return json(res, { ok: true });
    }
    if (p === '/api/admin/leads' && m === 'GET') return json(res, get('leads', []).map(l => ({ ...l, clubName: l.club ? (clubById(l.club) || {}).name || '' : '' })));
    if ((mm = /^\/api\/admin\/leads\/([\w]+)$/.exec(p))) {
      const list = get('leads', []), l = list.find(x => x.id === mm[1]); if (!l) return json(res, { error: 'Заявка не найдена' }, 404);
      if (m === 'PATCH') {
        const b = await readBody(req);
        if (['new', 'work', 'agreed', 'done', 'lost'].includes(b.status)) l.status = b.status;
        if (b.price !== undefined) l.price = b.price === '' || b.price === null || isNaN(+b.price) ? null : Math.max(0, Math.round(+b.price));
        if (b.note != null) l.note = clean(b.note, 1000);
        set('leads', list); return json(res, l);
      }
      if (m === 'DELETE') { set('leads', list.filter(x => x !== l)); return json(res, { ok: true }); }
    }
    if (p === '/api/admin/settings' && m === 'GET') return json(res, get('settings', {}));
    if (p === '/api/admin/settings' && m === 'PUT') {
      const b = await readBody(req), st = get('settings', {});
      for (const k of CONTACT_KEYS) if (b[k] != null) st[k] = clean(b[k], 120);
      if (b.regOpen != null) st.regOpen = !!b.regOpen;
      if (b.trialDays != null) st.trialDays = Math.max(0, Math.min(14, parseInt(b.trialDays) || 0));
      if (b.trialTier != null && TIERS.includes(b.trialTier)) st.trialTier = b.trialTier;
      if (b.pulsoidClient != null) st.pulsoidClient = clean(b.pulsoidClient, 80);
      set('settings', st); return json(res, st);
    }
    return json(res, { error: 'not found' }, 404);
  }

  // шаблоны турниров: набор настроек, который можно применить к одному или ко всем столам
  if (p === '/api/templates' && m === 'GET') return json(res, get(K(C, 'templates'), []));
  if (p === '/api/templates' && m === 'POST') {
    const b = await readBody(req); const list = get(K(C, 'templates'), []);
    const t = { id: uid(6), name: clean(b.name, 60) || 'Шаблон', at: Date.now(), data: b.data && typeof b.data === 'object' ? b.data : {} };
    list.push(t); set(K(C, 'templates'), list); return json(res, t);
  }
  if ((mm = /^\/api\/templates\/([\w-]+)$/.exec(p)) && m === 'DELETE') { set(K(C, 'templates'), get(K(C, 'templates'), []).filter(t => t.id !== mm[1])); return json(res, { ok: true }); }
  if ((mm = /^\/api\/templates\/([\w-]+)\/apply$/.exec(p)) && m === 'POST') {
    const t = get(K(C, 'templates'), []).find(x => x.id === mm[1]); if (!t) return json(res, { error: 'Шаблон не найден' }, 404);
    const b = await readBody(req), mine = tablesOf(C).map(x => x.id), ids = b.table === 'all' ? mine : [b.table].filter(x => mine.includes(x));
    const busy = [];
    for (const id of ids) {
      const L = liveOf(id), st = Object.assign({}, L.state || {}), d = t.data, playing = Array.isArray(st.log) && st.log.length > 0;
      for (const k of ['title', 'subtitle', 'raceTo', 'ballsTo', 'foulBall', 'foulMode', 'pairs', 'shot', 'pdur', 'firstKind']) if (d[k] !== undefined) st[k] = d[k];
      if (d.foulMode === undefined && d.foulBall !== undefined) st.foulMode = d.foulBall ? 'opp' : 'none'; // старый шаблон
      if (d.game !== undefined) { if (!playing || st.game === d.game) st.game = d.game; else busy.push(tableById(id).name); }
      if (d.cfg) st.cfg = Object.assign({}, st.cfg || {}, d.cfg);
      st.updatedAt = Date.now();
      putState(id, st, elNow(L), null);
    }
    return json(res, { ok: true, applied: ids.length, busy });
  }
  if (p === '/api/bracket/import' && m === 'POST') {
    const b = await readBody(req); const u = b4yUrl(b.url);
    if (!u) return json(res, { error: 'Нужна ссылка на турнир bill4you.ru, например https://bill4you.ru/rus-billiard/tournament/16036/grid' }, 400);
    if (limited('b4y:' + C, 30)) return json(res, { error: 'Слишком часто. Подождите несколько минут.' }, 429);
    tries.get('b4y:' + C).push(Date.now());
    try { return json(res, await b4yImport(C, u, !!b.auto)); } catch (e) { return json(res, { error: e.name === 'TimeoutError' ? 'bill4you не ответил вовремя' : e.message }, 502); }
  }
  if (p === '/api/bracket/src' && m === 'PATCH') { // включить/выключить автообновление или отвязать ссылку
    const b = await readBody(req); const br = get(K(C, 'bracket'), null); if (!br) return json(res, { error: 'Сетка не загружена' }, 404);
    if (b.unlink) delete br.src; else if (br.src) br.src.auto = !!b.auto;
    set(K(C, 'bracket'), br); return json(res, br);
  }
  if (p === '/api/bracket' && m === 'PUT') { const b = await readBody(req); const br = propagate(cleanBracket(b)); set(K(C, 'bracket'), br); return json(res, br); }
  if (p === '/api/bracket' && m === 'DELETE') { del(K(C, 'bracket')); return json(res, { ok: true }); }
  if (p === '/api/media' && m === 'POST') {
    const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (!/^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm))$/.test(type)) return json(res, { error: 'Нужна картинка (JPG, PNG, WebP, GIF) или видео (MP4, WebM)' }, 400);
    let buf; try { buf = await readRaw(req, MAX_MEDIA); } catch (e) { return json(res, { error: 'Файл больше 40 МБ' }, 413); }
    if (!buf.length) return json(res, { error: 'Пустой файл' }, 400);
    const id = uid(10); set('media:' + id, { m: type, b: buf.toString('base64') });
    return json(res, { id, url: '/media/' + id, kind: type.startsWith('video') ? 'video' : 'image' });
  }

  // tables
  if (p === '/api/tables' && m === 'GET') {
    return json(res, tablesOf(C).map(t => { const L = liveOf(t.id), s = L.state; return { ...t, plan: planOf(t.id), next: upcoming(C, t.id), live: s ? { title: s.title, players: (s.players || []).map(x => ({ name: x.name, frames: x.frames, balls: x.balls })), mode: s.mode } : null }; }));
  }
  if (p === '/api/tables' && m === 'POST') {
    if (!admin) return json(res, { error: 'Столы добавляет администратор' }, 403);
    const b = await readBody(req); const list = tablesOf(C);
    const t = { id: newTableId(), name: clean(b.name) || ('Стол ' + (list.length + 1)), createdAt: Date.now() };
    list.push(t); setTables(C, list); return json(res, t);
  }
  if ((mm = /^\/api\/tables\/([\w-]+)$/.exec(p))) {
    const list = tablesOf(C), i = list.findIndex(t => t.id === mm[1]);
    if (i < 0) return json(res, { error: 'Стол не найден' }, 404);
    if (m === 'PATCH') { const b = await readBody(req); list[i].name = clean(b.name) || list[i].name; setTables(C, list); return json(res, list[i]); }
    if (m === 'DELETE') { if (!admin) return json(res, { error: 'Столы удаляет администратор' }, 403); list.splice(i, 1); setTables(C, list); del('state:' + mm[1]); live.delete(mm[1]); return json(res, { ok: true }); }
  }

  // пульс (Pulsoid) — только ULTRA / ULTRA PLUS
  if (p === '/api/pulse' && m === 'GET') return json(res, { configured: !!pulseClient(), ultra: clubUltra(C), links: pulseLinks(C).map(l => pubLink(C, l)) });
  if (p.startsWith('/api/pulse') && !clubUltra(C)) return json(res, { error: 'Пульс игроков доступен в тарифе ULTRA и ULTRA PLUS' }, 403);
  if (p === '/api/pulse/start' && m === 'POST') {
    if (!pulseClient()) return json(res, { error: 'Pulsoid ещё не подключён администратором' }, 400);
    const b = await readBody(req), key = 'pulse:' + C;
    if (limited(key, 20)) return json(res, { error: 'Слишком много попыток, подождите несколько минут' }, 429);
    tries.get(key).push(Date.now());
    try { const f = await pulseStart(C, clean(b.name, 60), b.playerId ? String(b.playerId).slice(0, 20) : null); return json(res, { id: f.id, url: f.url, until: f.until }); }
    catch (e) { return json(res, { error: e.message }, 502); }
  }
  if ((mm = /^\/api\/pulse\/flow\/(\w+)$/.exec(p)) && m === 'GET') {
    const f = pulseFlows.get(mm[1]); if (!f || f.club !== C) return json(res, { status: 'expired' });
    return json(res, { status: f.status, link: f.link || null });
  }
  if (p === '/api/pulse/token' && m === 'POST') { // токен из pulsoid.net/ui/keys (тариф BRO у Pulsoid)
    const b = await readBody(req), token = String(b.token || '').trim();
    if (!/^[\w-]{16,80}$/.test(token)) return json(res, { error: 'Неверный токен' }, 400);
    const v = await pulseValidate(token).catch(() => null); if (!v) return json(res, { error: 'Pulsoid не принял токен: проверьте, что он скопирован целиком' }, 400);
    const l = pulseSave(C, clean(b.name, 60), b.playerId ? String(b.playerId).slice(0, 20) : null, token, v.profile_id); pulseSoon();
    return json(res, pubLink(C, l));
  }
  if ((mm = /^\/api\/pulse\/([\w-]+)$/.exec(p))) {
    const list = pulseLinks(C), l = list.find(x => x.id === mm[1]); if (!l) return json(res, { error: 'Не найдено' }, 404);
    if (m === 'PATCH') { const b = await readBody(req); if (b.name != null) l.name = clean(b.name, 60) || l.name; if (b.playerId !== undefined) l.playerId = b.playerId ? String(b.playerId).slice(0, 20) : null; set(K(C, 'pulse'), list); return json(res, pubLink(C, l)); }
    if (m === 'DELETE') { set(K(C, 'pulse'), list.filter(x => x !== l)); pulseSoon(); return json(res, { ok: true }); }
  }

  // players
  if (p === '/api/players' && m === 'GET') return json(res, get(K(C, 'players'), []));
  if (p === '/api/players' && m === 'POST') {
    const b = await readBody(req); const list = get(K(C, 'players'), []);
    const pl = { id: uid(6), name: clean(b.name) || 'Игрок', photoId: b.photo ? savePhoto(b.photo) : null, bodyId: b.body ? savePhoto(b.body) : null, note: clean(b.note, 120) };
    setInfo(pl, b);
    list.push(pl); list.sort((a, b2) => a.name.localeCompare(b2.name, 'ru')); set(K(C, 'players'), list); return json(res, pl);
  }
  if ((mm = /^\/api\/players\/([\w-]+)$/.exec(p))) {
    const list = get(K(C, 'players'), []), i = list.findIndex(x => x.id === mm[1]);
    if (i < 0) return json(res, { error: 'Игрок не найден' }, 404);
    if (m === 'PATCH') {
      const b = await readBody(req);
      if (b.name != null) list[i].name = clean(b.name) || list[i].name;
      if (b.note != null) list[i].note = clean(b.note, 120);
      if (b.photo) { const old = list[i].photoId; const id = savePhoto(b.photo); if (id) { list[i].photoId = id; if (old) del('photo:' + old); } }
      if (b.photo === '') list[i].photoId = null;
      // фото, уже загруженное на пульте, — привязать к профилю без повторной загрузки
      if (b.photoRef && get('photo:' + b.photoRef)) list[i].photoId = String(b.photoRef);
      if (b.bodyRef && get('photo:' + b.bodyRef)) list[i].bodyId = String(b.bodyRef);
      if (b.body) { const old = list[i].bodyId; const id = savePhoto(b.body); if (id) { list[i].bodyId = id; if (old) del('photo:' + old); } }
      if (b.body === '') list[i].bodyId = null;
      setInfo(list[i], b);
      list.sort((a, b2) => a.name.localeCompare(b2.name, 'ru')); set(K(C, 'players'), list); return json(res, list.find(x => x.id === mm[1]));
    }
    if (m === 'DELETE') { list.splice(i, 1); set(K(C, 'players'), list); return json(res, { ok: true }); }
  }
  if (p === '/api/photo' && m === 'POST') {
    const b = await readBody(req); const id = savePhoto(b.photo);
    return id ? json(res, { id }) : json(res, { error: 'Неверное изображение' }, 400);
  }

  // matches
  if (p === '/api/matches' && m === 'GET') return json(res, get(K(C, 'matches'), []));
  if (p === '/api/matches' && m === 'POST') {
    const b = await readBody(req);
    if (!tableById(b.table) || !canTable(req, b.table)) return json(res, { error: 'Стол не найден' }, 404);
    const tr = tierOf(b.table); if (!PRO_TIERS.includes(tr)) return json(res, { error: tr ? 'История матчей — в тарифе PRO' : 'Подписка закончилась' }, 402);
    const st = b.state || liveOf(b.table).state; if (!st) return json(res, { error: 'Нет данных матча' }, 400);
    const MC = tableClub.get(b.table) || C;
    const mt = matchFrom(b.table, st, b.res); const list = get(K(MC, 'matches'), []); list.unshift(mt);
    try { bracketResult(mt); } catch (e) { console.error('bracket', e.message); }
    if (list.length > 10000) list.length = 10000;
    set(K(MC, 'matches'), list); return json(res, mt);
  }
  if ((mm = /^\/api\/matches\/([\w-]+)$/.exec(p)) && m === 'DELETE') {
    const list = get(K(C, 'matches'), []).filter(x => x.id !== mm[1]); set(K(C, 'matches'), list); return json(res, { ok: true });
  }
  if (p === '/api/matches.csv') {
    const rows = [['Дата', 'Стол', 'Турнир', 'Стадия', 'Игрок 1', 'Партии 1', 'Игрок 2', 'Партии 2', 'Победитель',
      'Забито 1', 'Чужих 1', 'Своих 1', 'Случайных 1', 'Серия 1', 'Атаки 1', 'Отыгрыши 1', 'Фолы 1', 'Разбой 1',
      'Забито 2', 'Чужих 2', 'Своих 2', 'Случайных 2', 'Серия 2', 'Атаки 2', 'Отыгрыши 2', 'Фолы 2', 'Разбой 2']];
    for (const x of get(K(C, 'matches'), [])) {
      const [a, b] = x.players; const d = new Date(x.at);
      const st = q => [q.foreign + q.own + (q.luck || 0), q.foreign, q.own, q.luck || 0, q.best, q.attacks, q.safeties, q.fouls, (q.breaksOk || 0) + '/' + (q.breaks || 0)];
      rows.push([d.toLocaleString('ru-RU', { timeZone: 'Europe/Moscow' }), x.tableName, x.title, x.subtitle, a.name, a.frames, b.name, b.frames, x.winner >= 0 ? x.players[x.winner].name : '', ...st(a), ...st(b)]);
    }
    const csv = '﻿' + rows.map(r => r.map(csvEscape).join(';')).join('\r\n');
    return send(res, 200, csv, 'text/csv; charset=utf-8', { 'Content-Disposition': 'attachment; filename="matches.csv"' });
  }

  // backup / restore
  if ((p === '/api/backup' || p === '/api/restore') && !admin) return noAdmin();
  if (p === '/api/backup' && m === 'GET') {
    return send(res, 200, JSON.stringify({ app: 'piramida-tablo', at: Date.now(), data: mem }), 'application/json; charset=utf-8',
      { 'Content-Disposition': `attachment; filename="tablo-backup-${new Date().toISOString().slice(0, 10)}.json"` });
  }
  if (p === '/api/restore' && m === 'POST') {
    const b = await readBody(req);
    if (!b || b.app !== 'piramida-tablo' || typeof b.data !== 'object') return json(res, { error: 'Это не файл резервной копии табло' }, 400);
    for (const k of Object.keys(mem)) if (!(k in b.data)) del(k);
    for (const [k, v] of Object.entries(b.data)) set(k, v);
    live.clear(); ensureClubs(); return json(res, { ok: true });
  }
  json(res, { error: 'not found' }, 404);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    if (p === '/health') return send(res, 200, 'ok', 'text/plain');
    if (p.startsWith('/api/')) return await api(req, res, url);
    let mm;
    if ((mm = /^\/photos\/([\w-]+)\.jpg$/.exec(p))) {
      const ph = get('photo:' + mm[1]); if (!ph) return send(res, 404, 'Not found', 'text/plain');
      const dn = clean(url.searchParams.get('dl'), 100).replace(/[\\/:*?"<>|]/g, ''); // ?dl=Имя — скачать файлом с понятным именем
      const disp = dn ? { 'Content-Disposition': `attachment; filename="photo.${ph.t === 'jpeg' ? 'jpg' : ph.t}"; filename*=UTF-8''${encodeURIComponent(dn + '.' + (ph.t === 'jpeg' ? 'jpg' : ph.t))}` } : {};
      res.writeHead(200, { 'Content-Type': 'image/' + ph.t, 'Cache-Control': 'public, max-age=31536000, immutable', ...disp });
      return res.end(Buffer.from(ph.b, 'base64'));
    }
    if ((mm = /^\/media\/([\w-]+)$/.exec(p))) {
      const md = get('media:' + mm[1]); if (!md) return send(res, 404, 'Not found', 'text/plain');
      const buf = md._buf || (md._buf = Buffer.from(md.b, 'base64'));
      Object.defineProperty(md, '_buf', { value: buf, enumerable: false, configurable: true, writable: true });
      const head = { 'Content-Type': md.m, 'Accept-Ranges': 'bytes', 'Cache-Control': 'public, max-age=31536000, immutable' };
      const r = /bytes=(\d*)-(\d*)/.exec(req.headers.range || '');
      if (r) {
        let a = r[1] === '' ? buf.length - +r[2] : +r[1], e = r[1] !== '' && r[2] !== '' ? +r[2] : buf.length - 1;
        a = Math.max(0, a); e = Math.min(buf.length - 1, e);
        if (a > e) { res.writeHead(416, { 'Content-Range': `bytes */${buf.length}` }); return res.end(); }
        res.writeHead(206, { ...head, 'Content-Range': `bytes ${a}-${e}/${buf.length}`, 'Content-Length': e - a + 1 });
        return res.end(buf.subarray(a, e + 1));
      }
      res.writeHead(200, { ...head, 'Content-Length': buf.length }); return res.end(buf);
    }
    if (p.startsWith('/fonts/') || p.startsWith('/js/') || p.startsWith('/brand/') || p.startsWith('/land/')) return serveFile(res, p, true);
    if (p === '/login') return serveFile(res, 'login.html');
    if (p === '/privacy') return serveFile(res, 'privacy.html');
    if (p === '/about') return serveFile(res, 'landing.html');
    if (p === '/register') return authed(req) && !isAdmin(req) ? send(res, 302, '', 'text/plain', { Location: '/' }) : serveFile(res, 'register.html');
    if ((mm = /^\/o\/([\w-]+)$/.exec(p))) return serveFile(res, 'control.html');
    if ((mm = /^\/k\/([\w-]+)$/.exec(p))) return serveFile(res, 'control.html'); // экран комментатора (только просмотр)
    if ((mm = /^\/s\/([\w-]+)$/.exec(p))) return serveFile(res, 'control.html'); // звук на колонку (только просмотр)
    if ((mm = /^\/v\/([\w-]+)$/.exec(p))) return serveFile(res, 'vote.html');    // голосование зрителей с телефона
    if ((mm = /^\/t\/([\w-]+)$/.exec(p))) {
      if (!authed(req)) return send(res, 302, '', 'text/plain', { Location: '/login?next=' + encodeURIComponent(p) });
      if (!canTable(req, mm[1])) return send(res, 302, '', 'text/plain', { Location: '/' });
      // администратор открыл стол клуба — игроки, шаблоны и история на пульте берутся из этого клуба
      if (isAdmin(req) && tableClub.get(mm[1]) && tableClub.get(mm[1]) !== clubOf(req)) res.setHeader('Set-Cookie', `as=${tableClub.get(mm[1])}; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 60}`);
      return serveFile(res, 'control.html');
    }
    if (p === '/admin') {
      if (!isAdmin(req)) return send(res, 302, '', 'text/plain', { Location: '/login?next=/admin' });
      return serveFile(res, 'admin.html');
    }
    if (p === '/') {
      if (!authed(req)) return serveFile(res, 'landing.html'); // гостю — страница о программе и тарифах
      return serveFile(res, 'dashboard.html');
    }
    send(res, 404, 'Not found', 'text/plain');
  } catch (e) {
    console.error(e);
    if (!res.headersSent) json(res, { error: 'Ошибка сервера' }, 500);
  }
});

/* ===================== WebSocket ===================== */
const clients = new Set();
const wss = new WebSocketServer({ noServer: true, maxPayload: 2 * 1024 * 1024 });
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== '/ws') return socket.destroy();
  const id = url.searchParams.get('table') || '';
  if (!tableById(id)) return socket.destroy();
  wss.handleUpgrade(req, socket, head, ws => {
    ws.table = id; ws.canWrite = canTable(req, id); ws.alive = true;
    ws.role = ['o', 'side', 'k', 't', 'v', 's'].includes(url.searchParams.get('role')) ? url.searchParams.get('role') : 'o';
    clients.add(ws);
    ws.send(JSON.stringify(snapshot(id)));
    { const hr = hrOf(id); if (hr.some(Boolean)) ws.send(JSON.stringify({ type: 'hr', hr })); }
    presence(id); pulseSoon();
    ws.on('pong', () => ws.alive = true);
    ws.on('message', raw => {
      let m; try { m = JSON.parse(raw); } catch (e) { return; }
      if (m.type === 'ping') return ws.send('{"type":"pong"}');
      if (m.type === 'state' && ws.canWrite && m.state) {
        if (!tierOf(id)) return ws.send(JSON.stringify({ type: 'plan', plan: planOf(id) })); // подписка закончилась — изменения не принимаем
        const rev = putState(id, m.state, m.el, ws);
        ws.send(JSON.stringify({ type: 'ack', rev }));
      }
    });
    ws.on('close', () => { clients.delete(ws); presence(id); pulseSoon(); });
    ws.on('error', () => { clients.delete(ws); presence(id); });
  });
});
// сколько экранов этого стола сейчас подключено: табло в OBS, мини-счёт, комментатор, пульты
function presence(id) {
  const n = { o: 0, side: 0, k: 0, t: 0, v: 0, s: 0 };
  for (const c of clients) if (c.table === id && c.readyState === 1) n[c.role]++;
  const msg = JSON.stringify({ type: 'presence', n });
  for (const c of clients) if (c.table === id && c.role === 't' && c.readyState === 1) c.send(msg);
}
setInterval(() => { for (const c of clients) { if (!c.alive) { c.terminate(); clients.delete(c); presence(c.table); continue; } c.alive = false; try { c.ping(); } catch (e) {} } }, 25000);

// первый клуб — ваш: все прежние данные остаются его данными, тариф бессрочный
function ensureClubs() {
  const list = clubs();
  if (!list.some(c => c.id === MAIN)) { list.unshift({ id: MAIN, name: 'Мой клуб', tz: 'Europe/Moscow', forever: true, created: Date.now() }); set('clubs', list); }
  indexTables();
}
store.ready.then(() => {
  if (!get('tables', []).length) set('tables', [{ id: 'stol1', name: 'Стол 1', createdAt: Date.now() }]);
  ensureClubs();
  server.listen(PORT, '0.0.0.0', () => console.log(`Табло запущено на порту ${PORT}, хранилище: ${store.kind}${process.env.ADMIN_PASSWORD ? '' : ' (ВНИМАНИЕ: пароль по умолчанию «admin» — задайте ADMIN_PASSWORD)'}`));
}).catch(e => { console.error('Не удалось подключиться к хранилищу:', e); process.exit(1); });

const bye = async () => { try { await store.flush(); } catch (e) {} process.exit(0); };
process.on('SIGTERM', bye); process.on('SIGINT', bye);
