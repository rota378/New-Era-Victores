// eFootball ліга: сервер без зовнішніх залежностей (потрібен лише Node.js 18+).
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { promisify } = require("util");
const scrypt = promisify(crypto.scrypt);

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "data.json");
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || "rota378").toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "rota378";
const PASSWORD_FROM_ENV = !!process.env.ADMIN_PASSWORD;
const PUBLIC = path.join(__dirname, "public");
const SESSION_MS = 30 * 24 * 3600 * 1000;

fs.mkdirSync(DATA_DIR, { recursive: true });
let db = { players: [], matches: [], users: [], sessions: {}, tournaments: [] };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, "utf8"))); } catch (e) {}

// Постійне збереження: якщо задано UPSTASH_REDIS_REST_URL і UPSTASH_REDIS_REST_TOKEN,
// вся база дублюється в безкоштовному Upstash Redis і переживає перезапуски хостингу.
const REMOTE_URL = (process.env.UPSTASH_REDIS_REST_URL || "").replace(/\/$/, "");
const REMOTE_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || "";
const REMOTE_KEY = process.env.REMOTE_KEY || "efootball_db";
const REMOTE = !!(REMOTE_URL && REMOTE_TOKEN);

async function remote(cmd) {
  const r = await fetch(REMOTE_URL, { method: "POST", headers: { Authorization: "Bearer " + REMOTE_TOKEN, "Content-Type": "application/json" }, body: JSON.stringify(cmd) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(j.error || ("HTTP " + r.status));
  return j.result;
}
async function loadRemote() {
  const v = await remote(["GET", REMOTE_KEY]);
  if (v) { db = Object.assign({ players: [], matches: [], users: [], sessions: {}, tournaments: [] }, JSON.parse(v)); console.log("Дані завантажено з Upstash."); }
  else console.log("В Upstash ще немає даних: починаємо з поточної бази.");
}
let pushing = false, dirty = false;
async function pushRemote() {
  if (pushing) { dirty = true; return; }
  pushing = true;
  try {
    do { dirty = false; await remote(["SET", REMOTE_KEY, JSON.stringify(db)]); } while (dirty);
  } catch (e) {
    console.error("Не вдалося зберегти в Upstash:", e.message);
    setTimeout(() => { dirty = false; pushRemote(); }, 5000);
  } finally { pushing = false; }
}
function save() {
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
  if (REMOTE) pushRemote();
}

async function hashPassword(pw, salt) {
  return (await scrypt(pw, salt, 64)).toString("hex");
}
async function makeCreds(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  return { salt, hash: await hashPassword(pw, salt) };
}
async function checkPassword(user, pw) {
  const h = Buffer.from(await hashPassword(pw, user.salt), "hex");
  const want = Buffer.from(user.hash, "hex");
  return h.length === want.length && crypto.timingSafeEqual(h, want);
}

// Головний адмін: створюється при першому запуску. Якщо ADMIN_PASSWORD задано змінною середовища,
// пароль оновлюється при кожному старті.
async function ensureAdmin() {
  let u = db.users.find(x => x.username === ADMIN_USERNAME);
  if (!u) {
    u = { id: crypto.randomUUID(), username: ADMIN_USERNAME, role: "admin", at: Date.now(), ...(await makeCreds(ADMIN_PASSWORD)) };
    db.users.push(u); save();
  } else if (PASSWORD_FROM_ENV && !(await checkPassword(u, ADMIN_PASSWORD))) {
    Object.assign(u, await makeCreds(ADMIN_PASSWORD), { role: "admin" });
    db.sessions = Object.fromEntries(Object.entries(db.sessions).filter(([, s]) => s.uid !== u.id));
    save();
  }
}


// ---------- Турніри ----------
function nm(id) { const p = db.players.find(x => x.id === id); return p ? p.name : "?"; }

// Міграція: матчі без турніру переходять у «Лігу»
function migrate() {
  db.tournaments = db.tournaments || [];
  const orphan = db.matches.filter(m => !m.tid);
  if (!db.tournaments.length && (orphan.length || db.players.length)) {
    db.tournaments.push({ id: crypto.randomUUID(), name: "Ліга", format: "league", status: "active", stage: "league", players: db.players.map(p => p.id), legs: 1, advance: 0, at: Date.now() });
  }
  const first = db.tournaments[0];
  orphan.forEach(m => { m.tid = first.id; m.stage = "league"; });
  if (orphan.length) save();
}

function shuffle(arr) {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}
function sortRows(rows) {
  return rows.sort((x, y) => (y.pts - x.pts) || ((y.gf - y.ga) - (x.gf - x.ga)) || (y.gf - x.gf) || x.name.localeCompare(y.name, "uk"));
}
function table(ids, ms) {
  const map = {};
  ids.forEach(id => { map[id] = { id, name: nm(id), p: 0, w: 0, d: 0, l: 0, gf: 0, ga: 0, pts: 0, form: [] }; });
  ms.slice().sort((a, b) => a.at - b.at).forEach(m => {
    const h = map[m.home], a = map[m.away];
    if (!h || !a) return;
    h.p++; a.p++; h.gf += m.hg; h.ga += m.ag; a.gf += m.ag; a.ga += m.hg;
    if (m.hg > m.ag) { h.w++; a.l++; h.pts += 3; h.form.push("W"); a.form.push("L"); }
    else if (m.hg < m.ag) { a.w++; h.l++; a.pts += 3; a.form.push("W"); h.form.push("L"); }
    else { h.d++; a.d++; h.pts++; a.pts++; h.form.push("D"); a.form.push("D"); }
  });
  return sortRows(Object.values(map));
}

function seedOrder(P) {
  let o = [1];
  while (o.length < P) { const n = o.length * 2, next = []; o.forEach(x => next.push(x, n + 1 - x)); o = next; }
  return o;
}
function buildBracket(seeds) {
  const N = seeds.length; let P = 1; while (P < N) P *= 2;
  const order = seedOrder(P); let no = 0; const rounds = [];
  const r1 = [];
  for (let i = 0; i < P; i += 2) {
    const sa = order[i], sb = order[i + 1];
    r1.push({ id: "t" + (++no), a: { p: sa <= N ? seeds[sa - 1] : null }, b: { p: sb <= N ? seeds[sb - 1] : null } });
  }
  rounds.push(r1);
  let prev = r1;
  while (prev.length > 1) {
    const cur = [];
    for (let i = 0; i < prev.length; i += 2) cur.push({ id: "t" + (++no), a: { w: prev[i].id }, b: { w: prev[i + 1].id } });
    rounds.push(cur); prev = cur;
  }
  return { rounds };
}
function roundName(k) { return k === 1 ? "Фінал" : k === 2 ? "Півфінал" : k === 4 ? "Чвертьфінал" : "1/" + k + " фіналу"; }

function resolveBracket(t) {
  const res = {};
  const rounds = t.bracket.rounds.map(round => ({
    name: roundName(round.length),
    ties: round.map(tie => {
      const side = src => src.p !== undefined ? src.p : (res[src.w] ? res[src.w].winner : null);
      const A = side(tie.a), B = side(tie.b);
      const info = { id: tie.id, a: A, b: B, bye: false, matches: [], winner: null, nextLeg: null };
      if (tie.a.p === null || tie.b.p === null) { info.bye = true; info.winner = tie.a.p === null ? B : A; }
      else if (A && B) {
        const ms = db.matches.filter(m => m.tid === t.id && m.stage === "playoff" && m.tie === tie.id).sort((x, y) => x.at - y.at);
        info.matches = ms;
        if (ms.length >= t.legs) {
          let ga = 0, gb = 0;
          ms.forEach(m => { if (m.home === A) { ga += m.hg; gb += m.ag; } else { ga += m.ag; gb += m.hg; } });
          info.winner = ga > gb ? A : gb > ga ? B : ms[ms.length - 1].pw || null;
        } else info.nextLeg = ms.length;
      }
      res[tie.id] = info;
      return info;
    })
  }));
  const final = rounds[rounds.length - 1].ties[0];
  return { rounds, byId: res, champion: final.winner || null };
}
function champion(t) { return t.bracket ? resolveBracket(t).champion : null; }

function view(t) {
  const ms = db.matches.filter(m => m.tid === t.id);
  const v = { id: t.id, name: t.name, format: t.format, legs: t.legs, status: t.status, stage: t.stage, advance: t.advance, at: t.at,
    players: t.players.map(id => ({ id, name: nm(id) })), champion: null };
  if (t.format === "league") v.table = table(t.players, ms.filter(m => m.stage === "league"));
  if (t.format === "groups") v.groups = t.groups.map(g => ({ name: g.name, players: g.players, table: table(g.players, ms.filter(m => m.stage === "group")) }));
  if (t.bracket) {
    const r = resolveBracket(t);
    v.rounds = r.rounds.map(rd => ({ name: rd.name, ties: rd.ties.map(i => ({
      id: i.id, a: i.a, b: i.b, aName: i.a ? nm(i.a) : null, bName: i.b ? nm(i.b) : null, bye: i.bye, winner: i.winner, nextLeg: i.nextLeg,
      matches: i.matches.map(m => ({ id: m.id, home: m.home, away: m.away, hg: m.hg, ag: m.ag, pw: m.pw || null }))
    })) }));
    if (r.champion) v.champion = { id: r.champion, name: nm(r.champion) };
  }
  v.matches = ms.map(m => ({ id: m.id, home: m.home, away: m.away, hg: m.hg, ag: m.ag, at: m.at, by: m.by, stage: m.stage, tie: m.tie || null, pw: m.pw || null }));
  return v;
}
function summary(t) {
  const v = view(t);
  let champ = v.champion ? v.champion.name : null;
  if (!champ && t.format === "league" && v.table[0] && v.table[0].p > 0) champ = v.table[0].name;
  return { id: t.id, name: t.name, format: t.format, at: t.at, champion: champ, players: t.players.length };
}
const activeT = () => db.tournaments.find(t => t.status === "active");

function qualifiers(t) {
  const ms = db.matches.filter(m => m.tid === t.id && m.stage === "group");
  const tables = t.groups.map(g => table(g.players, ms));
  const winners = sortRows(tables.map((tb, gi) => Object.assign({ gi }, tb[0])));
  if (t.advance === 1) return winners.map(w => w.id);
  const G = t.groups.length, R = new Array(G);
  winners.forEach((w, idx) => { R[G - 1 - idx] = tables[(w.gi + 1) % G][1].id; });
  return winners.map(w => w.id).concat(R);
}

// Ліміти: кількість запитів за вікно часу з однієї адреси, окремо для кожної дії
const hits = new Map();
function limited(bucket, ip, max, windowMs) {
  const key = bucket + "|" + ip, now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  return arr.length > max;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 3600000)) hits.delete(k); }, 600000).unref();

function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || "").split(";").forEach(p => { const i = p.indexOf("="); if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim(); });
  return out;
}
function currentUser(req) {
  const tok = parseCookies(req).sid;
  if (!tok) return null;
  const hashed = crypto.createHash("sha256").update(tok).digest("hex");
  const s = db.sessions[hashed];
  if (!s || Date.now() - s.at > SESSION_MS) return null;
  return db.users.find(u => u.id === s.uid) || null;
}
function publicUser(u) {
  if (!u) return null;
  const p = db.players.find(x => x.userId === u.id);
  return { id: u.id, username: u.username, role: u.role, playerId: p ? p.id : null };
}
function startSession(req, res, user) {
  const tok = crypto.randomBytes(32).toString("hex");
  db.sessions[crypto.createHash("sha256").update(tok).digest("hex")] = { uid: user.id, at: Date.now() };
  // прибрати прострочені сесії
  for (const k of Object.keys(db.sessions)) if (Date.now() - db.sessions[k].at > SESSION_MS) delete db.sessions[k];
  save();
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  return "sid=" + tok + "; HttpOnly; SameSite=Lax; Path=/; Max-Age=" + (SESSION_MS / 1000) + secure;
}

function send(res, code, body, type, headers) {
  res.writeHead(code, Object.assign({ "Content-Type": type || "application/json; charset=utf-8", "Cache-Control": "no-store" }, headers || {}));
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", c => { data += c; if (data.length > 10000) { reject(new Error("big")); req.destroy(); } });
    req.on("end", () => { try { resolve(JSON.parse(data || "{}")); } catch (e) { reject(e); } });
  });
}
const clean = s => String(s || "").trim().replace(/\s+/g, " ");

const TYPES = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".png": "image/png", ".svg": "image/svg+xml", ".ico": "image/x-icon" };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();

  if (url.pathname.startsWith("/api/")) {
    try {
      const me = currentUser(req);
      const route = req.method + " " + url.pathname;

      if (route === "GET /api/state") {
        const act = activeT();
        return send(res, 200, {
          players: db.players.map(p => ({ id: p.id, name: p.name, at: p.at })), me: publicUser(me),
          active: act ? view(act) : null,
          archive: db.tournaments.filter(t => t.status === "archived").sort((a, b) => b.at - a.at).map(summary)
        });
      }
      let tm;
      if (req.method === "GET" && (tm = url.pathname.match(/^\/api\/tournaments\/([\w-]+)$/))) {
        const t = db.tournaments.find(x => x.id === tm[1]);
        return t ? send(res, 200, view(t)) : send(res, 404, { error: "Не знайдено" });
      }

      if (route === "POST /api/register") {
        if (limited("reg", ip, Number(process.env.REG_LIMIT) || 5, 3600000)) return send(res, 429, { error: "Забагато реєстрацій з вашої адреси. Спробуйте пізніше." });
        const b = await readBody(req);
        const username = clean(b.username).replace(/^@/, "").toLowerCase();
        const password = String(b.password || "");
        if (!/^[a-z0-9_.-]{3,20}$/.test(username)) return send(res, 400, { error: "Нікнейм: 3–20 символів, латиниця, цифри та _ . -" });
        if (password.length < 6 || password.length > 100) return send(res, 400, { error: "Пароль має містити щонайменше 6 символів." });
        if (db.users.some(u => u.username === username) || db.players.some(p => p.name.toLowerCase() === username)) return send(res, 409, { error: "Цей нікнейм уже зайнятий." });
        if (db.users.length >= 500) return send(res, 400, { error: "Досягнуто ліміт користувачів." });
        const user = { id: crypto.randomUUID(), username, role: "player", at: Date.now(), ...(await makeCreds(password)) };
        db.users.push(user);
        db.players.push({ id: crypto.randomUUID(), name: username, userId: user.id, at: Date.now() });
        const cookie = startSession(req, res, user);
        return send(res, 201, { me: publicUser(user) }, null, { "Set-Cookie": cookie });
      }

      if (route === "POST /api/login") {
        if (limited("login", ip, 10, 60000)) return send(res, 429, { error: "Забагато спроб входу. Зачекайте хвилину." });
        const b = await readBody(req);
        const username = clean(b.username).replace(/^@/, "").toLowerCase();
        const user = db.users.find(u => u.username === username);
        if (!user || !(await checkPassword(user, String(b.password || "")))) return send(res, 401, { error: "Невірний нікнейм або пароль." });
        const cookie = startSession(req, res, user);
        return send(res, 200, { me: publicUser(user) }, null, { "Set-Cookie": cookie });
      }

      if (route === "POST /api/logout") {
        const tok = parseCookies(req).sid;
        if (tok) { delete db.sessions[crypto.createHash("sha256").update(tok).digest("hex")]; save(); }
        return send(res, 200, { ok: true }, null, { "Set-Cookie": "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0" });
      }

      // Далі потрібен вхід
      if (!me) return send(res, 401, { error: "Увійдіть або зареєструйтесь." });
      const isAdmin = me.role === "admin";

      if (route === "POST /api/players") {
        if (!isAdmin) return send(res, 403, { error: "Додавати гравців без акаунта може лише адмін." });
        const b = await readBody(req);
        const name = clean(b.name).slice(0, 24);
        if (!name) return send(res, 400, { error: "Введіть нікнейм." });
        if (db.players.some(p => p.name.toLowerCase() === name.toLowerCase())) return send(res, 409, { error: "Такий гравець уже є." });
        if (db.players.length >= 500) return send(res, 400, { error: "Забагато гравців." });
        const p = { id: crypto.randomUUID(), name, at: Date.now() };
        db.players.push(p); save();
        return send(res, 201, p);
      }

      if (route === "POST /api/matches") {
        if (limited("match", ip, 40, 60000)) return send(res, 429, { error: "Забагато запитів. Зачекайте хвилину." });
        const b = await readBody(req);
        const t = activeT();
        if (!t) return send(res, 400, { error: "Немає активного турніру." });
        if (champion(t)) return send(res, 400, { error: "Турнір уже завершено." });
        const hg = Number(b.hg), ag = Number(b.ag);
        const ok = Number.isInteger(hg) && Number.isInteger(ag) && hg >= 0 && ag >= 0 && hg <= 99 && ag <= 99;
        if (!ok) return send(res, 400, { error: "Рахунок: цілі числа від 0 до 99." });
        if (b.home === b.away) return send(res, 400, { error: "Гравець не може грати сам із собою." });
        if (!t.players.includes(b.home) || !t.players.includes(b.away)) return send(res, 400, { error: "Обидва гравці мають брати участь у турнірі." });
        const mine = db.players.find(p => p.userId === me.id);
        if (!isAdmin && (!mine || (b.home !== mine.id && b.away !== mine.id))) return send(res, 403, { error: "Можна вносити лише матчі, в яких ви самі грали." });
        const m = { id: crypto.randomUUID(), tid: t.id, home: b.home, away: b.away, hg, ag, at: Date.now(), by: me.id };
        if (t.stage === "league") m.stage = "league";
        else if (t.stage === "groups") {
          const g = t.groups.find(x => x.players.includes(b.home));
          if (!g || !g.players.includes(b.away)) return send(res, 400, { error: "У груповому етапі грають лише гравці однієї групи." });
          m.stage = "group";
        } else {
          const info = resolveBracket(t).byId[String(b.tie)];
          if (!info || !info.a || !info.b || info.bye || info.winner) return send(res, 400, { error: "Ця пара зараз недоступна." });
          const A = info.a, B = info.b, leg = info.matches.length;
          if (t.legs === 1 ? !((b.home === A && b.away === B) || (b.home === B && b.away === A)) :
              !(leg === 0 ? (b.home === A && b.away === B) : (b.home === B && b.away === A)))
            return send(res, 400, { error: t.legs === 2 ? "Неправильний порядок: у першому матчі господар перший гравець пари, у другому другий." : "Оберіть гравців цієї пари." });
          let ga = 0, gb = 0;
          info.matches.concat([m]).forEach(x => { const h = x === m ? hg : x.hg, a = x === m ? ag : x.ag; if (x.home === A) { ga += h; gb += a; } else { ga += a; gb += h; } });
          if (leg + 1 >= t.legs && ga === gb) {
            if (b.pw !== b.home && b.pw !== b.away) return send(res, 400, { error: "Нічия у плей-оф: оберіть переможця за пенальті." });
            m.pw = b.pw;
          }
          m.stage = "playoff"; m.tie = info.id;
        }
        db.matches.push(m); save();
        return send(res, 201, m);
      }

      let m;
      if (req.method === "DELETE" && (m = url.pathname.match(/^\/api\/(matches|players|tournaments)\/([\w-]+)$/))) {
        const [, kind, id] = m;
        if (kind === "matches") {
          const match = db.matches.find(x => x.id === id);
          if (!match) return send(res, 404, { error: "Не знайдено" });
          const t = db.tournaments.find(x => x.id === match.tid);
          if (t && t.status !== "active") return send(res, 400, { error: "Турнір в архіві: матчі не змінюються." });
          if (match.stage === "playoff") {
            if (!isAdmin) return send(res, 403, { error: "Матчі плей-оф видаляє лише адмін." });
            const r = resolveBracket(t);
            const down = t.bracket.rounds.flat().find(x => x.a.w === match.tie || x.b.w === match.tie);
            if (down && r.byId[down.id].matches.length) return send(res, 400, { error: "Спершу видаліть матчі наступного раунду." });
          } else if (!isAdmin && match.by !== me.id) return send(res, 403, { error: "Видаляти можна лише свої матчі." });
          db.matches = db.matches.filter(x => x.id !== id);
        } else if (kind === "players") {
          if (!isAdmin) return send(res, 403, { error: "Лише адмін." });
          const pl = db.players.find(x => x.id === id);
          if (!pl) return send(res, 404, { error: "Не знайдено" });
          if (db.matches.some(x => x.home === id || x.away === id) || db.tournaments.some(t => t.players.includes(id))) return send(res, 400, { error: "Гравець бере участь у турнірі. Спершу видаліть його матчі або турнір." });
          db.players = db.players.filter(x => x.id !== id);
          if (pl.userId) {
            db.users = db.users.filter(u => u.id !== pl.userId || u.role === "admin");
            db.sessions = Object.fromEntries(Object.entries(db.sessions).filter(([, s]) => s.uid !== pl.userId));
          }
        } else {
          if (!isAdmin) return send(res, 403, { error: "Лише адмін." });
          const t = db.tournaments.find(x => x.id === id);
          if (!t) return send(res, 404, { error: "Не знайдено" });
          if (t.status === "active") return send(res, 400, { error: "Спершу заверште турнір (в архів)." });
          db.tournaments = db.tournaments.filter(x => x.id !== id);
          db.matches = db.matches.filter(x => x.tid !== id);
        }
        save();
        return send(res, 200, { ok: true });
      }

      // ---- Керування турнірами (адмін) ----
      if (route === "POST /api/tournaments") {
        if (!isAdmin) return send(res, 403, { error: "Лише адмін." });
        if (activeT()) return send(res, 400, { error: "Спершу заверште поточний турнір." });
        const b = await readBody(req);
        const name = clean(b.name).slice(0, 40) || "Турнір";
        if (!["league", "groups", "playoff"].includes(b.format)) return send(res, 400, { error: "Невідомий формат." });
        const ids = [...new Set(Array.isArray(b.players) ? b.players : [])].filter(id => db.players.some(p => p.id === id));
        if (ids.length < 2) return send(res, 400, { error: "Оберіть щонайменше двох учасників." });
        if (ids.length > 64) return send(res, 400, { error: "Забагато учасників (максимум 64)." });
        const t = { id: crypto.randomUUID(), name, format: b.format, status: "active", players: ids, legs: b.legs === 2 ? 2 : 1, advance: 0, at: Date.now() };
        if (b.format === "league") t.stage = "league";
        else if (b.format === "playoff") { t.stage = "playoff"; t.bracket = buildBracket(shuffle(ids)); }
        else {
          const G = Number(b.groupCount), adv = Number(b.advance);
          if (!Number.isInteger(G) || G < 2 || G > 8) return send(res, 400, { error: "Кількість груп: від 2 до 8." });
          if (adv !== 1 && adv !== 2) return send(res, 400, { error: "З групи виходять 1 або 2 гравці." });
          if (Math.floor(ids.length / G) < Math.max(2, adv)) return send(res, 400, { error: "Замало гравців для такої кількості груп." });
          const sh = shuffle(ids);
          t.groups = Array.from({ length: G }, (_, i) => ({ name: "Група " + String.fromCharCode(65 + i), players: sh.filter((_, j) => j % G === i) }));
          t.advance = adv; t.stage = "groups";
        }
        db.tournaments.push(t); save();
        return send(res, 201, view(t));
      }
      let tp;
      if (req.method === "POST" && (tp = url.pathname.match(/^\/api\/tournaments\/([\w-]+)\/(archive|start-playoff|players)$/))) {
        if (!isAdmin) return send(res, 403, { error: "Лише адмін." });
        const t = db.tournaments.find(x => x.id === tp[1]);
        if (!t || t.status !== "active") return send(res, 404, { error: "Активний турнір не знайдено." });
        if (tp[2] === "archive") { t.status = "archived"; save(); return send(res, 200, { ok: true }); }
        if (tp[2] === "start-playoff") {
          if (t.format !== "groups" || t.stage !== "groups") return send(res, 400, { error: "Плей-оф можна почати лише після групового етапу." });
          t.bracket = buildBracket(qualifiers(t)); t.stage = "playoff"; save();
          return send(res, 200, view(t));
        }
        const b = await readBody(req);
        if (t.format !== "league") return send(res, 400, { error: "Додавати гравців можна лише в лігу." });
        if (!db.players.some(p => p.id === b.playerId) || t.players.includes(b.playerId)) return send(res, 400, { error: "Гравця не знайдено або він уже в турнірі." });
        t.players.push(b.playerId); save();
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: "Не знайдено" });
    } catch (e) {
      return send(res, 400, { error: "Некоректний запит" });
    }
  }

  // Статичні файли
  let file = url.pathname === "/" ? "/index.html" : url.pathname;
  const full = path.normalize(path.join(PUBLIC, file));
  if (!full.startsWith(PUBLIC)) return send(res, 403, "Forbidden", "text/plain");
  fs.readFile(full, (err, buf) => {
    if (err) return send(res, 404, "Не знайдено", "text/plain; charset=utf-8");
    res.writeHead(200, { "Content-Type": TYPES[path.extname(full)] || "application/octet-stream" });
    res.end(buf);
  });
});

(async () => {
  if (REMOTE) {
    try { await loadRemote(); }
    catch (e) { console.error("Не вдалося прочитати Upstash (" + e.message + "). Сервер не запущено, щоб не втратити дані."); process.exit(1); }
  }
  migrate();
  await ensureAdmin();
  if (REMOTE) save();
  server.listen(PORT, () => {
    console.log("eFootball ліга працює на порту " + PORT + (REMOTE ? " (дані зберігаються в Upstash)" : " (дані лише у файлі: на безкоштовному хостингу вони зникають при перезапуску)"));
    if (!PASSWORD_FROM_ENV) console.log("УВАГА: пароль адміна за замовчуванням. Задайте ADMIN_PASSWORD у змінних середовища.");
  });
})();

// Остаточне збереження перед вимкненням (Render надсилає SIGTERM при оновленні)
process.on("SIGTERM", async () => {
  try { if (REMOTE) await remote(["SET", REMOTE_KEY, JSON.stringify(db)]); } catch (e) {}
  process.exit(0);
});
