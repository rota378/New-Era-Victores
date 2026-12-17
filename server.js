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
let db = { players: [], matches: [], users: [], sessions: {} };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, "utf8"))); } catch (e) {}

function save() {
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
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
        return send(res, 200, { players: db.players.map(p => ({ id: p.id, name: p.name, at: p.at })), matches: db.matches, me: publicUser(me) });
      }

      if (route === "POST /api/register") {
        if (limited("reg", ip, 5, 3600000)) return send(res, 429, { error: "Забагато реєстрацій з вашої адреси. Спробуйте пізніше." });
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
        const hg = Number(b.hg), ag = Number(b.ag);
        const ok = Number.isInteger(hg) && Number.isInteger(ag) && hg >= 0 && ag >= 0 && hg <= 99 && ag <= 99;
        if (!ok) return send(res, 400, { error: "Рахунок: цілі числа від 0 до 99." });
        if (b.home === b.away) return send(res, 400, { error: "Гравець не може грати сам із собою." });
        const has = id => db.players.some(p => p.id === id);
        if (!has(b.home) || !has(b.away)) return send(res, 400, { error: "Невідомий гравець." });
        const mine = db.players.find(p => p.userId === me.id);
        if (!isAdmin && (!mine || (b.home !== mine.id && b.away !== mine.id))) return send(res, 403, { error: "Можна вносити лише матчі, в яких ви самі грали." });
        const m = { id: crypto.randomUUID(), home: b.home, away: b.away, hg, ag, at: Date.now(), by: me.id };
        db.matches.push(m); save();
        return send(res, 201, m);
      }

      let m;
      if (req.method === "DELETE" && (m = url.pathname.match(/^\/api\/(matches|players)\/([\w-]+)$/))) {
        const [, kind, id] = m;
        if (kind === "matches") {
          const match = db.matches.find(x => x.id === id);
          if (!match) return send(res, 404, { error: "Не знайдено" });
          if (!isAdmin && match.by !== me.id) return send(res, 403, { error: "Видаляти можна лише свої матчі." });
          db.matches = db.matches.filter(x => x.id !== id);
        } else {
          if (!isAdmin) return send(res, 403, { error: "Лише адмін." });
          const pl = db.players.find(x => x.id === id);
          if (!pl) return send(res, 404, { error: "Не знайдено" });
          if (db.matches.some(x => x.home === id || x.away === id)) return send(res, 400, { error: "Спершу видаліть матчі цього гравця." });
          db.players = db.players.filter(x => x.id !== id);
          if (pl.userId) {
            db.users = db.users.filter(u => u.id !== pl.userId || u.role === "admin");
            db.sessions = Object.fromEntries(Object.entries(db.sessions).filter(([, s]) => s.uid !== pl.userId));
          }
        }
        save();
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

ensureAdmin().then(() => {
  server.listen(PORT, () => {
    console.log("eFootball ліга працює на порту " + PORT);
    if (!PASSWORD_FROM_ENV) console.log("УВАГА: пароль адміна за замовчуванням. Задайте ADMIN_PASSWORD у змінних середовища.");
  });
});
