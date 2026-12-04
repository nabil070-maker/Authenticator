const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { exec } = require('child_process');
const { DatabaseSync } = require('node:sqlite');

process.title = 'Authenticator';

// ---------- where are we running? ----------
let sea = null;
try { const m = require('node:sea'); if (m.isSea()) sea = m; } catch {}
const BASE = sea ? path.dirname(process.execPath) : __dirname;   // .env and data\ live next to the exe
const ENV_FILE = path.join(BASE, '.env');

function asset(name) {
  if (sea) return Buffer.from(sea.getAsset(name));
  for (const d of ['public', '../assets']) {                      // dev mode: node src/server.js
    const p = path.join(__dirname, d, name);
    if (fs.existsSync(p)) return fs.readFileSync(p);
  }
  throw new Error('Missing asset ' + name);
}

// ---------- .env ----------
function loadEnv() {
  const e = {};
  try {
    fs.readFileSync(ENV_FILE, 'utf8').split(/\r?\n/).forEach(l => {
      const m = l.match(/^(\w+)=(.*)$/); if (m) e[m[1]] = m[2].trim();
    });
  } catch {}
  return e;
}
let env = loadEnv();
const PORT = +env.PORT || 3000;
const APP_URL = `http://localhost:${PORT}`;
function writeEnv(salt, hash) {
  fs.writeFileSync(ENV_FILE, `PORT=${PORT}\nSALT=${salt}\nPASS_HASH=${hash}\n`);
  env = { PORT: String(PORT), SALT: salt, PASS_HASH: hash };
}

// ---------- database ----------
fs.mkdirSync(path.join(BASE, 'data'), { recursive: true });
const db = new DatabaseSync(path.join(BASE, 'data', 'auth.db'));
db.exec(`CREATE TABLE IF NOT EXISTS accounts(
  id INTEGER PRIMARY KEY, issuer TEXT, label TEXT, secret BLOB,
  digits INTEGER DEFAULT 6, period INTEGER DEFAULT 30, algo TEXT DEFAULT 'SHA1')`);

// ---------- crypto ----------
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32);
const deriveKey = (pw, salt) => crypto.scryptSync(pw, 'db' + salt, 32);
function checkPw(pw) {
  if (!env.PASS_HASH) return false;
  return crypto.timingSafeEqual(hashPw(pw, env.SALT), Buffer.from(env.PASS_HASH, 'hex'));
}
const enc = (key, buf) => {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]);
};
const dec = (key, b) => {
  b = Buffer.from(b);
  const d = crypto.createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]);
};

function b32decode(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  s = String(s || '').replace(/[\s=-]/g, '').toUpperCase();
  let bits = '';
  for (const ch of s) {
    const i = A.indexOf(ch);
    if (i < 0) throw new Error('Invalid Base32 secret');
    bits += i.toString(2).padStart(5, '0');
  }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

function totp(key, { digits, period, algo }) {
  const counter = Math.floor(Date.now() / 1000 / period);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac(algo.toLowerCase(), key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}

function parseUri(u) {
  const x = new URL(u);
  if (x.protocol !== 'otpauth:' || x.hostname !== 'totp') throw new Error('Only otpauth://totp QR codes are supported');
  const full = decodeURIComponent(x.pathname.slice(1));
  const p = x.searchParams;
  const [pi, pl] = full.includes(':') ? full.split(/:(.*)/s) : ['', full];
  return {
    issuer: p.get('issuer') || pi, label: (pl || '').trim(), secret: p.get('secret'),
    digits: +p.get('digits') || 6, period: +p.get('period') || 30,
    algo: (p.get('algorithm') || 'SHA1').toUpperCase()
  };
}

// ---------- sessions ----------
const sessions = new Map();                       // token -> { key, exp }
const SESSION_MS = 12 * 3600 * 1000;
let fails = 0, lockedUntil = 0;

function startSession(pw) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { key: deriveKey(pw, env.SALT), exp: Date.now() + SESSION_MS });
  return { 'Set-Cookie': `sid=${token}; HttpOnly; SameSite=Strict; Path=/` };
}
function getSession(req, touch = true) {
  const m = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  const s = m && sessions.get(m[1]);
  if (!s || s.exp < Date.now()) return null;
  if (touch) s.exp = Date.now() + SESSION_MS;
  return s;
}

// ---------- http ----------
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/jsQR.js': ['jsQR.js', 'text/javascript'],
  '/logo.png': ['logo.png', 'image/png'],
  '/icon.png': ['icon.png', 'image/png'],
};
const send = (res, code, obj, headers = {}) => {
  res.writeHead(code, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(obj));
};
const readBody = req => new Promise(r => {
  let d = '';
  req.on('data', c => { d += c; if (d.length > 1e5) req.destroy(); });
  req.on('end', () => { try { r(JSON.parse(d || '{}')); } catch { r({}); } });
});
const localHost = h => { h = (h || '').split(':')[0]; return h === 'localhost' || h === '127.0.0.1'; };

const server = http.createServer(async (req, res) => {
  // only talk to the local browser: blocks DNS rebinding and cross-site POSTs
  if (!localHost(req.headers.host)) { res.writeHead(403); return res.end(); }
  if (req.method !== 'GET' && req.headers.origin) {
    let ok = false;
    try { ok = localHost(new URL(req.headers.origin).hostname); } catch {}
    if (!ok) { res.writeHead(403); return res.end(); }
  }

  const url = req.url.split('?')[0];

  if (req.method === 'GET' && STATIC[url]) {
    const [file, type] = STATIC[url];
    try {
      res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-store' });
      return res.end(asset(file));
    } catch { res.writeHead(404); return res.end(); }
  }

  try {
    if (req.method === 'GET' && url === '/api/status')
      return send(res, 200, { setup: !env.PASS_HASH, authed: !!getSession(req, false) });

    if (req.method === 'POST' && url === '/api/setup') {
      if (env.PASS_HASH) return send(res, 403, { error: 'Already set up' });
      const password = String((await readBody(req)).password || '');
      if (password.length < 8) throw new Error('Use at least 8 characters');
      const salt = crypto.randomBytes(16).toString('hex');
      writeEnv(salt, hashPw(password, salt).toString('hex'));
      return send(res, 200, { ok: true }, startSession(password));
    }

    if (req.method === 'POST' && url === '/api/login') {
      if (Date.now() < lockedUntil) return send(res, 429, { error: 'Too many attempts. Wait 30 seconds.' });
      const password = String((await readBody(req)).password || '');
      if (!checkPw(password)) {
        if (++fails >= 5) { lockedUntil = Date.now() + 30000; fails = 0; }
        return send(res, 401, { error: 'Wrong password' });
      }
      fails = 0;
      return send(res, 200, { ok: true }, startSession(password));
    }

    // ---- everything below needs a session ----
    const s = getSession(req, url !== '/api/codes');   // polling doesn't extend the session
    if (!s) return send(res, 401, { error: 'Not logged in' });

    if (req.method === 'POST' && url === '/api/logout') {
      sessions.clear();
      return send(res, 200, { ok: true });
    }

    if (req.method === 'GET' && url === '/api/codes') {
      const now = Math.floor(Date.now() / 1000);
      const rows = db.prepare('SELECT * FROM accounts ORDER BY issuer COLLATE NOCASE, label COLLATE NOCASE').all();
      return send(res, 200, rows.map(a => ({
        id: a.id, issuer: a.issuer, label: a.label, period: a.period,
        code: totp(dec(s.key, a.secret), a),
        remaining: a.period - (now % a.period)
      })));
    }

    if (req.method === 'POST' && url === '/api/accounts') {
      const b = await readBody(req);
      const a = b.uri ? parseUri(String(b.uri)) : {
        issuer: String(b.issuer || ''), label: String(b.label || ''), secret: b.secret,
        digits: 6, period: 30, algo: 'SHA1'
      };
      const key = b32decode(a.secret);
      if (!key.length) throw new Error('Missing secret');
      totp(key, a);                                    // validates algorithm / digits
      db.prepare('INSERT INTO accounts(issuer,label,secret,digits,period,algo) VALUES(?,?,?,?,?,?)')
        .run(a.issuer, a.label, enc(s.key, key), a.digits, a.period, a.algo);
      return send(res, 200, { ok: true });
    }

    const del = /^\/api\/accounts\/(\d+)$/.exec(url);
    if (req.method === 'DELETE' && del) {
      db.prepare('DELETE FROM accounts WHERE id=?').run(+del[1]);
      return send(res, 200, { ok: true });
    }

    if (req.method === 'POST' && url === '/api/password') {
      const b = await readBody(req);
      const current = String(b.current || ''), next = String(b.next || '');
      if (!checkPw(current)) return send(res, 403, { error: 'Current password is wrong' });
      if (next.length < 8) throw new Error('New password must be at least 8 characters');
      const salt = crypto.randomBytes(16).toString('hex');
      const newKey = deriveKey(next, salt);
      db.exec('BEGIN');
      try {
        const up = db.prepare('UPDATE accounts SET secret=? WHERE id=?');
        for (const r of db.prepare('SELECT id, secret FROM accounts').all())
          up.run(enc(newKey, dec(s.key, r.secret)), r.id);
        writeEnv(salt, hashPw(next, salt).toString('hex'));
        db.exec('COMMIT');
      } catch (e) { db.exec('ROLLBACK'); throw e; }
      s.key = newKey;
      for (const [t, v] of sessions) if (v !== s) sessions.delete(t);
      return send(res, 200, { ok: true });
    }

    send(res, 404, { error: 'Not found' });
  } catch (e) {
    send(res, 400, { error: e.message });
  }
});

function openBrowser() { exec(`start "" "${APP_URL}"`); }

server.on('error', e => {
  if (e.code === 'EADDRINUSE') {
    console.log(`Port ${PORT} is busy. Authenticator is probably already running, opening it...`);
    openBrowser();
    setTimeout(() => process.exit(0), 1500);
  } else console.error(e);
});
server.listen(PORT, '127.0.0.1', () => {
  console.log('==============================================');
  console.log('  Authenticator is running');
  console.log(`  ${APP_URL}`);
  console.log('  Close this window to stop it.');
  console.log('==============================================');
  openBrowser();
});

process.on('uncaughtException', e => {
  console.error('Error:', e.message);
  console.log('Press Ctrl+C or close this window.');
  setInterval(() => {}, 1e6);
});
