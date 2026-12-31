const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { SECRET = '', SITE_ORIGIN = '', PORT = 3000 } = process.env;

const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const verify = (pw, stored) => same(hash(pw, stored.split(':')[0]), stored);
const sign = data => crypto.createHmac('sha256', SECRET).update(data).digest('base64url');
const makeToken = (user, role) => { const d = Buffer.from(JSON.stringify({ user, role, exp: Date.now() + 8 * 3600e3 })).toString('base64url'); return d + '.' + sign(d); };
function readToken(header = '') {
  const [d, s] = header.replace('Bearer ', '').split('.');
  if (!d || !s || !same(s, sign(d))) return null;
  const t = JSON.parse(Buffer.from(d, 'base64url'));
  return t.exp > Date.now() ? t : null;
}
const hits = new Map();
function limited(key, max) {
  const now = Date.now(), list = (hits.get(key) || []).filter(t => now - t < 15 * 60e3);
  list.push(now); hits.set(key, list);
  return list.length > max;
}
const TABLES = {
  students: { cols: ['reg_no', 'name', 'mobile', 'course', 'status', 'total_fee'], need: ['reg_no', 'name', 'course'] },
  admissions: { cols: ['name', 'mobile', 'course', 'status'], need: ['name', 'mobile', 'course'] },
  fees: { cols: ['reg_no', 'amount', 'date', 'note'], need: ['reg_no', 'amount', 'date'] },
  attendance: { cols: ['reg_no', 'date', 'status'], need: ['reg_no', 'date', 'status'] },
  results: { cols: ['reg_no', 'exam', 'subject', 'theory', 'practical', 'max_marks', 'grade', 'outcome'], need: ['reg_no', 'exam', 'subject', 'max_marks'] },
  certificates: { cols: ['cert_no', 'reg_no', 'duration', 'issue_date'], need: ['cert_no', 'reg_no', 'issue_date'] },
  tickets: { cols: ['ticket_no', 'name', 'mobile', 'type', 'message', 'status', 'reply'], need: ['ticket_no', 'status'] },
  reviews: { cols: ['name', 'course', 'rating', 'text', 'status'], need: ['name', 'text', 'status'] },
  notices: { cols: ['title', 'text', 'category', 'date'], need: ['title', 'text', 'category', 'date'] }
};
const FORM = ['Student name', 'Father', 'Mother', 'Date of birth', 'Gender', 'Mobile', 'WhatsApp', 'Email', 'Address', 'State', 'District', 'PIN', 'Qualification', 'Course'];
const clean = v => String(v ?? '').trim().slice(0, 500);

function createApp(db) {
  return http.createServer(async (req, res) => {
    const send = (code, body) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(body === undefined ? '' : JSON.stringify(body)); };
    try {
      if (SITE_ORIGIN) res.setHeader('Access-Control-Allow-Origin', SITE_ORIGIN);
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (req.method === 'OPTIONS') return send(204);
      const url = req.url.split('?')[0];
      const pages = path.join(__dirname, 'site');
      if (req.method === 'GET') {
        if (/^\/admin-(login|dashboard)\.html$/.test(url)) { res.writeHead(302, { Location: '/panel' }); return res.end(); }
        const file = path.join(pages, url === '/' ? 'index.html' : url), type = { html: 'text/html; charset=utf-8', css: 'text/css', js: 'text/javascript; charset=utf-8', png: 'image/png', jpg: 'image/jpeg', pdf: 'application/pdf' }[file.split('.').pop()];
        if (type && file.startsWith(pages + path.sep) && fs.existsSync(file)) { res.writeHead(200, { 'Content-Type': type }); return res.end(fs.readFileSync(file)); }
      }
      if (req.method === 'GET' && (url === '/pay' || url === '/payments')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' });
        return res.end(fs.readFileSync(path.join(__dirname, 'public' + url + '.html')));
      }
      if (req.method === 'GET' && url === '/panel') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' });
        return res.end(fs.readFileSync(path.join(__dirname, 'public/admin.html')));
      }
      let body = {}, raw = '';
      if (req.method === 'POST' || req.method === 'PUT') {
        for await (const chunk of req) { raw += chunk; if (raw.length > (url === '/pay/upi' || url === '/admin/pay-settings' ? 1500000 : 20000)) return send(413, { error: 'Too large' }); }
        try { body = JSON.parse(raw) || {}; } catch { return send(400, { error: 'Bad JSON' }); }
      }
      const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',').pop().trim();

      if (await require('./pay')({ req, url, body, raw, ip, db, send, limited, readToken, clean })) return;
      if (await require('./ext')({ req, url, body, ip, db, send, limited, verify, hash, makeToken, readToken, clean })) return;
      if (req.method === 'POST' && url === '/api/auth/login') {
        if (limited('login' + ip, 5)) return send(429, { error: 'Too many attempts. Wait 15 minutes.' });
        const { rows } = await db.query('SELECT username, password_hash FROM admins WHERE username = $1', [clean(body.username)]);
        if (!rows[0] || !verify(String(body.password || ''), rows[0].password_hash)) return send(401, { error: 'Wrong username or password' });
        return send(200, { token: makeToken(rows[0].username, 'admin') });
      }
      if (req.method === 'POST' && url === '/api/admissions') {
        if (limited('adm' + ip, 5)) return send(429, { error: 'Too many requests' });
        const data = Object.fromEntries(FORM.map(k => [k, clean(body[k])]));
        if (!data['Student name'] || !/^[6-9]\d{9}$/.test(data.Mobile) || !data.Course) return send(400, { error: 'Check name, mobile and course' });
        const { rows } = await db.query('INSERT INTO admissions (name, mobile, course, data) VALUES ($1,$2,$3,$4) RETURNING id', [data['Student name'], data.Mobile, data.Course, data]);
        return send(201, { applicationNo: 'SCC-' + String(rows[0].id).padStart(5, '0') });
      }
      if (req.method === 'GET' && url === '/api/notices') {
        const { rows } = await db.query("SELECT title, text, category, to_char(date, 'YYYY-MM-DD') AS date FROM notices ORDER BY date DESC LIMIT 100");
        return send(200, rows);
      }

      if (req.method === 'GET' && url === '/student') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' });
        return res.end(fs.readFileSync(path.join(__dirname, 'public/student.html')));
      }
      if (req.method === 'POST' && url === '/api/student/login') {
        const reg = clean(body.reg_no);
        if (limited('s' + ip, 20) || limited('r' + reg, 5)) return send(429, { error: 'Too many attempts. Wait 15 minutes.' });
        const { rows } = await db.query("SELECT reg_no, password_hash FROM students WHERE reg_no = $1 AND status = 'Active'", [reg]);
        if (!rows[0]?.password_hash || !verify(String(body.password || ''), rows[0].password_hash)) return send(401, { error: 'Wrong registration number or password' });
        return send(200, { token: makeToken(rows[0].reg_no, 'student') });
      }
      if (req.method === 'GET' && url === '/api/student/me') {
        const t = readToken(req.headers.authorization);
        if (t?.role !== 'student') return send(401, { error: 'Login required' });
        const get = async sql => (await db.query(sql, [t.user])).rows;
        const [student] = await get("SELECT reg_no, name, course, total_fee FROM students WHERE reg_no = $1 AND status = 'Active'");
        if (!student) return send(401, { error: 'Login required' });
        return send(200, { student,
          fees: await get("SELECT amount, to_char(date, 'YYYY-MM-DD') AS date, note FROM fees WHERE reg_no = $1 ORDER BY date DESC"),
          attendance: await get("SELECT to_char(date, 'YYYY-MM-DD') AS date, status FROM attendance WHERE reg_no = $1 ORDER BY date DESC"),
          results: await get('SELECT exam, subject, theory, practical, max_marks FROM results WHERE reg_no = $1 ORDER BY exam, subject') });
      }

      const m = url.match(/^\/api\/admin\/(students|admissions|notices|fees|attendance|results|certificates|tickets|reviews)(?:\/(\d+))?$/);
      if (!m) return send(404, { error: 'Not found' });
      if (readToken(req.headers.authorization)?.role !== 'admin') return send(401, { error: 'Login required' });
      const [, table, id] = m, { cols, need } = TABLES[table];
      if (req.method === 'GET') {
        const list = ['id', ...cols.map(c => c.endsWith('date') ? `to_char(${c}, 'YYYY-MM-DD') AS ${c}` : c), ...(table === 'admissions' ? ['data'] : [])].join(', ');
        return send(200, (await db.query(`SELECT ${list} FROM ${table} ORDER BY id DESC LIMIT 1000`)).rows);
      }
      if (req.method === 'DELETE' && id) {
        if (table !== 'notices') return send(405, { error: 'Records are kept. Change the status instead.' });
        await db.query('DELETE FROM notices WHERE id = $1', [id]); return send(204);
      }
      const values = cols.map(c => clean(body[c]) || null);
      const password = table === 'students' ? String(body.password || '') : '';
      if (password && password.length < 8) return send(400, { error: 'Student password needs 8 or more characters' });
      if (need.some(c => !values[cols.indexOf(c)])) return send(400, { error: 'Fill: ' + need.join(', ') });
      const st = cols.indexOf('status'); if (st >= 0 && !values[st]) values[st] = table === 'students' ? 'Active' : table === 'tickets' ? 'Open' : 'Pending';
      if (req.method === 'POST' && !id) await db.query(`INSERT INTO ${table} (${cols}) VALUES (${cols.map((_, i) => '$' + (i + 1))})`, values);
      else if (req.method === 'PUT' && id) await db.query(`UPDATE ${table} SET ${cols.map((c, i) => `${c} = $${i + 1}`)} WHERE id = $${cols.length + 1}`, [...values, id]);
      else return send(405, { error: 'Not allowed' });
      if (password) await db.query('UPDATE students SET password_hash = $1 WHERE reg_no = $2', [hash(password), values[0]]);
      send(200, { ok: true });
    } catch (e) {
      console.error(e.message);
      const known = { 23505: [409, 'Already exists'], 23503: [400, 'No student has this registration number'], 23514: [400, 'Check the amount'], '22P02': [400, 'Enter numbers correctly'] }[e.code] || [500, 'Server error'];
      send(known[0], { error: known[1] });
    }
  });
}

async function main() {
  const { DATABASE_URL, ADMIN_USER, ADMIN_PASSWORD } = process.env;
  if (!DATABASE_URL || SECRET.length < 32) throw new Error('Set DATABASE_URL and SECRET (32+ characters).');
  const { Pool } = require('pg');
  const db = new Pool({ connectionString: DATABASE_URL });
  await db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  const { rows } = await db.query('SELECT 1 FROM admins LIMIT 1');
  if (!rows.length) {
    if (!ADMIN_USER || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 10) throw new Error('Set ADMIN_USER and ADMIN_PASSWORD (10+ characters).');
    await db.query('INSERT INTO admins (username, password_hash) VALUES ($1, $2)', [ADMIN_USER, hash(ADMIN_PASSWORD)]);
  }
  createApp(db).listen(PORT, () => console.log('Running on port ' + PORT));
}
module.exports = { createApp, hash };
if (require.main === module) main().catch(e => { console.error(e.message); process.exit(1); });
