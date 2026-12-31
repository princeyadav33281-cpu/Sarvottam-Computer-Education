// Routes used by the website pages
const crypto = require('node:crypto');
const D = c => `to_char(${c}, 'YYYY-MM-DD') AS ${c}`;
module.exports = async ({ req, url, body, ip, db, send, limited, verify, hash, makeToken, readToken, clean }) => {
  const get = async (sql, v) => (await db.query(sql, v)).rows;
  const post = req.method === 'POST', t = readToken(req.headers.authorization);
  const need = role => { if (t?.role === role) return true; send(401, { error: 'Login required' }); return false; };
  const slow = (k, n) => { if (!limited(k + ip, n)) return false; send(429, { error: 'Too many attempts' }); return true; };
  const login = async (reg, pw) => {
    const [a] = await get('SELECT username, password_hash FROM admins WHERE username = $1', [reg]);
    if (a && verify(pw, a.password_hash)) return makeToken(a.username, 'admin');
    const [s] = await get("SELECT reg_no, password_hash FROM students WHERE reg_no = $1 AND status = 'Active'", [reg]);
    return s?.password_hash && verify(pw, s.password_hash) ? makeToken(s.reg_no, 'student') : null;
  };
  const studentData = async reg => {
    const [s] = await get('SELECT reg_no, name, course, total_fee FROM students WHERE reg_no = $1', [reg]);
    return s && { s,
      fees: await get(`SELECT id, amount, ${D('date')}, note FROM fees WHERE reg_no = $1 ORDER BY date`, [reg]),
      att: await get(`SELECT ${D('date')}, status FROM attendance WHERE reg_no = $1`, [reg]),
      res: await get('SELECT exam, subject, theory, practical, max_marks, grade, outcome FROM results WHERE reg_no = $1 ORDER BY exam, subject', [reg]),
      cert: await get(`SELECT cert_no, duration, ${D('issue_date')} FROM certificates WHERE reg_no = $1`, [reg]) };
  };
  if (post && url === '/auth/login') {
    if (slow('L', 10)) return true;
    const token = await login(clean(body.regNo), String(body.password || ''));
    send(token ? 200 : 401, token ? { token } : { error: 'Wrong login' }); return true;
  }
  if (post && url === '/auth/change-password') {
    if (!need('student') || slow('P', 5)) return true;
    const [s] = await get('SELECT password_hash FROM students WHERE reg_no = $1', [t.user]);
    if (!s || !verify(String(body.current || ''), s.password_hash) || String(body.next || '').length < 8) send(400, { error: 'Check passwords' });
    else { await db.query('UPDATE students SET password_hash = $1 WHERE reg_no = $2', [hash(String(body.next)), t.user]); send(204); }
    return true;
  }
  if (url === '/student/dashboard' || url === '/student/fees') {
    if (!need('student')) return true;
    const d = await studentData(t.user);
    if (!d) { send(404, {}); return true; }
    const { s, fees, att, res, cert } = d, present = att.filter(a => a.status === 'Present').length;
    if (url === '/student/fees') send(200, { name: s.name, regNo: s.reg_no, course: s.course, total: s.total_fee || 0, installments: [], payments: fees.map(f => ({ id: 'SCC-R' + f.id, date: f.date, amount: f.amount, method: f.note || 'Institute', status: 'verified' })) });
    else send(200, { profile: { Name: s.name, 'Registration number': s.reg_no }, course: { Course: s.course }, admission: { Status: 'Enrolled' },
      attendance: { 'Days marked': att.length, Present: present, Attendance: att.length ? Math.round(present / att.length * 100) + '%' : '-' }, progress: {},
      results: res.map(r => ({ Exam: r.exam, Subject: r.subject, Marks: `${(r.theory || 0) + (r.practical || 0)} / ${r.max_marks}` })), materials: [], admitCard: {},
      certificate: cert[0] ? { 'Certificate number': cert[0].cert_no, 'Issue date': cert[0].issue_date } : { Status: 'Not issued' },
      notices: await get(`SELECT title, text, ${D('date')} FROM notices ORDER BY date DESC LIMIT 20`) });
    return true;
  }
  if (url === '/attendance') {
    if (!t) { send(401, {}); return true; }
    const admin = t.role === 'admin';
    if (post) {
      if (!need('admin')) return true;
      const words = { P: 'Present', A: 'Absent', L: 'Leave' };
      for (const [reg, m] of Object.entries(body.marks || {})) {
        if (words[m]) await db.query('INSERT INTO attendance (reg_no, date, status) VALUES ($1,$2,$3) ON CONFLICT (reg_no, date) DO UPDATE SET status = $3', [reg, body.date, words[m]]);
        else await db.query('DELETE FROM attendance WHERE reg_no = $1 AND date = $2', [reg, body.date]);
      }
      send(204); return true;
    }
    const month = new URL(req.url, 'http://x').searchParams.get('month') || '';
    const who = admin ? null : t.user, records = {};
    const students = await get("SELECT reg_no AS id, name, course FROM students WHERE status = 'Active' AND ($1::text IS NULL OR reg_no = $1) ORDER BY name", [who]);
    for (const a of await get(`SELECT reg_no, ${D('date')}, status FROM attendance WHERE to_char(date, 'YYYY-MM') = $1 AND ($2::text IS NULL OR reg_no = $2)`, [month, who])) (records[a.date] ||= {})[a.reg_no] = a.status[0];
    send(200, { role: t.role, students, records }); return true;
  }
  if (post && url === '/results/search') {
    if (slow('R', 10)) return true;
    const reg = clean(body.regNo), token = await login(reg, String(body.password || ''));
    const d = token && readToken(token).role === 'student' && await studentData(reg);
    const rows = d ? d.res.filter(r => r.exam.toLowerCase() === clean(body.exam).toLowerCase()) : [];
    if (!rows.length) send(404, {});
    else send(200, { record: { name: d.s.name, course: d.s.course, regNo: reg, exam: rows[0].exam, grade: rows[0].grade || '-', status: rows[0].outcome || '-', subjects: rows.map(r => ({ subject: r.subject, theory: r.theory || 0, practical: r.practical || 0, max: r.max_marks })) } });
    return true;
  }
  if (post && url === '/verify') {
    if (slow('V', 20)) return true;
    const [c] = await get(`SELECT s.name, s.reg_no, s.course, c.duration, c.cert_no, ${D('issue_date').replace('(issue_date', '(c.issue_date')} FROM certificates c JOIN students s USING (reg_no) WHERE upper(c.cert_no) = upper($1) AND upper(s.reg_no) = upper($2) AND lower(s.name) = lower($3)`, [clean(body.certificateNo), clean(body.regNo), clean(body.name)]);
    if (!c) send(404, {}); else send(200, { status: 'valid', record: { studentName: c.name, regNo: c.reg_no, course: c.course, duration: c.duration || '-', certificateNo: c.cert_no, issueDate: c.issue_date } });
    return true;
  }
  if (post && url === '/tickets') {
    if (slow('T', 5)) return true;
    const v = [clean(body.name), clean(body.mobile), clean(body.type), clean(body.message)];
    if (v.some(x => !x)) { send(400, {}); return true; }
    const no = 'SCC-T-' + crypto.randomBytes(4).toString('hex').toUpperCase();
    await db.query('INSERT INTO tickets (ticket_no, name, mobile, type, message) VALUES ($1,$2,$3,$4,$5)', [no, ...v]);
    send(201, { ticketNo: no }); return true;
  }
  if (post && url === '/tickets/track') {
    if (slow('K', 20)) return true;
    const [r] = await get(`SELECT status, reply, ${D('created_at').replace('AS created_at', 'AS updated')} FROM tickets WHERE ticket_no = $1 AND mobile = $2`, [clean(body.ticketNo), clean(body.mobile)]);
    send(r ? 200 : 404, r || {}); return true;
  }
  if (url === '/reviews') {
    if (!post) send(200, await get("SELECT name, course, rating, text FROM reviews WHERE status = 'Approved' ORDER BY id DESC LIMIT 50"));
    else if (!slow('F', 3)) {
      const rating = Number(body.rating);
      if (!clean(body.name) || !clean(body.text) || !(rating >= 1 && rating <= 5)) send(400, {});
      else { await db.query('INSERT INTO reviews (name, course, rating, text) VALUES ($1,$2,$3,$4)', [clean(body.name), clean(body.course), Math.round(rating), clean(body.text)]); send(201, {}); }
    }
    return true;
  }
  if (url === '/settings' || url === '/admin/settings') {
    if (url === '/admin/settings' && !need('admin')) return true;
    if (req.method === 'PUT' && url === '/admin/settings') {
      await db.query('INSERT INTO settings (id, data) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET data = $1', [Object.fromEntries(Object.entries(body).map(([k, v]) => [k, clean(v)]))]);
      send(204);
    } else send(200, (await get('SELECT data FROM settings WHERE id = 1'))[0]?.data || {});
    return true;
  }
  return false;
};
