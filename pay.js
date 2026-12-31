const crypto = require('node:crypto');
const { RAZORPAY_KEY_ID: KEY, RAZORPAY_KEY_SECRET: SEC, RAZORPAY_WEBHOOK_SECRET: HOOK } = process.env;
const hmac = (secret, data) => crypto.createHmac('sha256', secret).update(data).digest('hex');
const match = (a, b) => a.length === String(b).length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(String(b)));
async function rzp(path, body) {
  const r = await fetch('https://api.razorpay.com/v1' + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Basic ' + Buffer.from(KEY + ':' + SEC).toString('base64'), 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok) throw new Error('Gateway error ' + r.status);
  return r.json();
}
const TODAY = "(now() AT TIME ZONE 'Asia/Kolkata')::date";
module.exports = async ({ req, url, body, raw, ip, db, send, limited, readToken, clean }) => {
  if (!url.startsWith('/pay/') && !url.startsWith('/admin/pay')) return false;
  const get = async (sql, v) => (await db.query(sql, v)).rows;
  const done = (code, data) => { send(code, data); return true; };
  // One statement: marks the payment paid and adds the fee entry exactly once
  const settle = (id, txn) => db.query(`WITH p AS (UPDATE payments SET status = 'paid', txn_id = COALESCE($2, txn_id), paid_at = now() WHERE id = $1 AND status IN ('created','pending','failed') RETURNING *)
    INSERT INTO fees (reg_no, amount, date, note, payment_id) SELECT reg_no, amount, ${TODAY}, method || ' ' || txn_id, id FROM p ON CONFLICT (payment_id) DO NOTHING`, [id, txn]);
  const reverse = (id, ref) => db.query(`WITH p AS (UPDATE payments SET status = 'refunded' WHERE id = $1 AND status = 'paid' RETURNING *),
    r AS (UPDATE refunds SET status = 'refunded', ref = $2, done_at = now() WHERE payment_id IN (SELECT id FROM p))
    INSERT INTO fees (reg_no, amount, date, note, payment_id) SELECT reg_no, -amount, ${TODAY}, 'Refund ' || $2::text, -id FROM p ON CONFLICT (payment_id) DO NOTHING`, [id, ref]);

  if (url === '/pay/webhook') {
    if (!HOOK || !match(hmac(HOOK, raw), req.headers['x-razorpay-signature'] || '')) return done(400, {});
    const pay = body.payload?.payment?.entity, ref = body.payload?.refund?.entity;
    if (body.event === 'payment.captured') {
      const [p] = await get('SELECT id, amount FROM payments WHERE order_id = $1', [pay.order_id]);
      if (p && p.amount * 100 === pay.amount) await settle(p.id, pay.id);
    }
    if (body.event === 'payment.failed') await db.query("UPDATE payments SET status = 'failed' WHERE order_id = $1 AND status = 'created'", [pay.order_id]);
    if (body.event === 'refund.processed') {
      const [p] = await get('SELECT id, amount FROM payments WHERE txn_id = $1', [ref.payment_id]);
      if (p && p.amount * 100 === ref.amount) await reverse(p.id, ref.id);
    }
    return done(200, {});
  }
  const t = readToken(req.headers.authorization), settings = async () => ({ ...{"upiId": "Q387649635@ybl", "payee": "Sarvottam coaching centre nehalpatti", "qr": "/images/upi-qr.png"}, ...Object.fromEntries(Object.entries((await get('SELECT data FROM settings WHERE id = 2'))[0]?.data || {}).filter(([, v]) => v)) });

  if (url.startsWith('/admin/pay')) {
    if (t?.role !== 'admin') return done(401, { error: 'Login required' });
    const audit = action => db.query('INSERT INTO audit (who, action) VALUES ($1, $2)', [t.user, action]);
    if (url === '/admin/pay-settings') {
      const qr = String(body.qr || '');
      if (qr && !/^data:image\/(png|jpeg);base64,[A-Za-z0-9+/=]+$/.test(qr)) return done(400, { error: 'QR must be PNG or JPG' });
      const old = await settings();
      await db.query('INSERT INTO settings (id, data) VALUES (2, $1) ON CONFLICT (id) DO UPDATE SET data = $1', [{ upiId: clean(body.upiId), payee: clean(body.payee), qr: qr || old.qr || '' }]);
      await audit('payment settings changed'); return done(200, {});
    }
    if (url === '/admin/payments') return done(200, await get(`SELECT p.id, p.reg_no, s.name, s.course, p.amount, p.method, p.status, p.txn_id, p.screenshot, to_char(p.created_at, 'YYYY-MM-DD') AS date, r.status AS refund, r.reason FROM payments p JOIN students s USING (reg_no) LEFT JOIN refunds r ON r.payment_id = p.id ORDER BY p.id DESC LIMIT 500`));
    const id = Number(url.split('/')[3]), [p] = await get('SELECT * FROM payments WHERE id = $1', [id || 0]);
    if (!p) return done(404, {});
    const a = body.action;
    if (p.method === 'upi' && p.status === 'pending' && a === 'approve') await settle(p.id, null);
    else if (p.method === 'upi' && p.status === 'pending' && a === 'reject') await db.query("UPDATE payments SET status = 'rejected' WHERE id = $1", [id]);
    else if (a === 'refund-reject') await db.query("UPDATE refunds SET status = 'rejected' WHERE payment_id = $1 AND status = 'requested'", [id]);
    else if (a === 'refund-approve') {
      const claimed = await get("UPDATE refunds SET status = 'approved' WHERE payment_id = $1 AND status = 'requested' RETURNING id", [id]);
      if (!claimed.length) return done(409, { error: 'No open request' });
      if (p.method === 'gateway') {
        try { await rzp(`/payments/${p.txn_id}/refund`, { amount: p.amount * 100 }); }
        catch (e) { await db.query("UPDATE refunds SET status = 'requested' WHERE payment_id = $1", [id]); return done(502, { error: e.message }); }
      }
    } else if (a === 'refund-done' && p.method === 'upi' && clean(body.ref)) {
      if (!(await get("SELECT id FROM refunds WHERE payment_id = $1 AND status = 'approved'", [id])).length) return done(409, { error: 'Approve first' });
      await reverse(id, clean(body.ref));
    } else return done(400, { error: 'Not allowed' });
    await audit(`${a} payment ${id}`); return done(200, {});
  }

  if (t?.role !== 'student') return done(401, { error: 'Login required' });
  const [s] = await get("SELECT reg_no, name, course, total_fee, COALESCE((SELECT sum(amount) FROM fees f WHERE f.reg_no = students.reg_no), 0) AS paid FROM students WHERE reg_no = $1 AND status = 'Active'", [t.user]);
  if (!s) return done(401, { error: 'Login required' });
  const due = Math.max(0, (s.total_fee || 0) - Number(s.paid)), amount = Number(body.amount);
  const valid = Number.isInteger(amount) && amount > 0 && amount <= due;
  if (url === '/pay/info') return done(200, { ...s, due, gateway: Boolean(KEY && SEC && HOOK), ...await settings(), payments: await get("SELECT p.id, p.amount, p.method, p.status, p.txn_id, to_char(p.created_at, 'YYYY-MM-DD') AS date, r.status AS refund FROM payments p LEFT JOIN refunds r ON r.payment_id = p.id WHERE p.reg_no = $1 ORDER BY p.id DESC", [s.reg_no]) });
  if (limited('pay' + ip, 20)) return done(429, { error: 'Too many attempts' });
  if (url === '/pay/upi') {
    const utr = clean(body.utr), shot = String(body.screenshot || '');
    if (!valid || !/^\d{12}$/.test(utr) || !/^data:image\/(png|jpeg);base64,[A-Za-z0-9+/=]+$/.test(shot)) return done(400, { error: 'Check amount (up to remaining fee), 12-digit UTR and screenshot' });
    await db.query("INSERT INTO payments (reg_no, amount, method, status, txn_id, screenshot) VALUES ($1,$2,'upi','pending',$3,$4)", [s.reg_no, amount, utr, shot]);
    return done(201, {});
  }
  if (url === '/pay/order') {
    if (!KEY || !SEC || !HOOK) return done(503, { error: 'Online gateway is not set up yet' });
    if (!valid) return done(400, { error: 'Amount must be within the remaining fee' });
    const order = await rzp('/orders', { amount: amount * 100, currency: 'INR' });
    await db.query("INSERT INTO payments (reg_no, amount, method, status, order_id) VALUES ($1,$2,'gateway','created',$3)", [s.reg_no, amount, order.id]);
    return done(200, { orderId: order.id, amount: order.amount, keyId: KEY });
  }
  if (url === '/pay/confirm') {
    const { razorpay_order_id: o, razorpay_payment_id: pid, razorpay_signature: sig } = body;
    if (!SEC || !match(hmac(SEC, `${o}|${pid}`), sig || '')) return done(400, { error: 'Verification failed' });
    const [p] = await get('SELECT id, amount FROM payments WHERE order_id = $1 AND reg_no = $2', [o, s.reg_no]);
    const real = p && await rzp('/payments/' + encodeURIComponent(pid));
    if (!real || real.order_id !== o || real.status !== 'captured' || real.amount !== p.amount * 100) return done(202, { status: 'pending' });
    await settle(p.id, pid); return done(200, { status: 'paid' });
  }
  if (url === '/pay/refund') {
    const [p] = await get("SELECT id FROM payments WHERE id = $1 AND reg_no = $2 AND status = 'paid'", [Number(body.paymentId) || 0, s.reg_no]);
    if (!p || !clean(body.reason)) return done(400, { error: 'Give a reason' });
    await db.query('INSERT INTO refunds (payment_id, reason) VALUES ($1, $2)', [p.id, clean(body.reason)]);
    return done(201, {});
  }
  return done(404, {});
};
