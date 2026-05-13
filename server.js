const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'zagel_secret_2026';

// ── Middleware ──
app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ── Database ──
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// ── Auth ──
function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || '').split(' ')[1];
    if (!token) return res.status(401).json({ error: 'غير مصرح' });
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'جلسة منتهية' });
  }
}

function gmOnly(req, res, next) {
  if (req.user.role !== 'gm') return res.status(403).json({ error: 'للمدير فقط' });
  next();
}

// ── Setup DB ──
async function setupDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS branches (
        id SERIAL PRIMARY KEY,
        key VARCHAR(50) UNIQUE NOT NULL,
        name VARCHAR(100) NOT NULL,
        hex_color VARCHAR(10) DEFAULT '#4f7cff',
        password_hash VARCHAR(255) NOT NULL,
        company_pct INTEGER DEFAULT 30
      );
      CREATE TABLE IF NOT EXISTS section_passwords (
        id SERIAL PRIMARY KEY,
        section VARCHAR(20) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL
      );
      CREATE TABLE IF NOT EXISTS daily_orders (
        id SERIAL PRIMARY KEY,
        branch_key VARCHAR(50) NOT NULL,
        delegate_name VARCHAR(100) NOT NULL,
        client_name VARCHAR(200) DEFAULT '',
        phone VARCHAR(20) DEFAULT '',
        quantity INTEGER DEFAULT 1,
        price NUMERIC(10,2) DEFAULT 30,
        total NUMERIC(10,2) DEFAULT 0,
        company_share NUMERIC(10,2) DEFAULT 0,
        delegate_share NUMERIC(10,2) DEFAULT 0,
        order_time VARCHAR(10) DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS monthly_archive (
        id SERIAL PRIMARY KEY,
        branch_key VARCHAR(50) NOT NULL,
        month_name VARCHAR(100) NOT NULL,
        month_num INTEGER DEFAULT 1,
        year_num INTEGER DEFAULT 2026,
        total_orders INTEGER DEFAULT 0,
        total_revenue NUMERIC(12,2) DEFAULT 0,
        total_company NUMERIC(12,2) DEFAULT 0,
        total_pay NUMERIC(12,2) DEFAULT 0,
        delegates_data JSONB DEFAULT '{}',
        clients_data JSONB DEFAULT '{}',
        daily_records JSONB DEFAULT '[]',
        closed_at TIMESTAMPTZ DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS extra_clients (
        id SERIAL PRIMARY KEY,
        branch_key VARCHAR(50) NOT NULL,
        name VARCHAR(200) NOT NULL,
        phone VARCHAR(20) DEFAULT '',
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);

    // Seed branches
    const branches = [
      { key: 'mahalla',   name: 'المحلة الكبرى', hex: '#4f7cff', pass: '1111' },
      { key: 'maadi',     name: 'المعادي',        hex: '#22c55e', pass: '2222' },
      { key: 'mansoura',  name: 'المنصورة',       hex: '#f59e0b', pass: '3333' },
      { key: 'tanta',     name: 'طنطا',           hex: '#7c5cfc', pass: '4444' },
    ];
    for (const b of branches) {
      const ex = await client.query('SELECT id FROM branches WHERE key=$1', [b.key]);
      if (!ex.rows.length) {
        const h = await bcrypt.hash(b.pass, 10);
        await client.query(
          'INSERT INTO branches (key,name,hex_color,password_hash) VALUES ($1,$2,$3,$4)',
          [b.key, b.name, b.hex, h]
        );
      }
    }

    // Seed section passwords
    const sections = [
      { section: 'gm',      pass: '9999'  },
      { section: 'daily',   pass: '1234'  },
      { section: 'monthly', pass: '5678'  },
      { section: 'yearly',  pass: '9999y' },
    ];
    for (const s of sections) {
      const ex = await client.query('SELECT id FROM section_passwords WHERE section=$1', [s.section]);
      if (!ex.rows.length) {
        const h = await bcrypt.hash(s.pass, 10);
        await client.query(
          'INSERT INTO section_passwords (section,password_hash) VALUES ($1,$2)',
          [s.section, h]
        );
      }
    }

    console.log('✅ Database ready');
  } finally {
    client.release();
  }
}

// ═══════════════════════════
// ROUTES
// ═══════════════════════════

// Health check
app.get('/health', (req, res) => res.json({ status: 'ok', time: new Date() }));

// Login
app.post('/api/login', async (req, res) => {
  const { type, password } = req.body;
  try {
    if (type === 'gm') {
      const r = await pool.query('SELECT password_hash FROM section_passwords WHERE section=$1', ['gm']);
      if (!r.rows.length) return res.status(400).json({ error: 'خطأ' });
      const ok = await bcrypt.compare(String(password), r.rows[0].password_hash);
      if (!ok) return res.status(401).json({ error: 'باسورد غلط' });
      const token = jwt.sign({ role: 'gm', branchKey: null }, JWT_SECRET, { expiresIn: '12h' });
      return res.json({ token, role: 'gm', name: 'المدير العام' });
    }
    const b = await pool.query('SELECT * FROM branches WHERE key=$1', [type]);
    if (!b.rows.length) return res.status(400).json({ error: 'فرع غير موجود' });
    const ok = await bcrypt.compare(String(password), b.rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: 'باسورد غلط' });
    const token = jwt.sign({ role: 'branch', branchKey: b.rows[0].key }, JWT_SECRET, { expiresIn: '12h' });
    res.json({ token, role: 'branch', branchKey: b.rows[0].key, name: b.rows[0].name, hex: b.rows[0].hex_color });
  } catch (e) {
    console.error('Login error:', e.message);
    res.status(500).json({ error: 'خطأ في السيرفر' });
  }
});

// Unlock section
app.post('/api/unlock-section', auth, async (req, res) => {
  const { section, password } = req.body;
  try {
    const r = await pool.query('SELECT password_hash FROM section_passwords WHERE section=$1', [section]);
    if (!r.rows.length) return res.status(400).json({ error: 'قسم غير موجود' });
    const ok = await bcrypt.compare(String(password), r.rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: 'باسورد غلط' });
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'خطأ' });
  }
});

// Get branches
app.get('/api/branches', auth, async (req, res) => {
  try {
    const r = await pool.query('SELECT key,name,hex_color,company_pct FROM branches ORDER BY id');
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Change branch password
app.put('/api/branches/:key/password', auth, gmOnly, async (req, res) => {
  try {
    const h = await bcrypt.hash(String(req.body.password), 10);
    await pool.query('UPDATE branches SET password_hash=$1 WHERE key=$2', [h, req.params.key]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Change section password
app.put('/api/section-password', auth, async (req, res) => {
  try {
    const h = await bcrypt.hash(String(req.body.password), 10);
    await pool.query('UPDATE section_passwords SET password_hash=$1 WHERE section=$2', [h, req.body.section]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Get daily orders
app.get('/api/orders/:branchKey', auth, async (req, res) => {
  const bk = req.params.branchKey;
  if (req.user.role !== 'gm' && req.user.branchKey !== bk)
    return res.status(403).json({ error: 'غير مصرح' });
  try {
    const today = new Date().toISOString().split('T')[0];
    const r = await pool.query(
      `SELECT * FROM daily_orders WHERE branch_key=$1 AND DATE(created_at AT TIME ZONE 'Africa/Cairo')=DATE($2::timestamptz AT TIME ZONE 'Africa/Cairo') ORDER BY created_at`,
      [bk, today]
    );
    res.json(r.rows);
  } catch (e) {
    // Fallback without timezone
    try {
      const r = await pool.query('SELECT * FROM daily_orders WHERE branch_key=$1 ORDER BY created_at', [bk]);
      res.json(r.rows);
    } catch (e2) { res.status(500).json({ error: 'خطأ' }); }
  }
});

// Add order
app.post('/api/orders', auth, async (req, res) => {
  const { branch_key, delegate_name, client_name, phone, quantity, price, order_time } = req.body;
  if (req.user.role !== 'gm' && req.user.branchKey !== branch_key)
    return res.status(403).json({ error: 'غير مصرح' });
  try {
    const b = await pool.query('SELECT company_pct FROM branches WHERE key=$1', [branch_key]);
    const pct = b.rows[0]?.company_pct || 30;
    const total = quantity * price;
    const comp = +(total * pct / 100).toFixed(2);
    const pay = +(total - comp).toFixed(2);
    const r = await pool.query(
      `INSERT INTO daily_orders (branch_key,delegate_name,client_name,phone,quantity,price,total,company_share,delegate_share,order_time)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [branch_key, delegate_name, client_name || '', phone || '', quantity, price, total, comp, pay, order_time || '']
    );
    res.json(r.rows[0]);
  } catch (e) {
    console.error('Add order error:', e.message);
    res.status(500).json({ error: 'خطأ في الإضافة' });
  }
});

// Edit order
app.put('/api/orders/:id', auth, async (req, res) => {
  const { delegate_name, client_name, phone, quantity, price, order_time } = req.body;
  try {
    const ex = await pool.query('SELECT branch_key FROM daily_orders WHERE id=$1', [req.params.id]);
    if (!ex.rows.length) return res.status(404).json({ error: 'غير موجود' });
    const bk = ex.rows[0].branch_key;
    if (req.user.role !== 'gm' && req.user.branchKey !== bk)
      return res.status(403).json({ error: 'غير مصرح' });
    const b = await pool.query('SELECT company_pct FROM branches WHERE key=$1', [bk]);
    const pct = b.rows[0]?.company_pct || 30;
    const total = quantity * price;
    const comp = +(total * pct / 100).toFixed(2);
    const pay = +(total - comp).toFixed(2);
    const r = await pool.query(
      `UPDATE daily_orders SET delegate_name=$1,client_name=$2,phone=$3,quantity=$4,price=$5,total=$6,company_share=$7,delegate_share=$8,order_time=$9 WHERE id=$10 RETURNING *`,
      [delegate_name, client_name || '', phone || '', quantity, price, total, comp, pay, order_time || '', req.params.id]
    );
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Delete order
app.delete('/api/orders/:id', auth, async (req, res) => {
  try {
    const ex = await pool.query('SELECT branch_key FROM daily_orders WHERE id=$1', [req.params.id]);
    if (!ex.rows.length) return res.status(404).json({ error: 'غير موجود' });
    if (req.user.role !== 'gm' && req.user.branchKey !== ex.rows[0].branch_key)
      return res.status(403).json({ error: 'غير مصرح' });
    await pool.query('DELETE FROM daily_orders WHERE id=$1', [req.params.id]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Get archive
app.get('/api/archive/:branchKey', auth, async (req, res) => {
  const bk = req.params.branchKey;
  if (req.user.role !== 'gm' && req.user.branchKey !== bk)
    return res.status(403).json({ error: 'غير مصرح' });
  try {
    const r = await pool.query(
      'SELECT * FROM monthly_archive WHERE branch_key=$1 ORDER BY year_num DESC, month_num DESC', [bk]
    );
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Rollover
app.post('/api/rollover/:branchKey', auth, async (req, res) => {
  const bk = req.params.branchKey;
  if (req.user.role !== 'gm' && req.user.branchKey !== bk)
    return res.status(403).json({ error: 'غير مصرح' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const now = new Date();
    const orders = await client.query('SELECT * FROM daily_orders WHERE branch_key=$1', [bk]);
    const rows = orders.rows;
    const delegates = {}, clients_map = {};
    let totalOrders = 0, totalRev = 0, totalComp = 0, totalPay = 0;
    rows.forEach(o => {
      totalOrders += o.quantity; totalRev += +o.total; totalComp += +o.company_share; totalPay += +o.delegate_share;
      if (!delegates[o.delegate_name]) delegates[o.delegate_name] = { orders: 0, revenue: 0, company: 0, pay: 0 };
      delegates[o.delegate_name].orders += o.quantity;
      delegates[o.delegate_name].revenue += +o.total;
      delegates[o.delegate_name].company += +o.company_share;
      delegates[o.delegate_name].pay += +o.delegate_share;
      const k = o.client_name || o.phone || 'غير محدد';
      if (!clients_map[k]) clients_map[k] = { orders: 0, revenue: 0, phone: o.phone || '' };
      clients_map[k].orders += o.quantity; clients_map[k].revenue += +o.total;
    });
    await client.query(
      `INSERT INTO monthly_archive (branch_key,month_name,month_num,year_num,total_orders,total_revenue,total_company,total_pay,delegates_data,clients_data,daily_records)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [bk, req.body.month_name || 'شهر', now.getMonth() + 1, now.getFullYear(),
       totalOrders, totalRev.toFixed(2), totalComp.toFixed(2), totalPay.toFixed(2),
       JSON.stringify(delegates), JSON.stringify(clients_map),
       JSON.stringify(rows.map(o => ({ ...o, locked: true })))]
    );
    await client.query('DELETE FROM daily_orders WHERE branch_key=$1', [bk]);
    await client.query('DELETE FROM extra_clients WHERE branch_key=$1', [bk]);
    await client.query('COMMIT');
    res.json({ ok: true, message: `تم ترحيل ${req.body.month_name} بنجاح` });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('Rollover error:', e.message);
    res.status(500).json({ error: 'خطأ في الترحيل' });
  } finally { client.release(); }
});

// GM stats
app.get('/api/gm/stats', auth, gmOnly, async (req, res) => {
  try {
    const today = new Date().toISOString().split('T')[0];
    const todayR = await pool.query(
      `SELECT branch_key, SUM(quantity) as orders, SUM(total) as revenue, SUM(company_share) as company, SUM(delegate_share) as pay
       FROM daily_orders WHERE DATE(created_at)=CURRENT_DATE GROUP BY branch_key`
    );
    const archR = await pool.query(
      `SELECT branch_key, SUM(total_orders) as orders, SUM(total_revenue) as revenue FROM monthly_archive GROUP BY branch_key`
    );
    res.json({ today: todayR.rows, archive: archR.rows });
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// GM top delegates
app.get('/api/gm/top-delegates', auth, gmOnly, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT branch_key, delegate_name, SUM(quantity) as orders, SUM(total) as revenue, SUM(delegate_share) as pay
       FROM daily_orders GROUP BY branch_key, delegate_name ORDER BY orders DESC LIMIT 50`
    );
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// GM all archive
app.get('/api/gm/all-archive', auth, gmOnly, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT m.*, b.name as branch_name, b.hex_color FROM monthly_archive m
       JOIN branches b ON b.key=m.branch_key ORDER BY year_num DESC, month_num DESC`
    );
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Extra clients
app.get('/api/clients/:branchKey', auth, async (req, res) => {
  const bk = req.params.branchKey;
  if (req.user.role !== 'gm' && req.user.branchKey !== bk)
    return res.status(403).json({ error: 'غير مصرح' });
  try {
    const r = await pool.query('SELECT * FROM extra_clients WHERE branch_key=$1 ORDER BY id', [bk]);
    res.json(r.rows);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

app.post('/api/clients', auth, async (req, res) => {
  const { branch_key, name, phone } = req.body;
  if (req.user.role !== 'gm' && req.user.branchKey !== branch_key)
    return res.status(403).json({ error: 'غير مصرح' });
  try {
    const r = await pool.query(
      'INSERT INTO extra_clients (branch_key,name,phone) VALUES ($1,$2,$3) RETURNING *',
      [branch_key, name, phone || '']
    );
    res.json(r.rows[0]);
  } catch (e) { res.status(500).json({ error: 'خطأ' }); }
});

// Import Excel rows
app.post('/api/import/:branchKey', auth, async (req, res) => {
  const bk = req.params.branchKey;
  if (req.user.role !== 'gm' && req.user.branchKey !== bk)
    return res.status(403).json({ error: 'غير مصرح' });
  const { rows } = req.body;
  if (!Array.isArray(rows) || !rows.length)
    return res.status(400).json({ error: 'لا توجد بيانات' });
  try {
    const b = await pool.query('SELECT company_pct FROM branches WHERE key=$1', [bk]);
    const pct = b.rows[0]?.company_pct || 30;
    const now = new Date();
    const time = `${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}`;
    let inserted = 0;
    for (const row of rows) {
      const total = row.qty * row.price;
      const comp = +(total * pct / 100).toFixed(2);
      const pay = +(total - comp).toFixed(2);
      await pool.query(
        `INSERT INTO daily_orders (branch_key,delegate_name,client_name,phone,quantity,price,total,company_share,delegate_share,order_time)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [bk, row.delegate, row.client || '', row.phone || '', row.qty, row.price, total, comp, pay, time]
      );
      inserted++;
    }
    res.json({ ok: true, inserted });
  } catch (e) {
    console.error('Import error:', e.message);
    res.status(500).json({ error: 'خطأ في الاستيراد' });
  }
});

// Serve frontend
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start
setupDB()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`🚀 Zagel server running on port ${PORT}`);
    });
  })
  .catch(err => {
    console.error('DB setup failed:', err.message);
    process.exit(1);
  });
