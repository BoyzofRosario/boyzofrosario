require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const MAP_LAT = Number(process.env.MAP_LAT || 13.8454);
const MAP_LNG = Number(process.env.MAP_LNG || 121.2060);

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 200, standardHeaders: 'draft-8', legacyHeaders: false }));
app.use(express.static(path.join(__dirname, 'public')));

const db = new Database(path.join(__dirname, 'data', 'boyz.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS members (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  nickname TEXT,
  motorcycle TEXT,
  plate TEXT,
  phone TEXT,
  emergency_contact TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  lat REAL,
  lng REAL,
  accuracy REAL,
  last_seen TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const adminEmail = process.env.ADMIN_EMAIL || 'admin@boyzofrosario.local';
const adminPassword = process.env.ADMIN_PASSWORD || 'ChangeMe123!';
if (!db.prepare('SELECT id FROM admins WHERE email=?').get(adminEmail)) {
  const hash = bcrypt.hashSync(adminPassword, 12);
  db.prepare('INSERT INTO admins(email,password_hash) VALUES(?,?)').run(adminEmail, hash);
}

const sessions = new Map();
function makeSession(data) {
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { ...data, expires: Date.now() + 8 * 60 * 60 * 1000 });
  return sid;
}
function getSession(req) {
  const raw = req.headers.cookie || '';
  const match = raw.match(/(?:^|; )bor_session=([^;]+)/);
  if (!match) return null;
  const s = sessions.get(match[1]);
  if (!s || s.expires < Date.now()) { sessions.delete(match[1]); return null; }
  return { sid: match[1], ...s };
}
function requireAdmin(req, res, next) {
  const s = getSession(req);
  if (!s?.adminId) return res.status(401).json({ error: 'Admin authentication required.' });
  req.admin = s;
  next();
}
function setSessionCookie(res, sid) {
  res.setHeader('Set-Cookie', `bor_session=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
}
function clearSession(res, sid) {
  if (sid) sessions.delete(sid);
  res.setHeader('Set-Cookie', 'bor_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}

app.get('/api/config', (req,res) => res.json({ lat: MAP_LAT, lng: MAP_LNG, name: 'Boyz of Rosario' }));
app.get('/api/public/stats', (req,res) => {
  const total = db.prepare("SELECT COUNT(*) c FROM members WHERE status='approved'").get().c;
  const active = db.prepare("SELECT COUNT(*) c FROM members WHERE status='approved' AND last_seen IS NOT NULL AND datetime(last_seen) > datetime('now','-10 minutes')").get().c;
  res.json({ total, active });
});

app.post('/api/register', (req,res) => {
  const { fullName, nickname, motorcycle, plate, phone, emergencyContact, consent } = req.body || {};
  if (!consent) return res.status(400).json({ error: 'Location and community consent is required.' });
  if (!fullName || String(fullName).trim().length < 2) return res.status(400).json({ error: 'Please enter your full name.' });
  const token = crypto.randomBytes(24).toString('hex');
  const info = db.prepare(`INSERT INTO members(token,full_name,nickname,motorcycle,plate,phone,emergency_contact) VALUES(?,?,?,?,?,?,?)`)
    .run(token, String(fullName).trim(), nickname || '', motorcycle || '', plate || '', phone || '', emergencyContact || '');
  res.status(201).json({ ok:true, memberId: info.lastInsertRowid, token, message: 'Registration submitted. An admin must approve your membership before your live location is visible to admins.' });
});

app.get('/api/member/:token', (req,res) => {
  const m = db.prepare('SELECT id,full_name,nickname,motorcycle,plate,status,last_seen,lat,lng,accuracy,created_at FROM members WHERE token=?').get(req.params.token);
  if (!m) return res.status(404).json({ error: 'Member not found.' });
  res.json(m);
});

app.post('/api/member/:token/location', (req,res) => {
  const m = db.prepare('SELECT id,status FROM members WHERE token=?').get(req.params.token);
  if (!m) return res.status(404).json({ error: 'Member not found.' });
  if (m.status !== 'approved') return res.status(403).json({ error: 'Membership is awaiting admin approval.' });
  const lat = Number(req.body.lat), lng = Number(req.body.lng), accuracy = Number(req.body.accuracy || 0);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) return res.status(400).json({ error: 'Invalid coordinates.' });
  const now = new Date().toISOString();
  db.prepare('UPDATE members SET lat=?,lng=?,accuracy=?,last_seen=? WHERE id=?').run(lat,lng,accuracy,now,m.id);
  io.to('admins').emit('member:location', { id:m.id, lat,lng,accuracy,lastSeen:now });
  res.json({ ok:true, lastSeen:now });
});

app.post('/api/admin/login', (req,res) => {
  const { email, password } = req.body || {};
  const admin = db.prepare('SELECT * FROM admins WHERE lower(email)=lower(?)').get(String(email || '').trim());
  if (!admin || !bcrypt.compareSync(String(password || ''), admin.password_hash)) return res.status(401).json({ error: 'Invalid admin credentials.' });
  const sid = makeSession({ adminId: admin.id, email: admin.email });
  setSessionCookie(res, sid);
  res.json({ ok:true, email:admin.email });
});
app.post('/api/admin/logout', (req,res) => { clearSession(res, getSession(req)?.sid); res.json({ok:true}); });
app.get('/api/admin/me', requireAdmin, (req,res) => res.json({ email:req.admin.email }));
app.get('/api/admin/members', requireAdmin, (req,res) => {
  const rows = db.prepare('SELECT id,full_name,nickname,motorcycle,plate,phone,emergency_contact,status,lat,lng,accuracy,last_seen,created_at FROM members ORDER BY created_at DESC').all();
  res.json(rows);
});
app.patch('/api/admin/members/:id/status', requireAdmin, (req,res) => {
  const allowed = ['pending','approved','suspended'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({error:'Invalid status.'});
  db.prepare('UPDATE members SET status=? WHERE id=?').run(req.body.status, req.params.id);
  io.to('admins').emit('members:changed');
  res.json({ok:true});
});
app.delete('/api/admin/members/:id', requireAdmin, (req,res) => {
  db.prepare('DELETE FROM members WHERE id=?').run(req.params.id);
  io.to('admins').emit('members:changed');
  res.json({ok:true});
});

io.on('connection', socket => {
  socket.on('admin:join', () => {
    const fakeReq = { headers: { cookie: socket.handshake.headers.cookie || '' } };
    if (getSession(fakeReq)?.adminId) socket.join('admins');
  });
});

app.get('/admin', (req,res) => res.sendFile(path.join(__dirname,'public','admin.html')));
app.get('/admin/login', (req,res) => res.sendFile(path.join(__dirname,'public','admin-login.html')));
app.get('/register', (req,res) => res.sendFile(path.join(__dirname,'public','register.html')));
app.get('/member', (req,res) => res.sendFile(path.join(__dirname,'public','member.html')));

server.listen(PORT, () => console.log(`Boyz of Rosario running at http://localhost:${PORT}`));
