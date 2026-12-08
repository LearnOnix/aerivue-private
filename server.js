require('dotenv').config();
const express = require('express');
const { MongoClient } = require('mongodb');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME = process.env.DB_NAME || 'aerivue';
const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

if (!MONGODB_URI || !JWT_SECRET || !ADMIN_USERNAME || !ADMIN_PASSWORD) {
  console.error('Missing required .env values: MONGODB_URI, JWT_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD');
  process.exit(1);
}
if (JWT_SECRET.length < 32) {
  console.error(`JWT_SECRET must be at least 32 characters. Generate one with: node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`);
  process.exit(1);
}

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use('/api/admin/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false }));

let devices, admins, mongo;
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const makeCode = () => 'AV-' + crypto.randomBytes(4).toString('hex').toUpperCase();
const safeDevice = d => ({
  deviceId: d.deviceId, accessCode: d.accessCode, status: d.status,
  deviceLabel: d.deviceLabel, userAgent: d.userAgent,
  firstSeen: d.firstSeen, lastSeen: d.lastSeen, approvedAt: d.approvedAt || null,
  approvedBy: d.approvedBy || null
});
function deviceAuth(req, res, next) {
  const key = req.get('X-Device-Key');
  if (!key || key.length < 32) return res.status(401).json({ error: 'Device authentication required' });
  req.deviceKeyHash = sha256(key); next();
}
function adminAuth(req, res, next) {
  try {
    const raw = (req.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    const payload = jwt.verify(raw, JWT_SECRET);
    if (payload.role !== 'admin') throw new Error('Invalid role');
    req.admin = payload; next();
  } catch { res.status(401).json({ error: 'Admin login required' }); }
}

app.post('/api/device/register', async (req, res) => {
  try {
    const { deviceId, clientKey, deviceLabel, userAgent } = req.body || {};
    if (typeof deviceId !== 'string' || !/^AV-[A-Z2-9]{7,20}$/.test(deviceId) ||
        typeof clientKey !== 'string' || clientKey.length < 32 || clientKey.length > 256) {
      return res.status(400).json({ error: 'Invalid device registration data' });
    }
    const now = new Date();
    let d = await devices.findOne({ deviceId });
    if (!d) {
      d = { deviceId, accessCode: makeCode(), keyHash: sha256(clientKey), status: 'pending',
        deviceLabel: String(deviceLabel || 'Unknown device').slice(0,100),
        userAgent: String(userAgent || '').slice(0,300), firstSeen: now, lastSeen: now };
      await devices.insertOne(d);
    } else {
      if (d.keyHash !== sha256(clientKey)) return res.status(409).json({ error: 'Device ID is already registered' });
      await devices.updateOne({ deviceId }, { $set: { lastSeen: now } });
    }
    res.json({ deviceId, accessCode: d.accessCode, status: d.status });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not register device' }); }
});

app.get('/api/device/status/:deviceId', deviceAuth, async (req, res) => {
  try {
    const d = await devices.findOne({ deviceId: req.params.deviceId, keyHash: req.deviceKeyHash });
    if (!d) return res.status(404).json({ error: 'Device not found' });
    await devices.updateOne({ _id: d._id }, { $set: { lastSeen: new Date() } });
    res.set('Cache-Control', 'no-store');
    res.json({ status: d.status, accessCode: d.accessCode });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not check device status' }); }
});

app.post('/api/admin/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    const admin = await admins.findOne({ username: ADMIN_USERNAME });
    if (!admin || username !== ADMIN_USERNAME || !(await bcrypt.compare(String(password || ''), admin.passwordHash))) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    const token = jwt.sign({ role: 'admin', username: ADMIN_USERNAME }, JWT_SECRET, { expiresIn: '8h' });
    res.json({ token, expiresIn: 28800 });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Login failed' }); }
});

app.get('/api/admin/stats', adminAuth, async (req, res) => {
  try {
    const [total, pending, approved, rejected, revoked] = await Promise.all([
      devices.countDocuments(), devices.countDocuments({ status: 'pending' }),
      devices.countDocuments({ status: 'approved' }), devices.countDocuments({ status: 'rejected' }),
      devices.countDocuments({ status: 'revoked' })
    ]);
    res.json({ total, pending, approved, blocked: rejected + revoked });
  } catch (e) { res.status(500).json({ error: 'Could not load stats' }); }
});

app.get('/api/admin/devices', adminAuth, async (req, res) => {
  try {
    const docs = await devices.find({}, { projection: { keyHash: 0 } }).sort({ firstSeen: -1 }).limit(1000).toArray();
    res.json({ devices: docs.map(safeDevice) });
  } catch (e) { res.status(500).json({ error: 'Could not load devices' }); }
});

app.patch('/api/admin/devices/:deviceId', adminAuth, async (req, res) => {
  try {
    const status = req.body && req.body.status;
    if (!['approved', 'rejected', 'revoked'].includes(status)) return res.status(400).json({ error: 'Status must be approved, rejected or revoked' });
    const update = { status, updatedAt: new Date(), approvedBy: req.admin.username };
    if (status === 'approved') update.approvedAt = new Date();
    const result = await devices.updateOne({ deviceId: req.params.deviceId }, { $set: update });
    if (!result.matchedCount) return res.status(404).json({ error: 'Device not found' });
    res.json({ success: true, deviceId: req.params.deviceId, status });
  } catch (e) { res.status(500).json({ error: 'Could not update device status' }); }
});

app.get('/api/health', (req, res) => res.json({ ok: true, service: 'Aerivue Access Server' }));
app.use(express.static(path.join(__dirname), { extensions: ['html'] }));
app.get('/{*splat}', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

async function start() {
  mongo = new MongoClient(MONGODB_URI);
  await mongo.connect();
  const db = mongo.db(DB_NAME);
  devices = db.collection('devices'); admins = db.collection('admins');
  await devices.createIndex({ deviceId: 1 }, { unique: true });
  await devices.createIndex({ status: 1, firstSeen: -1 });
  await admins.updateOne({ username: ADMIN_USERNAME }, { $setOnInsert: {
    username: ADMIN_USERNAME, passwordHash: await bcrypt.hash(ADMIN_PASSWORD, 12), createdAt: new Date()
  } }, { upsert: true });
  app.listen(PORT, '0.0.0.0', () => console.log(`Aerivue server running on port ${PORT}`));
}
start().catch(err => { console.error('Server startup failed:', err); process.exit(1); });
