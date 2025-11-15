
/*
Simple HRIS starter (SQLite) ready for container deployment.
- Admin verification codes are stored in DB and visible via a protected admin page.
- Email sending is optional; if SMTP config is provided in ENV, email will be attempted.
- This package is designed for Vertex/Cloud Run style deployment: run container, app listens on PORT.
*/
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const fs = require('fs');

const PORT = process.env.PORT || 8080;
const DB_PATH = process.env.DB_PATH || './data/hris.db';
const JWT_SECRET = process.env.JWT_SECRET || 'dev_jwt_secret';
const ADMIN_VERIF_EMAIL = process.env.ADMIN_VERIF_EMAIL || 'kylajoydavidchra.workspace@gmail.com';

// ensure data directory
if (!fs.existsSync('./data')) fs.mkdirSync('./data');

const db = new Database(DB_PATH);
function initDb(){
  db.exec(`
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    employee_id TEXT,
    email TEXT UNIQUE,
    password_hash TEXT,
    full_name TEXT,
    roles TEXT,
    admin_verified INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS admin_verification_codes (
    id TEXT PRIMARY KEY,
    employee_id TEXT,
    registrant_email TEXT,
    role_requested TEXT,
    code TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    expires_at TEXT,
    used INTEGER DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS biometric_logs (
    id TEXT PRIMARY KEY,
    employee_id TEXT,
    ts TEXT,
    device TEXT,
    raw TEXT,
    created_at TEXT DEFAULT (datetime('now'))
  );
  `);
}
initDb();

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static('public'));

// helper
function generateCode(){
  return String(Math.floor(100000 + Math.random()*900000));
}

// simple auth middleware
function authMiddleware(req,res,next){
  const h = req.headers.authorization;
  if(!h) return res.status(401).json({error:'no auth'});
  const token = h.split(' ')[1];
  try{
    const p = jwt.verify(token, JWT_SECRET);
    req.user = p;
    next();
  }catch(e){
    return res.status(401).json({error:'invalid token'});
  }
}

// signup (employee)
app.post('/api/auth/signup', (req,res)=>{
  const { employee_id, full_name, email, password, requested_admin_role } = req.body;
  if(!employee_id || !full_name || !email || !password) return res.status(400).json({error:'missing'});
  const id = uuidv4();
  const pw = bcrypt.hashSync(password, 10);
  const roles = ['employee'];
  const stmt = db.prepare('INSERT INTO users (id, employee_id, email, password_hash, full_name, roles) VALUES (?, ?, ?, ?, ?, ?)');
  try{
    stmt.run(id, employee_id, email, pw, full_name, JSON.stringify(roles));
    if(requested_admin_role){
      // create a record indicating admin requested; create verification code and store it
      const code = generateCode();
      const vid = uuidv4();
      const expires = new Date(Date.now()+10*60*1000).toISOString();
      db.prepare('INSERT INTO admin_verification_codes (id, employee_id, registrant_email, role_requested, code, expires_at) VALUES (?,?,?,?,?,?)')
        .run(vid, employee_id, email, requested_admin_role, code, expires);
      // note: we DO NOT send email automatically if SMTP not configured.
      // write code into a local file for admin retrieval (secure in container)
      const out = `Admin verification code for ${email} (role ${requested_admin_role}): ${code} (expires ${expires})\n`;
      fs.appendFileSync('./data/admin_codes.log', out);
      console.log('Admin verification code generated and stored (also written to ./data/admin_codes.log).');
      return res.json({ok:true, message:'Account created and admin requested. Verification code generated and available to admin.'});
    }
    return res.json({ok:true, message:'Account created'});
  }catch(e){
    console.error(e);
    return res.status(400).json({error:'could not create user'});
  }
});

// login
app.post('/api/auth/login', (req,res)=>{
  const { email, password } = req.body;
  if(!email || !password) return res.status(400).json({error:'missing'});
  const row = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if(!row) return res.status(401).json({error:'invalid'});
  if(!bcrypt.compareSync(password, row.password_hash)) return res.status(401).json({error:'invalid'});
  const token = jwt.sign({ id: row.id, employee_id: row.employee_id, roles: JSON.parse(row.roles||'[]') }, JWT_SECRET, { expiresIn: '8h' });
  return res.json({ok:true, token});
});

// request admin verification (alternative endpoint) - creates code and logs it (emails only if SMTP is configured)
app.post('/api/admin-verification/request', (req,res)=>{
  const { employee_id, registrant_email, role_requested } = req.body;
  if(!employee_id || !registrant_email || !role_requested) return res.status(400).json({error:'missing'});
  if(!['hr_generalist','hr_officer'].includes(role_requested)) return res.status(400).json({error:'role not allowed'});
  const code = generateCode();
  const vid = uuidv4();
  const expires = new Date(Date.now()+10*60*1000).toISOString();
  db.prepare('INSERT INTO admin_verification_codes (id, employee_id, registrant_email, role_requested, code, expires_at) VALUES (?,?,?,?,?,?)')
    .run(vid, employee_id, registrant_email, role_requested, code, expires);
  const out = `Admin verification request: ${registrant_email} code ${code} expires ${expires}\n`;
  fs.appendFileSync('./data/admin_codes.log', out);
  // attempt to send email if SMTP env present
  if(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS){
    // attempt send via nodemailer (deferred if not installed)
    try{
      const nodemailer = require('nodemailer');
      const transporter = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: parseInt(process.env.SMTP_PORT||'587'),
        secure: false,
        auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
      });
      transporter.sendMail({
        from: process.env.SMTP_USER,
        to: process.env.ADMIN_VERIF_EMAIL || ADMIN_VERIF_EMAIL,
        subject: 'HRIS Admin Verification Code',
        text: out
      }).then(()=> console.log('Email sent to admin inbox')).catch(e=> console.error('email send failed', e));
    }catch(e){
      console.error('nodemailer not available or failed', e);
    }
  }
  return res.json({ok:true, message:'Verification code generated (written to data/admin_codes.log).'});
});

// admin can list pending codes (protected by a simple token - in production restrict further)
app.get('/admin/codes', authMiddleware, (req,res)=>{
  // only allow if user has hr role
  const roles = req.user.roles || [];
  if(!roles.includes('hr_generalist') && !roles.includes('hr_officer') && !roles.includes('super_admin')) return res.status(403).json({error:'forbidden'});
  const rows = db.prepare('SELECT id, employee_id, registrant_email, role_requested, code, created_at, expires_at, used FROM admin_verification_codes ORDER BY created_at DESC').all();
  return res.json({ok:true, codes: rows});
});

// verify code
app.post('/api/admin-verification/verify', (req,res)=>{
  const { employee_id, registrant_email, role_requested, code } = req.body;
  if(!employee_id || !registrant_email || !role_requested || !code) return res.status(400).json({error:'missing'});
  const rec = db.prepare('SELECT * FROM admin_verification_codes WHERE employee_id=? AND registrant_email=? AND role_requested=? AND used=0 ORDER BY created_at DESC LIMIT 1').get(employee_id, registrant_email, role_requested);
  if(!rec) return res.status(400).json({error:'no pending code'});
  if(new Date(rec.expires_at) < new Date()) return res.status(400).json({error:'code expired'});
  if(rec.code !== code) return res.status(400).json({error:'invalid code'});
  // mark used
  db.prepare('UPDATE admin_verification_codes SET used=1 WHERE id=?').run(rec.id);
  // grant role to user
  const user = db.prepare('SELECT * FROM users WHERE employee_id=?').get(employee_id);
  if(!user) return res.status(400).json({error:'user not found'});
  let roles = JSON.parse(user.roles || '[]');
  if(!roles.includes(role_requested)) roles.push(role_requested);
  db.prepare('UPDATE users SET roles=?, admin_verified=1 WHERE employee_id=?').run(JSON.stringify(roles), employee_id);
  return res.json({ok:true, message:'Admin role granted.'});
});

// biometric webhook
app.post('/api/biometrics/webhook', (req,res)=>{
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.split(' ')[1] : '';
  if(process.env.WEBHOOK_SECRET && token !== process.env.WEBHOOK_SECRET){
    return res.status(401).json({error:'unauthorized'});
  }
  const { employee_id, timestamp, device, raw } = req.body;
  if(!employee_id || !timestamp) return res.status(400).json({error:'missing'});
  const id = uuidv4();
  db.prepare('INSERT INTO biometric_logs (id, employee_id, ts, device, raw) VALUES (?,?,?,?,?)').run(id, employee_id, timestamp, device||'wfh', JSON.stringify(raw||{}));
  return res.json({ok:true, message:'received'});
});

// simple status
app.get('/api/health', (req,res)=> res.json({ok:true}));

// serve admin and employee static pages
app.get('/hr', (req,res)=> res.sendFile(__dirname + '/public/hr.html'));
app.get('/employee', (req,res)=> res.sendFile(__dirname + '/public/employee.html'));

app.listen(PORT, ()=> console.log('HRIS app running on port', PORT));
