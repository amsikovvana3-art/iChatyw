'use strict';
require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const nodemailer = require('nodemailer');
const Database = require('better-sqlite3');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SESSION_DAYS = Math.max(1, Math.min(90, Number(process.env.SESSION_DAYS || 30)));
const DB_DIR = path.join(__dirname, 'data');
require('fs').mkdirSync(DB_DIR, { recursive: true });
const db = new Database(path.join(DB_DIR, 'ichat.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS messages_pair_idx ON messages(sender_id, recipient_id, created_at);
  CREATE TABLE IF NOT EXISTS email_codes (
    email TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    sent_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
`);

const transporter = process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 465),
      secure: String(process.env.SMTP_SECURE || 'true').toLowerCase() === 'true',
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    })
  : null;

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '32kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 25, standardHeaders: 'draft-8', legacyHeaders: false }));

const q = (sql) => db.prepare(sql);
const now = () => Date.now();
const newId = () => crypto.randomUUID();
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
const normalizeEmail = (value) => String(value || '').trim().toLowerCase();
const normalizeUsername = (value) => String(value || '').trim().replace(/^@/, '').toLowerCase();
const safeUser = (user) => ({ id: user.id, email: user.email, username: user.username, name: user.name, bio: user.bio || '' });

function setSessionCookie(res, token) {
  res.cookie('ichat_session', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_DAYS * 24 * 60 * 60 * 1000
  });
}
function getCookie(req, name) {
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return decodeURIComponent(part.slice(index + 1).trim());
  }
  return '';
}
function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expires = now() + SESSION_DAYS * 24 * 60 * 60 * 1000;
  q('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)').run(sha256(token), userId, expires);
  setSessionCookie(res, token);
}
function requireAuth(req, res, next) {
  const token = getCookie(req, 'ichat_session');
  if (!token) return res.status(401).json({ error: 'Войди в аккаунт.' });
  const session = q('SELECT user_id, expires_at FROM sessions WHERE token_hash=?').get(sha256(token));
  if (!session || session.expires_at < now()) {
    if (session) q('DELETE FROM sessions WHERE token_hash=?').run(sha256(token));
    res.clearCookie('ichat_session', { path: '/' });
    return res.status(401).json({ error: 'Сессия истекла. Войди снова.' });
  }
  const user = q('SELECT * FROM users WHERE id=?').get(session.user_id);
  if (!user) return res.status(401).json({ error: 'Аккаунт не найден.' });
  req.user = user;
  req.sessionTokenHash = sha256(token);
  next();
}
function validEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254; }
function sendCodeEmail(email, code) {
  const from = process.env.MAIL_FROM || process.env.SMTP_USER;
  return transporter.sendMail({
    from,
    to: email,
    subject: 'Код подтверждения iChat',
    text: `Твой код подтверждения iChat: ${code}\n\nКод действует 10 минут. Никому его не сообщай.`,
    html: `<div style="font-family:Arial,sans-serif;background:#101528;color:#f5f6ff;padding:32px;border-radius:20px;max-width:480px;margin:auto"><div style="font-size:24px;font-weight:800;margin-bottom:18px">i<span style="color:#aab8ff">Chat</span></div><h2 style="margin:0 0 8px">Подтверждение почты</h2><p style="color:#bac2d8">Введи этот код в приложении iChat:</p><div style="font-size:34px;letter-spacing:9px;font-weight:800;padding:18px 20px;background:#ffffff12;border-radius:14px;text-align:center">${code}</div><p style="color:#bac2d8">Код действует 10 минут. Никому его не сообщай.</p></div>`
  });
}

app.get('/api/health', (_req, res) => res.json({ ok: true, mailConfigured: Boolean(transporter) }));

app.post('/api/auth/request-code', async (req, res) => {
  try {
    if (!transporter) return res.status(503).json({ error: 'Почта ещё не настроена. Заполни SMTP-настройки в файле .env на сервере.' });
    const email = normalizeEmail(req.body.email);
    const mode = req.body.mode === 'login' ? 'login' : 'register';
    if (!validEmail(email)) return res.status(400).json({ error: 'Введи корректный адрес электронной почты.' });

    const previous = q('SELECT sent_at FROM email_codes WHERE email=?').get(email);
    if (previous && now() - previous.sent_at < 60_000) {
      return res.status(429).json({ error: 'Новый код можно запросить раз в минуту.' });
    }

    let payload;
    if (mode === 'register') {
      const username = normalizeUsername(req.body.username);
      const password = String(req.body.password || '');
      if (!/^[a-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: 'Username: 3–20 символов, латинские буквы, цифры и _.' });
      if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Пароль должен содержать от 8 до 72 символов.' });
      if (q('SELECT 1 FROM users WHERE email=?').get(email)) return res.status(409).json({ error: 'Эта почта уже зарегистрирована. Переключись на вход.' });
      if (q('SELECT 1 FROM users WHERE username=?').get(username)) return res.status(409).json({ error: 'Это имя пользователя уже занято.' });
      payload = { username, passwordHash: await bcrypt.hash(password, 12) };
    } else {
      const user = q('SELECT * FROM users WHERE email=?').get(email);
      const password = String(req.body.password || '');
      if (!user || !(await bcrypt.compare(password, user.password_hash))) {
        return res.status(401).json({ error: 'Почта или пароль неверны.' });
      }
      payload = { userId: user.id };
    }

    const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
    const expiresAt = now() + 10 * 60 * 1000;
    q(`INSERT INTO email_codes(email,mode,code_hash,payload_json,expires_at,sent_at,attempts)
       VALUES(@email,@mode,@code_hash,@payload_json,@expires_at,@sent_at,0)
       ON CONFLICT(email) DO UPDATE SET mode=excluded.mode,code_hash=excluded.code_hash,payload_json=excluded.payload_json,expires_at=excluded.expires_at,sent_at=excluded.sent_at,attempts=0`)
      .run({ email, mode, code_hash: sha256(code), payload_json: JSON.stringify(payload), expires_at: expiresAt, sent_at: now() });

    try {
      await sendCodeEmail(email, code);
    } catch (mailError) {
      q('DELETE FROM email_codes WHERE email=?').run(email);
      console.error('SMTP send error:', mailError.message);
      return res.status(503).json({ error: 'Не удалось отправить письмо. Проверь SMTP-настройки на сервере.' });
    }
    res.json({ ok: true, message: 'Код отправлен на почту. Он действует 10 минут.' });
  } catch (error) {
    console.error('request-code:', error);
    res.status(500).json({ error: 'Не удалось запросить код. Попробуй ещё раз.' });
  }
});

app.post('/api/auth/verify-code', (req, res) => {
  const email = normalizeEmail(req.body.email);
  const code = String(req.body.code || '').trim();
  if (!validEmail(email) || !/^\d{6}$/.test(code)) return res.status(400).json({ error: 'Введи шестизначный код из письма.' });
  const record = q('SELECT * FROM email_codes WHERE email=?').get(email);
  if (!record) return res.status(400).json({ error: 'Сначала запроси код на почту.' });
  if (record.expires_at < now()) {
    q('DELETE FROM email_codes WHERE email=?').run(email);
    return res.status(400).json({ error: 'Код истёк. Запроси новый.' });
  }
  if (record.attempts >= 5) {
    q('DELETE FROM email_codes WHERE email=?').run(email);
    return res.status(429).json({ error: 'Слишком много попыток. Запроси новый код.' });
  }
  const supplied = Buffer.from(sha256(code));
  const expected = Buffer.from(record.code_hash);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    q('UPDATE email_codes SET attempts=attempts+1 WHERE email=?').run(email);
    return res.status(400).json({ error: 'Код неверный. Проверь письмо и попробуй ещё раз.' });
  }

  const payload = JSON.parse(record.payload_json);
  let user;
  try {
    if (record.mode === 'register') {
      if (q('SELECT 1 FROM users WHERE email=? OR username=?').get(email, payload.username)) {
        q('DELETE FROM email_codes WHERE email=?').run(email);
        return res.status(409).json({ error: 'Почта или username уже заняты. Попробуй войти или выбрать другое имя.' });
      }
      const id = newId();
      q('INSERT INTO users(id,email,username,name,bio,password_hash,created_at) VALUES(?,?,?,?,?,?,?)')
        .run(id, email, payload.username, payload.username, '', payload.passwordHash, now());
      user = q('SELECT * FROM users WHERE id=?').get(id);
    } else {
      user = q('SELECT * FROM users WHERE id=?').get(payload.userId);
      if (!user) return res.status(401).json({ error: 'Аккаунт не найден. Попробуй войти заново.' });
    }
    q('DELETE FROM email_codes WHERE email=?').run(email);
    createSession(user.id, res);
    res.json({ ok: true, user: safeUser(user) });
  } catch (error) {
    console.error('verify-code:', error);
    res.status(500).json({ error: 'Не удалось завершить вход.' });
  }
});

app.get('/api/me', requireAuth, (req, res) => res.json({ user: safeUser(req.user) }));
app.post('/api/auth/logout', requireAuth, (req, res) => {
  q('DELETE FROM sessions WHERE token_hash=?').run(req.sessionTokenHash);
  res.clearCookie('ichat_session', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/users', requireAuth, (req, res) => {
  const users = q(`SELECT u.id,u.username,u.name,u.bio,
      (SELECT m.text FROM messages m WHERE (m.sender_id=u.id AND m.recipient_id=@me) OR (m.sender_id=@me AND m.recipient_id=u.id) ORDER BY m.created_at DESC LIMIT 1) AS last_message,
      (SELECT m.sender_id FROM messages m WHERE (m.sender_id=u.id AND m.recipient_id=@me) OR (m.sender_id=@me AND m.recipient_id=u.id) ORDER BY m.created_at DESC LIMIT 1) AS last_sender,
      (SELECT m.created_at FROM messages m WHERE (m.sender_id=u.id AND m.recipient_id=@me) OR (m.sender_id=@me AND m.recipient_id=u.id) ORDER BY m.created_at DESC LIMIT 1) AS last_message_at
    FROM users u WHERE u.id<>@me ORDER BY COALESCE(last_message_at,0) DESC, u.name COLLATE NOCASE ASC LIMIT 500`).all({ me: req.user.id });
  res.json({ users });
});

app.put('/api/profile', requireAuth, (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 32);
  const bio = String(req.body.bio || '').trim().slice(0, 160);
  if (!name) return res.status(400).json({ error: 'Имя не может быть пустым.' });
  q('UPDATE users SET name=?,bio=? WHERE id=?').run(name, bio, req.user.id);
  res.json({ user: safeUser(q('SELECT * FROM users WHERE id=?').get(req.user.id)) });
});

app.get('/api/messages/:peerId', requireAuth, (req, res) => {
  const peerId = String(req.params.peerId || '');
  if (peerId === req.user.id || !q('SELECT 1 FROM users WHERE id=?').get(peerId)) return res.status(404).json({ error: 'Собеседник не найден.' });
  const messages = q(`SELECT id,sender_id,recipient_id,text,created_at FROM messages
    WHERE (sender_id=? AND recipient_id=?) OR (sender_id=? AND recipient_id=?)
    ORDER BY created_at DESC LIMIT 300`).all(req.user.id, peerId, peerId, req.user.id).reverse()
    .map(row => ({ id: row.id, from: row.sender_id, to: row.recipient_id, text: row.text, time: row.created_at }));
  res.json({ messages });
});
app.post('/api/messages/:peerId', requireAuth, (req, res) => {
  const peerId = String(req.params.peerId || '');
  const text = String(req.body.text || '').trim();
  if (peerId === req.user.id || !q('SELECT 1 FROM users WHERE id=?').get(peerId)) return res.status(404).json({ error: 'Собеседник не найден.' });
  if (!text || text.length > 2000) return res.status(400).json({ error: 'Сообщение должно содержать от 1 до 2000 символов.' });
  const id = newId(); const createdAt = now();
  q('INSERT INTO messages(id,sender_id,recipient_id,text,created_at) VALUES(?,?,?,?,?)').run(id, req.user.id, peerId, text, createdAt);
  res.status(201).json({ message: { id, from: req.user.id, to: peerId, text, time: createdAt } });
});

app.get(/.*/, (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => {
  console.log(`iChat запущен: http://localhost:${PORT}`);
  if (!transporter) console.warn('Почта не настроена: заполни SMTP_HOST, SMTP_USER, SMTP_PASS и MAIL_FROM в .env');
});
