'use strict';

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const admin = require('firebase-admin');
const webpush = require('web-push');
const createPay = require('./pay');

const isProd = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT) || 10000;
const TERMS_VERSION = String(process.env.TERMS_VERSION || '2');
const SESSION_MS = 14 * 24 * 60 * 60 * 1000;
const DAY = 86400000;
const MIN_AGE = 13;
const MAX_AGE = 110;
const COOKIE = 'lisolo_session';
const PUBLIC_DIR = path.join(__dirname, 'public');

// Match : constante minimale d'âge (facile à modifier)
const MATCH_MIN_AGE = Number(process.env.MATCH_MIN_AGE || 18);
const MATCH_AGE_RANGE = Number(process.env.MATCH_AGE_RANGE || 10);

// SESSION_SECRET : variable d'environnement dédiée.
const SECRET = process.env.SESSION_SECRET;
if (!SECRET) {
  if (isProd) {
    console.error('[boot] SESSION_SECRET manquante en production. Arrêt.');
    process.exit(1);
  }
  console.warn('[boot] SESSION_SECRET manquante en développement.');
}

let BASE = String(process.env.APP_BASE_URL || '').trim().replace(/\/+$/, '');
if (BASE && !/^https?:\/\//i.test(BASE)) BASE = 'https://' + BASE;

const ADMIN_EMAILS = new Set(
  String(process.env.ADMIN_EMAILS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

['FIREBASE_WEB_API_KEY', 'FIREBASE_AUTH_DOMAIN', 'FIREBASE_APP_ID', 'APP_BASE_URL', 'ADMIN_EMAILS'].forEach((k) => {
  if (!process.env[k]) console.warn('[config] variable manquante:', k);
});

function loadServiceAccount() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error('FIREBASE_SERVICE_ACCOUNT manquant');
  let t = raw.trim();
  if (!t.startsWith('{')) t = Buffer.from(t, 'base64').toString('utf8');
  const sa = JSON.parse(t);
  if (sa.private_key) sa.private_key = sa.private_key.replace(/\\n/g, '\n');
  return sa;
}

let sa;
try {
  sa = loadServiceAccount();
} catch (e) {
  console.error('[boot]', e.message);
  process.exit(1);
}

admin.initializeApp({ credential: admin.credential.cert(sa), projectId: sa.project_id });
const db = admin.firestore();
db.settings({ ignoreUndefinedProperties: true });
const auth = admin.auth();
const FieldValue = admin.firestore.FieldValue;

const SESSION_SECRET = SECRET || crypto.randomBytes(32).toString('hex');

// Authentification admin : mot de passe seul. Le hash vit UNIQUEMENT dans ADMIN_PASSWORD_HASH (Render).
// Format : sel$hash (scrypt N=16384, r=8, p=1, 64 octets). La session est un jeton signé (HMAC) sans état.
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || '';
if (!ADMIN_PASSWORD_HASH && isProd) {
  console.error('[boot] ADMIN_PASSWORD_HASH manquante en production. Arrêt.');
  process.exit(1);
}
const ADMIN_COOKIE = 'lisolo_admin_session';
const ADMIN_SESSION_MS = 24 * 60 * 60 * 1000;
const revokedAdmin = new Map();

const adminSig = (x) => crypto.createHmac('sha256', SESSION_SECRET).update('admin|' + x).digest('hex');
const adminCsrfFor = (token) => crypto.createHmac('sha256', SESSION_SECRET).update('csrf|' + token).digest('hex').slice(0, 32);

function newAdminToken() {
  const exp = Date.now() + ADMIN_SESSION_MS;
  const p = exp + '.' + crypto.randomBytes(12).toString('hex');
  return p + '.' + adminSig(p);
}

function adminTokenValid(token) {
  const p = String(token || '').split('.');
  if (p.length !== 3) return false;
  const exp = Number(p[0]);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  if (revokedAdmin.has(token)) return false;
  const a = Buffer.from(p[2]);
  const b = Buffer.from(adminSig(p[0] + '.' + p[1]));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function revokeAdminToken(token) {
  const exp = Number(String(token || '').split('.')[0]);
  if (!Number.isFinite(exp)) return;
  revokedAdmin.set(token, exp);
  if (revokedAdmin.size > 500) {
    const now = Date.now();
    for (const [k, v] of revokedAdmin) if (v < now) revokedAdmin.delete(k);
  }
}

function scryptHex(password, salt, len) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, len, { N: 16384, r: 8, p: 1 }, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

async function verifyAdminPassword(password, stored) {
  try {
    const parts = String(stored).split('$');
    if (parts.length !== 2) return false;
    const key = await scryptHex(password, parts[0], 64);
    const good = Buffer.from(parts[1], 'hex');
    return good.length === key.length && crypto.timingSafeEqual(good, key);
  } catch (e) {
    return false;
  }
}

const VAPID_PUBLIC = String(process.env.VAPID_PUBLIC_KEY || '').trim();
const VAPID_PRIVATE = String(process.env.VAPID_PRIVATE_KEY || '').trim();
const PUSH_ON = !!(VAPID_PUBLIC && VAPID_PRIVATE);
if (PUSH_ON) {
  try {
    const firstAdmin = [...ADMIN_EMAILS][0];
    const subject = String(process.env.VAPID_SUBJECT || '').trim() || (firstAdmin ? 'mailto:' + firstAdmin : BASE || 'mailto:admin@example.com');
    webpush.setVapidDetails(subject, VAPID_PUBLIC, VAPID_PRIVATE);
  } catch (e) {
    console.error('[push] clés VAPID invalides:', e.message);
  }
} else {
  console.warn('[config] notifications push désactivées');
}
const subId = (endpoint) => crypto.createHash('sha256').update(String(endpoint)).digest('hex').slice(0, 40);

const LIMITS = {
  free: { messagesPerMonth: 30, quizzes: 2, questions: 10, answersPerQuiz: 20, historyDays: 7, matchPerMonth: 3, matchActive: 2 },
  premium: { messagesPerMonth: null, quizzes: 100, questions: 30, answersPerQuiz: null, historyDays: null, matchPerMonth: 30, matchActive: 10 },
};
const isPremium = (u) => Number(u.planExpiresAt || 0) > Date.now();
const limitsFor = (u) => (isPremium(u) ? LIMITS.premium : LIMITS.free);

const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const ID_RE = /^[A-Za-z0-9]{20}$/;
const UID_RE = /^[A-Za-z0-9_-]{6,128}$/;
const IP_RE = /^[0-9a-fA-F:.]{3,45}$/;
const RESERVED = new Set([
  'admin', 'api', 'app', 'login', 'legal', 'index', 'u', 'q', 'lisolo', 'support', 'help',
  'static', 'images', 'sw', 'manifest', 'root', 'moderator', 'system', 'null', 'undefined',
]);

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}
const fail = (status, code) => {
  throw new HttpError(status, code);
};
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

class TTLCache {
  constructor(ttl, max) {
    this.ttl = ttl;
    this.max = max;
    this.map = new Map();
  }
  get(k) {
    const e = this.map.get(k);
    if (!e) return undefined;
    if (e.x < Date.now()) {
      this.map.delete(k);
      return undefined;
    }
    return e.v;
  }
  set(k, v) {
    if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    this.map.set(k, { v, x: Date.now() + this.ttl });
    return v;
  }
  del(k) {
    this.map.delete(k);
  }
}

const userCache = new TTLCache(30000, 3000);
const annCache = new TTLCache(15000, 5);
const profileCache = new TTLCache(120000, 2000);
const quizCache = new TTLCache(60000, 1000);
const adminCache = new TTLCache(60000, 10);
const ageCache = new TTLCache(120000, 1);
const matchCache = new TTLCache(30000, 1000);

const clean = (v) =>
  String(v)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/\r\n?/g, '\n')
    .trim();

function txt(v, min, max, code) {
  if (typeof v !== 'string' || v.length > max * 4) fail(400, code);
  const s = clean(v).replace(/\n{3,}/g, '\n\n');
  if (s.length < min || s.length > max) fail(400, code);
  return s;
}

function line(v, min, max, code) {
  const s = txt(v, 0, max * 4, code).replace(/\s+/g, ' ').trim();
  if (s.length < min || s.length > max) fail(400, code);
  return s;
}

const body = (req) => (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {});
const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const shifted = () => new Date(Date.now() + 3600000).toISOString();
const monthKey = () => shifted().slice(0, 7);
const dayKey = () => shifted().slice(0, 10);

const BIRTH_RE = /^\d{4}-\d{2}-\d{2}$/;

function ageFromBirth(raw) {
  const iso = typeof raw === 'string' ? raw.trim() : '';
  if (!BIRTH_RE.test(iso)) return null;
  const y = Number(iso.slice(0, 4));
  const m = Number(iso.slice(5, 7));
  const d = Number(iso.slice(8, 10));
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return null;
  const today = shifted().slice(0, 10);
  const ty = Number(today.slice(0, 4));
  const tm = Number(today.slice(5, 7));
  const td = Number(today.slice(8, 10));
  let age = ty - y;
  if (tm < m || (tm === m && td < d)) age -= 1;
  if (age < 0 || age > MAX_AGE) return null;
  return age;
}

function ageBucket(age) {
  if (age === null || age === undefined) return 'non_renseigne';
  if (age < 18) return 'moins_de_18';
  if (age < 25) return '18_24';
  if (age < 35) return '25_34';
  return '35_plus';
}

function daysUntilBirthday(birthIso) {
  if (!BIRTH_RE.test(birthIso)) return null;
  const today = new Date(shifted());
  const y = Number(birthIso.slice(0, 4));
  const m = Number(birthIso.slice(5, 7));
  const d = Number(birthIso.slice(8, 10));
  const next = new Date(Date.UTC(today.getUTCFullYear(), m - 1, d));
  if (next < today) next.setUTCFullYear(next.getUTCFullYear() + 1);
  return Math.ceil((next - today) / DAY);
}

function validateBirth(raw) {
  if (raw === undefined || raw === null || raw === '') return { error: 'birth_required' };
  const iso = typeof raw === 'string' ? raw.trim() : '';
  if (!BIRTH_RE.test(iso)) return { error: 'birth_invalid' };
  const age = ageFromBirth(iso);
  if (age === null) return { error: 'birth_invalid' };
  if (age < MIN_AGE) return { error: 'age_too_young' };
  return { iso, age };
}

function validateGender(raw) {
  const g = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (g !== 'masculin' && g !== 'féminin') return { error: 'gender_invalid' };
  return { gender: g };
}

function getIp(req) {
  const cf = req.get('cf-connecting-ip');
  if (cf && IP_RE.test(cf)) return cf;
  return req.ip || 'unknown';
}

function fingerprint(req) {
  const dev = String(req.get('x-device-id') || '').slice(0, 64);
  const ua = String(req.get('user-agent') || '').slice(0, 200);
  return crypto.createHmac('sha256', SESSION_SECRET).update(getIp(req) + '|' + ua + '|' + dev).digest('hex').slice(0, 20);
}

const baseUrl = (req) => BASE || `${req.protocol}://${req.get('host')}`;

function withTimeout(promise, ms, fallback) {
  let timer;
  const guard = new Promise((resolve) => {
    timer = setTimeout(() => resolve(fallback), ms);
  });
  return Promise.race([Promise.resolve(promise).catch(() => fallback), guard]).then(
    (v) => {
      clearTimeout(timer);
      return v;
    },
    () => {
      clearTimeout(timer);
      return fallback;
    }
  );
}

function originOk(req) {
  const origin = req.get('origin');
  if (!origin) return true;
  try {
    const h = new URL(origin).host;
    return h === req.get('host') || (BASE !== '' && h === new URL(BASE).host);
  } catch (e) {
    return false;
  }
}

const cookieOpts = () => ({ httpOnly: true, secure: isProd, sameSite: 'lax', path: '/' });
const adminCookieOpts = () => ({ httpOnly: true, secure: isProd, sameSite: 'strict', path: '/' });
const clearCookie = (res) => res.clearCookie(COOKIE, cookieOpts());

function readCookie(req, name) {
  const h = req.headers.cookie;
  if (!h) return '';
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) {
      try {
        return decodeURIComponent(part.slice(i + 1).trim());
      } catch (e) {
        return '';
      }
    }
  }
  return '';
}

const pending = { global: {}, days: {} };
let flushing = false;

function bump(field, n = 1) {
  pending.global[field] = (pending.global[field] || 0) + n;
  const d = dayKey();
  pending.days[d] = pending.days[d] || {};
  pending.days[d][field] = (pending.days[d][field] || 0) + n;
}

async function flushStats() {
  if (flushing || !Object.keys(pending.global).length) return;
  flushing = true;
  const snap = { global: pending.global, days: pending.days };
  pending.global = {};
  pending.days = {};
  try {
    const inc = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, FieldValue.increment(v)]));
    const batch = db.batch();
    batch.set(db.doc('stats/global'), { ...inc(snap.global), updatedAt: Date.now() }, { merge: true });
    for (const [d, o] of Object.entries(snap.days)) {
      batch.set(db.doc('stats/day_' + d), { ...inc(o), date: d }, { merge: true });
    }
    await batch.commit();
  } catch (e) {
    console.error('[stats]', e.message);
    for (const [k, v] of Object.entries(snap.global)) pending.global[k] = (pending.global[k] || 0) + v;
    for (const [d, o] of Object.entries(snap.days)) {
      pending.days[d] = pending.days[d] || {};
      for (const [k, v] of Object.entries(o)) pending.days[d][k] = (pending.days[d][k] || 0) + v;
    }
  } finally {
    flushing = false;
  }
}
setInterval(flushStats, 30000).unref();

const userRef = (uid) => db.collection('users').doc(uid);

async function getUser(uid) {
  const hit = userCache.get(uid);
  if (hit !== undefined) return hit;
  const s = await userRef(uid).get();
  return userCache.set(uid, s.exists ? { uid, ...s.data() } : null);
}

async function getPublicProfile(raw) {
  const uname = String(raw || '').toLowerCase();
  if (!USERNAME_RE.test(uname)) return null;
  const hit = profileCache.get(uname);
  if (hit !== undefined) return hit;
  const s = await db.doc('usernames/' + uname).get();
  return profileCache.set(uname, s.exists ? { username: uname, ...s.data() } : null);
}

async function getQuiz(id) {
  const hit = quizCache.get(id);
  if (hit !== undefined) return hit;
  const s = await db.collection('quizzes').doc(id).get();
  return quizCache.set(id, s.exists ? { id, ...s.data() } : null);
}

function meView(u) {
  const prem = isPremium(u);
  const used = u.usage && u.usage.month === monthKey() ? u.usage.received : 0;
  const daysSince = u.createdAt ? Math.floor((Date.now() - Number(u.createdAt)) / DAY) : 0;
  const dailyEarnings = Math.round(daysSince * 0.01 * 100) / 100;
  return {
    uid: u.uid,
    email: u.email,
    displayName: u.displayName,
    username: u.username,
    photo: u.photo || '',
    birthDate: u.birthDate || '',
    age: ageFromBirth(u.birthDate),
    ageBucket: ageBucket(ageFromBirth(u.birthDate)),
    gender: u.gender || '',
    plan: prem ? 'premium' : 'free',
    planExpiresAt: prem ? u.planExpiresAt : 0,
    limits: prem ? LIMITS.premium : LIMITS.free,
    usage: { messagesThisMonth: used, quizzes: u.quizCount || 0 },
    unread: u.unread || 0,
    birthLocked: u.birthLocked === true,
    provider: u.provider || '',
    hasPin: u.provider === 'pin',
    linked: Array.isArray(u.linkedProviders) ? u.linkedProviders : [],
    matchOpen: u.matchOpen !== false,
    isAdmin: ADMIN_EMAILS.has(String(u.email).toLowerCase()),
    terms: u.terms || { version: '', at: 0 },
    price: payments.price,
    createdAt: u.createdAt || 0,
    daysSince: daysSince,
    dailyEarnings: dailyEarnings,
  };
}

function safePhoto(u) {
  try {
    const x = new URL(String(u));
    return x.protocol === 'https:' && x.hostname.endsWith('.googleusercontent.com') && x.href.length <= 300 ? x.href : '';
  } catch (e) {
    return '';
  }
}

function genUsername(base) {
  let b = String(base || 'user').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 12);
  if (b.length < 3) b = 'user';
  return b + crypto.randomInt(1000, 99999);
}

async function createProfile(decoded, input, birthDate, gender, cred) {
  const uid = decoded.uid;
  const email = decoded.email ? String(decoded.email).toLowerCase() : '';
  const displayName = clean(String(decoded.name || email.split('@')[0] || 'Utilisateur')).replace(/\s+/g, ' ').slice(0, 40) || 'Utilisateur';
  const photo = safePhoto(decoded.picture);
  const wanted = typeof input.username === 'string' ? input.username.trim().toLowerCase() : '';
  if (wanted && (!USERNAME_RE.test(wanted) || RESERVED.has(wanted))) fail(400, 'username_invalid');
  const g = validateGender(gender);
  if (g.error) fail(400, g.error);
  for (let i = 0; i < 6; i++) {
    const uname = wanted || genUsername(email.split('@')[0]);
    const uRef = db.collection('usernames').doc(uname);
    try {
      return await db.runTransaction(async (tx) => {
        const ps = await tx.get(userRef(uid));
        if (ps.exists) return false;
        const us = await tx.get(uRef);
        if (us.exists) throw new HttpError(409, 'username_taken');
        const now = Date.now();
        tx.create(userRef(uid), {
          email,
          displayName,
          username: uname,
          photo,
          gender: g.gender,
          plan: 'free',
          planExpiresAt: 0,
          createdAt: now,
          terms: { version: TERMS_VERSION, at: now },
          birthDate: birthDate || '',
          birthMD: birthDate ? String(birthDate).slice(5, 10) : '',
          birthLocked: !!birthDate,
          lastBirthdayYear: 0,
          ageConfirmed: !!(birthDate || input.confirmAge === true),
          banned: false,
          unread: 0,
          quizCount: 0,
          usage: { month: '', received: 0 },
          blocked: [],
          lastUsernameChange: 0,
          provider: (decoded.firebase && decoded.firebase.sign_in_provider) || '',
        });
        tx.create(uRef, { uid, displayName, photo, gender: g.gender });
        if (cred) tx.create(db.doc('credentials/' + uid), { salt: cred.salt, hash: cred.hash, fails: 0, lockUntil: 0, createdAt: now });
        return true;
      });
    } catch (e) {
      if (e instanceof HttpError && e.code === 'username_taken' && !wanted) continue;
      throw e;
    }
  }
  return fail(500, 'username_unavailable');
}

const WEAK_PINS = new Set([
  '0000', '1111', '2222', '3333', '4444', '5555', '6666', '7777', '8888', '9999',
  '1234', '4321', '1212', '2580', '0123', '12345', '54321', '123456', '654321', '123123', '112233',
]);

function checkPin(raw) {
  const p = typeof raw === 'string' ? raw : '';
  if (!/^\d{4,6}$/.test(p)) fail(400, 'pin_invalid');
  if (WEAK_PINS.has(p) || /^(\d)\1+$/.test(p)) fail(400, 'pin_weak');
  return p;
}

const scryptAsync = (pw, salt) =>
  new Promise((resolve, reject) => {
    crypto.scrypt(pw, salt, 32, { N: 16384, r: 8, p: 1 }, (err, key) => (err ? reject(err) : resolve(key)));
  });

async function hashPin(pin) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(pin, salt);
  return { salt: salt.toString('hex'), hash: key.toString('hex') };
}

async function verifyPin(pin, cred) {
  const key = await scryptAsync(pin, Buffer.from(String(cred.salt || ''), 'hex'));
  const good = Buffer.from(String(cred.hash || ''), 'hex');
  return good.length === key.length && crypto.timingSafeEqual(good, key);
}

async function mintSession(uid) {
  const key = process.env.FIREBASE_WEB_API_KEY;
  if (!key) fail(503, 'config_missing');
  const customToken = await auth.createCustomToken(uid);
  const headers = { 'Content-Type': 'application/json' };
  if (BASE) headers.Referer = BASE + '/';
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=' + encodeURIComponent(key), {
    method: 'POST',
    headers,
    body: JSON.stringify({ token: customToken, returnSecureToken: true }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.idToken) {
    console.error('[pin] echange de jeton impossible:', r.status, j && j.error && j.error.message);
    fail(502, 'session_failed');
  }
  return auth.createSessionCookie(j.idToken, { expiresIn: SESSION_MS });
}

const normUsername = (v) => (typeof v === 'string' ? v.trim().toLowerCase().replace(/^@/, '') : '');

const limiter = (windowMs, limit, keyFn) =>
  rateLimit({
    windowMs,
    limit,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: keyFn || getIp,
    handler: (req, res) => res.status(429).json({ error: 'too_many_requests' }),
  });
const byUser = (windowMs, limit) => limiter(windowMs, limit, (req) => (req.user ? req.user.uid : getIp(req)));

const requireAuth = wrap(async (req, res, next) => {
  const c = readCookie(req, COOKIE);
  if (!c) fail(401, 'unauthenticated');
  let decoded;
  try {
    decoded = await auth.verifySessionCookie(c, false);
  } catch (e) {
    clearCookie(res);
    fail(401, 'unauthenticated');
  }
  const u = await getUser(decoded.uid);
  if (!u) {
    clearCookie(res);
    fail(401, 'unauthenticated');
  }
  if (u.banned) {
    clearCookie(res);
    fail(403, 'banned');
  }
  req.user = u;
  next();
});

// Session admin : cookie httpOnly signé. Protection CSRF : sur les écritures, l'en-tête X-Admin-Token
// doit égaler le jeton dérivé de la session (fourni par GET /api/admin/me).
function adminTokenFromReq(req) {
  const token = readCookie(req, ADMIN_COOKIE);
  return token && adminTokenValid(token) ? token : '';
}

const requireAdminSession = wrap(async (req, res, next) => {
  const token = adminTokenFromReq(req);
  if (!token) fail(401, 'admin_required');
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const a = Buffer.from(String(req.get('x-admin-token') || ''));
    const b = Buffer.from(adminCsrfFor(token));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) fail(403, 'csrf_invalid');
  }
  req.admin = { token };
  next();
});

const pageCache = {};
function loadPage(name) {
  if (pageCache[name] === undefined) {
    try {
      pageCache[name] = fs.readFileSync(path.join(PUBLIC_DIR, name + '.html'), 'utf8');
    } catch (e) {
      pageCache[name] = null;
    }
  }
  return pageCache[name];
}

function injectMeta(html, m) {
  const alt = esc(m.title);
  const tags = [
    '<meta property="og:type" content="website">',
    '<meta property="og:site_name" content="Lisolo">',
    '<meta property="og:locale" content="fr_FR">',
    `<meta property="og:title" content="${esc(m.title)}">`,
    `<meta property="og:description" content="${esc(m.description)}">`,
    `<meta property="og:url" content="${esc(m.url)}">`,
    `<meta property="og:image" content="${esc(m.image)}">`,
    `<meta property="og:image:secure_url" content="${esc(m.image)}">`,
    '<meta property="og:image:type" content="image/png">',
    '<meta property="og:image:width" content="1200">',
    '<meta property="og:image:height" content="630">',
    `<meta property="og:image:alt" content="${alt}">`,
    '<meta name="twitter:card" content="summary_large_image">',
    `<meta name="twitter:title" content="${esc(m.title)}">`,
    `<meta name="twitter:description" content="${esc(m.description)}">`,
    `<meta name="twitter:image" content="${esc(m.image)}">`,
    `<meta name="twitter:image:alt" content="${alt}">`,
    `<meta name="description" content="${esc(m.description)}">`,
    `<link rel="canonical" href="${esc(m.url)}">`,
  ].join('\n');
  return html
    .replace(/<meta\s+(?:property|name)=["'](?:og:[^"']*|twitter:[^"']*|description)["'][^>]*>\s*/gi, '')
    .replace(/<title>[\s\S]*?<\/title>/i, () => `<title>${esc(m.title)}</title>`)
    .replace('</head>', () => `${tags}\n</head>`);
}

function sendPage(res, name, meta) {
  let html = loadPage(name);
  if (!html) return res.status(404).type('text').send('Page introuvable');
  const nonce = res.locals.nonce;
  if (meta) html = injectMeta(html, meta);
  html = html.replace(/<script(?![^>]*\snonce=)/gi, () => `<script nonce="${nonce}"`);
  res.set({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': name === 'admin' ? 'no-store' : 'no-cache' });
  if (name === 'admin' || name === 'login') res.set('X-Robots-Tag', 'noindex, nofollow');
  return res.send(html);
}

// Page de connexion admin : servie à toute personne sans session valide.
// Elle ne contient aucun élément du tableau de bord, seulement un champ mot de passe.
const ADMIN_LOGIN_HTML = `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Lisolo</title>
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#F85A03">
<link rel="icon" href="/favicon.ico" sizes="any">
<style>
:root{--o:#F85A03;--o2:#D84C00;--tint:#FFF2EA;--ink:#1B120D;--mut:#75675F;--line:#EADFD7}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;background:var(--o);color:var(--ink);display:grid;place-items:center;padding:20px;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:380px;background:#fff;border-radius:26px;padding:28px 24px;box-shadow:0 24px 60px rgba(0,0,0,.25)}
.logo{display:block;width:44px;height:41px;margin:0 auto 14px;background:var(--o);-webkit-mask:url(/images/lisolo-symbole-blanc.png) center/contain no-repeat;mask:url(/images/lisolo-symbole-blanc.png) center/contain no-repeat}
h1{font-size:22px;font-weight:800;text-align:center}
p.sub{margin-top:6px;text-align:center;color:var(--mut);font-size:14.5px}
form{margin-top:20px;display:grid;gap:12px}
.inp{position:relative}
.inp input{width:100%;height:52px;border:1.5px solid var(--line);border-radius:14px;padding:0 74px 0 16px;font:inherit;font-size:16px;outline:0;transition:border-color .2s,box-shadow .2s}
.inp input:focus{border-color:var(--o);box-shadow:0 0 0 4px rgba(248,90,3,.15)}
.eye{position:absolute;right:6px;top:6px;height:40px;padding:0 12px;border:0;background:none;border-radius:10px;font:inherit;font-size:13.5px;font-weight:800;color:var(--o2);cursor:pointer}
.eye:hover{background:var(--tint)}
button.go{height:54px;border:0;border-radius:14px;background:var(--o);color:#fff;font:inherit;font-weight:800;font-size:16px;cursor:pointer;box-shadow:0 10px 22px rgba(248,90,3,.32);transition:background .2s,opacity .2s}
button.go:hover:not(:disabled){background:var(--o2)}
button.go:disabled{opacity:.55;cursor:not-allowed}
.err{min-height:20px;text-align:center;color:#C0261B;font-size:14px;font-weight:700}
</style>
</head>
<body>
<main class="card">
  <span class="logo" aria-hidden="true"></span>
  <h1>Accès sécurisé</h1>
  <p class="sub">Entre ton mot de passe.</p>
  <form id="f" novalidate>
    <div class="inp">
      <input id="p" type="password" placeholder="Mot de passe" autocomplete="current-password" autofocus>
      <button type="button" class="eye" id="eye">Voir</button>
    </div>
    <button class="go" id="go" type="submit">Se connecter</button>
    <div class="err" id="err" role="alert" aria-live="polite"></div>
  </form>
</main>
<script>
(function () {
  var f = document.getElementById('f');
  var p = document.getElementById('p');
  var go = document.getElementById('go');
  var err = document.getElementById('err');
  var eye = document.getElementById('eye');
  eye.addEventListener('click', function () {
    var show = p.type === 'password';
    p.type = show ? 'text' : 'password';
    eye.textContent = show ? 'Cacher' : 'Voir';
  });
  f.addEventListener('submit', async function (ev) {
    ev.preventDefault();
    if (go.disabled) return;
    err.textContent = '';
    if (!p.value) { err.textContent = 'Entre ton mot de passe.'; return; }
    go.disabled = true;
    try {
      var r = await fetch('/api/admin/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'lisolo' },
        body: JSON.stringify({ password: p.value })
      });
      if (r.ok) { location.replace('/admin'); return; }
      err.textContent = r.status === 429 ? 'Trop d’essais. Réessaie dans quelques minutes.' : 'Mot de passe incorrect.';
    } catch (e) {
      err.textContent = 'Pas de connexion internet.';
    }
    go.disabled = false;
    p.select();
  });
})();
</script>
</body>
</html>`;

function sendAdminLogin(res) {
  const nonce = res.locals.nonce;
  const html = ADMIN_LOGIN_HTML.replace(/<script/gi, () => `<script nonce="${nonce}"`);
  res.set({
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Robots-Tag': 'noindex, nofollow',
  });
  return res.send(html);
}

const defaultMeta = (req) => ({
  title: 'Lisolo',
  description: 'Messages anonymes et quiz. Reçois la vérité, lance des quiz et amuse-toi.',
  image: baseUrl(req) + '/images/og-default.png?v=2',
  url: baseUrl(req) + (req.path === '/index' || req.path === '/index.html' ? '/' : req.path),
});

function parseQuestions(raw, max) {
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > max) fail(400, 'questions_invalid');
  return raw.map((q) => {
    if (!q || typeof q !== 'object') fail(400, 'questions_invalid');
    const text = line(q.q, 3, 200, 'questions_invalid');
    if (!Array.isArray(q.options) || q.options.length < 2 || q.options.length > 4) fail(400, 'questions_invalid');
    const options = q.options.map((o) => line(o, 1, 100, 'questions_invalid'));
    const correct = Number.isInteger(q.correct) ? q.correct : -1;
    if (correct < 0 || correct >= options.length) fail(400, 'questions_invalid');
    return { q: text, options, correct };
  });
}

const idToken = (b) =>
  typeof b.idToken === 'string' && b.idToken.length > 100 && b.idToken.length < 4096 ? b.idToken : fail(400, 'bad_request');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const payments = createPay({ app, db, userRef, userCache, adminCache, bump, requireAuth, limiter, byUser, wrap, fail, HttpError, baseUrl, body, ID_RE, DAY });

app.use((req, res, next) => {
  res.locals.nonce = crypto.randomBytes(16).toString('hex');
  next();
});

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", (req, res) => `'nonce-${res.locals.nonce}'`, 'https://www.gstatic.com', 'https://apis.google.com'],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'blob:', 'https://*.googleusercontent.com'],
        connectSrc: ["'self'", 'https://*.googleapis.com', 'https://*.firebaseapp.com', 'https://www.gstatic.com'],
        frameSrc: ["'self'", 'https://*.firebaseapp.com', 'https://accounts.google.com', 'https://apis.google.com'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        manifestSrc: ["'self'"],
        workerSrc: ["'self'"],
        ...(isProd ? { upgradeInsecureRequests: [] } : {}),
      },
    },
    crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    hsts: isProd ? undefined : false,
  })
);
app.use(compression());

app.get('/healthz', (req, res) => res.type('text').send('ok'));

payments.mountWebhook();

app.use('/api', limiter(60000, 900));
app.use('/api', (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    if (req.get('x-requested-with') !== 'lisolo' || !originOk(req)) return res.status(403).json({ error: 'forbidden' });
  }
  return next();
});
app.use('/api', express.json({ limit: '30kb', strict: true }));

app.get('/api/config', limiter(60000, 240), (req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.json({
    firebase: {
      apiKey: process.env.FIREBASE_WEB_API_KEY || '',
      authDomain: process.env.FIREBASE_AUTH_DOMAIN || '',
      projectId: process.env.FIREBASE_PROJECT_ID || sa.project_id,
      appId: process.env.FIREBASE_APP_ID || '',
    },
    termsVersion: TERMS_VERSION,
    limits: LIMITS,
    vapidPublicKey: PUSH_ON ? VAPID_PUBLIC : '',
    matchMinAge: MATCH_MIN_AGE,
  });
});

app.post(
  '/api/auth/pin/register',
  limiter(10 * 60000, 60),
  wrap(async (req, res) => {
    const b = body(req);
    if (b.acceptTerms !== true || b.confirmAge !== true) fail(409, 'terms_required');
    const uname = normUsername(b.username);
    if (!USERNAME_RE.test(uname) || RESERVED.has(uname)) fail(400, 'username_invalid');
    const pin = checkPin(b.pin);
    const birth = validateBirth(b.birthDate || '');
    if (birth.error) fail(400, birth.error);
    const g = validateGender(b.gender);
    if (g.error) fail(400, g.error);
    const taken = await db.doc('usernames/' + uname).get();
    if (taken.exists) fail(409, 'username_taken');

    const uid = 'p' + crypto.randomBytes(14).toString('hex');
    await auth.createUser({ uid, displayName: uname });
    try {
      const cred = await hashPin(pin);
      const created = await createProfile(
        { uid, name: uname, firebase: { sign_in_provider: 'pin' } },
        { username: uname, confirmAge: true },
        birth.iso,
        g.gender,
        cred
      );
      if (!created) fail(500, 'server_error');
    } catch (e) {
      await auth.deleteUser(uid).catch(() => {});
      throw e;
    }
    userCache.del(uid);
    bump('users');

    let cookie;
    try {
      cookie = await mintSession(uid);
    } catch (e) {
      console.error('[pin] session apres inscription:', e && e.message);
      fail(502, 'account_created_login');
    }
    res.cookie(COOKIE, cookie, { ...cookieOpts(), maxAge: SESSION_MS });
    res.json({ ok: true, isNew: true, username: uname });
  })
);

app.post(
  '/api/auth/pin/login',
  limiter(10 * 60000, 80),
  wrap(async (req, res) => {
    const b = body(req);
    const uname = normUsername(b.username);
    const pin = typeof b.pin === 'string' ? b.pin : '';
    if (!USERNAME_RE.test(uname) || !/^\d{4,6}$/.test(pin)) fail(401, 'bad_credentials');
    const us = await db.doc('usernames/' + uname).get();
    if (!us.exists) fail(401, 'bad_credentials');
    const uid = String(us.data().uid || '');
    if (!UID_RE.test(uid)) fail(401, 'bad_credentials');

    const cref = db.doc('credentials/' + uid);
    const result = await db.runTransaction(async (tx) => {
      const cs = await tx.get(cref);
      if (!cs.exists) return 'bad';
      const c = cs.data();
      const now = Date.now();
      if (Number(c.lockUntil || 0) > now) return 'locked';
      if (await verifyPin(pin, c)) {
        if (c.fails || c.lockUntil) tx.update(cref, { fails: 0, lockUntil: 0 });
        return 'ok';
      }
      const fails = Number(c.fails || 0) + 1;
      if (fails >= 5) {
        tx.update(cref, { fails: 0, lockUntil: now + 15 * 60000 });
        return 'locked';
      }
      tx.update(cref, { fails });
      return 'bad';
    });
    if (result === 'locked') fail(429, 'pin_locked');
    if (result !== 'ok') fail(401, 'bad_credentials');

    const u = await getUser(uid);
    if (!u) fail(401, 'bad_credentials');
    if (u.banned) fail(403, 'banned');
    const cookie = await mintSession(uid);
    res.cookie(COOKIE, cookie, { ...cookieOpts(), maxAge: SESSION_MS });
    res.json({ ok: true, isNew: false, username: u.username });
  })
);

app.post(
  '/api/me/terms',
  limiter(60000, 30),
  requireAuth,
  wrap(async (req, res) => {
    await userRef(req.user.uid).update({ terms: { version: TERMS_VERSION, at: Date.now() } });
    userCache.del(req.user.uid);
    res.json({ ok: true });
  })
);

app.get('/api/me', limiter(60000, 240), requireAuth, (req, res) => res.json(meView(req.user)));

app.patch(
  '/api/me',
  limiter(60000, 30),
  requireAuth,
  byUser(3600000, 20),
  wrap(async (req, res) => {
    const b = body(req);
    const u = req.user;
    const updates = {};
    if (typeof b.displayName === 'string') {
      const dn = line(b.displayName, 2, 40, 'display_name_invalid');
      updates.displayName = dn;
    }
    if (typeof b.birthDate === 'string' && b.birthDate.trim()) {
      const birth = validateBirth(b.birthDate);
      if (birth.error) fail(400, birth.error);
      if (u.birthDate && u.birthLocked === true) fail(403, 'birth_locked');
      updates.birthDate = birth.iso;
      updates.birthMD = birth.iso.slice(5, 10);
      updates.birthLocked = true;
      updates.ageConfirmed = true;
    }
    if (typeof b.gender === 'string') {
      const g = validateGender(b.gender);
      if (g.error) fail(400, g.error);
      updates.gender = g.gender;
    }
    if (Object.keys(updates).length === 0) return res.json({ ok: true });
    const batch = db.batch();
    batch.update(userRef(u.uid), updates);
    if (updates.displayName) batch.update(db.doc('usernames/' + u.username), { displayName: updates.displayName });
    if (updates.gender) batch.update(db.doc('usernames/' + u.username), { gender: updates.gender });
    await batch.commit();
    userCache.del(u.uid);
    profileCache.del(u.username);
    res.json({ ok: true });
  })
);

app.post(
  '/api/me/username',
  limiter(60000, 20),
  requireAuth,
  byUser(3600000, 6),
  wrap(async (req, res) => {
    const b = body(req);
    const next = typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
    if (!USERNAME_RE.test(next) || RESERVED.has(next)) fail(400, 'username_invalid');
    const old = req.user.username;
    if (next === old) fail(400, 'username_same');
    const uid = req.user.uid;
    await db.runTransaction(async (tx) => {
      const us = await tx.get(userRef(uid));
      const ns = await tx.get(db.doc('usernames/' + next));
      const u = us.data();
      if (Date.now() - (u.lastUsernameChange || 0) < 30 * DAY) throw new HttpError(429, 'username_cooldown');
      if (ns.exists) throw new HttpError(409, 'username_taken');
      tx.create(db.doc('usernames/' + next), { uid, displayName: u.displayName, photo: u.photo || '' });
      tx.delete(db.doc('usernames/' + old));
      tx.update(userRef(uid), { username: next, lastUsernameChange: Date.now() });
    });
    userCache.del(uid);
    profileCache.del(old);
    profileCache.del(next);
    res.json({ ok: true, username: next });
  })
);

app.delete(
  '/api/me',
  limiter(60000, 10),
  requireAuth,
  byUser(3600000, 3),
  wrap(async (req, res) => {
    if (body(req).confirm !== 'SUPPRIMER') fail(400, 'confirm_required');
    const u = req.user;
    const qs = await db.collection('quizzes').where('ownerUid', '==', u.uid).get();
    for (const d of qs.docs) {
      await db.recursiveDelete(d.ref);
      quizCache.del(d.id);
    }
    const subs = await db.collection('pushSubs').where('uid', '==', u.uid).get();
    await Promise.all(subs.docs.map((d) => d.ref.delete().catch(() => {})));
    await db.recursiveDelete(userRef(u.uid));
    await db.doc('usernames/' + u.username).delete();
    await db.doc('credentials/' + u.uid).delete().catch(() => {});
    await purgeUserMatches(u.uid).catch(() => {});
    await purgeUserLinks(u.uid).catch(() => {});
    await auth.deleteUser(u.uid).catch(() => {});
    userCache.del(u.uid);
    profileCache.del(u.username);
    clearCookie(res);
    res.json({ ok: true });
  })
);

app.get(
  '/api/public/u/:username',
  limiter(60000, 60),
  wrap(async (req, res) => {
    const p = await getPublicProfile(req.params.username);
    if (!p) fail(404, 'not_found');
    res.json({ username: p.username, displayName: p.displayName, photo: p.photo || '' });
  })
);

app.post(
  '/api/public/u/:username/messages',
  limiter(10 * 60000, 400),
  limiter(10 * 60000, 20, (req) => getIp(req) + '|' + String(req.params.username).toLowerCase().slice(0, 20)),
  wrap(async (req, res) => {
    const b = body(req);
    if (typeof b.hp === 'string' && b.hp.length) return res.json({ ok: true });
    const msg = txt(b.text, 2, 500, 'message_invalid');
    const p = await getPublicProfile(req.params.username);
    if (!p) fail(404, 'not_found');
    const fp = fingerprint(req);
    const ref = userRef(p.uid);
    const mref = ref.collection('messages').doc();
    const out = await db.runTransaction(async (tx) => {
      const s = await tx.get(ref);
      if (!s.exists) return 'gone';
      const u = s.data();
      if (u.banned) return 'gone';
      if (Array.isArray(u.blocked) && u.blocked.includes(fp)) return 'silent';
      const key = monthKey();
      const used = u.usage && u.usage.month === key ? u.usage.received : 0;
      const lim = limitsFor(u);
      if (lim.messagesPerMonth !== null && used >= lim.messagesPerMonth) return 'full';
      tx.set(mref, { text: msg, createdAt: Date.now(), from: fp });
      tx.update(ref, { usage: { month: key, received: used + 1 }, unread: FieldValue.increment(1) });
      return 'ok';
    });
    if (out === 'gone') fail(404, 'not_found');
    if (out === 'full') fail(403, 'inbox_full');
    if (out === 'ok') {
      userCache.del(p.uid);
      bump('messages');
    }
    return res.json({ ok: true });
  })
);

app.get(
  '/api/inbox',
  limiter(60000, 90),
  requireAuth,
  wrap(async (req, res) => {
    const u = req.user;
    const lim = limitsFor(u);
    const beforeRaw = Number(req.query.before);
    const before = Number.isFinite(beforeRaw) && beforeRaw > 0 ? beforeRaw : Date.now() + 1;
    const n = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 30);
    let q = userRef(u.uid).collection('messages').orderBy('createdAt', 'desc').where('createdAt', '<', before);
    if (lim.historyDays !== null) q = q.where('createdAt', '>=', Date.now() - lim.historyDays * DAY);
    const snap = await q.limit(n).get();
    const items = snap.docs.map((d) => ({ id: d.id, text: d.data().text, createdAt: d.data().createdAt }));
    res.json({
      items,
      next: snap.size === n ? items[items.length - 1].createdAt : null,
      historyDays: lim.historyDays,
      unread: u.unread || 0,
    });
  })
);

app.post(
  '/api/inbox/read',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    if ((req.user.unread || 0) > 0) {
      await userRef(req.user.uid).update({ unread: 0 });
      userCache.del(req.user.uid);
    }
    res.json({ ok: true });
  })
);

app.delete(
  '/api/messages/:id',
  limiter(60000, 60),
  requireAuth,
  byUser(60000, 40),
  wrap(async (req, res) => {
    if (!ID_RE.test(req.params.id)) fail(404, 'not_found');
    await userRef(req.user.uid).collection('messages').doc(req.params.id).delete();
    res.json({ ok: true });
  })
);

app.post(
  '/api/messages/:id/block',
  limiter(60000, 60),
  requireAuth,
  byUser(60000, 20),
  wrap(async (req, res) => {
    if (!ID_RE.test(req.params.id)) fail(404, 'not_found');
    const uid = req.user.uid;
    const mref = userRef(uid).collection('messages').doc(req.params.id);
    const s = await mref.get();
    if (!s.exists) fail(404, 'not_found');
    const fp = s.data().from;
    await db.runTransaction(async (tx) => {
      const us = await tx.get(userRef(uid));
      const list = us.data().blocked || [];
      if (list.includes(fp)) return;
      if (list.length >= 300) throw new HttpError(400, 'block_limit');
      tx.update(userRef(uid), { blocked: FieldValue.arrayUnion(fp) });
    });
    await mref.delete();
    userCache.del(uid);
    res.json({ ok: true });
  })
);

app.post(
  '/api/quizzes',
  limiter(60000, 30),
  requireAuth,
  byUser(3600000, 20),
  wrap(async (req, res) => {
    const b = body(req);
    const uid = req.user.uid;
    const title = line(b.title, 3, 80, 'title_invalid');
    const questions = parseQuestions(b.questions, limitsFor(req.user).questions);
    const qref = db.collection('quizzes').doc();
    await db.runTransaction(async (tx) => {
      const s = await tx.get(userRef(uid));
      const u = s.data();
      const l = limitsFor(u);
      if ((u.quizCount || 0) >= l.quizzes) throw new HttpError(403, 'quiz_limit');
      if (questions.length > l.questions) throw new HttpError(403, 'questions_limit');
      tx.create(qref, { ownerUid: uid, ownerName: u.displayName, title, questions, active: true, createdAt: Date.now(), answers: 0 });
      tx.update(userRef(uid), { quizCount: FieldValue.increment(1) });
    });
    userCache.del(uid);
    bump('quizzes');
    res.status(201).json({ id: qref.id });
  })
);

app.get(
  '/api/quizzes/mine',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    const snap = await db
      .collection('quizzes')
      .where('ownerUid', '==', req.user.uid)
      .where('active', '==', true)
      .limit(100)
      .get();
    const items = snap.docs
      .map((d) => {
        const x = d.data();
        return { id: d.id, title: x.title, answers: x.answers || 0, questions: x.questions.length, createdAt: x.createdAt };
      })
      .sort((a, b) => b.createdAt - a.createdAt);
    res.json({ items });
  })
);

app.delete(
  '/api/quizzes/:id',
  limiter(60000, 60),
  requireAuth,
  byUser(60000, 20),
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const uid = req.user.uid;
    const qref = db.collection('quizzes').doc(id);
    await db.runTransaction(async (tx) => {
      const s = await tx.get(qref);
      if (!s.exists || s.data().ownerUid !== uid) throw new HttpError(404, 'not_found');
      if (!s.data().active) return;
      tx.update(qref, { active: false });
      tx.update(userRef(uid), { quizCount: FieldValue.increment(-1) });
    });
    quizCache.del(id);
    userCache.del(uid);
    res.json({ ok: true });
  })
);

app.get(
  '/api/quizzes/:id/results',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const qref = db.collection('quizzes').doc(id);
    const s = await qref.get();
    if (!s.exists || s.data().ownerUid !== req.user.uid) fail(404, 'not_found');
    const answers = s.data().answers || 0;
    const beforeRaw = Number(req.query.before);
    const before = Number.isFinite(beforeRaw) && beforeRaw > 0 ? beforeRaw : Date.now() + 1;
    const n = 30;
    const snap = await qref.collection('results').orderBy('at', 'desc').where('at', '<', before).limit(n).get();
    const items = snap.docs.map((d) => ({ nickname: d.data().nickname, score: d.data().score, total: d.data().total, at: d.data().at }));
    const cap = limitsFor(req.user).answersPerQuiz;
    return res.json({ answers, locked: false, limit: cap, items, next: snap.size === n ? items[items.length - 1].at : null });
  })
);

app.get(
  '/api/public/quizzes/:id',
  limiter(60000, 60),
  wrap(async (req, res) => {
    if (!ID_RE.test(req.params.id)) fail(404, 'not_found');
    const z = await getQuiz(req.params.id);
    if (!z || !z.active) fail(404, 'not_found');
    const owner = z.ownerUid ? await withTimeout(getUser(z.ownerUid), 900, null) : null;
    res.json({
      id: z.id,
      title: z.title,
      ownerName: (owner && owner.displayName) || z.ownerName,
      questions: z.questions.map((q) => ({ q: q.q, options: q.options })),
    });
  })
);

app.post(
  '/api/public/quizzes/:id/answers',
  limiter(10 * 60000, 120),
  limiter(10 * 60000, 4, (req) => getIp(req) + '|' + String(req.params.id).slice(0, 20)),
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const b = body(req);
    if (typeof b.hp === 'string' && b.hp.length) return res.json({ ok: true });
    const nick = line(b.nickname, 1, 24, 'nickname_invalid');
    const z = await getQuiz(id);
    if (!z || !z.active) fail(404, 'not_found');
    const n = z.questions.length;
    if (!Array.isArray(b.answers) || b.answers.length !== n) fail(400, 'answers_invalid');
    let score = 0;
    b.answers.forEach((a, i) => {
      if (!Number.isInteger(a) || a < 0 || a >= z.questions[i].options.length) fail(400, 'answers_invalid');
      if (a === z.questions[i].correct) score++;
    });
    const qref = db.collection('quizzes').doc(id);
    const rref = qref.collection('results').doc();
    const fp = fingerprint(req);
    const out = await db.runTransaction(async (tx) => {
      const qs = await tx.get(qref);
      if (!qs.exists || !qs.data().active) return 'gone';
      const owner = await tx.get(userRef(qs.data().ownerUid));
      if (!owner.exists || owner.data().banned) return 'gone';
      const lim = limitsFor(owner.data());
      if (lim.answersPerQuiz !== null && (qs.data().answers || 0) >= lim.answersPerQuiz) return 'full';
      tx.create(rref, { nickname: nick, score, total: n, at: Date.now(), from: fp });
      tx.update(qref, { answers: FieldValue.increment(1) });
      tx.set(qref.collection('resultRequests').doc(fp), { nickname: nick, score, total: n, requestedAt: Date.now(), published: false }, { merge: true });
      return 'ok';
    });
    if (out === 'gone') fail(404, 'not_found');
    if (out === 'full') fail(403, 'quiz_full');
    bump('answers');
    return res.json({ ok: true });
  })
);

app.post(
  '/api/public/quizzes/:id/result-request',
  limiter(10 * 60000, 10),
  limiter(10 * 60000, 3, (req) => getIp(req) + '|' + String(req.params.id).slice(0, 20)),
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const z = await getQuiz(id);
    if (!z || !z.active) fail(404, 'not_found');
    const fp = fingerprint(req);
    const dref = db.collection('quizzes').doc(id).collection('resultRequests').doc(fp);
    const s = await dref.get();
    if (!s.exists) fail(404, 'not_found');
    return res.json({ ok: true, hasScore: s.data().score !== undefined });
  })
);

app.get(
  '/api/public/quizzes/:id/result-published',
  limiter(10 * 60000, 20),
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const fp = fingerprint(req);
    const s = await db.collection('quizzes').doc(id).collection('resultRequests').doc(fp).get();
    if (!s.exists) return res.json({ published: false });
    const d = s.data();
    return res.json({ published: !!d.published, score: d.score, total: d.total, nickname: d.nickname });
  })
);

app.get(
  '/api/quizzes/:id/result-requests',
  limiter(60000, 30),
  requireAuth,
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const qref = db.collection('quizzes').doc(id);
    const qs = await qref.get();
    if (!qs.exists || qs.data().ownerUid !== req.user.uid) fail(404, 'not_found');
    const snap = await qref.collection('resultRequests').get();
    res.json({
      items: snap.docs.map((d) => {
        const x = d.data();
        return { id: d.id, nickname: x.nickname, score: x.score, total: x.total, requestedAt: x.requestedAt, published: !!x.published, publishedAt: x.publishedAt };
      })
    });
  })
);

app.post(
  '/api/quizzes/:id/publish-results',
  limiter(60000, 10),
  requireAuth,
  wrap(async (req, res) => {
    const id = req.params.id;
    if (!ID_RE.test(id)) fail(404, 'not_found');
    const qref = db.collection('quizzes').doc(id);
    const qs = await qref.get();
    if (!qs.exists || qs.data().ownerUid !== req.user.uid) fail(404, 'not_found');
    const b = body(req);
    const target = typeof b.targetId === 'string' ? b.targetId : '';
    const snap = await qref.collection('resultRequests').get();
    const now = Date.now();
    let count = 0;
    const batch = db.batch();
    snap.docs.forEach((d) => {
      const x = d.data();
      if (x.published) return;
      if (target && d.id !== target) return;
      batch.update(d.ref, { published: true, publishedAt: now });
      count += 1;
    });
    if (count > 0) await batch.commit();
    return res.json({ ok: true, published: count });
  })
);

// ---------- Connexion admin (mot de passe seul) ----------
app.post(
  '/api/admin/login',
  limiter(10 * 60000, 8),
  wrap(async (req, res) => {
    const password = typeof body(req).password === 'string' ? body(req).password.slice(0, 200) : '';
    if (!ADMIN_PASSWORD_HASH) fail(503, 'admin_not_configured');
    const ok = password.length > 0 && (await verifyAdminPassword(password, ADMIN_PASSWORD_HASH));
    if (!ok) {
      await new Promise((r) => setTimeout(r, 600));
      fail(401, 'admin_required');
    }
    res.cookie(ADMIN_COOKIE, newAdminToken(), { ...adminCookieOpts(), maxAge: ADMIN_SESSION_MS });
    res.json({ ok: true });
  })
);

app.post(
  '/api/admin/logout',
  requireAdminSession,
  wrap(async (req, res) => {
    revokeAdminToken(req.admin.token);
    res.clearCookie(ADMIN_COOKIE, adminCookieOpts());
    res.json({ ok: true });
  })
);

app.get('/api/admin/me', limiter(60000, 60), requireAdminSession, (req, res) =>
  res.json({ ok: true, csrf: adminCsrfFor(req.admin.token) })
);

// ---------- Connexion Google / Apple ----------
const AUTH_PROVIDERS = new Set(['google.com', 'apple.com']);

async function verifyProviderToken(raw) {
  const token = typeof raw === 'string' && raw.length > 100 && raw.length < 4096 ? raw : fail(400, 'bad_request');
  let decoded;
  try {
    decoded = await auth.verifyIdToken(token);
  } catch (e) {
    fail(401, 'invalid_token');
  }
  const provider = decoded.firebase && decoded.firebase.sign_in_provider;
  if (!AUTH_PROVIDERS.has(provider)) fail(400, 'provider_unsupported');
  if (Date.now() / 1000 - Number(decoded.auth_time || 0) > 300) fail(401, 'recent_login_required');
  return { decoded, provider };
}

// Ouvre une session à partir d'un compte Google ou Apple.
// Si ce compte Google/Apple a été lié à un compte pseudo + code, c'est ce compte qui est ouvert (récupération).
// Sinon, un nouveau profil est créé à partir du pseudo, de la date de naissance et du sexe fournis.
app.post(
  '/api/auth/session',
  limiter(10 * 60000, 60),
  wrap(async (req, res) => {
    const b = body(req);
    const { decoded, provider } = await verifyProviderToken(b.idToken);
    let uid = decoded.uid;
    const link = await db.doc('authLinks/' + decoded.uid).get();
    if (link.exists) {
      const linked = String(link.data().uid || '');
      if (UID_RE.test(linked)) uid = linked;
    }
    userCache.del(uid);
    let u = await getUser(uid);
    let isNew = false;
    if (!u) {
      if (b.acceptTerms !== true || b.confirmAge !== true || typeof b.username !== 'string') {
        return res.status(428).json({ error: 'profile_required' });
      }
      const uname = normUsername(b.username);
      if (!USERNAME_RE.test(uname) || RESERVED.has(uname)) fail(400, 'username_invalid');
      const birth = validateBirth(b.birthDate || '');
      if (birth.error) fail(400, birth.error);
      const g = validateGender(b.gender);
      if (g.error) fail(400, g.error);
      const created = await createProfile(
        { uid, name: uname, email: decoded.email, firebase: { sign_in_provider: provider } },
        { username: uname, confirmAge: true },
        birth.iso,
        g.gender,
        null
      );
      userCache.del(uid);
      if (created) {
        bump('users');
        isNew = true;
      }
      u = await getUser(uid);
      if (!u) fail(500, 'server_error');
    }
    if (u.banned) fail(403, 'banned');
    const cookie = await mintSession(uid);
    res.cookie(COOKIE, cookie, { ...cookieOpts(), maxAge: SESSION_MS });
    res.json({ ok: true, isNew, username: u.username });
  })
);

app.post('/api/auth/logout', (req, res) => {
  clearCookie(res);
  res.json({ ok: true });
});

// Lie un compte Google ou Apple au compte connecté, pour pouvoir le récupérer si le code est oublié.
app.post(
  '/api/me/link',
  limiter(60000, 10),
  requireAuth,
  byUser(3600000, 10),
  wrap(async (req, res) => {
    const { decoded, provider } = await verifyProviderToken(body(req).idToken);
    const me = req.user;
    if (decoded.uid === me.uid) fail(409, 'already_linked');
    const own = await userRef(decoded.uid).get();
    if (own.exists) fail(409, 'link_has_account');
    const dup = await db.collection('authLinks').where('uid', '==', me.uid).where('provider', '==', provider).limit(1).get();
    if (!dup.empty) fail(409, 'already_linked');
    try {
      await db.doc('authLinks/' + decoded.uid).create({ uid: me.uid, provider, createdAt: Date.now() });
    } catch (e) {
      fail(409, 'link_taken');
    }
    await userRef(me.uid).update({ linkedProviders: FieldValue.arrayUnion(provider) });
    userCache.del(me.uid);
    res.json({ ok: true });
  })
);

async function pinAttempt(uid, pin) {
  const cref = db.doc('credentials/' + uid);
  return db.runTransaction(async (tx) => {
    const cs = await tx.get(cref);
    if (!cs.exists) return 'bad';
    const c = cs.data();
    const now = Date.now();
    if (Number(c.lockUntil || 0) > now) return 'locked';
    if (await verifyPin(pin, c)) {
      if (c.fails || c.lockUntil) tx.update(cref, { fails: 0, lockUntil: 0 });
      return 'ok';
    }
    const fails = Number(c.fails || 0) + 1;
    if (fails >= 5) {
      tx.update(cref, { fails: 0, lockUntil: now + 15 * 60000 });
      return 'locked';
    }
    tx.update(cref, { fails });
    return 'bad';
  });
}

// Changement du code secret : avec l'ancien code, ou en confirmant avec le compte Google/Apple lié.
app.post(
  '/api/me/pin',
  limiter(60000, 10),
  requireAuth,
  byUser(3600000, 10),
  wrap(async (req, res) => {
    const b = body(req);
    const newPin = checkPin(b.newPin);
    const cs = await db.doc('credentials/' + req.user.uid).get();
    if (!cs.exists) fail(400, 'no_pin');
    if (typeof b.currentPin === 'string' && b.currentPin) {
      if (!/^\d{4,6}$/.test(b.currentPin)) fail(400, 'pin_invalid');
      const r = await pinAttempt(req.user.uid, b.currentPin);
      if (r === 'locked') fail(429, 'pin_locked');
      if (r !== 'ok') fail(401, 'bad_credentials');
    } else {
      const { decoded } = await verifyProviderToken(b.idToken);
      const l = await db.doc('authLinks/' + decoded.uid).get();
      if (!l.exists || l.data().uid !== req.user.uid) fail(403, 'forbidden');
    }
    const cred = await hashPin(newPin);
    await db.doc('credentials/' + req.user.uid).update({ salt: cred.salt, hash: cred.hash, fails: 0, lockUntil: 0, changedAt: Date.now() });
    res.json({ ok: true });
  })
);

payments.mountRoutes();

app.post(
  '/api/push/subscribe',
  limiter(60000, 20),
  requireAuth,
  byUser(3600000, 30),
  wrap(async (req, res) => {
    if (!PUSH_ON) fail(503, 'push_unavailable');
    const b = body(req);
    const endpoint = typeof b.endpoint === 'string' ? b.endpoint : '';
    const k = b.keys && typeof b.keys === 'object' ? b.keys : {};
    if (
      !/^https:\/\//i.test(endpoint) ||
      endpoint.length > 600 ||
      typeof k.p256dh !== 'string' ||
      typeof k.auth !== 'string' ||
      k.p256dh.length > 200 ||
      k.auth.length > 100
    ) {
      fail(400, 'bad_request');
    }
    await db
      .collection('pushSubs')
      .doc(subId(endpoint))
      .set({ uid: req.user.uid, endpoint, keys: { p256dh: k.p256dh, auth: k.auth }, createdAt: Date.now() });
    res.json({ ok: true });
  })
);

app.post(
  '/api/push/unsubscribe',
  limiter(60000, 20),
  requireAuth,
  wrap(async (req, res) => {
    const endpoint = typeof body(req).endpoint === 'string' ? body(req).endpoint : '';
    if (endpoint && endpoint.length <= 600) {
      const ref = db.collection('pushSubs').doc(subId(endpoint));
      const s = await ref.get();
      if (s.exists && s.data().uid === req.user.uid) await ref.delete();
    }
    res.json({ ok: true });
  })
);

async function broadcast(title, text, url) {
  const payload = JSON.stringify({ title, body: text, url, tag: 'lisolo-' + Date.now() });
  await db.collection('announcements').doc().set({ title, body: text, url, createdAt: Date.now() });
  annCache.del('list');
  let sent = 0;
  let failed = 0;
  let removed = 0;
  let last = null;
  for (let page = 0; PUSH_ON && page < 100; page++) {
    let q = db.collection('pushSubs').orderBy(admin.firestore.FieldPath.documentId()).limit(200);
    if (last) q = q.startAfter(last);
    const snap = await q.get();
    for (let i = 0; i < snap.docs.length; i += 20) {
      await Promise.all(
        snap.docs.slice(i, i + 20).map(async (d) => {
          const s = d.data();
          try {
            await webpush.sendNotification({ endpoint: s.endpoint, keys: s.keys }, payload, { TTL: 86400, urgency: 'normal' });
            sent += 1;
          } catch (e) {
            if (e && (e.statusCode === 404 || e.statusCode === 410)) {
              removed += 1;
              await d.ref.delete().catch(() => {});
            } else {
              failed += 1;
            }
          }
        })
      );
    }
    if (snap.size < 200) break;
    last = snap.docs[snap.docs.length - 1];
  }
  return { sent, failed, removed };
}

// Notification personnelle : liste de l'utilisateur + alerte sur ses appareils.
const safeInternalUrl = (u) => (typeof u === 'string' && u.startsWith('/') && !u.startsWith('//') && u.length <= 300 && !/\s/.test(u) ? u : '/app');

async function pushToUser(uid, payload) {
  if (!PUSH_ON) return;
  const snap = await db.collection('pushSubs').where('uid', '==', uid).limit(10).get();
  await Promise.all(
    snap.docs.map(async (d) => {
      const s = d.data();
      try {
        await webpush.sendNotification({ endpoint: s.endpoint, keys: s.keys }, payload, { TTL: 86400, urgency: 'normal' });
      } catch (e) {
        if (e && (e.statusCode === 404 || e.statusCode === 410)) await d.ref.delete().catch(() => {});
      }
    })
  );
}

async function notifyUser(uid, title, text, url) {
  try {
    const t = clean(title).slice(0, 60);
    const b = clean(text).slice(0, 200);
    const u = safeInternalUrl(url);
    await userRef(uid).collection('notifs').add({ title: t, body: b, url: u, createdAt: Date.now() });
    await pushToUser(uid, JSON.stringify({ title: t, body: b, url: u, tag: 'lisolo-' + Date.now() }));
  } catch (e) {
    console.error('[notify]', e && e.message);
  }
}

app.post(
  '/api/admin/notify',
  limiter(60000, 5),
  requireAdminSession,
  wrap(async (req, res) => {
    const b = body(req);
    const title = line(b.title, 1, 60, 'notify_invalid');
    const text = line(b.body, 2, 200, 'notify_invalid');
    let url = typeof b.url === 'string' ? b.url.trim() : '';
    if (!url) url = '/app';
    const relative = url.startsWith('/') && !url.startsWith('//');
    if (url.length > 300 || /\s/.test(url) || !(relative || /^https:\/\/\S+$/i.test(url))) fail(400, 'notify_invalid');
    const r = await broadcast(title, text, url);
    res.json({ ok: true, saved: true, push: PUSH_ON, ...r });
  })
);

app.get(
  '/api/admin/announcements',
  limiter(60000, 30),
  requireAdminSession,
  wrap(async (req, res) => {
    const snap = await db.collection('announcements').orderBy('createdAt', 'desc').limit(50).get();
    res.json({
      items: snap.docs.map((d) => {
        const x = d.data();
        return { id: d.id, title: x.title, body: x.body, url: x.url || '/app', createdAt: x.createdAt };
      }),
    });
  })
);

app.delete(
  '/api/admin/announcements/:id',
  limiter(60000, 30),
  requireAdminSession,
  wrap(async (req, res) => {
    if (!ID_RE.test(req.params.id)) fail(404, 'not_found');
    await db.collection('announcements').doc(req.params.id).delete();
    annCache.del('list');
    res.json({ ok: true });
  })
);

app.get(
  '/api/notifications',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    const u = req.user;
    const seenAt = Number(u.notifSeenAt) || Number(u.createdAt) || 0;
    let ann = annCache.get('list');
    if (!ann) {
      const snap = await db.collection('announcements').orderBy('createdAt', 'desc').limit(20).get();
      ann = annCache.set(
        'list',
        snap.docs.map((d) => {
          const x = d.data();
          return { id: d.id, title: x.title, body: x.body, url: x.url || '/app', createdAt: x.createdAt };
        })
      );
    }
    const ps = await userRef(u.uid).collection('notifs').orderBy('createdAt', 'desc').limit(20).get();
    const mine = ps.docs.map((d) => {
      const x = d.data();
      return { id: d.id, title: x.title, body: x.body, url: x.url || '/app', createdAt: x.createdAt, personal: true };
    });
    const items = ann.concat(mine).sort((a, b) => b.createdAt - a.createdAt).slice(0, 30);
    res.json({ items, unseen: items.filter((i) => i.createdAt > seenAt).length, seenAt });
  })
);

app.post(
  '/api/notifications/seen',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    await userRef(req.user.uid).update({ notifSeenAt: Date.now() });
    userCache.del(req.user.uid);
    res.json({ ok: true });
  })
);

app.get(
  '/api/admin/stats',
  limiter(60000, 30),
  requireAdminSession,
  wrap(async (req, res) => {
    const hit = adminCache.get('stats');
    if (hit) return res.json(hit);
    await flushStats();
    const days = [];
    for (let i = 13; i >= 0; i--) days.push(new Date(Date.now() + 3600000 - i * DAY).toISOString().slice(0, 10));
    const refs = [db.doc('stats/global'), ...days.map((d) => db.doc('stats/day_' + d))];
    const [snaps, prem, allUsers] = await Promise.all([
      db.getAll(...refs),
      db.collection('users').where('planExpiresAt', '>', Date.now()).count().get(),
      db.collection('users').count().get(),
    ]);
    const pick = (x) => ({
      users: x.users || 0,
      messages: x.messages || 0,
      quizzes: x.quizzes || 0,
      answers: x.answers || 0,
      revenue: x.revenue || 0,
    });
    const out = {
      totals: { ...pick(snaps[0].exists ? snaps[0].data() : {}), users: allUsers.data().count },
      premiumActive: prem.data().count,
      currency: payments.price.currency,
      daily: days.map((d, i) => ({ date: d, ...pick(snaps[i + 1].exists ? snaps[i + 1].data() : {}) })),
      generatedAt: Date.now(),
    };
    adminCache.set('stats', out);
    return res.json(out);
  })
);

const AGE_BUCKETS = [
  { label: 'moins de 18', min: 13, max: 17 },
  { label: '18–24 ans', min: 18, max: 24 },
  { label: '25–34 ans', min: 25, max: 34 },
  { label: '35 ans et +', min: 35, max: MAX_AGE },
];

async function collectAges() {
  const list = [];
  let missing = 0;
  let last = null;
  let truncated = false;
  for (let page = 0; page < 40; page++) {
    let q = db
      .collection('users')
      .orderBy(admin.firestore.FieldPath.documentId())
      .limit(500);
    if (last) q = q.startAfter(last);
    const snap = await q.get();
    snap.docs.forEach((d) => {
      const age = ageFromBirth(d.data().birthDate);
      if (age === null) missing += 1;
      else list.push(age);
    });
    if (snap.size < 500) break;
    last = snap.docs[snap.docs.length - 1];
    if (page === 39) truncated = true;
  }
  const known = list.length;
  const sum = list.reduce((a, b) => a + b, 0);
  const sorted = list.slice().sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  const median = known ? (known % 2 ? sorted[mid] : Math.round(((sorted[mid - 1] + sorted[mid]) / 2) * 10) / 10) : 0;
  const counts = new Map();
  for (const age of list) counts.set(age, (counts.get(age) || 0) + 1);
  return {
    total: known + missing,
    known,
    missing,
    average: known ? Math.round((sum / known) * 10) / 10 : 0,
    median,
    minors: list.filter((a) => a < 18).length,
    buckets: AGE_BUCKETS.map((b) => ({
      label: b.label,
      min: b.min,
      max: b.max,
      count: list.filter((a) => a >= b.min && a <= b.max).length,
    })),
    ages: [...counts.entries()].sort((a, b) => a[0] - b[0]).map(([age, count]) => ({ age, count })),
    truncated,
    generatedAt: Date.now(),
  };
}

app.get(
  '/api/admin/ages',
  limiter(60000, 20),
  requireAdminSession,
  wrap(async (req, res) => {
    const hit = ageCache.get('ages');
    if (hit) return res.json(hit);
    return res.json(ageCache.set('ages', await collectAges()));
  })
);

app.get(
  '/api/admin/users',
  limiter(60000, 60),
  requireAdminSession,
  wrap(async (req, res) => {
    const raw = typeof req.query.q === 'string' ? req.query.q : typeof req.query.email === 'string' ? req.query.email : '';
    const email = raw.trim().toLowerCase().replace(/^@/, '').slice(0, 254);
    let q = db.collection('users');
    if (email) {
      q = email.includes('@') ? q.where('email', '==', email).limit(5) : q.where('username', '==', email).limit(5);
    } else {
      const beforeRaw = Number(req.query.before);
      const before = Number.isFinite(beforeRaw) && beforeRaw > 0 ? beforeRaw : Date.now() + 1;
      q = q.orderBy('createdAt', 'desc').where('createdAt', '<', before).limit(20);
    }
    const snap = await q.get();
    const items = snap.docs.map((d) => {
      const x = d.data();
      return {
        uid: d.id,
        email: x.email || '',
        displayName: x.displayName,
        username: x.username,
        age: ageFromBirth(x.birthDate),
        ageBucket: ageBucket(ageFromBirth(x.birthDate)),
        gender: x.gender || '',
        plan: isPremium(x) ? 'premium' : 'free',
        planExpiresAt: x.planExpiresAt || 0,
        createdAt: x.createdAt,
        banned: !!x.banned,
      };
    });
    res.json({ items, next: !email && snap.size === 20 ? items[items.length - 1].createdAt : null });
  })
);

app.post(
  '/api/admin/users/:uid/plan',
  limiter(60000, 30),
  requireAdminSession,
  wrap(async (req, res) => {
    const target = req.params.uid;
    if (!UID_RE.test(target)) fail(400, 'bad_request');
    const days = Number(body(req).days);
    if (!Number.isInteger(days) || days < 0 || days > 3650) fail(400, 'days_invalid');
    await db.runTransaction(async (tx) => {
      const s = await tx.get(userRef(target));
      if (!s.exists) throw new HttpError(404, 'not_found');
      const cur = Number(s.data().planExpiresAt || 0);
      const exp = days === 0 ? 0 : Math.max(Date.now(), cur) + days * DAY;
      tx.update(userRef(target), { plan: days === 0 ? 'free' : 'premium', planExpiresAt: exp });
    });
    userCache.del(target);
    adminCache.del('stats');
    res.json({ ok: true });
  })
);

app.post(
  '/api/admin/users/:uid/ban',
  limiter(60000, 30),
  requireAdminSession,
  wrap(async (req, res) => {
    const target = req.params.uid;
    if (!UID_RE.test(target)) fail(400, 'bad_request');
    const banned = body(req).banned === true;
    const s = await userRef(target).get();
    if (!s.exists) fail(404, 'not_found');
    await userRef(target).update({ banned });
    await auth.updateUser(target, { disabled: banned }).catch((e) => console.error('[ban]', e.message));
    if (banned) await auth.revokeRefreshTokens(target).catch(() => {});
    userCache.del(target);
    res.json({ ok: true });
  })
);

app.delete(
  '/api/admin/users/:uid',
  limiter(60000, 20),
  requireAdminSession,
  wrap(async (req, res) => {
    const target = req.params.uid;
    if (!UID_RE.test(target)) fail(400, 'bad_request');
    if (body(req).confirm !== 'SUPPRIMER') fail(400, 'confirm_required');
    const s = await userRef(target).get();
    if (!s.exists) fail(404, 'not_found');
    const u = s.data();
    if (ADMIN_EMAILS.has(String(u.email || '').toLowerCase())) fail(403, 'admin_protected');
    const qs = await db.collection('quizzes').where('ownerUid', '==', target).get();
    for (const d of qs.docs) {
      await db.recursiveDelete(d.ref);
      quizCache.del(d.id);
    }
    const subs = await db.collection('pushSubs').where('uid', '==', target).get();
    await Promise.all(subs.docs.map((d) => d.ref.delete().catch(() => {})));
    await db.recursiveDelete(userRef(target));
    if (u.username) await db.doc('usernames/' + u.username).delete().catch(() => {});
    await db.doc('credentials/' + target).delete().catch(() => {});
    await purgeUserMatches(target).catch(() => {});
    await purgeUserLinks(target).catch(() => {});
    await auth.deleteUser(target).catch((e) => console.error('[admin delete]', e.message));
    userCache.del(target);
    if (u.username) profileCache.del(u.username);
    adminCache.del('stats');
    res.json({ ok: true });
  })
);

// ---------- Match ----------
// Étapes : requested -> quiz -> play -> decide -> contact -> done (ou ended).
// Toutes les transitions se font côté serveur, dans des transactions, et seuls les deux participants y ont accès.
const MATCH_TTL = 7 * DAY;
const MATCH_ACTIVE = new Set(['requested', 'quiz', 'play', 'decide', 'contact']);
const matchesRef = () => db.collection('matches');
const WA_RE = /^\+[1-9]\d{7,14}$/;

const matchRole = (m, uid) => (m.aUid === uid ? 'a' : m.bUid === uid ? 'b' : '');
const isLive = (m) => MATCH_ACTIVE.has(m.status) && Number(m.expiresAt || 0) >= Date.now();

function matchView(m, id, uid) {
  const r = matchRole(m, uid);
  if (!r) return null;
  const o = r === 'a' ? 'b' : 'a';
  const R = r.toUpperCase();
  const O = o.toUpperCase();
  const myQuiz = m['quiz' + R] || null;
  const otQuiz = m['quiz' + O] || null;
  const myAns = m['ans' + R] || null;
  const otAns = m['ans' + O] || null;
  const status = m.status === 'ended' || isLive(m) || m.status === 'done' ? m.status : 'ended';
  const v = {
    id,
    status,
    role: r,
    endReason: status === 'ended' ? m.endReason || (MATCH_ACTIVE.has(m.status) ? 'expired' : '') : '',
    createdAt: m.createdAt,
    updatedAt: m.updatedAt,
    expiresAt: m.expiresAt,
    other: { name: m[o + 'Name'], age: m[o + 'Age'], gender: m[o + 'Gender'] },
    myQuizReady: !!myQuiz,
    otherQuizReady: !!otQuiz,
    iAnswered: !!myAns,
    otherAnswered: !!otAns,
    myDecision: m['dec' + R] || '',
  };
  if (status === 'play' && otQuiz && !myAns) {
    v.toAnswer = { title: otQuiz.title, questions: otQuiz.questions.map((q) => ({ q: q.q, options: q.options })) };
  }
  if (myAns && otAns) {
    v.scores = { mine: { score: myAns.score, total: myAns.total }, theirs: { score: otAns.score, total: otAns.total } };
  }
  if (status === 'contact') v.iSubmitted = !!m['wa' + R];
  if (status === 'done') {
    v.myWhatsapp = m['wa' + R] || '';
    v.otherWhatsapp = m['wa' + O] || '';
  }
  return v;
}

function matchLimitsInfo(u, matches) {
  const lim = limitsFor(u);
  const used = u.matchUsage && u.matchUsage.month === monthKey() ? Number(u.matchUsage.count || 0) : 0;
  const active = matches.filter(isLive).length;
  return { used, limit: lim.matchPerMonth, active, activeLimit: lim.matchActive };
}

async function myMatches(uid) {
  const snap = await matchesRef().where('p', 'array-contains', uid).limit(100).get();
  const now = Date.now();
  const batch = db.batch();
  let dirty = false;
  const rows = snap.docs.map((d) => {
    const m = d.data();
    if (MATCH_ACTIVE.has(m.status) && Number(m.expiresAt || 0) < now) {
      batch.update(d.ref, { status: 'ended', endReason: 'expired', updatedAt: now });
      m.status = 'ended';
      m.endReason = 'expired';
      dirty = true;
    }
    return { id: d.id, m };
  });
  if (dirty) await batch.commit().catch(() => {});
  return rows;
}

async function txMatch(tx, id, uid) {
  const ref = matchesRef().doc(id);
  const s = await tx.get(ref);
  if (!s.exists) throw new HttpError(404, 'not_found');
  const m = s.data();
  const r = matchRole(m, uid);
  if (!r) throw new HttpError(404, 'not_found');
  return { ref, m, r, o: r === 'a' ? 'b' : 'a' };
}

function expireIfNeeded(tx, ref, m) {
  if (MATCH_ACTIVE.has(m.status) && Number(m.expiresAt || 0) < Date.now()) {
    tx.update(ref, { status: 'ended', endReason: 'expired', updatedAt: Date.now() });
    return true;
  }
  return false;
}

const matchId = (req) => (ID_RE.test(req.params.id) ? req.params.id : fail(404, 'not_found'));

async function purgeUserMatches(uid) {
  const snap = await matchesRef().where('p', 'array-contains', uid).limit(500).get();
  await Promise.all(snap.docs.map((d) => d.ref.delete().catch(() => {})));
}

async function purgeUserLinks(uid) {
  const snap = await db.collection('authLinks').where('uid', '==', uid).get();
  await Promise.all(snap.docs.map((d) => d.ref.delete().catch(() => {})));
}

app.get(
  '/api/match',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    const u = req.user;
    const rows = await myMatches(u.uid);
    const age = ageFromBirth(u.birthDate);
    const items = rows
      .map((r) => matchView(r.m, r.id, u.uid))
      .filter(Boolean)
      .sort((a, b) => b.updatedAt - a.updatedAt);
    const live = items.filter((i) => MATCH_ACTIVE.has(i.status) || i.status === 'done');
    const past = items.filter((i) => !MATCH_ACTIVE.has(i.status) && i.status !== 'done').slice(0, 8);
    res.json({
      ok: true,
      open: u.matchOpen !== false,
      minAge: MATCH_MIN_AGE,
      eligible: age !== null && age >= MATCH_MIN_AGE && (u.gender === 'masculin' || u.gender === 'féminin'),
      usage: matchLimitsInfo(u, rows.map((r) => r.m)),
      items: live.concat(past),
    });
  })
);

app.post(
  '/api/match/settings',
  limiter(60000, 20),
  requireAuth,
  wrap(async (req, res) => {
    await userRef(req.user.uid).update({ matchOpen: body(req).open !== false });
    userCache.del(req.user.uid);
    res.json({ ok: true });
  })
);

// Une demande : un profil du sexe opposé, majeur, d'âge proche, qui accepte les demandes, jamais rencontré.
app.post(
  '/api/match/request',
  limiter(60000, 10),
  requireAuth,
  byUser(3600000, 20),
  wrap(async (req, res) => {
    const u = req.user;
    const age = ageFromBirth(u.birthDate);
    if (age === null || age < MATCH_MIN_AGE) fail(403, 'match_age_restricted');
    if (u.gender !== 'masculin' && u.gender !== 'féminin') fail(403, 'match_profile_incomplete');
    const lim = limitsFor(u);
    const month = monthKey();
    const used = u.matchUsage && u.matchUsage.month === month ? Number(u.matchUsage.count || 0) : 0;
    if (used >= lim.matchPerMonth) fail(403, 'match_limit');

    const rows = await myMatches(u.uid);
    if (rows.filter((r) => isLive(r.m)).length >= lim.matchActive) fail(403, 'match_active_limit');
    const seen = new Set(rows.map((r) => (r.m.aUid === u.uid ? r.m.bUid : r.m.aUid)));
    const myBlocked = new Set(Array.isArray(u.matchBlocked) ? u.matchBlocked : []);

    const opp = u.gender === 'masculin' ? 'féminin' : 'masculin';
    const minAge = Math.max(MATCH_MIN_AGE, age - MATCH_AGE_RANGE);
    const maxAge = Math.min(MAX_AGE, age + MATCH_AGE_RANGE);
    const snap = await db.collection('users').where('gender', '==', opp).where('banned', '==', false).limit(400).get();
    const cands = [];
    snap.docs.forEach((d) => {
      if (d.id === u.uid || seen.has(d.id) || myBlocked.has(d.id)) return;
      const x = d.data();
      if (x.matchOpen === false) return;
      if (Array.isArray(x.matchBlocked) && x.matchBlocked.includes(u.uid)) return;
      const a = ageFromBirth(x.birthDate);
      if (a === null || a < minAge || a > maxAge) return;
      cands.push({ uid: d.id, name: x.displayName, age: a, gender: x.gender });
    });
    if (!cands.length) return res.json({ ok: true, found: false });

    const t = cands[crypto.randomInt(cands.length)];
    const mref = matchesRef().doc();
    const now = Date.now();
    const out = await db.runTransaction(async (tx) => {
      const us = await tx.get(userRef(u.uid));
      const ud = us.data();
      const usedNow = ud.matchUsage && ud.matchUsage.month === month ? Number(ud.matchUsage.count || 0) : 0;
      if (usedNow >= limitsFor(ud).matchPerMonth) return 'limit';
      tx.create(mref, {
        p: [u.uid, t.uid],
        aUid: u.uid,
        bUid: t.uid,
        aName: u.displayName,
        bName: t.name,
        aAge: age,
        bAge: t.age,
        aGender: u.gender,
        bGender: t.gender,
        status: 'requested',
        endReason: '',
        createdAt: now,
        updatedAt: now,
        expiresAt: now + MATCH_TTL,
        quizA: null,
        quizB: null,
        ansA: null,
        ansB: null,
        decA: '',
        decB: '',
        waA: '',
        waB: '',
      });
      tx.update(userRef(u.uid), { matchUsage: { month, count: usedNow + 1 } });
      return 'ok';
    });
    if (out === 'limit') fail(403, 'match_limit');
    userCache.del(u.uid);
    await notifyUser(t.uid, 'Demande de match', `${u.displayName} (${age} ans) te propose un match. Accepte pour commencer.`, '/app#match');
    res.json({ ok: true, found: true, id: mref.id });
  })
);

app.post(
  '/api/match/:id/respond',
  limiter(60000, 30),
  requireAuth,
  wrap(async (req, res) => {
    const id = matchId(req);
    const accept = body(req).accept === true;
    const u = req.user;
    if (accept) {
      const rows = await myMatches(u.uid);
      if (rows.filter((r) => isLive(r.m) && r.m.status !== 'requested').length >= limitsFor(u).matchActive) fail(403, 'match_active_limit');
    }
    const out = await db.runTransaction(async (tx) => {
      const { ref, m, r } = await txMatch(tx, id, u.uid);
      if (r !== 'b') throw new HttpError(403, 'forbidden');
      if (expireIfNeeded(tx, ref, m)) return { s: 'expired' };
      if (m.status !== 'requested') throw new HttpError(409, 'match_state');
      const now = Date.now();
      if (accept) tx.update(ref, { status: 'quiz', updatedAt: now, expiresAt: now + MATCH_TTL });
      else tx.update(ref, { status: 'ended', endReason: 'declined', updatedAt: now });
      return { s: accept ? 'quiz' : 'declined', aUid: m.aUid };
    });
    if (out.s === 'expired') fail(410, 'match_expired');
    if (accept) await notifyUser(out.aUid, 'Match accepté', `${u.displayName} a accepté. Crée ton quiz pour continuer.`, '/app#match');
    else await notifyUser(out.aUid, 'Demande de match', 'Ta demande de match n’a pas abouti.', '/app#match');
    res.json({ ok: true, status: out.s });
  })
);

app.post(
  '/api/match/:id/quiz',
  limiter(60000, 20),
  requireAuth,
  byUser(3600000, 60),
  wrap(async (req, res) => {
    const id = matchId(req);
    const u = req.user;
    const questions = parseQuestions(body(req).questions, Math.min(10, limitsFor(u).questions));
    if (questions.length < 3) fail(400, 'questions_invalid');
    const out = await db.runTransaction(async (tx) => {
      const { ref, m, r, o } = await txMatch(tx, id, u.uid);
      if (expireIfNeeded(tx, ref, m)) return { s: 'expired' };
      if (m.status !== 'quiz' || m['quiz' + r.toUpperCase()]) throw new HttpError(409, 'match_state');
      const now = Date.now();
      const both = !!m['quiz' + o.toUpperCase()];
      const upd = { updatedAt: now, expiresAt: now + MATCH_TTL };
      upd['quiz' + r.toUpperCase()] = { title: 'Le quiz de ' + m[r + 'Name'], questions, createdAt: now };
      if (both) upd.status = 'play';
      tx.update(ref, upd);
      return { s: both ? 'play' : 'quiz', other: m[o + 'Uid'] };
    });
    if (out.s === 'expired') fail(410, 'match_expired');
    if (out.s === 'play') {
      await notifyUser(out.other, 'Les quiz sont prêts', 'Réponds au quiz de ton match.', '/app#match');
      await notifyUser(u.uid, 'Les quiz sont prêts', 'Réponds au quiz de ton match.', '/app#match');
    } else {
      await notifyUser(out.other, 'Match', `${u.displayName} a créé son quiz. À toi de créer le tien.`, '/app#match');
    }
    res.json({ ok: true, status: out.s });
  })
);

app.post(
  '/api/match/:id/answers',
  limiter(60000, 20),
  requireAuth,
  byUser(3600000, 60),
  wrap(async (req, res) => {
    const id = matchId(req);
    const u = req.user;
    const answers = body(req).answers;
    if (!Array.isArray(answers) || answers.length > 10) fail(400, 'answers_invalid');
    const out = await db.runTransaction(async (tx) => {
      const { ref, m, r, o } = await txMatch(tx, id, u.uid);
      if (expireIfNeeded(tx, ref, m)) return { s: 'expired' };
      const R = r.toUpperCase();
      const O = o.toUpperCase();
      const quiz = m['quiz' + O];
      if (m.status !== 'play' || !quiz || m['ans' + R]) throw new HttpError(409, 'match_state');
      if (answers.length !== quiz.questions.length) throw new HttpError(400, 'answers_invalid');
      let score = 0;
      answers.forEach((a, i) => {
        if (!Number.isInteger(a) || a < 0 || a >= quiz.questions[i].options.length) throw new HttpError(400, 'answers_invalid');
        if (a === quiz.questions[i].correct) score += 1;
      });
      const now = Date.now();
      const both = !!m['ans' + O];
      const upd = { updatedAt: now, expiresAt: now + MATCH_TTL };
      upd['ans' + R] = { answers, score, total: quiz.questions.length, at: now };
      if (both) upd.status = 'decide';
      tx.update(ref, upd);
      return { s: both ? 'decide' : 'play', other: m[o + 'Uid'] };
    });
    if (out.s === 'expired') fail(410, 'match_expired');
    if (out.s === 'decide') {
      await notifyUser(out.other, 'Résultats disponibles', 'Découvre les scores et choisis : match ou pas match.', '/app#match');
      await notifyUser(u.uid, 'Résultats disponibles', 'Découvre les scores et choisis : match ou pas match.', '/app#match');
    } else {
      await notifyUser(out.other, 'Match', `${u.displayName} a répondu à ton quiz.`, '/app#match');
    }
    res.json({ ok: true, status: out.s });
  })
);

app.post(
  '/api/match/:id/decide',
  limiter(60000, 20),
  requireAuth,
  wrap(async (req, res) => {
    const id = matchId(req);
    const u = req.user;
    const decision = body(req).decision;
    if (decision !== 'match' && decision !== 'pass') fail(400, 'bad_request');
    const out = await db.runTransaction(async (tx) => {
      const { ref, m, r, o } = await txMatch(tx, id, u.uid);
      if (expireIfNeeded(tx, ref, m)) return { s: 'expired' };
      const R = r.toUpperCase();
      const O = o.toUpperCase();
      if (m.status !== 'decide' || m['dec' + R]) throw new HttpError(409, 'match_state');
      const now = Date.now();
      const upd = { updatedAt: now, expiresAt: now + MATCH_TTL };
      upd['dec' + R] = decision;
      let s = 'decide';
      if (decision === 'pass') {
        upd.status = 'ended';
        upd.endReason = 'passed';
        s = 'ended';
      } else if (m['dec' + O] === 'match') {
        upd.status = 'contact';
        s = 'contact';
      }
      tx.update(ref, upd);
      return { s, other: m[o + 'Uid'] };
    });
    if (out.s === 'expired') fail(410, 'match_expired');
    if (out.s === 'ended') await notifyUser(out.other, 'Match', 'Le match n’a pas abouti.', '/app#match');
    if (out.s === 'contact') {
      await notifyUser(out.other, 'C’est un match !', 'Vous avez tous les deux dit oui. Entre ton numéro WhatsApp.', '/app#match');
      await notifyUser(u.uid, 'C’est un match !', 'Vous avez tous les deux dit oui. Entre ton numéro WhatsApp.', '/app#match');
    }
    res.json({ ok: true, status: out.s });
  })
);

app.post(
  '/api/match/:id/whatsapp',
  limiter(60000, 10),
  requireAuth,
  byUser(3600000, 20),
  wrap(async (req, res) => {
    const id = matchId(req);
    const u = req.user;
    const raw = typeof body(req).whatsapp === 'string' ? body(req).whatsapp : '';
    const num = raw.replace(/[\s\-().]/g, '');
    if (!WA_RE.test(num)) fail(400, 'whatsapp_invalid');
    const out = await db.runTransaction(async (tx) => {
      const { ref, m, r, o } = await txMatch(tx, id, u.uid);
      if (expireIfNeeded(tx, ref, m)) return { s: 'expired' };
      const R = r.toUpperCase();
      const O = o.toUpperCase();
      if (m.status !== 'contact' || m['wa' + R]) throw new HttpError(409, 'match_state');
      const now = Date.now();
      const both = !!m['wa' + O];
      const upd = { updatedAt: now };
      upd['wa' + R] = num;
      if (both) upd.status = 'done';
      tx.update(ref, upd);
      return { s: both ? 'done' : 'contact', other: m[o + 'Uid'] };
    });
    if (out.s === 'expired') fail(410, 'match_expired');
    if (out.s === 'done') {
      await notifyUser(out.other, 'Numéros disponibles', 'Vous pouvez maintenant vous écrire sur WhatsApp.', '/app#match');
      await notifyUser(u.uid, 'Numéros disponibles', 'Vous pouvez maintenant vous écrire sur WhatsApp.', '/app#match');
    } else {
      await notifyUser(out.other, 'Match', `${u.displayName} a donné son numéro. Donne le tien pour voir le sien.`, '/app#match');
    }
    res.json({ ok: true, status: out.s });
  })
);

// Quitter un match (et éventuellement bloquer ou signaler l'autre personne). Les numéros sont effacés.
app.post(
  '/api/match/:id/end',
  limiter(60000, 20),
  requireAuth,
  wrap(async (req, res) => {
    const id = matchId(req);
    const u = req.user;
    const b = body(req);
    const out = await db.runTransaction(async (tx) => {
      const { ref, m, o } = await txMatch(tx, id, u.uid);
      if (m.status !== 'ended') {
        tx.update(ref, { status: 'ended', endReason: 'cancelled', updatedAt: Date.now(), waA: '', waB: '' });
      }
      return { other: m[o + 'Uid'], wasLive: m.status !== 'ended' };
    });
    if (b.block === true) await userRef(u.uid).update({ matchBlocked: FieldValue.arrayUnion(out.other) });
    if (typeof b.report === 'string' && b.report.trim()) {
      const reason = line(b.report, 3, 200, 'report_invalid');
      await db.collection('reports').add({ reporterId: u.uid, targetId: out.other, matchId: id, reason, createdAt: Date.now() });
    }
    userCache.del(u.uid);
    if (out.wasLive) await notifyUser(out.other, 'Match', 'Le match n’a pas abouti.', '/app#match');
    res.json({ ok: true });
  })
);

// ---------- Sondages ----------
function pollState(p) {
  return p.status === 'closed' || (Number(p.endsAt || 0) > 0 && Number(p.endsAt) <= Date.now()) ? 'closed' : 'open';
}

function pollWinners(p) {
  const counts = p.counts || {};
  const max = Math.max(0, ...(p.options || []).map((o) => Number(counts[o.id] || 0)));
  return max > 0 ? (p.options || []).filter((o) => Number(counts[o.id] || 0) === max).map((o) => o.id) : [];
}

function pollView(id, p, myVote, asAdmin) {
  const st = pollState(p);
  const total = Number(p.totalVotes || 0);
  const show = asAdmin || st === 'closed';
  const out = {
    id,
    title: p.title,
    description: p.description || '',
    createdAt: p.createdAt,
    endsAt: Number(p.endsAt || 0),
    status: st,
    myVote: myVote || '',
    options: (p.options || []).map((o) => {
      const c = Number((p.counts || {})[o.id] || 0);
      const x = { id: o.id, label: o.label };
      if (show) {
        x.votes = c;
        x.pct = total ? Math.round((c * 1000) / total) / 10 : 0;
      }
      return x;
    }),
  };
  if (show) {
    out.totalVotes = total;
    out.winners = st === 'closed' ? pollWinners(p) : [];
  }
  return out;
}

function pollResultText(p) {
  const total = Number(p.totalVotes || 0);
  if (!total) return `« ${p.title} » : aucun vote enregistré.`;
  const w = pollWinners(p).map((id) => (p.options.find((o) => o.id === id) || {}).label);
  const pct = Math.round((Number((p.counts || {})[pollWinners(p)[0]] || 0) * 1000) / total) / 10;
  const head = w.length === 1 ? `${w[0]} gagne avec ${pct} %` : `Égalité : ${w.join(', ')} (${pct} % chacun)`;
  return `${head} sur ${total} vote${total > 1 ? 's' : ''}.`;
}

async function closePoll(id) {
  const ref = db.collection('polls').doc(id);
  const closed = await db.runTransaction(async (tx) => {
    const s = await tx.get(ref);
    if (!s.exists) return null;
    const p = s.data();
    if (p.resultAnnounced) return null;
    tx.update(ref, { status: 'closed', closedAt: Date.now(), resultAnnounced: true });
    return p;
  });
  if (closed) {
    await broadcast('Résultat du sondage', pollResultText(closed).slice(0, 200), '/app#polls').catch((e) => console.error('[poll]', e && e.message));
  }
  return !!closed;
}

app.get(
  '/api/polls',
  limiter(60000, 60),
  requireAuth,
  wrap(async (req, res) => {
    const u = req.user;
    const snap = await db.collection('polls').orderBy('createdAt', 'desc').limit(15).get();
    const refs = snap.docs.map((d) => d.ref.collection('votes').doc(u.uid));
    const votes = refs.length ? await db.getAll(...refs) : [];
    res.json({
      ok: true,
      items: snap.docs.map((d, i) => pollView(d.id, d.data(), votes[i] && votes[i].exists ? votes[i].data().opt : '', false)),
    });
  })
);

app.post(
  '/api/polls/:id/vote',
  limiter(60000, 30),
  requireAuth,
  byUser(3600000, 60),
  wrap(async (req, res) => {
    const id = ID_RE.test(req.params.id) ? req.params.id : fail(404, 'not_found');
    const opt = typeof body(req).option === 'string' ? body(req).option : '';
    if (!/^o\d{1,2}$/.test(opt)) fail(400, 'option_invalid');
    const pref = db.collection('polls').doc(id);
    const vref = pref.collection('votes').doc(req.user.uid);
    await db.runTransaction(async (tx) => {
      const ps = await tx.get(pref);
      if (!ps.exists) throw new HttpError(404, 'not_found');
      const p = ps.data();
      if (pollState(p) !== 'open') throw new HttpError(409, 'poll_closed');
      if (!(p.options || []).some((o) => o.id === opt)) throw new HttpError(400, 'option_invalid');
      const vs = await tx.get(vref);
      if (vs.exists) throw new HttpError(409, 'already_voted');
      tx.create(vref, { opt, at: Date.now() });
      tx.update(pref, { ['counts.' + opt]: FieldValue.increment(1), totalVotes: FieldValue.increment(1) });
    });
    res.json({ ok: true });
  })
);

app.get(
  '/api/admin/polls',
  limiter(60000, 30),
  requireAdminSession,
  wrap(async (req, res) => {
    const snap = await db.collection('polls').orderBy('createdAt', 'desc').limit(50).get();
    res.json({ ok: true, items: snap.docs.map((d) => pollView(d.id, d.data(), '', true)) });
  })
);

app.post(
  '/api/admin/polls',
  limiter(60000, 10),
  requireAdminSession,
  wrap(async (req, res) => {
    const b = body(req);
    const title = line(b.title, 3, 120, 'poll_invalid');
    const description = typeof b.description === 'string' && b.description.trim() ? line(b.description, 0, 300, 'poll_invalid') : '';
    if (!Array.isArray(b.options) || b.options.length < 2 || b.options.length > 10) fail(400, 'poll_invalid');
    const labels = b.options.map((o) => line(o, 1, 60, 'poll_invalid'));
    if (new Set(labels.map((l) => l.toLowerCase())).size !== labels.length) fail(400, 'poll_invalid');
    const days = Number(b.durationDays || 0);
    if (!Number.isInteger(days) || days < 0 || days > 90) fail(400, 'poll_invalid');
    const now = Date.now();
    const ref = db.collection('polls').doc();
    await ref.set({
      title,
      description,
      options: labels.map((label, i) => ({ id: 'o' + i, label })),
      counts: {},
      totalVotes: 0,
      status: 'open',
      createdAt: now,
      endsAt: days ? now + days * DAY : 0,
      closedAt: 0,
      resultAnnounced: false,
    });
    let push = null;
    if (b.announce !== false) {
      push = await broadcast('Nouveau sondage', `Vote maintenant : ${title}`.slice(0, 200), '/app#polls').catch(() => null);
    }
    res.status(201).json({ ok: true, id: ref.id, sent: push ? push.sent : 0 });
  })
);

app.post(
  '/api/admin/polls/:id/close',
  limiter(60000, 20),
  requireAdminSession,
  wrap(async (req, res) => {
    const id = ID_RE.test(req.params.id) ? req.params.id : fail(404, 'not_found');
    const s = await db.collection('polls').doc(id).get();
    if (!s.exists) fail(404, 'not_found');
    const done = await closePoll(id);
    res.json({ ok: true, closed: done });
  })
);

app.delete(
  '/api/admin/polls/:id',
  limiter(60000, 20),
  requireAdminSession,
  wrap(async (req, res) => {
    const id = ID_RE.test(req.params.id) ? req.params.id : fail(404, 'not_found');
    await db.recursiveDelete(db.collection('polls').doc(id));
    res.json({ ok: true });
  })
);

// ---------- Tâches planifiées : sondages terminés et anniversaires ----------
async function pollsJob() {
  const snap = await db.collection('polls').where('status', '==', 'open').limit(50).get();
  const now = Date.now();
  for (const d of snap.docs) {
    const x = d.data();
    if (Number(x.endsAt || 0) > 0 && Number(x.endsAt) <= now) await closePoll(d.id);
  }
}

async function birthdayJob() {
  const iso = shifted();
  if (Number(iso.slice(11, 13)) < 8) return;
  const year = Number(iso.slice(0, 4));
  const md = iso.slice(5, 10);
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = md === '02-28' && !leap ? [md, '02-29'] : [md];
  for (const day of days) {
    let last = null;
    for (let page = 0; page < 50; page++) {
      let q = db.collection('users').where('birthMD', '==', day).limit(200);
      if (last) q = q.startAfter(last);
      const snap = await q.get();
      for (const d of snap.docs) {
        const x = d.data();
        const age = ageFromBirth(x.birthDate);
        if (x.banned || age === null) continue;
        const claimed = await db.runTransaction(async (tx) => {
          const s = await tx.get(d.ref);
          if (!s.exists || Number(s.data().lastBirthdayYear || 0) === year) return false;
          tx.update(d.ref, { lastBirthdayYear: year });
          return true;
        });
        if (!claimed) continue;
        const first = String(x.displayName || '').split(' ')[0] || 'toi';
        await notifyUser(d.id, 'Joyeux anniversaire 🎂', `${first}, toute l’équipe Lisolo te souhaite un joyeux anniversaire. Tu as ${age} ans aujourd’hui !`, '/app');
      }
      if (snap.size < 200) break;
      last = snap.docs[snap.docs.length - 1];
    }
  }
}

// Renseigne le jour et le mois de naissance des anciens comptes (une seule fois).
async function backfillBirthMD() {
  const marker = db.doc('jobs/birthMDBackfill');
  if ((await marker.get()).exists) return;
  let last = null;
  for (let page = 0; page < 100; page++) {
    let q = db.collection('users').orderBy(admin.firestore.FieldPath.documentId()).limit(300);
    if (last) q = q.startAfter(last);
    const snap = await q.get();
    const batch = db.batch();
    let n = 0;
    snap.docs.forEach((d) => {
      const x = d.data();
      if (!x.birthMD && ageFromBirth(x.birthDate) !== null) {
        batch.update(d.ref, { birthMD: String(x.birthDate).slice(5, 10) });
        n += 1;
      }
    });
    if (n) await batch.commit();
    if (snap.size < 300) break;
    last = snap.docs[snap.docs.length - 1];
  }
  await marker.set({ doneAt: Date.now() });
}

function startJobs() {
  const safe = (fn, name) => () => fn().catch((e) => console.error('[job:' + name + ']', e && e.message));
  setTimeout(safe(backfillBirthMD, 'birthMD'), 15000).unref();
  setTimeout(safe(birthdayJob, 'birthday'), 45000).unref();
  setInterval(safe(birthdayJob, 'birthday'), 30 * 60000).unref();
  setInterval(safe(pollsJob, 'polls'), 5 * 60000).unref();
}

app.use('/api', (req, res) => res.status(404).json({ error: 'not_found' }));

app.get(['/', '/index', '/index.html'], (req, res) => sendPage(res, 'index', defaultMeta(req)));
app.get('/login', (req, res) => sendPage(res, 'login', null));
app.get('/login.html', (req, res) => res.redirect(301, '/login'));
app.get('/app', (req, res) => sendPage(res, 'app', defaultMeta(req)));
app.get('/app.html', (req, res) => res.redirect(301, '/app'));
app.get('/legal', (req, res) => sendPage(res, 'legal', null));
app.get('/legal.html', (req, res) => res.redirect(301, '/legal'));

app.get(['/admin', '/admin/', '/admin.html'], (req, res) => (adminTokenFromReq(req) ? sendPage(res, 'admin', null) : sendAdminLogin(res)));

app.get(
  '/u/:username',
  limiter(60000, 60),
  wrap(async (req, res) => {
    const p = await withTimeout(getPublicProfile(req.params.username), 1500, null);
    const b = baseUrl(req);
    const meta = p
      ? {
          title: `Envoie un message anonyme à ${p.displayName}`,
          description: `${p.displayName} sur Lisolo. Dis ce que tu penses vraiment, personne ne saura que c'est toi.`,
          image: b + '/images/og-message.png?v=2',
          url: `${b}/u/${p.username}`,
        }
      : { ...defaultMeta(req), url: `${b}/u/${encodeURIComponent(String(req.params.username).slice(0, 32))}` };
    sendPage(res, 'app', meta);
  })
);

app.get(
  '/q/:id',
  limiter(60000, 60),
  wrap(async (req, res) => {
    const z = ID_RE.test(req.params.id) ? await withTimeout(getQuiz(req.params.id), 1500, null) : null;
    const owner = z && z.active && z.ownerUid ? await withTimeout(getUser(z.ownerUid), 900, null) : null;
    const ownerName = (owner && owner.displayName) || (z && z.ownerName) || '';
    const b = baseUrl(req);
    const meta =
      z && z.active
        ? {
            title: ownerName ? `${ownerName} te défie : ${z.title}` : `Quiz : ${z.title}`,
            description: ownerName
              ? `Réponds aux questions de ${ownerName} et découvre ton score. Ça prend 1 minute sur Lisolo !`
              : 'Réponds aux questions et découvre ton score. Ça prend 1 minute sur Lisolo !',
            image: b + '/images/og-quiz.png?v=3',
            url: `${b}/q/${z.id}`,
          }
        : { ...defaultMeta(req), url: `${b}/q/${encodeURIComponent(String(req.params.id).slice(0, 64))}` };
    sendPage(res, 'app', meta);
  })
);

app.use((req, res, next) => (/\.html?$/i.test(req.path) ? res.status(404).type('text').send('Page introuvable') : next()));

app.use(
  express.static(PUBLIC_DIR, {
    index: false,
    dotfiles: 'ignore',
    maxAge: '1d',
    setHeaders(res, p) {
      if (/(sw\.js|manifest\.json)$/i.test(p)) res.setHeader('Cache-Control', 'no-cache');
    },
  })
);

app.use((req, res) => res.status(404).type('text').send('Page introuvable'));

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.code });
  if (err && err.type === 'entity.too.large') return res.status(413).json({ error: 'too_large' });
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'bad_json' });
  console.error('[error]', req.method, req.path, err && err.message);
  return res.status(500).json({ error: 'server_error' });
});

const server = app.listen(PORT, '0.0.0.0', () => console.log('[lisolo] port ' + PORT));
startJobs();
server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;

async function shutdown() {
  setTimeout(() => process.exit(0), 8000).unref();
  await flushStats();
  server.close(() => process.exit(0));
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('unhandledRejection', (e) => console.error('[unhandled]', e && e.message));
