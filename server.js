'use strict';
/* Suivi Verger : serveur Node sans dépendance externe (http + SQLite intégré). */
const http = require('http');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const db = require('./db');

const PORT = parseInt(process.env.PORT, 10) || 3000;
const PUBLIC = path.join(__dirname, 'public');
let SECRET = null;
const SESSION_DAYS = 30;
const ROLES = ['view', 'interact', 'admin'];
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8' };
const IMG_TYPES = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://*.openstreetmap.org https://*.google.com https://*.googleusercontent.com https://*.gstatic.com; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/* ---------- utilitaires ---------- */
const b64u = (b) => Buffer.from(b).toString('base64url');
function sign(s) { return crypto.createHmac('sha256', SECRET).update(s).digest('base64url'); }
function makeToken(uid) { const body = uid + '.' + (Date.now() + SESSION_DAYS * 864e5); return body + '.' + sign(body); }
function readToken(t) {
  const p = String(t || '').split('.');
  if (p.length !== 3) return null;
  const body = p[0] + '.' + p[1], ok = sign(body), a = Buffer.from(ok), b = Buffer.from(p[2]);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  if (Number(p[1]) < Date.now()) return null;
  return p[0];
}
function cookies(req) { const o = {}; String(req.headers.cookie || '').split(';').forEach((c) => { const i = c.indexOf('='); if (i > 0) o[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim()); }); return o; }
function userOf(req) { const id = readToken(cookies(req).sv); return id ? db.getUser(id) : null; }
function secure(req) { return req.headers['x-forwarded-proto'] === 'https' || !!req.socket.encrypted; }
function setCookie(req, res, val, maxAge) { res.setHeader('Set-Cookie', 'sv=' + encodeURIComponent(val) + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + maxAge + (secure(req) ? '; Secure' : '')); }
function headers(res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(self), camera=(), microphone=()');
  res.setHeader('Strict-Transport-Security', 'max-age=15552000');
}
function json(res, code, obj) { const b = Buffer.from(JSON.stringify(obj)); res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' }); res.end(b); }
function err(res, code, msg, c) { json(res, code, { error: msg, code: c || 'error' }); }
function body(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => { n += c.length; if (n > limit) { reject(Object.assign(new Error('too_large'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function jbody(req, limit) { try { const b = await body(req, limit || 2e6); return b.length ? JSON.parse(b.toString('utf8')) : {}; } catch (e) { if (e.status) throw e; throw Object.assign(new Error('bad_json'), { status: 400 }); } }

const fails = new Map();
function tooMany(ip) { const a = (fails.get(ip) || []).filter((t) => Date.now() - t < 15 * 60e3); fails.set(ip, a); return a.length >= 10; }
function fail(ip) { const a = fails.get(ip) || []; a.push(Date.now()); fails.set(ip, a); }
const ipOf = (req) => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

const validPath = (p) => typeof p === 'string' && /^[A-Za-z0-9_\-./]{1,200}$/.test(p) && !p.includes('..') && !p.startsWith('/') && !p.endsWith('/');
function canWrite(user, p) {
  if (!user || user.role === 'view') return false;
  if (p.startsWith('config/')) return p === 'config/counters' ? true : user.role === 'admin';
  return true;
}
const validEmail = (e) => typeof e === 'string' && e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const cleanName = (n) => String(n || '').trim().slice(0, 60);

/* ---------- temps réel (SSE) ---------- */
const clients = new Set();
function broadcast(p, d) { const msg = 'data: ' + JSON.stringify({ p, d }) + '\n\n'; for (const c of clients) { try { c.write(msg); } catch (e) { clients.delete(c); } } }
setInterval(() => { for (const c of clients) { try { c.write(': ping\n\n'); } catch (e) { clients.delete(c); } } }, 25000).unref();

/* ---------- verrous courts (numérotation) ---------- */
const leases = new Map();
function acquire(p, holder, ttl) {
  const l = leases.get(p), t = Date.now();
  if (!l || l.exp < t || l.holder === holder) { leases.set(p, { holder, exp: t + Math.min(Math.max(ttl || 4000, 500), 15000) }); return true; }
  return false;
}

/* ---------- routes API ---------- */
async function api(req, res, url) {
  const m = req.method, u = userOf(req), ip = ipOf(req);
  if (m !== 'GET' && m !== 'HEAD' && req.headers['x-requested-with'] !== 'verger') return err(res, 403, 'Requête refusée.', 'csrf');

  if (url.pathname === '/api/me' && m === 'GET') return json(res, 200, { user: u, needsSetup: db.countUsers() === 0 });

  if (url.pathname === '/api/setup' && m === 'POST') {
    if (db.countUsers() > 0) return err(res, 403, 'Déjà configuré.', 'forbidden');
    const b = await jbody(req);
    if (!validEmail(b.email) || String(b.password || '').length < 8 || !cleanName(b.name)) return err(res, 400, 'Nom, e-mail valide et mot de passe d’au moins 8 caractères requis.', 'invalid');
    const id = db.createUser({ email: b.email, name: cleanName(b.name), role: 'admin', password: b.password });
    db.touchLogin(id);
    setCookie(req, res, makeToken(id), SESSION_DAYS * 86400);
    return json(res, 200, { user: db.getUser(id) });
  }
  if (url.pathname === '/api/login' && m === 'POST') {
    if (tooMany(ip)) return err(res, 429, 'Trop de tentatives. Réessayez dans 15 minutes.', 'rate_limited');
    const b = await jbody(req), r = db.checkLogin(b.email, b.password);
    if (r && r.disabled) { fail(ip); return err(res, 403, 'Ce compte est désactivé. Contactez l’administrateur.', 'disabled'); }
    if (!r) { fail(ip); return err(res, 401, 'E-mail ou mot de passe incorrect.', 'bad_login'); }
    db.touchLogin(r.id);
    setCookie(req, res, makeToken(r.id), SESSION_DAYS * 86400);
    return json(res, 200, { user: { id: r.id, email: r.email, name: r.name, role: r.role } });
  }
  if (url.pathname === '/api/logout' && m === 'POST') { setCookie(req, res, '', 0); return json(res, 200, { ok: true }); }

  if (!u) return err(res, 401, 'Connexion requise.', 'unauthenticated');

  if (url.pathname === '/api/state' && m === 'GET') {
    const raw = Buffer.from(JSON.stringify({ docs: db.allDocs(), usage: db.usage() }));
    const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
    if (/\bgzip\b/.test(req.headers['accept-encoding'] || '')) { const z = zlib.gzipSync(raw); h['Content-Encoding'] = 'gzip'; h['Content-Length'] = z.length; res.writeHead(200, h); return res.end(z); }
    h['Content-Length'] = raw.length; res.writeHead(200, h); return res.end(raw);
  }
  if (url.pathname === '/api/events' && m === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.write('retry: 3000\n\n'); clients.add(res); req.on('close', () => clients.delete(res)); return;
  }
  if (url.pathname === '/api/doc') {
    if (m === 'PUT') {
      const b = await jbody(req, 4e6);
      if (!validPath(b.p) || b.d === null || typeof b.d !== 'object') return err(res, 400, 'Document invalide.', 'invalid');
      if (!canWrite(u, b.p)) return err(res, 403, 'Action non autorisée pour votre rôle.', 'not_granted');
      db.setDoc(b.p, b.d, u.id); broadcast(b.p, b.d); return json(res, 200, { ok: true });
    }
    if (m === 'DELETE') {
      const p = url.searchParams.get('p');
      if (!validPath(p)) return err(res, 400, 'Chemin invalide.', 'invalid');
      if (!canWrite(u, p)) return err(res, 403, 'Action non autorisée pour votre rôle.', 'not_granted');
      db.delDoc(p); broadcast(p, null); return json(res, 200, { ok: true });
    }
  }
  if (url.pathname === '/api/acquire' && m === 'POST') {
    const b = await jbody(req);
    if (!validPath(b.p) || !canWrite(u, b.p)) return err(res, 403, 'Action non autorisée.', 'not_granted');
    return json(res, 200, { acquired: acquire(b.p, String(b.holder || '').slice(0, 40), b.ttlMs) });
  }
  if (url.pathname === '/api/asset') {
    if (!u || u.role === 'view') return err(res, 403, 'Action non autorisée pour votre rôle.', 'not_granted');
    if (m === 'POST') {
      const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (!IMG_TYPES.includes(type)) return err(res, 415, 'Seules les images JPEG, PNG, WebP ou GIF sont acceptées.', 'bad_type');
      const buf = await body(req, 25e6);
      if (!buf.length) return err(res, 400, 'Fichier vide.', 'invalid');
      const id = db.putAsset(type, buf, u.id);
      return json(res, 200, { id, url: '/_blob/' + id, sizeBytes: buf.length, contentType: type });
    }
    if (m === 'DELETE') { const id = url.searchParams.get('id'); if (!/^[a-f0-9]{32}$/.test(id || '')) return err(res, 400, 'Identifiant invalide.', 'invalid'); return json(res, 200, { deleted: db.delAsset(id) }); }
  }
  if (url.pathname === '/api/users') {
    if (u.role !== 'admin') return err(res, 403, 'Réservé aux administrateurs.', 'not_granted');
    if (m === 'GET') return json(res, 200, { users: db.listUsers() });
    if (m === 'POST') {
      const b = await jbody(req);
      if (!validEmail(b.email) || String(b.password || '').length < 8 || !cleanName(b.name) || !ROLES.includes(b.role)) return err(res, 400, 'Nom, e-mail valide, rôle et mot de passe d’au moins 8 caractères requis.', 'invalid');
      try { db.createUser({ email: b.email, name: cleanName(b.name), role: b.role, password: b.password }); } catch (e) { return err(res, 409, 'Cet e-mail existe déjà.', 'exists'); }
      return json(res, 200, { users: db.listUsers() });
    }
  }
  const um = url.pathname.match(/^\/api\/users\/([a-f0-9]{32})$/);
  if (um) {
    if (u.role !== 'admin') return err(res, 403, 'Réservé aux administrateurs.', 'not_granted');
    const target = db.getUserAny(um[1]); if (!target) return err(res, 404, 'Utilisateur introuvable.', 'not_found');
    if (m === 'PATCH') {
      const b = await jbody(req);
      if (b.role && !ROLES.includes(b.role)) return err(res, 400, 'Rôle invalide.', 'invalid');
      if (b.password && String(b.password).length < 8) return err(res, 400, 'Mot de passe : 8 caractères minimum.', 'invalid');
      if (b.email !== undefined && !validEmail(b.email)) return err(res, 400, 'Adresse e-mail invalide.', 'invalid');
      if (b.name !== undefined && !cleanName(b.name)) return err(res, 400, 'Le nom ne peut pas être vide.', 'invalid');
      const demote = target.role === 'admin' && b.role && b.role !== 'admin', disable = b.active === false && target.active;
      if (target.id === u.id && (demote || disable)) return err(res, 400, 'Vous ne pouvez pas retirer vos propres droits ni désactiver votre compte.', 'self');
      if (target.role === 'admin' && target.active && (demote || disable) && db.countActiveAdmins() <= 1) return err(res, 400, 'Il doit rester au moins un administrateur actif.', 'last_admin');
      try { db.updateUser(target.id, { name: b.name !== undefined ? cleanName(b.name) : undefined, email: b.email, role: b.role, password: b.password, active: b.active === undefined ? undefined : !!b.active }); }
      catch (e) { return err(res, 409, 'Cet e-mail existe déjà.', 'exists'); }
      return json(res, 200, { users: db.listUsers() });
    }
    if (m === 'DELETE') {
      if (target.id === u.id) return err(res, 400, 'Vous ne pouvez pas supprimer votre propre compte.', 'self');
      if (target.role === 'admin' && target.active && db.countActiveAdmins() <= 1) return err(res, 400, 'Il doit rester au moins un administrateur actif.', 'last_admin');
      db.deleteUser(target.id); return json(res, 200, { users: db.listUsers() });
    }
  }
  if (url.pathname === '/api/sync' && (m === 'GET' || m === 'POST')) {
    if (u.role !== 'admin') return err(res, 403, 'Réservé aux administrateurs.', 'not_granted');
    if (m === 'GET') return json(res, 200, db.syncStatus());
    try { await db.flush(); return json(res, 200, { ...db.syncStatus(), verify: await db.syncVerify() }); } catch (e) { return json(res, 200, { ...db.syncStatus(), verifyError: String(e.message || e) }); }
  }
  if (url.pathname === '/api/backup' && m === 'GET') {
    if (u.role !== 'admin') return err(res, 403, 'Réservé aux administrateurs.', 'not_granted');
    const b = Buffer.from(JSON.stringify(db.backup()));
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="sauvegarde_verger_' + new Date().toISOString().slice(0, 10) + '.json"', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
    return res.end(b);
  }
  if (url.pathname === '/api/restore' && m === 'POST') {
    if (u.role !== 'admin') return err(res, 403, 'Réservé aux administrateurs.', 'not_granted');
    const j = await jbody(req, 400e6);
    if (!j || typeof j.docs !== 'object') return err(res, 400, 'Sauvegarde illisible.', 'invalid');
    db.restore(j); for (const c of clients) { try { c.write('data: {"reload":true}\n\n'); } catch (e) { /* ignoré */ } }
    return json(res, 200, { ok: true });
  }
  return err(res, 404, 'Introuvable.', 'not_found');
}

/* ---------- fichiers ---------- */
function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.pathname);
  if (p === '/') p = '/index.html';
  const f = path.normalize(path.join(PUBLIC, p));
  if (!f.startsWith(PUBLIC + path.sep) && f !== PUBLIC) { res.writeHead(403); return res.end(); }
  fs.stat(f, (e, st) => {
    if (e || !st.isFile()) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Introuvable'); }
    const ext = path.extname(f).toLowerCase();
    const h = { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600' };
    const raw = fs.readFileSync(f);
    if (/\bgzip\b/.test(req.headers['accept-encoding'] || '') && /^(\.html|\.js|\.css|\.json|\.svg)$/.test(ext)) { const z = zlib.gzipSync(raw); h['Content-Encoding'] = 'gzip'; h['Content-Length'] = z.length; res.writeHead(200, h); return res.end(z); }
    h['Content-Length'] = raw.length; res.writeHead(200, h); res.end(raw);
  });
}

const server = http.createServer(async (req, res) => {
  headers(res);
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname.startsWith('/_blob/')) {
      if (!userOf(req)) { res.writeHead(401); return res.end(); }
      const id = url.pathname.slice(7), a = /^[a-f0-9]{32}$/.test(id) ? db.getAsset(id) : null;
      if (!a) { res.writeHead(404); return res.end(); }
      const buf = Buffer.from(a.data);
      res.writeHead(200, { 'Content-Type': a.type, 'Content-Length': buf.length, 'Cache-Control': 'private, max-age=31536000, immutable', 'Content-Security-Policy': "default-src 'none'; sandbox" });
      return res.end(buf);
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    return serveStatic(req, res, url);
  } catch (e) {
    if (!res.headersSent) err(res, e.status || 500, e.status ? 'Requête refusée.' : 'Erreur du serveur.', e.message);
    if (!e.status) console.error(e);
  }
});
server.requestTimeout = 120000;
db.init().then(() => {
  SECRET = db.secret();
  server.listen(PORT, '0.0.0.0', () => console.log('Suivi Verger prêt sur le port ' + PORT));
}).catch((e) => { console.error(e); process.exit(1); });
let stopping = false;
async function stop() {
  if (stopping) return; stopping = true;
  server.close();
  try { await Promise.race([db.flush(), new Promise((r) => setTimeout(r, 20000))]); } catch (e) { console.error(e); }
  process.exit(0);
}
process.on('SIGTERM', stop); process.on('SIGINT', stop);
