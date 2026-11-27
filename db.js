'use strict';
/* Base de données : SQLite intégré à Node (node:sqlite), sans dépendance externe.
   Fichier local dans DATA_DIR. Si S3_* est configuré (Filebase, Cloudflare R2, etc.), tout est
   répliqué dans ce stockage externe et restauré automatiquement au démarrage : le disque local
   peut donc être effacé (plan gratuit Render) sans perte de données. */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
let db = null;
const SCHEMA = `
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('view','interact','admin')),
    salt TEXT NOT NULL, hash TEXT NOT NULL, created TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, data TEXT NOT NULL, updated TEXT NOT NULL, by TEXT);
  CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY, type TEXT NOT NULL, size INTEGER NOT NULL, data BLOB NOT NULL, created TEXT NOT NULL, by TEXT
  );
  CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`;

/* ---------- stockage externe compatible S3 (signature AWS SigV4, sans dépendance) ---------- */
const E = process.env;
const REMOTE = E.S3_ENDPOINT && E.S3_BUCKET && E.S3_KEY_ID && E.S3_SECRET;
const hmac = (k, d) => crypto.createHmac('sha256', k).update(d).digest();
const sha = (d) => crypto.createHash('sha256').update(d).digest('hex');
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
/* Calcule l'en-tête Authorization. headers : toutes les en-têtes signées (clés en minuscules). */
function sigV4({ method, path: p, query, headers, region, keyId, secret, amzDate, payloadHash }) {
  const day = amzDate.slice(0, 8);
  const names = Object.keys(headers).sort();
  const canonH = names.map((n) => n + ':' + String(headers[n]).trim().replace(/\s+/g, ' ') + '\n').join('');
  const qs = Object.keys(query || {}).sort().map((k) => enc(k) + '=' + enc(query[k])).join('&');
  const canon = [method, p, qs, canonH, names.join(';'), payloadHash].join('\n');
  const scope = day + '/' + region + '/s3/aws4_request';
  const sts = ['AWS4-HMAC-SHA256', amzDate, scope, sha(canon)].join('\n');
  const kS = hmac(hmac(hmac(hmac('AWS4' + secret, day), region), 's3'), 'aws4_request');
  const sig = crypto.createHmac('sha256', kS).update(sts).digest('hex');
  return 'AWS4-HMAC-SHA256 Credential=' + keyId + '/' + scope + ', SignedHeaders=' + names.join(';') + ', Signature=' + sig;
}
const R = REMOTE ? {
  base: E.S3_ENDPOINT.replace(/\/+$/, ''), bucket: E.S3_BUCKET, region: E.S3_REGION || 'us-east-1',
  prefix: (E.S3_PREFIX || 'suivi-verger/').replace(/^\/+/, ''),
  async call(method, key, { body, query, type, meta, list } = {}) {
    const url = new URL(R.base);
    const p = '/' + enc(R.bucket) + '/' + (list ? '' : (R.prefix + key).split('/').map(enc).join('/'));
    const buf = body == null ? Buffer.alloc(0) : Buffer.from(body);
    const amzDate = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
    const h = { host: url.host, 'x-amz-content-sha256': sha(buf), 'x-amz-date': amzDate };
    if (type) h['content-type'] = type;
    if (meta) h['x-amz-meta-type'] = meta;
    const authorization = sigV4({ method, path: p, query, headers: h, region: R.region, keyId: E.S3_KEY_ID, secret: E.S3_SECRET, amzDate, payloadHash: h['x-amz-content-sha256'] });
    const qs = Object.keys(query || {}).sort().map((k) => enc(k) + '=' + enc(query[k])).join('&');
    const r = await fetch(url.origin + p + (qs ? '?' + qs : ''), { method, headers: { ...h, authorization }, body: method === 'PUT' ? buf : undefined, signal: AbortSignal.timeout(60000) });
    return r;
  },
  async put(key, body, type, meta) { const r = await R.call('PUT', key, { body, type, meta }); if (!r.ok) throw new Error('S3 PUT ' + key + ' → ' + r.status + ' ' + (await r.text()).slice(0, 200)); },
  async get(key) { const r = await R.call('GET', key); if (r.status === 404) return null; if (!r.ok) throw new Error('S3 GET ' + key + ' → ' + r.status); return { buf: Buffer.from(await r.arrayBuffer()), meta: r.headers.get('x-amz-meta-type') || (r.headers.get('content-type') || '').split(';')[0] || null }; },
  async del(key) { const r = await R.call('DELETE', key); if (!r.ok && r.status !== 404) throw new Error('S3 DELETE ' + key + ' → ' + r.status); },
  async list(prefix) {
    const out = []; let token = '';
    for (;;) {
      const q2 = { 'list-type': '2', prefix: R.prefix + prefix }; if (token) q2['continuation-token'] = token;
      const r = await R.call('GET', '', { query: q2, list: true });
      if (!r.ok) throw new Error('S3 LIST → ' + r.status + ' ' + (await r.text()).slice(0, 200));
      const x = await r.text();
      for (const m of x.matchAll(/<Key>([^<]+)<\/Key>/g)) out.push(m[1].slice(R.prefix.length));
      const nt = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(x);
      if (!nt) break; token = nt[1].replace(/&amp;/g, '&');
    }
    return out;
  },
} : null;
const now = () => new Date().toISOString();
const rid = () => crypto.randomBytes(16).toString('hex');
const q = (sql) => db.prepare(sql);
const ID_RE = /^[a-f0-9]{32}$/;

function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString('hex'); }


/* ---------- réplication ---------- */
const SY = {
  dirty: false, timer: null, running: null, pendingAssets: new Map(), pendingDels: new Set(), ok: !REMOTE, last: null, lastErr: null,
  touch() { if (!REMOTE) return; SY.dirty = true; SY.schedule(3000); },
  schedule(ms) { if (SY.timer) return; SY.timer = setTimeout(() => { SY.timer = null; SY.run(); }, ms); SY.timer.unref && SY.timer.unref(); },
  asset(id) { if (!REMOTE) return; SY.pendingDels.delete(id); SY.pendingAssets.set(id, 1); SY.schedule(500); },
  unasset(id) { if (!REMOTE) return; SY.pendingAssets.delete(id); SY.pendingDels.add(id); SY.schedule(500); },
  state() {
    return JSON.stringify({ v: 1, date: now(), users: q('SELECT * FROM users').all(), docs: q('SELECT * FROM docs').all(), settings: q('SELECT * FROM settings').all() });
  },
  run() {
    if (!REMOTE || !SY.ok) return Promise.resolve();
    if (SY.running) return SY.running;
    SY.running = (async () => {
      try {
        for (const id of [...SY.pendingAssets.keys()]) {
          const a = q('SELECT type,data FROM assets WHERE id=?').get(id);
          if (a) await R.put('assets/' + id, Buffer.from(a.data), a.type, a.type);
          SY.pendingAssets.delete(id);
        }
        for (const id of [...SY.pendingDels]) { await R.del('assets/' + id); SY.pendingDels.delete(id); }
        if (SY.dirty) { SY.dirty = false; try { await R.put('state.json', SY.state(), 'application/json'); } catch (e) { SY.dirty = true; throw e; } }
        SY.last = now(); SY.lastErr = null;
      } catch (e) {
        SY.lastErr = String(e.message || e); console.error('[sync]', SY.lastErr); SY.schedule(30000);
      } finally { SY.running = null; }
      if (SY.dirty || SY.pendingAssets.size || SY.pendingDels.size) { if (!SY.timer) SY.schedule(1000); }
    })();
    return SY.running;
  },
  async flush() { // appelé à l'arrêt : pousse tout ce qui est en attente
    if (!REMOTE || !SY.ok) return;
    if (SY.timer) { clearTimeout(SY.timer); SY.timer = null; }
    for (let i = 0; i < 3; i++) { await SY.run(); if (!SY.dirty && !SY.pendingAssets.size && !SY.pendingDels.size) break; }
  },
  /* pousse tout (après restauration d'une sauvegarde) */
  async fullPush() {
    if (!REMOTE) return;
    const remote = new Set((await R.list('assets/')).map((k) => k.slice(7)));
    const local = q('SELECT id FROM assets').all().map((r) => r.id);
    for (const id of local) { if (!remote.has(id)) SY.pendingAssets.set(id, 1); remote.delete(id); }
    for (const id of remote) SY.pendingDels.add(id);
    SY.dirty = true; SY.schedule(200);
  },
  /* au démarrage : base locale vide + stockage externe renseigné → on reconstruit */
  async pull() {
    const st = await R.get('state.json');
    if (!st) { console.log('[sync] stockage externe vide : nouvelle installation'); return; }
    const j = JSON.parse(st.buf.toString('utf8'));
    db.exec('BEGIN');
    try {
      for (const r of j.users || []) q('INSERT OR REPLACE INTO users(id,email,name,role,salt,hash,created,active,last_login) VALUES(?,?,?,?,?,?,?,?,?)').run(r.id, r.email, r.name, r.role, r.salt, r.hash, r.created, r.active ?? 1, r.last_login ?? null);
      for (const r of j.docs || []) q('INSERT OR REPLACE INTO docs(path,data,updated,by) VALUES(?,?,?,?)').run(r.path, r.data, r.updated, r.by ?? null);
      for (const r of j.settings || []) q('INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)').run(r.k, r.v);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    const keys = (await R.list('assets/')).filter((k) => ID_RE.test(k.slice(7)));
    let n = 0;
    for (const k of keys) {
      const id = k.slice(7), o = await R.get(k); if (!o) continue;
      q('INSERT OR REPLACE INTO assets(id,type,size,data,created,by) VALUES(?,?,?,?,?,?)').run(id, o.meta || 'application/octet-stream', o.buf.length, o.buf, now(), 'sync'); n++;
    }
    console.log('[sync] restauré depuis le stockage externe : ' + (j.users || []).length + ' utilisateur(s), ' + (j.docs || []).length + ' document(s), ' + n + ' fichier(s)');
  },
};

const S = {
  REMOTE: !!REMOTE, SY,
  async init() {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    db = new DatabaseSync(path.join(DATA_DIR, 'verger.db'));
    db.exec(SCHEMA);
    for (const c of ['active INTEGER NOT NULL DEFAULT 1', 'last_login TEXT']) { try { db.exec('ALTER TABLE users ADD COLUMN ' + c); } catch (e) { /* déjà présent */ } }
    /* garantit un administrateur actif : sinon le plus ancien compte le devient */
    if (q('SELECT COUNT(*) AS n FROM users').get().n > 0 && q("SELECT COUNT(*) AS n FROM users WHERE role='admin' AND active=1").get().n === 0) {
      q("UPDATE users SET role='admin', active=1 WHERE id=(SELECT id FROM users ORDER BY created LIMIT 1)").run();
      console.log('[comptes] aucun administrateur actif : le plus ancien compte est promu administrateur');
    }
    if (REMOTE) {
      const empty = q('SELECT COUNT(*) AS n FROM users').get().n === 0 && q('SELECT COUNT(*) AS n FROM docs').get().n === 0;
      try { if (empty) await SY.pull(); else { SY.dirty = true; await SY.fullPush(); } }
      catch (e) { SY.ok = false; console.error('[sync] ÉCHEC au démarrage — arrêt pour ne pas écraser les données externes :', e.message); throw e; }
      SY.ok = true;
    } else console.log('[sync] aucun stockage externe configuré : les données restent sur le disque local');
  },
  flush: () => SY.flush(),
  secret() {
    if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
    let r = q('SELECT v FROM settings WHERE k=?').get('secret');
    if (!r) { const v = crypto.randomBytes(32).toString('hex'); q('INSERT INTO settings(k,v) VALUES(?,?)').run('secret', v); SY.touch(); return v; }
    return r.v;
  },
  countUsers() { return q('SELECT COUNT(*) AS n FROM users').get().n; },
  listUsers() { return q('SELECT id,email,name,role,created,active,last_login FROM users ORDER BY created').all(); },
  getUser(id) { return q('SELECT id,email,name,role FROM users WHERE id=? AND active=1').get(id) || null; },
  getUserAny(id) { return q('SELECT id,email,name,role,active FROM users WHERE id=?').get(id) || null; },
  touchLogin(id) { q('UPDATE users SET last_login=? WHERE id=?').run(now(), id); SY.touch(); },
  countActiveAdmins() { return q("SELECT COUNT(*) AS n FROM users WHERE role='admin' AND active=1").get().n; },
  createUser({ email, name, role, password }) {
    const salt = crypto.randomBytes(16).toString('hex'), id = rid();
    q('INSERT INTO users(id,email,name,role,salt,hash,created) VALUES(?,?,?,?,?,?,?)')
      .run(id, email.toLowerCase(), name, role, salt, hashPw(password, salt), now());
    SY.touch(); return id;
  },
  checkLogin(email, password) {
    const u = q('SELECT * FROM users WHERE email=?').get(String(email || '').toLowerCase());
    const salt = u ? u.salt : '00'.repeat(16);
    const h = hashPw(String(password || ''), salt);
    if (!u) return null;
    const a = Buffer.from(h, 'hex'), b = Buffer.from(u.hash, 'hex');
    if (!(a.length === b.length && crypto.timingSafeEqual(a, b))) return null;
    return u.active ? { id: u.id, email: u.email, name: u.name, role: u.role } : { disabled: true };
  },
  updateUser(id, { name, email, role, password, active }) {
    if (email) q('UPDATE users SET email=? WHERE id=?').run(email.toLowerCase(), id);
    if (active !== undefined && active !== null) q('UPDATE users SET active=? WHERE id=?').run(active ? 1 : 0, id);
    if (name) q('UPDATE users SET name=? WHERE id=?').run(name, id);
    if (role) q('UPDATE users SET role=? WHERE id=?').run(role, id);
    if (password) { const salt = crypto.randomBytes(16).toString('hex'); q('UPDATE users SET salt=?, hash=? WHERE id=?').run(salt, hashPw(password, salt), id); }
    SY.touch();
  },
  deleteUser(id) { q('DELETE FROM users WHERE id=?').run(id); SY.touch(); },
  countAdmins() { return q("SELECT COUNT(*) AS n FROM users WHERE role='admin'").get().n; },

  allDocs() { const o = {}; for (const r of q('SELECT path,data FROM docs').all()) o[r.path] = JSON.parse(r.data); return o; },
  setDoc(p, data, by) { q('INSERT INTO docs(path,data,updated,by) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data, updated=excluded.updated, by=excluded.by').run(p, JSON.stringify(data), now(), by || null); if (by !== 'restore') SY.touch(); },
  delDoc(p) { q('DELETE FROM docs WHERE path=?').run(p); SY.touch(); },

  putAsset(type, buf, by) { const id = rid(); q('INSERT INTO assets(id,type,size,data,created,by) VALUES(?,?,?,?,?,?)').run(id, type, buf.length, buf, now(), by || null); SY.asset(id); return id; },
  getAsset(id) { return q('SELECT type,size,data FROM assets WHERE id=?').get(id) || null; },
  delAsset(id) { const ok = q('DELETE FROM assets WHERE id=?').run(id).changes > 0; if (ok) SY.unasset(id); return ok; },
  usage() { const r = q('SELECT COUNT(*) AS n, COALESCE(SUM(size),0) AS b FROM assets').get(); return { files: r.n, bytes: r.b }; },

  backup() {
    const assets = {};
    for (const r of q('SELECT id,type,data FROM assets').all()) assets[r.id] = { type: r.type, b64: Buffer.from(r.data).toString('base64') };
    return { v: 2, date: now(), docs: S.allDocs(), assets };
  },
  restore(j) {
    db.exec('BEGIN');
    try {
      db.exec('DELETE FROM docs; DELETE FROM assets;');
      for (const [p, d] of Object.entries(j.docs || {})) S.setDoc(p, d, 'restore');
      for (const [id, a] of Object.entries(j.assets || {})) { const b = Buffer.from(a.b64, 'base64'); q('INSERT INTO assets(id,type,size,data,created,by) VALUES(?,?,?,?,?,?)').run(id, a.type, b.length, b, now(), 'restore'); }
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    SY.fullPush().catch((e) => console.error('[sync]', e.message));
  },
};
module.exports = S;
