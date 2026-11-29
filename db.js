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


/* ---------- réplication : un objet distant par enregistrement ----------
   docs/<hash>.json, users/<hash>.json, settings/<hash>.json, assets/<id>.
   Chaque modification n'envoie QUE l'enregistrement touché : une instance en retard ne peut donc pas
   écraser les données écrites par une autre. */
const hid = (s) => crypto.createHash('sha1').update(String(s)).digest('hex');
const KEY = { docs: (p) => 'docs/' + hid(p) + '.json', users: (id) => 'users/' + hid(id) + '.json', settings: (k) => 'settings/' + hid(k) + '.json' };
async function pool(items, fn, n = 6) { let i = 0; const errs = []; await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) { const it = items[i++]; try { await fn(it); } catch (e) { errs.push(e); } } })); if (errs.length) throw errs[0]; }
const SY = {
  ok: !REMOTE, last: null, lastErr: null, fails: 0, timer: null, running: null, boot: null,
  q: { docs: new Map(), users: new Map(), settings: new Map(), assets: new Map() }, // id -> version (>0 = à envoyer, <0 = à supprimer)
  mark(kind, id, del) { if (!REMOTE) return; const m = SY.q[kind]; const v = Math.abs(m.get(id) || 0) + 1; m.set(id, del ? -v : v); SY.schedule(1500); },
  doc(p) { SY.mark('docs', p); }, undoc(p) { SY.mark('docs', p, true); },
  user(id) { SY.mark('users', id); }, unuser(id) { SY.mark('users', id, true); },
  setting(k) { SY.mark('settings', k); },
  asset(id) { SY.mark('assets', id); }, unasset(id) { SY.mark('assets', id, true); },
  pending() { let n = 0; for (const m of Object.values(SY.q)) n += m.size; return n; },
  counts() { const o = {}; for (const [k, m] of Object.entries(SY.q)) o[k] = m.size; return o; },
  schedule(ms) { if (SY.timer) return; SY.timer = setTimeout(() => { SY.timer = null; SY.run(); }, ms); SY.timer.unref && SY.timer.unref(); },
  async sendOne(kind, id, v) {
    const m = SY.q[kind];
    if (v < 0) { await R.del(kind === 'assets' ? 'assets/' + id : KEY[kind](id)); }
    else if (kind === 'docs') { const r = q('SELECT path,data,updated,by FROM docs WHERE path=?').get(id); if (r) await R.put(KEY.docs(id), JSON.stringify(r), 'application/json'); else await R.del(KEY.docs(id)); }
    else if (kind === 'users') { const r = q('SELECT * FROM users WHERE id=?').get(id); if (r) await R.put(KEY.users(id), JSON.stringify(r), 'application/json'); else await R.del(KEY.users(id)); }
    else if (kind === 'settings') { const r = q('SELECT k,v FROM settings WHERE k=?').get(id); if (r) await R.put(KEY.settings(id), JSON.stringify(r), 'application/json'); }
    else if (kind === 'assets') { const a = q('SELECT type,data FROM assets WHERE id=?').get(id); if (a) await R.put('assets/' + id, Buffer.from(a.data), a.type, a.type); else await R.del('assets/' + id); }
    if (m.get(id) === v) m.delete(id); // inchangé depuis l'envoi : terminé
  },
  run() {
    if (!REMOTE || !SY.ok) return Promise.resolve();
    if (SY.running) return SY.running;
    SY.running = (async () => {
      let err = null;
      try {
        for (const kind of ['assets', 'docs', 'users', 'settings']) {
          const items = [...SY.q[kind].entries()];
          if (items.length) await pool(items, ([id, v]) => SY.sendOne(kind, id, v));
        }
      } catch (e) { err = e; }
      SY.running = null;
      if (err) { SY.fails++; SY.lastErr = String(err.message || err); console.error('[sync]', SY.lastErr); SY.schedule(Math.min(60000, 5000 * SY.fails)); }
      else { SY.fails = 0; SY.lastErr = null; SY.last = now(); if (SY.pending()) SY.schedule(500); }
    })();
    return SY.running;
  },
  async flush() { // à l'arrêt : pousse tout ce qui est en attente
    if (!REMOTE || !SY.ok) return;
    if (SY.timer) { clearTimeout(SY.timer); SY.timer = null; }
    for (let i = 0; i < 4 && SY.pending(); i++) await SY.run();
  },
  /* marque tout pour envoi ; prune : supprime à distance ce qui n'existe plus ici */
  async markAll(prune) {
    for (const r of q('SELECT path FROM docs').all()) SY.doc(r.path);
    for (const r of q('SELECT id FROM users').all()) SY.user(r.id);
    for (const r of q('SELECT k FROM settings').all()) SY.setting(r.k);
    for (const r of q('SELECT id FROM assets').all()) SY.asset(r.id);
    if (prune) {
      const keep = { docs: new Set(q('SELECT path FROM docs').all().map((r) => KEY.docs(r.path))), assets: new Set(q('SELECT id FROM assets').all().map((r) => 'assets/' + r.id)) };
      for (const k of await R.list('docs/')) if (!keep.docs.has(k)) await R.del(k);
      for (const k of await R.list('assets/')) if (!keep.assets.has(k)) await R.del(k);
    }
  },
  /* démarrage : fusionne le stockage externe dans la base locale (sans jamais rien supprimer) */
  async pull() {
    const [dk, uk, sk, ak] = await Promise.all(['docs/', 'users/', 'settings/', 'assets/'].map((p) => R.list(p)));
    const info = { docs: 0, users: 0, assets: 0, legacy: false };
    if (!dk.length && !uk.length) { // ancien format : un seul fichier state.json
      const st = await R.get('state.json');
      if (st) {
        const j = JSON.parse(st.buf.toString('utf8')); info.legacy = true;
        db.exec('BEGIN');
        try {
          for (const r of j.users || []) q('INSERT OR REPLACE INTO users(id,email,name,role,salt,hash,created,active,last_login) VALUES(?,?,?,?,?,?,?,?,?)').run(r.id, r.email, r.name, r.role, r.salt, r.hash, r.created, r.active ?? 1, r.last_login ?? null);
          for (const r of j.docs || []) q('INSERT OR REPLACE INTO docs(path,data,updated,by) VALUES(?,?,?,?)').run(r.path, r.data, r.updated, r.by ?? null);
          for (const r of j.settings || []) q('INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)').run(r.k, r.v);
          db.exec('COMMIT');
        } catch (e) { db.exec('ROLLBACK'); throw e; }
        info.docs = (j.docs || []).length; info.users = (j.users || []).length;
        await SY.markAll(false); // réécrit tout dans le nouveau format (state.json est conservé tel quel)
      }
    }
    const docs = [], users = [], sets = [];
    await pool(dk, async (k) => { const o = await R.get(k); if (o) docs.push(JSON.parse(o.buf.toString('utf8'))); }, 8);
    await pool(uk, async (k) => { const o = await R.get(k); if (o) users.push(JSON.parse(o.buf.toString('utf8'))); }, 8);
    await pool(sk, async (k) => { const o = await R.get(k); if (o) sets.push(JSON.parse(o.buf.toString('utf8'))); }, 8);
    db.exec('BEGIN');
    try {
      for (const r of docs) {
        const l = q('SELECT updated FROM docs WHERE path=?').get(r.path);
        if (!l || String(r.updated) > String(l.updated)) { q('INSERT OR REPLACE INTO docs(path,data,updated,by) VALUES(?,?,?,?)').run(r.path, r.data, r.updated, r.by ?? null); info.docs++; }
        else if (String(r.updated) < String(l.updated)) SY.doc(r.path);
      }
      for (const r of users) { if (!q('SELECT id FROM users WHERE id=?').get(r.id)) { q('INSERT OR REPLACE INTO users(id,email,name,role,salt,hash,created,active,last_login) VALUES(?,?,?,?,?,?,?,?,?)').run(r.id, r.email, r.name, r.role, r.salt, r.hash, r.created, r.active ?? 1, r.last_login ?? null); info.users++; } }
      for (const r of sets) q('INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)').run(r.k, r.v);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    // éléments présents ici mais pas (encore) à distance : on les envoie
    const rd = new Set(dk), ru = new Set(uk);
    for (const r of q('SELECT path FROM docs').all()) if (!rd.has(KEY.docs(r.path))) SY.doc(r.path);
    for (const r of q('SELECT id FROM users').all()) if (!ru.has(KEY.users(r.id))) SY.user(r.id);
    const ra = new Set(ak.filter((k) => ID_RE.test(k.slice(7))).map((k) => k.slice(7))), la = new Set(q('SELECT id FROM assets').all().map((r) => r.id));
    await pool([...ra].filter((id) => !la.has(id)), async (id) => { const o = await R.get('assets/' + id); if (!o) return; q('INSERT OR REPLACE INTO assets(id,type,size,data,created,by) VALUES(?,?,?,?,?,?)').run(id, o.meta || 'application/octet-stream', o.buf.length, o.buf, now(), 'sync'); info.assets++; }, 6);
    for (const id of la) if (!ra.has(id)) SY.asset(id);
    SY.boot = info;
    console.log('[sync] démarrage : ' + info.docs + ' document(s), ' + info.users + ' compte(s), ' + info.assets + ' fichier(s) récupérés' + (info.legacy ? ' (ancien format converti)' : '') + ' ; ' + SY.pending() + ' à renvoyer');
  },
  status() {
    return { configured: !!REMOTE, ok: SY.ok, last: SY.last, error: SY.lastErr, pending: SY.counts(), pendingTotal: SY.pending(), boot: SY.boot,
      local: { docs: q('SELECT COUNT(*) AS n FROM docs').get().n, users: q('SELECT COUNT(*) AS n FROM users').get().n, assets: q('SELECT COUNT(*) AS n FROM assets').get().n } };
  },
  async verify() {
    if (!REMOTE) return { configured: false };
    const [dk, uk, ak] = await Promise.all(['docs/', 'users/', 'assets/'].map((p) => R.list(p)));
    const ld = q('SELECT path FROM docs').all().map((r) => KEY.docs(r.path)), la = q('SELECT id FROM assets').all().map((r) => 'assets/' + r.id);
    const rd = new Set(dk), ra = new Set(ak);
    return { configured: true, remote: { docs: dk.length, users: uk.length, assets: ak.length }, local: { docs: ld.length, assets: la.length },
      missingRemote: { docs: ld.filter((k) => !rd.has(k)).length, assets: la.filter((k) => !ra.has(k)).length }, pending: SY.pending() };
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
      try { await SY.pull(); }
      catch (e) { SY.ok = false; console.error('[sync] ÉCHEC au démarrage — arrêt pour ne pas repartir d’une base vide :', e.message); throw e; }
      SY.ok = true;
    } else console.log('[sync] ATTENTION : aucun stockage externe configuré (S3_*) — les données seront PERDUES au redémarrage sur un hébergement sans disque durable.');
  },
  flush: () => SY.flush(),
  syncStatus: () => SY.status(),
  syncVerify: () => SY.verify(),
  secret() {
    if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
    let r = q('SELECT v FROM settings WHERE k=?').get('secret');
    if (!r) { const v = crypto.randomBytes(32).toString('hex'); q('INSERT INTO settings(k,v) VALUES(?,?)').run('secret', v); SY.setting('secret'); return v; }
    return r.v;
  },
  countUsers() { return q('SELECT COUNT(*) AS n FROM users').get().n; },
  listUsers() { return q('SELECT id,email,name,role,created,active,last_login FROM users ORDER BY created').all(); },
  getUser(id) { return q('SELECT id,email,name,role FROM users WHERE id=? AND active=1').get(id) || null; },
  getUserAny(id) { return q('SELECT id,email,name,role,active FROM users WHERE id=?').get(id) || null; },
  touchLogin(id) { q('UPDATE users SET last_login=? WHERE id=?').run(now(), id); SY.user(id); },
  countActiveAdmins() { return q("SELECT COUNT(*) AS n FROM users WHERE role='admin' AND active=1").get().n; },
  createUser({ email, name, role, password }) {
    const salt = crypto.randomBytes(16).toString('hex'), id = rid();
    q('INSERT INTO users(id,email,name,role,salt,hash,created) VALUES(?,?,?,?,?,?,?)')
      .run(id, email.toLowerCase(), name, role, salt, hashPw(password, salt), now());
    SY.user(id); return id;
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
    SY.user(id);
  },
  deleteUser(id) { q('DELETE FROM users WHERE id=?').run(id); SY.unuser(id); },
  countAdmins() { return q("SELECT COUNT(*) AS n FROM users WHERE role='admin'").get().n; },

  allDocs() { const o = {}; for (const r of q('SELECT path,data FROM docs').all()) o[r.path] = JSON.parse(r.data); return o; },
  setDoc(p, data, by) { q('INSERT INTO docs(path,data,updated,by) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data, updated=excluded.updated, by=excluded.by').run(p, JSON.stringify(data), now(), by || null); if (by !== 'restore') SY.doc(p); },
  delDoc(p) { q('DELETE FROM docs WHERE path=?').run(p); SY.undoc(p); },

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
    SY.markAll(true).catch((e) => console.error('[sync]', e.message));
  },
};
module.exports = S;
