// fd13-worker.js — the API for the Fire District 13 Crew app (https://crew.clarkfire13.org).
// Cloudflare deploys this file when it changes in the repository (Workers Builds, workers/api/wrangler.jsonc).
//
// RULES THIS FILE KEEPS (see 00-START-HERE-how-we-build.md and SECURITY.md in this repository)
//  * Every request needs a sign-in token from ncems-id, made for app "fd13". The token says who the person is.
//    What the person may do comes only from this app's own database.
//  * A person is known by their Microsoft id (oid). A valid token does not make a person a member: an
//    administrator links the Microsoft account to a person record first.
//  * Tokens from a shared computer (shared: true) are refused on every route except the attendance routes.
//    There are no attendance routes yet, so they are refused everywhere.
//  * Administrator routes also need a Microsoft sign-in on that device in the last 30 days.
//  * The name on every record comes from the token or the database, never from the request body.
//  * Nothing is deleted. Every write adds a row to audit_log: who, when, what, before and after.
//  * The Worker creates its own tables. A deploy never needs a manual database step.
//  * CORS: only the app's own address.
//
// No secrets are in this file. ADMIN_OIDS (a Cloudflare variable) names the first administrator(s).

const VERSION = '0.2.0';
const APP = 'fd13';
const ORIGINS = ['https://crew.clarkfire13.org'];
const LEVELS = ['basic', 'super', 'chief'];
const SHIFTS = ['A', 'B', 'C', 'X', 'Y'];
const AGENCIES = ['CCFD13', 'NCEMS', 'both'];
const MEMBER_TYPES = ['career', 'volunteer', 'probationary', 'other'];
const STATUSES = ['active', 'inactive', 'archived'];

// ---------------------------------------------------------------- sign-in token (ncems-id) ----------
// Same checks as ncems-id-verify.js v1.1.0 (ncemsderek/ncems-ot, signin/). The public key comes from ncems-id
// through the service binding (env.ID), never over the internet. The pinned key is ncems-id's public key.
const PINNED = [{ kty: 'EC', crv: 'P-256', kid: 'e3464ee6832284cd', x: 'aDcWmgqqXPu43D036vYAiAvXDsem_oQCYTtxEx0RhNQ', y: 'rNfzG5BljrgMtjY1C6QdUlu0ZWrDkAi5RA1PFaFrTtM' }];
let fetchedKeys = { at: 0, keys: [] };

function fail(code, msg) { const e = new Error(msg || code); e.code = code; return e; }
function b64uBytes(s) { s = String(s || '').replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
const b64uJson = s => JSON.parse(new TextDecoder().decode(b64uBytes(s)));

async function findKey(kid, env) {
  let k = PINNED.concat(fetchedKeys.keys).find(x => x.kid === kid);
  if (!k && env.ID && Date.now() - fetchedKeys.at > 300000) {
    fetchedKeys.at = Date.now();
    try { const r = await env.ID.fetch('https://ncems-id/keys'); if (r.ok) { const j = await r.json(); fetchedKeys.keys = Array.isArray(j.keys) ? j.keys : []; k = fetchedKeys.keys.find(x => x.kid === kid); } } catch (e) {}
  }
  return k && k.kty === 'EC' && k.crv === 'P-256' && !k.d ? k : null;
}

async function verifyToken(request, env, opts) {
  const h = request.headers.get('Authorization') || '';
  if (!h.startsWith('Bearer ')) throw fail('no-token', 'Sign in.');
  const token = h.slice(7);
  if (!token || token.length > 4000) throw fail('no-token', 'Sign in.');
  const parts = token.split('.'); if (parts.length !== 3) throw fail('bad-token');
  let hd, p; try { hd = b64uJson(parts[0]); p = b64uJson(parts[1]); } catch (e) { throw fail('bad-token'); }
  if (!hd || hd.alg !== 'ES256' || typeof hd.kid !== 'string' || !p || typeof p !== 'object') throw fail('bad-token');
  const k = await findKey(hd.kid, env); if (!k) throw fail('unknown-key');
  let ok = false;
  try { const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: k.x, y: k.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, b64uBytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])); } catch (e) { ok = false; }
  if (!ok) throw fail('bad-signature');
  const now = Math.floor(Date.now() / 1000);
  if (p.iss !== 'ncems-id') throw fail('bad-token');
  if (p.aud !== APP) throw fail('wrong-app');
  if (!(typeof p.exp === 'number' && p.exp > now)) throw fail('expired', 'Sign in again.');
  if (typeof p.iat === 'number' && p.iat > now + 60) throw fail('bad-token');
  if (typeof p.sub !== 'string' || !p.sub) throw fail('bad-token');
  const shared = p.shared === true;
  if (p.shared !== undefined && !shared) throw fail('bad-token');
  if (shared && !(opts && opts.allowShared)) throw fail('shared-not-allowed', 'Use your own phone or computer for this.');
  const authTime = (Number(p.auth_time) || 0) * 1000;
  if (opts && opts.maxAuthAgeDays && (shared || !(authTime + opts.maxAuthAgeDays * 864e5 > Date.now()))) throw fail('microsoft-needed', 'Sign in with Microsoft again.');
  return { oid: p.sub, name: String(p.name || '').slice(0, 80), email: String(p.email || '').slice(0, 120).toLowerCase(), shared };
}

// ---------------------------------------------------------------- database --------------------------
const schemaReady = new WeakSet();
async function ensureSchema(db) {
  if (schemaReady.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS people (
      person_id TEXT PRIMARY KEY,
      display_name TEXT NOT NULL,
      member_number TEXT,
      aladtec_id TEXT,
      agency TEXT,
      member_type TEXT,
      shift TEXT,
      status TEXT NOT NULL DEFAULT 'active',
      oid TEXT UNIQUE,
      email TEXT,
      level TEXT,
      admin INTEGER NOT NULL DEFAULT 0,
      training_officer INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS mentors (
      mentor_person_id TEXT NOT NULL,
      person_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      voided_at TEXT,
      PRIMARY KEY (mentor_person_id, person_id))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS signins (
      oid TEXT PRIMARY KEY,
      name TEXT,
      email TEXT,
      first_at TEXT NOT NULL,
      last_at TEXT NOT NULL,
      dismissed_at TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      at TEXT NOT NULL,
      actor_person_id TEXT,
      actor_oid TEXT,
      module TEXT NOT NULL,
      entity TEXT NOT NULL,
      entity_id TEXT,
      action TEXT NOT NULL,
      before TEXT,
      after TEXT)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS audit_entity ON audit_log (entity, entity_id)`),
    db.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS people_email ON people (email) WHERE email IS NOT NULL AND oid IS NULL`)
  ]);
  // Columns added after the first release. Each one is added only if it is not there yet.
  const cols = ((await db.prepare("PRAGMA table_info(people)").all()).results || []).map(c => c.name);
  if (!cols.includes('schedule_name')) { try { await db.prepare('ALTER TABLE people ADD COLUMN schedule_name TEXT').run(); } catch (e) { if (!/duplicate/i.test(String(e.message))) throw e; } }
  schemaReady.add(db);
}

const nowIso = () => new Date().toISOString();
function newId() { const b = new Uint8Array(10); crypto.getRandomValues(b); return 'p_' + Array.from(b, x => 'abcdefghijkmnpqrstuvwxyz23456789'[x % 32]).join(''); }

function auditStmt(db, actor, module, entity, entityId, action, before, after) {
  return db.prepare('INSERT INTO audit_log (at, actor_person_id, actor_oid, module, entity, entity_id, action, before, after) VALUES (?,?,?,?,?,?,?,?,?)')
    .bind(nowIso(), actor.person_id || null, actor.oid || null, module, entity, entityId || null, action, before ? JSON.stringify(before) : null, after ? JSON.stringify(after) : null);
}

// What a device may see about a person. Officers and admins see more; nobody else's record goes to a member.
function publicPerson(p, full) {
  const o = { person_id: p.person_id, display_name: p.display_name, shift: p.shift, member_type: p.member_type, status: p.status, level: p.level, admin: !!p.admin, training_officer: !!p.training_officer };
  if (full) Object.assign(o, { member_number: p.member_number, aladtec_id: p.aladtec_id, schedule_name: p.schedule_name || null, agency: p.agency, email: p.email, linked: !!p.oid, created_at: p.created_at, updated_at: p.updated_at });
  return o;
}

// ---------------------------------------------------------------- who is asking ----------------------
// Returns the person record for this token, linking or bootstrapping where the rules allow. Records an
// unlinked sign-in so an administrator can approve it.
async function whoIs(db, env, tok) {
  let p = await db.prepare('SELECT * FROM people WHERE oid = ?').bind(tok.oid).first();
  if (p) return p;
  const actor = { oid: tok.oid };
  // 1. An administrator made a record with this email and no Microsoft account yet: link it, once.
  if (tok.email) {
    const pre = await db.prepare('SELECT * FROM people WHERE email = ? AND oid IS NULL AND status != ?').bind(tok.email, 'archived').first();
    if (pre) {
      const r = await db.prepare('UPDATE people SET oid = ?, updated_at = ? WHERE person_id = ? AND oid IS NULL').bind(tok.oid, nowIso(), pre.person_id).run();
      if (r.meta && r.meta.changes === 1) {
        await db.batch([auditStmt(db, { person_id: pre.person_id, oid: tok.oid }, 'core', 'people', pre.person_id, 'core.person.linked', { oid: null }, { oid: tok.oid, by: 'email' }),
          db.prepare('UPDATE signins SET dismissed_at = ? WHERE oid = ?').bind(nowIso(), tok.oid)]);
      }
      return db.prepare('SELECT * FROM people WHERE oid = ?').bind(tok.oid).first();
    }
  }
  // 2. The first administrators, named in the ADMIN_OIDS variable (Cloudflare, not in this file).
  const boot = String(env.ADMIN_OIDS || '').split(/[\s,]+/).filter(Boolean);
  if (boot.includes(tok.oid)) {
    const id = newId(), t = nowIso();
    const rec = { person_id: id, display_name: tok.name || tok.email || 'Administrator', email: tok.email || null, oid: tok.oid, level: 'chief', admin: 1, training_officer: 0, status: 'active', created_at: t, updated_at: t };
    const r = await db.prepare('INSERT OR IGNORE INTO people (person_id, display_name, email, oid, level, admin, training_officer, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
      .bind(rec.person_id, rec.display_name, rec.email, rec.oid, rec.level, rec.admin, rec.training_officer, rec.status, t, t).run();
    if (r.meta && r.meta.changes === 1) await auditStmt(db, { person_id: id, oid: tok.oid }, 'core', 'people', id, 'core.person.bootstrapped', null, rec).run();
    return db.prepare('SELECT * FROM people WHERE oid = ?').bind(tok.oid).first();
  }
  // 3. Not a member yet: remember the sign-in for the administrators.
  const t = nowIso();
  await db.prepare('INSERT INTO signins (oid, name, email, first_at, last_at) VALUES (?,?,?,?,?) ON CONFLICT(oid) DO UPDATE SET name = excluded.name, email = excluded.email, last_at = excluded.last_at')
    .bind(tok.oid, tok.name, tok.email, t, t).run();
  return null;
}

// ---------------------------------------------------------------- HTTP helpers -----------------------
function cors(request) {
  const o = request.headers.get('Origin') || '';
  const h = { 'Vary': 'Origin' };
  if (ORIGINS.includes(o)) Object.assign(h, { 'Access-Control-Allow-Origin': o, 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Max-Age': '600' });
  return h;
}
function json(request, status, body) {
  return new Response(JSON.stringify(body), { status, headers: Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }, cors(request)) });
}
const say = (request, status, error, extra) => json(request, status, Object.assign({ error }, extra || {}));
async function readBody(request) {
  const t = await request.text();
  if (t.length > 20000) throw fail('too-big');
  if (!t) return {};
  try { const j = JSON.parse(t); if (!j || typeof j !== 'object' || Array.isArray(j)) throw 0; return j; } catch (e) { throw fail('bad-json'); }
}
function clean(v, max) { if (v === undefined) return undefined; if (v === null) return null; const s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').trim(); return s ? s.slice(0, max) : null; }
function pick(v, list) { if (v === undefined) return undefined; if (v === null || v === '') return null; return list.includes(v) ? v : fail('bad-value'); }

// Fields an administrator may set on a person, checked one by one.
function personFields(b) {
  const f = {};
  const s = (k, max) => { const v = clean(b[k], max); if (v !== undefined) f[k] = v; };
  s('display_name', 80); s('member_number', 30); s('aladtec_id', 40); s('schedule_name', 80);
  if (b.email !== undefined) { const e = clean(b.email, 120); if (e && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw fail('bad-value', 'The email address is not correct.'); f.email = e ? e.toLowerCase() : null; }
  for (const [k, list] of [['agency', AGENCIES], ['member_type', MEMBER_TYPES], ['shift', SHIFTS], ['level', LEVELS]]) { const v = pick(b[k], list); if (v instanceof Error) throw fail('bad-value', 'The ' + k.replace('_', ' ') + ' is not correct.'); if (v !== undefined) f[k] = v; }
  if (b.status !== undefined) { if (!STATUSES.includes(b.status)) throw fail('bad-value', 'The status is not correct.'); f.status = b.status; }
  for (const k of ['admin', 'training_officer']) if (b[k] !== undefined) f[k] = b[k] === true || b[k] === 1 ? 1 : 0;
  return f;
}

// ---------------------------------------------------------------- routes -----------------------------
async function route(request, env, url) {
  const db = env.DB; await ensureSchema(db);
  const path = url.pathname.replace(/\/+$/, '');
  const m = request.method;

  if (path === '/api/core/v1/version' && m === 'GET') return json(request, 200, { version: VERSION });

  const isAdminRoute = /^\/api\/core\/v1\/(people|signins|export)/.test(path) && !(path === '/api/core/v1/people' && m === 'GET');
  const tok = await verifyToken(request, env, isAdminRoute ? { maxAuthAgeDays: 30 } : {});
  const me = await whoIs(db, env, tok);
  if (!me) return say(request, 403, 'An officer must approve you before you can use the app.', { pending: true, name: tok.name, email: tok.email });
  if (me.status === 'archived') return say(request, 403, 'Your account is closed. Speak to the Training Officer.', { pending: true, name: tok.name, email: tok.email });
  const actor = { person_id: me.person_id, oid: tok.oid };
  const isAdmin = !!me.admin, isOfficer = isAdmin || !!me.training_officer || me.level === 'chief';

  // Who am I, and what may I do?
  if (path === '/api/core/v1/me' && m === 'GET') {
    const waiting = isAdmin ? (await db.prepare('SELECT COUNT(*) AS n FROM signins WHERE dismissed_at IS NULL AND oid NOT IN (SELECT oid FROM people WHERE oid IS NOT NULL)').first()).n : 0;
    return json(request, 200, { version: VERSION, me: publicPerson(me, true), can: { admin: isAdmin, officer: isOfficer }, waiting });
  }

  // The people list: officers see everyone; nobody else sees this list.
  if (path === '/api/core/v1/people' && m === 'GET') {
    if (!isOfficer) return say(request, 403, 'Only officers can see the people list.');
    const r = await db.prepare('SELECT * FROM people ORDER BY status = ?, display_name COLLATE NOCASE').bind('archived').all();
    return json(request, 200, { people: r.results.map(p => publicPerson(p, isAdmin)) });
  }

  // From here on: administrators only.
  if (!isAdmin) return say(request, 403, 'Only an administrator can do this.');

  if (path === '/api/core/v1/people' && m === 'POST') {
    const b = await readBody(request); const f = personFields(b);
    if (!f.display_name) return say(request, 400, 'Enter a name.');
    const id = newId(), t = nowIso();
    const rec = Object.assign({ person_id: id, status: 'active', admin: 0, training_officer: 0 }, f, { created_at: t, updated_at: t });
    const cols = Object.keys(rec);
    try {
      await db.batch([db.prepare('INSERT INTO people (' + cols.join(',') + ') VALUES (' + cols.map(() => '?').join(',') + ')').bind(...cols.map(k => rec[k])),
        auditStmt(db, actor, 'core', 'people', id, 'core.person.created', null, rec)]);
    } catch (e) { if (/UNIQUE/i.test(String(e.message))) return say(request, 409, 'A person with this email address already waits for a link.'); throw e; }
    return json(request, 200, { person: publicPerson(rec, true) });
  }

  let mm;
  if ((mm = path.match(/^\/api\/core\/v1\/people\/(p_[a-z0-9]{10,24})\/update$/)) && m === 'POST') {
    const b = await readBody(request); const f = personFields(b); delete f.oid;
    const before = await db.prepare('SELECT * FROM people WHERE person_id = ?').bind(mm[1]).first();
    if (!before) return say(request, 404, 'This person is not in the app.');
    if (before.person_id === me.person_id && (f.admin === 0 || (f.status && f.status !== 'active'))) return say(request, 400, 'You cannot remove your own administrator access. Ask another administrator.');
    if (f.display_name === null) return say(request, 400, 'Enter a name.');
    const keys = Object.keys(f).filter(k => f[k] !== before[k]);
    if (!keys.length) return json(request, 200, { person: publicPerson(before, true), unchanged: true });
    const t = nowIso(); const b4 = {}, af = {}; keys.forEach(k => { b4[k] = before[k]; af[k] = f[k]; });
    try {
      await db.batch([db.prepare('UPDATE people SET ' + keys.map(k => k + ' = ?').join(', ') + ', updated_at = ? WHERE person_id = ? AND updated_at = ?').bind(...keys.map(k => f[k]), t, before.person_id, before.updated_at),
        auditStmt(db, actor, 'core', 'people', before.person_id, 'core.person.updated', b4, af)]);
    } catch (e) { if (/UNIQUE/i.test(String(e.message))) return say(request, 409, 'A person with this email address already waits for a link.'); throw e; }
    const after = await db.prepare('SELECT * FROM people WHERE person_id = ?').bind(before.person_id).first();
    if (after.updated_at !== t) return say(request, 409, 'Someone else changed this person. Look again, then try again.');
    return json(request, 200, { person: publicPerson(after, true) });
  }

  // Sign-ins that wait for approval.
  if (path === '/api/core/v1/signins' && m === 'GET') {
    const r = await db.prepare('SELECT oid, name, email, first_at, last_at FROM signins WHERE dismissed_at IS NULL AND oid NOT IN (SELECT oid FROM people WHERE oid IS NOT NULL) ORDER BY first_at').all();
    return json(request, 200, { waiting: r.results.map(s => ({ key: s.oid, name: s.name, email: s.email, first_at: s.first_at, last_at: s.last_at })) });
  }

  // Approve a sign-in: link it to a person who exists, or make a new person from it.
  if (path === '/api/core/v1/signins/approve' && m === 'POST') {
    const b = await readBody(request);
    const key = clean(b.key, 80);
    const s = key && await db.prepare('SELECT * FROM signins WHERE oid = ? AND dismissed_at IS NULL').bind(key).first();
    if (!s) return say(request, 404, 'This sign-in does not wait for approval.');
    if (await db.prepare('SELECT 1 FROM people WHERE oid = ?').bind(key).first()) return say(request, 409, 'This person is already approved.');
    const t = nowIso();
    if (b.person_id) {
      const p = await db.prepare('SELECT * FROM people WHERE person_id = ?').bind(String(b.person_id)).first();
      if (!p) return say(request, 404, 'This person is not in the app.');
      if (p.oid) return say(request, 409, 'This person already has a Microsoft account linked.');
      const r = await db.prepare('UPDATE people SET oid = ?, email = COALESCE(email, ?), updated_at = ? WHERE person_id = ? AND oid IS NULL').bind(key, s.email, t, p.person_id).run();
      if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'This person already has a Microsoft account linked.');
      await db.batch([auditStmt(db, actor, 'core', 'people', p.person_id, 'core.person.linked', { oid: null }, { oid: key, by: 'admin' }),
        db.prepare('UPDATE signins SET dismissed_at = ? WHERE oid = ?').bind(t, key)]);
      return json(request, 200, { person: publicPerson(await db.prepare('SELECT * FROM people WHERE person_id = ?').bind(p.person_id).first(), true) });
    }
    const f = personFields(b);
    const id = newId();
    const rec = Object.assign({ person_id: id, status: 'active', admin: 0, training_officer: 0 }, f, { display_name: f.display_name || s.name || s.email || 'New person', email: s.email || null, oid: key, created_at: t, updated_at: t });
    const cols = Object.keys(rec);
    const r = await db.prepare('INSERT OR IGNORE INTO people (' + cols.join(',') + ') VALUES (' + cols.map(() => '?').join(',') + ')').bind(...cols.map(k => rec[k])).run();
    if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'This person is already approved.');
    await db.batch([auditStmt(db, actor, 'core', 'people', id, 'core.person.created', null, rec), db.prepare('UPDATE signins SET dismissed_at = ? WHERE oid = ?').bind(t, key)]);
    return json(request, 200, { person: publicPerson(rec, true) });
  }

  // Not a member: take the sign-in off the waiting list. The person can sign in again later.
  if (path === '/api/core/v1/signins/dismiss' && m === 'POST') {
    const b = await readBody(request); const key = clean(b.key, 80);
    const r = key ? await db.prepare('UPDATE signins SET dismissed_at = ? WHERE oid = ? AND dismissed_at IS NULL').bind(nowIso(), key).run() : null;
    if (!(r && r.meta && r.meta.changes === 1)) return say(request, 404, 'This sign-in does not wait for approval.');
    await auditStmt(db, actor, 'core', 'signins', key, 'core.signin.dismissed', null, null).run();
    return json(request, 200, { ok: true });
  }

  // Export: a CSV of each table, so the district's records are never trapped.
  if ((mm = path.match(/^\/api\/core\/v1\/export\/(people|mentors|audit_log)$/)) && m === 'GET') {
    const r = await db.prepare('SELECT * FROM ' + mm[1] + ' ORDER BY rowid').all();
    const rows = r.results || [];
    const cols = rows.length ? Object.keys(rows[0]) : [];
    const cell = v => { if (v === null || v === undefined) return ''; let s = String(v).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u2028\u2029]/g, ' '); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const csv = '\ufeff' + [cols.join(',')].concat(rows.map(row => cols.map(c => cell(row[c])).join(','))).join('\r\n');
    await auditStmt(db, actor, 'core', mm[1], null, 'core.export.downloaded', null, { rows: rows.length }).run();
    return new Response(csv, { status: 200, headers: Object.assign({ 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="fd13-' + mm[1] + '.csv"', 'Cache-Control': 'no-store' }, cors(request)) });
  }

  return say(request, 404, 'This address is not in the app.');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(request) });
    const origin = request.headers.get('Origin');
    if (origin && !ORIGINS.includes(origin)) return new Response('Forbidden', { status: 403 });
    try {
      return await route(request, env, url);
    } catch (e) {
      const auth = ['no-token', 'bad-token', 'unknown-key', 'bad-signature', 'wrong-app', 'expired', 'microsoft-needed', 'shared-not-allowed'];
      if (auth.includes(e.code)) return say(request, 401, e.code === 'microsoft-needed' ? 'Sign in with Microsoft again.' : e.code === 'shared-not-allowed' ? 'Use your own phone or computer for this.' : 'Sign in again.', { code: e.code });
      if (e.code === 'bad-json' || e.code === 'too-big') return say(request, 400, 'The app sent a request the server cannot read.');
      if (e.code === 'bad-value') return say(request, 400, e.message);
      console.log('error', e && e.stack || e);
      return say(request, 500, 'The server did not complete this. Try again.');
    }
  }
};
