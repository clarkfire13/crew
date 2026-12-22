// fd13-worker.js — the API for the Fire District 13 Crew app (https://crew.clarkfire13.org).
// Cloudflare deploys this file when it changes in the repository (Workers Builds, workers/api/wrangler.jsonc).
//
// RULES THIS FILE KEEPS (see 00-START-HERE-how-we-build.md and SECURITY.md in this repository)
//  * Every request needs a sign-in token from ncems-id, made for app "fd13". The token says who the person is.
//    What the person may do comes only from this app's own database.
//  * A person is known by their Microsoft id (oid). A valid token does not make a person a member: an
//    administrator links the Microsoft account to a person record first.
//  * Tokens from a shared computer (shared: true) are refused on every route except: who am I, the drill schedule,
//    the roll call and recording attendance. On a shared computer nobody has administrator or officer powers.
//  * Administrator routes also need a Microsoft sign-in on that device in the last 30 days.
//  * The name on every record comes from the token or the database, never from the request body.
//  * Nothing is deleted. Every write adds a row to audit_log: who, when, what, before and after.
//  * The Worker creates its own tables. A deploy never needs a manual database step.
//  * CORS: only the app's own address.
//
// No secrets are in this file. ADMIN_OIDS (a Cloudflare variable) names the first administrator(s).

const VERSION = '0.9.0';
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
  // 1 = an administrator said this person is not in Aladtec (so the Aladtec names page stops asking)
  if (!cols.includes('schedule_none')) { try { await db.prepare('ALTER TABLE people ADD COLUMN schedule_none INTEGER NOT NULL DEFAULT 0').run(); } catch (e) { if (!/duplicate/i.test(String(e.message))) throw e; } }
  schemaReady.add(db);
}

const nowIso = () => new Date(Date.now()).toISOString();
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

// ================================================================ DRILLS (module key: drills) ==========
// Wednesday-night volunteer drill attendance. Rules from drills/reference/drill-tracker-detailed-notes.md (Chief Andrus).
// Roster: active (not archived) people whose type is volunteer or probationary.
// Nothing is deleted: a correction voids the live record (with a reason) and adds a new one.
// Excuse reasons and affiliation actions are personnel information: Training Officer, chiefs and the member only.

const DRILL_YEAR = 2027;
const DRILL_HOLIDAYS = { 2027: ['2027-01-01', '2027-01-18', '2027-02-15', '2027-05-31', '2027-06-18', '2027-07-05', '2027-09-06', '2027-10-11', '2027-11-11', '2027-11-25', '2027-12-24'] };
const DRILL_DEFAULTS = { credit_hours: '2.50', reminder_at: '2', review_at: '3', location: 'Station 131' };
const ATT = ['present', 'absent_unexcused', 'absent_excused'];
const AFF_KINDS = ['reminder_sent', 'review_opened', 'kept_active', 'set_inactive', 'reinstated'];

function roles(me, shared) {
  const lvl = me.level, to = !!me.training_officer, admin = !!me.admin;
  const chiefish = lvl === 'chief' || to || admin;
  return {
    drillsAll: !shared && chiefish,                                  // sees every volunteer and the notices
    drillsShift: !shared && !chiefish && lvl === 'super',            // sees the volunteers on their own shift
    takeAttendance: !!lvl || chiefish,                               // any evaluator level, or an officer (also on a shared computer)
    excuse: !shared && (to || lvl === 'chief' || admin),             // marks an absence excused
    correctPast: !shared && chiefish,                                 // changes a record on an earlier drill night
    editSchedule: !shared && (to || lvl === 'chief' || admin),       // topics, cancel a night
    affiliation: !shared && (to || lvl === 'chief' || admin)         // records reminders and reviews
  };
}

// The date in the district (America/Los_Angeles), from en-US parts only.
function pacDate(ms) {
  const p = {}; for (const x of new Intl.DateTimeFormat('en-US', { timeZone: 'America/Los_Angeles', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(new Date(ms))) p[x.type] = x.value;
  return p.year + '-' + p.month + '-' + p.day;
}
function pacOffset(dateStr) {   // "-08:00" or "-07:00" for 18:30 on that date
  const d = new Date(dateStr + 'T12:00:00Z');
  const p = {}; for (const x of new Intl.DateTimeFormat('en-US', { timeZone: 'America/Los_Angeles', timeZoneName: 'shortOffset' }).formatToParts(d)) p[x.type] = x.value;
  const mm = /GMT([+-]\d+)/.exec(p.timeZoneName || ''); const h = mm ? Number(mm[1]) : -8;
  return (h < 0 ? '-' : '+') + String(Math.abs(h)).padStart(2, '0') + ':00';
}

function generateSessions(year) {
  const out = []; const hol = new Set(DRILL_HOLIDAYS[year] || []);
  let d = new Date(Date.UTC(year, 0, 1)); while (d.getUTCDay() !== 3) d = new Date(d.getTime() + 864e5);
  for (; d.getUTCFullYear() === year; d = new Date(d.getTime() + 7 * 864e5)) {
    const ds = d.toISOString().slice(0, 10); if (hol.has(ds)) continue;
    const nth = Math.floor((d.getUTCDate() - 1) / 7) + 1, off = pacOffset(ds);
    out.push({ id: 'drill-' + ds, date: ds, starts_at: ds + 'T18:30:00' + off, ends_at: ds + 'T21:00:00' + off, type: nth === 3 ? 'otep' : 'weekly', fifth: nth === 5 ? 1 : 0 });
  }
  return out;
}

const drillsReady = new WeakSet();
async function ensureDrills(db) {
  if (drillsReady.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS drills_session (id TEXT PRIMARY KEY, date TEXT NOT NULL UNIQUE, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL,
      type TEXT NOT NULL, fifth_wed INTEGER NOT NULL DEFAULT 0, required INTEGER NOT NULL DEFAULT 1, credit_hours TEXT NOT NULL DEFAULT '2.50', topic TEXT,
      location TEXT DEFAULT 'Station 131', status TEXT NOT NULL DEFAULT 'scheduled', cancel_reason TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS drills_attendance (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, person_id TEXT NOT NULL,
      status TEXT NOT NULL, excuse_reason TEXT, hours_credited TEXT NOT NULL, recorded_by TEXT NOT NULL, recorded_by_name TEXT, recorded_at TEXT NOT NULL,
      shared INTEGER NOT NULL DEFAULT 0, voided_at TEXT, voided_by TEXT, void_reason TEXT)`),
    db.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS drills_attendance_one_live ON drills_attendance(session_id, person_id) WHERE voided_at IS NULL`),
    db.prepare(`CREATE TABLE IF NOT EXISTS drills_affiliation_action (id INTEGER PRIMARY KEY AUTOINCREMENT, person_id TEXT NOT NULL, kind TEXT NOT NULL,
      streak_at_action INTEGER NOT NULL, latest_miss_date TEXT, method TEXT, note TEXT, actor_id TEXT NOT NULL, actor_name TEXT, created_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS drills_setting (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT)`)
  ]);
  const t = nowIso();
  const have = await db.prepare('SELECT COUNT(*) AS n FROM drills_session WHERE date LIKE ?').bind(DRILL_YEAR + '-%').first();
  if (!have || !have.n) {
    await db.batch(generateSessions(DRILL_YEAR).map(x => db.prepare('INSERT OR IGNORE INTO drills_session (id, date, starts_at, ends_at, type, fifth_wed, credit_hours, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)')
      .bind(x.id, x.date, x.starts_at, x.ends_at, x.type, x.fifth, DRILL_DEFAULTS.credit_hours, t, t)));
  }
  drillsReady.add(db);
}
async function drillSettings(db) {
  const r = ((await db.prepare('SELECT k, v FROM drills_setting').all()).results || []);
  const s = Object.assign({}, DRILL_DEFAULTS); r.forEach(x => s[x.k] = x.v);
  return { credit_hours: s.credit_hours, reminder_at: Number(s.reminder_at) || 2, review_at: Number(s.review_at) || 3, location: s.location };
}

// Standing for one person, exactly as §5.1: unrecorded and excused nights are skipped; only "present" resets.
function standing(sessions, recs, today, set) {
  let run = 0, latest = null, p = 0, u = 0, e = 0;
  for (const s of sessions) {
    if (s.date > today || s.status === 'cancelled') continue;
    const r = recs[s.id]; if (!r) continue;
    if (r.status === 'present') { run = 0; latest = null; p++; }
    else if (r.status === 'absent_unexcused') { run++; latest = s.date; u++; }
    else if (r.status === 'absent_excused') e++;
  }
  const den = p + u + e;
  const pct = den ? Math.floor((100 * (p + e)) / den + 0.5) : 0;
  const status = run >= set.review_at ? 'inactive_review' : run >= set.reminder_at ? 'reminder_due' : run === 1 ? 'one_miss' : 'active';
  return { streak: run, status, latest_miss: latest, pct, present: p, unexcused: u, excused: e, held: den };
}

async function drillsState(db, env) {
  await ensureDrills(db);
  const today = pacDate(Date.now()), set = await drillSettings(db);
  const sessions = ((await db.prepare('SELECT * FROM drills_session WHERE date LIKE ? ORDER BY date').bind(DRILL_YEAR + '-%').all()).results || []);
  const roster = ((await db.prepare("SELECT person_id, display_name, shift, member_type, status FROM people WHERE status != 'archived' AND member_type IN ('volunteer','probationary') ORDER BY display_name COLLATE NOCASE").all()).results || []);
  const att = ((await db.prepare('SELECT session_id, person_id, status, excuse_reason, recorded_at, recorded_by_name FROM drills_attendance WHERE voided_at IS NULL').all()).results || []);
  const byPerson = {}; for (const a of att) (byPerson[a.person_id] ??= {})[a.session_id] = a;
  const acts = ((await db.prepare('SELECT * FROM drills_affiliation_action ORDER BY id').all()).results || []);
  const people = roster.map(p => Object.assign({}, p, { standing: standing(sessions, byPerson[p.person_id] || {}, today, set) }));
  const notices = [];
  for (const p of people) {
    const st = p.standing; if (st.streak < set.reminder_at) continue;
    const need = st.streak >= set.review_at ? 'review' : 'reminder';
    const mine = acts.filter(a => a.person_id === p.person_id && a.latest_miss_date === st.latest_miss);
    const done = need === 'reminder' ? mine.find(a => a.kind === 'reminder_sent') : mine.find(a => ['kept_active', 'set_inactive', 'reinstated'].includes(a.kind));
    notices.push({ person_id: p.person_id, display_name: p.display_name, need, streak: st.streak, latest_miss: st.latest_miss, done: done ? { kind: done.kind, at: done.created_at, by: done.actor_name } : null });
  }
  notices.sort((a, b) => b.streak - a.streak || a.display_name.localeCompare(b.display_name));
  return { today, set, sessions, people, byPerson, notices, acts };
}

const sessionOut = s => ({ id: s.id, date: s.date, starts_at: s.starts_at, ends_at: s.ends_at, type: s.type, fifth_wed: !!s.fifth_wed, credit_hours: s.credit_hours, topic: s.topic || null, location: s.location, status: s.status, cancel_reason: s.status === 'cancelled' ? (s.cancel_reason || null) : null });

// TV-safe: no people, no attendance, no excuses, no affiliation.
async function drillsTv(request, db, path) {
  await ensureDrills(db);
  const today = pacDate(Date.now());
  const rows = ((await db.prepare("SELECT * FROM drills_session WHERE date >= ? ORDER BY date LIMIT 8").bind(today).all()).results || []);
  const clean = s => ({ date: s.date, starts_at: s.starts_at, ends_at: s.ends_at, type: s.type, topic: s.topic || null, location: s.location, status: s.status });
  if (path === '/api/drills/v1/tv/next') return json(request, 200, { next: rows[0] ? clean(rows[0]) : null });
  if (path === '/api/drills/v1/tv/schedule') return json(request, 200, { sessions: rows.map(clean) });
  return say(request, 404, 'This address is not in the app.');
}

async function drillsRoute(request, env, db, path, m, me, actor, R, tok) {
  await ensureDrills(db);
  const actorName = me.display_name;

  // The schedule: every member (and a shared computer) may read it.
  if (path === '/api/drills/v1/sessions' && m === 'GET') {
    const st = await drillsState(db, env);
    return json(request, 200, { today: st.today, settings: st.set, sessions: st.sessions.map(sessionOut) });
  }

  // My own record and standing.
  if (path === '/api/drills/v1/me' && m === 'GET') {
    if (tok.shared) return say(request, 403, 'Use your own phone or computer for this.');
    const st = await drillsState(db, env);
    const mine = st.byPerson[me.person_id] || {};
    const onRoster = st.people.find(p => p.person_id === me.person_id);
    const s = standing(st.sessions, mine, st.today, st.set);
    const history = st.sessions.filter(x => mine[x.id]).map(x => ({ session_id: x.id, date: x.date, type: x.type, status: mine[x.id].status, excuse_reason: mine[x.id].excuse_reason || null })).reverse();
    const next = st.sessions.find(x => x.date >= st.today && x.status !== 'cancelled');
    return json(request, 200, { today: st.today, on_roster: !!onRoster, standing: s, history, next: next ? sessionOut(next) : null, settings: st.set });
  }

  // The chart: the Training Officer and chiefs see everyone; a Shift Supervisor sees their own shift.
  if (path === '/api/drills/v1/chart' && m === 'GET') {
    if (!R.drillsAll && !R.drillsShift) return say(request, 403, 'Only officers can see the attendance chart.');
    const st = await drillsState(db, env);
    const people = R.drillsAll ? st.people : st.people.filter(p => p.shift && p.shift === me.shift);
    const ids = new Set(people.map(p => p.person_id));
    const cells = {}; for (const p of people) { cells[p.person_id] = {}; for (const [sid, a] of Object.entries(st.byPerson[p.person_id] || {})) cells[p.person_id][sid] = R.excuse ? { s: a.status, r: a.excuse_reason || null } : { s: a.status }; }
    return json(request, 200, { today: st.today, settings: st.set, sessions: st.sessions.map(sessionOut), people: people.map(p => ({ person_id: p.person_id, display_name: p.display_name, shift: p.shift, member_type: p.member_type, standing: p.standing })),
      cells, notices: R.drillsAll ? st.notices : [], scope: R.drillsAll ? 'all' : 'shift' });
  }

  // Roll call for one night: names and the live status only (no reasons, no standing). A shared computer may use it.
  if (path === '/api/drills/v1/roll' && m === 'GET') {
    if (!R.takeAttendance) return say(request, 403, 'Only an officer or an evaluator can take attendance.');
    const st = await drillsState(db, env);
    const url = new URL(request.url); const sid = url.searchParams.get('session') || '';
    const s = st.sessions.find(x => x.id === sid) || st.sessions.find(x => x.date === st.today);
    if (!s) return json(request, 200, { today: st.today, session: null, people: [] });
    if (s.date !== st.today && !R.correctPast) return say(request, 403, 'You can take attendance only on the drill night.');
    if (s.date > st.today) return say(request, 400, 'This drill night has not happened yet.');
    const said = await msgDrillAnswers(db, s.id);   // answers to "Are you coming?" for this night, if one was sent
    return json(request, 200, { today: st.today, session: sessionOut(s), canExcuse: R.excuse,
      people: st.people.map(p => ({ person_id: p.person_id, display_name: p.display_name, shift: p.shift, said: said[p.person_id] || null, status: (st.byPerson[p.person_id] || {})[s.id] ? st.byPerson[p.person_id][s.id].status : null })) });
  }

  // Record one person for one night.
  if (path === '/api/drills/v1/attendance' && m === 'POST') {
    if (!R.takeAttendance) return say(request, 403, 'Only an officer or an evaluator can take attendance.');
    const b = await readBody(request);
    const sid = clean(b.session_id, 40), pid = clean(b.person_id, 40);
    const status = b.status === null ? null : (ATT.includes(b.status) ? b.status : undefined);
    if (status === undefined) return say(request, 400, 'The attendance status is not correct.');
    const st = await drillsState(db, env);
    const s = st.sessions.find(x => x.id === sid); if (!s) return say(request, 404, 'This drill night is not in the app.');
    if (s.status === 'cancelled') return say(request, 400, 'This drill night was cancelled.');
    // Before the drill night, only an excused absence can be recorded or cleared (the rule says it is arranged ahead).
    const ahead = s.date > st.today;
    if (ahead && !(R.excuse && (status === 'absent_excused' || status === null))) return say(request, 400, 'This drill night has not happened yet.');
    if (!ahead && s.date !== st.today && !R.correctPast) return say(request, 403, 'Only the Training Officer or a chief can change an earlier drill night.');
    const p = st.people.find(x => x.person_id === pid); if (!p) return say(request, 404, 'This person is not on the drill roster.');
    if (pid === me.person_id && !R.correctPast) return say(request, 403, 'You cannot record your own attendance.');
    const live = (st.byPerson[pid] || {})[sid] || null;
    if (ahead && status === null && !live) return json(request, 200, { ok: true, unchanged: true, status });
    if (status === 'absent_excused' && !R.excuse) return say(request, 403, 'Only the Training Officer or a chief can excuse an absence.');
    if (live && live.status === 'absent_excused' && !R.excuse) return say(request, 403, 'Only the Training Officer or a chief can change an excused absence.');
    const reason = status === 'absent_excused' ? (clean(b.excuse_reason, 200) ?? null) : null;
    if (status === 'absent_excused' && !reason) return say(request, 400, 'Enter the reason for the excused absence.');
    if (live && live.status === status && (live.excuse_reason || null) === reason) return json(request, 200, { ok: true, unchanged: true, status });
    const t = nowIso();
    const voidReason = clean(b.void_reason, 200) || (status === null ? 'Cleared' : 'Changed to ' + status.replace(/_/g, ' '));
    const stmts = [];
    if (live) stmts.push(db.prepare('UPDATE drills_attendance SET voided_at = ?, voided_by = ?, void_reason = ? WHERE session_id = ? AND person_id = ? AND voided_at IS NULL').bind(t, me.person_id, voidReason, sid, pid));
    if (status) stmts.push(db.prepare('INSERT INTO drills_attendance (session_id, person_id, status, excuse_reason, hours_credited, recorded_by, recorded_by_name, recorded_at, shared) VALUES (?,?,?,?,?,?,?,?,?)')
      .bind(sid, pid, status, reason, status === 'present' ? s.credit_hours : '0.00', me.person_id, actorName, t, tok.shared ? 1 : 0));
    stmts.push(auditStmt(db, actor, 'drills', 'drills_attendance', sid + '/' + pid, status ? 'drills.attendance.recorded' : 'drills.attendance.voided',
      live ? { status: live.status } : null, status ? { status, shared: !!tok.shared } : { void_reason: voidReason }));
    try { await db.batch(stmts); }
    catch (e) { if (/UNIQUE/i.test(String(e.message))) return say(request, 409, 'Someone else recorded this person at the same time. Look again.'); throw e; }
    return json(request, 200, { ok: true, status });
  }

  // The Training Officer and chiefs: topic, cancel or restore a night.
  let mm;
  if ((mm = path.match(/^\/api\/drills\/v1\/sessions\/(drill-\d{4}-\d{2}-\d{2})\/update$/)) && m === 'POST') {
    if (!R.editSchedule) return say(request, 403, 'Only the Training Officer or a chief can change the schedule.');
    const b = await readBody(request);
    const s = await db.prepare('SELECT * FROM drills_session WHERE id = ?').bind(mm[1]).first(); if (!s) return say(request, 404, 'This drill night is not in the app.');
    const f = {};
    if (b.topic !== undefined) f.topic = clean(b.topic, 120) ?? null;
    if (b.status !== undefined) { if (!['scheduled', 'cancelled'].includes(b.status)) return say(request, 400, 'The status is not correct.'); f.status = b.status; f.cancel_reason = b.status === 'cancelled' ? (clean(b.cancel_reason, 200) ?? null) : null;
      if (b.status === 'cancelled' && !f.cancel_reason) return say(request, 400, 'Enter the reason for the cancellation.'); }
    const keys = Object.keys(f).filter(k => f[k] !== s[k]); if (!keys.length) return json(request, 200, { session: sessionOut(s), unchanged: true });
    const b4 = {}, af = {}; keys.forEach(k => { b4[k] = s[k]; af[k] = f[k]; });
    await db.batch([db.prepare('UPDATE drills_session SET ' + keys.map(k => k + ' = ?').join(', ') + ', updated_at = ? WHERE id = ?').bind(...keys.map(k => f[k]), nowIso(), s.id),
      auditStmt(db, actor, 'drills', 'drills_session', s.id, 'drills.session.updated', b4, af)]);
    return json(request, 200, { session: sessionOut(await db.prepare('SELECT * FROM drills_session WHERE id = ?').bind(s.id).first()) });
  }

  // Affiliation: record a reminder or the review result. The app never sets anyone inactive by itself.
  if (path === '/api/drills/v1/affiliation' && m === 'POST') {
    if (!R.affiliation) return say(request, 403, 'Only the Training Officer or a chief can record this.');
    const b = await readBody(request);
    if (!AFF_KINDS.includes(b.kind)) return say(request, 400, 'The action is not correct.');
    const st = await drillsState(db, env);
    const p = st.people.find(x => x.person_id === b.person_id); if (!p) return say(request, 404, 'This person is not on the drill roster.');
    if (p.person_id === me.person_id) return say(request, 403, 'You cannot record this for yourself.');
    const t = nowIso(), method = clean(b.method, 40) ?? null, note = clean(b.note, 300) ?? null;
    const dup = await db.prepare('SELECT id FROM drills_affiliation_action WHERE person_id = ? AND kind = ? AND latest_miss_date IS ? ').bind(p.person_id, b.kind, p.standing.latest_miss).first();
    if (dup) return json(request, 200, { ok: true, unchanged: true });
    await db.batch([db.prepare('INSERT INTO drills_affiliation_action (person_id, kind, streak_at_action, latest_miss_date, method, note, actor_id, actor_name, created_at) VALUES (?,?,?,?,?,?,?,?,?)')
      .bind(p.person_id, b.kind, p.standing.streak, p.standing.latest_miss, method, note, me.person_id, actorName, t),
      auditStmt(db, actor, 'drills', 'drills_affiliation_action', p.person_id, 'drills.affiliation.' + b.kind, null, { streak: p.standing.streak, latest_miss: p.standing.latest_miss, method })]);
    return json(request, 200, { ok: true });
  }

  return say(request, 404, 'This address is not in the app.');
}

// ---------------------------------------------------------------- routes -----------------------------
// ===================== TASK BOOK MODULE =====================
// Chief Andrus's Probationary Firefighter Task Book (spec: taskbook HANDOFF, prototype v18).
// Every record is one row in taskbook_entry. Rows are never changed or deleted: a correction voids the row
// (voided_at, voided_by, void_reason) and, where needed, a new row is written. Every write is audited.

// TB_CATALOG:BEGIN
const TB_CATALOG = {"source":"CCFD13 Probationary Task Book prototype (claude.ai artifact), version 18, 2026-12-10","phases":[{"key":"P1","name":"Phase One","subtitle":"Orientation · Weeks 1–12 academy · Weeks 13–16 Operational Proficiency","description":"Phase One has three parts. (1) Pre-academy orientation days: the recruit is shown each Operational Proficiency task in a training manner. (2) Weeks 1–12, the NFPA 1010 Firefighter I academy: all 15 chapters of IFSTA Essentials of Fire Fighting, 8th ed., with Weeks 3, 6 and 12 each covering two chapters; Monday 6–9 pm class plus Saturday skills day, about 10.5 hours a week; each week lists its Firefighter I skills to check off. (3) Weeks 13–16, Operational Proficiency: after the academy, the recruit returns to prove skills knowledge on the station tasks shown at orientation (phone answering, SCBA mask washing, bunker gear washing and the rest) and is signed off on each.","tasks":[{"id":"P1-00","title":"Pre-Academy Orientation Days","suggestedCreditHours":2,"standard":"On the orientation days before the academy starts, the shift lead or Training Officer shows the recruit, in a training manner, every Operational Proficiency task (P1-01 to P1-25): what each requires, where its references and equipment are, and the standard the recruit will be held to. Orientation is instruction only; no Operational Proficiency task is signed off at orientation. After the 12-week academy, the recruit returns for the 4-week Operational Proficiency period (Weeks 13–16) to prove skills knowledge on each task. Record orientation time here only, not again in a task's instruction log.","wkLabel":"Before Week 1","noAtt":true,"checks":["Member orientation & administration (P1-01, 05, 08, 21, 24): Welcome Aboard Manual issued; email request process; daily schedule; chain of command; District map","Station readiness & customer service (P1-09, 10, 11, 17, 19): station walk-through, doors, bays, alarm; phone answering and messages; visitor rules; records process","PPE, safety & member care (P1-02, 03, 04, 06, 07, 18, 23, 25): respiratory protection sequence; PPE issue and inspection; bunker gear washing and decon; SCBA mask washing; exposure forms; rehab","Apparatus & equipment (P1-12, 13, 14, 15, 16, 20, 22): apparatus walk-around (no operation); inventories; radios; alerting; cleaning and SDS; deficiency reporting"],"signLabel":"Orientation delivered","memberAck":"I was shown each Operational Proficiency task at orientation and understand I must return in Weeks 13–16 to prove skills knowledge and be signed off on each task.","group":"pre-academy-orientation"},{"id":"AC-01","title":"Academy — Ch. 1: Introduction to the Fire Service and Firefighter Safety","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 1 (NFPA 1010 Firefighter I). Core focus: Fire service organization, firefighter responsibilities, safety culture, risk reduction, health, wellness, and professional conduct. Knowledge chapter: no skill sheets. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":1,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 1)","Remediation completed, or none needed"],"signLabel":"Academy week 1 complete","group":"academy"},{"id":"AC-02","title":"Academy — Ch. 2: Operational Scene Safety and Management","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 2 (NFPA 1010 Firefighter I). Core focus: Scene size-up, risk management, accountability, incident management, zones, hazards, and ICS/NIMS fundamentals. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":2,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 2)","Skill: Mount and dismount apparatus safely","Skill: Use the personnel accountability system","Skill: Set up scene control zones and traffic-control devices","Remediation completed, or none needed"],"signLabel":"Academy week 2 complete","group":"academy"},{"id":"AC-03","title":"Academy — Ch. 3–4: Communications; Building Construction","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 3–4 (NFPA 1010 Firefighter I). Core focus: Radio and interpersonal communications, dispatch information, building systems, construction types, structural features, and collapse indicators. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":3,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 3–4)","Skill: Answer a business or non-emergency call","Skill: Receive an emergency call and gather incident information","Skill: Transmit and receive messages on a portable radio","Skill: Transmit emergency traffic (Mayday)","Remediation completed, or none needed"],"signLabel":"Academy week 3 complete","group":"academy"},{"id":"AC-04","title":"Academy — Ch. 5: Fire Dynamics","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 5 (NFPA 1010 Firefighter I). Core focus: Combustion, heat transfer, fire behavior, smoke, fire development, flow paths, and fireground implications. Knowledge chapter: no skill sheets. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":4,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 5)","Remediation completed, or none needed"],"signLabel":"Academy week 4 complete","group":"academy"},{"id":"AC-05","title":"Academy — Ch. 6: Firefighter Personal Protective Equipment","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 6 (NFPA 1010 Firefighter I). Core focus: PPE components, inspection, limitations, SCBA concepts, donning and doffing, contamination reduction, and respiratory protection program awareness. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":5,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 6)","Skill: Don and doff structural PPE","Skill: Inspect, clean, and store PPE","Skill: Don and doff SCBA (over-the-head, coat, and seat-mount methods)","Skill: Inspect SCBA","Skill: Clean and sanitize SCBA","Skill: Replace an SCBA cylinder (one- and two-person)","Skill: Refill an SCBA cylinder","Skill: SCBA emergency procedures (low air, malfunction)","Skill: Exit through a restricted passage while wearing SCBA","Remediation completed, or none needed"],"signLabel":"Academy week 5 complete","group":"academy"},{"id":"AC-06","title":"Academy — Ch. 7–8: Portable Fire Extinguishers; Ropes and Knots","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 7–8 (NFPA 1010 Firefighter I). Core focus: Extinguisher selection and safe use; rope types, inspection, knots, and firefighter applications. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":6,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 7–8)","Skill: Inspect a portable fire extinguisher","Skill: Select and operate a stored-pressure water extinguisher","Skill: Select and operate a dry chemical extinguisher","Skill: Select and operate a CO2 extinguisher","Skill: Inspect, clean, and store rope","Skill: Tie the safety knot, half hitch, and clove hitch","Skill: Tie the figure-eight family (figure-eight, bend, on a bight, follow-through)","Skill: Tie the bowline and becket bend","Skill: Hoist tools and equipment (axe, pike pole, ladder, hose line, fan, power tool)","Remediation completed, or none needed"],"signLabel":"Academy week 6 complete","group":"academy"},{"id":"AC-07","title":"Academy — Ch. 9: Ground Ladders","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 9 (NFPA 1010 Firefighter I). Core focus: Ladder types, inspection, carries, raises, climbing, placement, and safe working practices. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":7,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 9)","Skill: Inspect, clean, and maintain ground ladders","Skill: One-firefighter carry and raise","Skill: Two-firefighter carries and raises","Skill: Three- and four-firefighter carries and raises","Skill: Climb a ladder and lock in (leg lock)","Skill: Carry a tool up and down a ladder","Skill: Deploy a roof ladder","Remediation completed, or none needed"],"signLabel":"Academy week 7 complete","group":"academy"},{"id":"AC-08","title":"Academy — Ch. 10: Forcible Entry","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 10 (NFPA 1010 Firefighter I). Core focus: Building entry considerations, tools, door and window construction, controlled entry, and tool safety. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":8,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 10)","Skill: Inspect and maintain forcible entry tools","Skill: Force an inward-swinging door","Skill: Force an outward-swinging door","Skill: Through-the-lock entry","Skill: Force a padlock","Skill: Force windows","Skill: Breach a wall","Remediation completed, or none needed"],"signLabel":"Academy week 8 complete","group":"academy"},{"id":"AC-09","title":"Academy — Ch. 11: Structural Search and Rescue","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 11 (NFPA 1010 Firefighter I). Core focus: Search priorities, oriented search, victim removal, team integrity, and firefighter safety. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":9,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 11)","Skill: Primary search","Skill: Secondary search","Skill: Oriented / wall search with a partner","Skill: Victim drags (incline, blanket, webbing)","Skill: Victim carries (cradle, seat, extremities)","Skill: Assist a victim down a ground ladder","Skill: Firefighter self-rescue and entanglement","Remediation completed, or none needed"],"signLabel":"Academy week 9 complete","group":"academy"},{"id":"AC-10","title":"Academy — Ch. 12: Tactical Ventilation","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 12 (NFPA 1010 Firefighter I). Core focus: Ventilation principles, coordination with suppression, flow path awareness, and hazards. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":10,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 12)","Skill: Horizontal ventilation","Skill: Positive-pressure ventilation","Skill: Negative-pressure ventilation","Skill: Hydraulic ventilation","Skill: Vertical ventilation (sound the roof, cut and open)","Skill: Inspect and maintain ventilation tools and saws","Remediation completed, or none needed"],"signLabel":"Academy week 10 complete","group":"academy"},{"id":"AC-11","title":"Academy — Ch. 13: Fire Hose, Hose Operations, and Hose Streams","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 13 (NFPA 1010 Firefighter I). Core focus: Hose types, loads, appliances, deployment, advancement, water delivery, and hose stream considerations. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":11,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 13)","Skill: Hose rolls (straight, donut, twin donut, self-locking)","Skill: Couple and uncouple hose","Skill: Hose loads (flat, accordion, horseshoe, preconnect)","Skill: Hydrant connection and forward lay","Skill: Reverse lay","Skill: Advance a charged line (level, stairs, ladder, standpipe)","Skill: Replace a burst section","Skill: Operate smooth-bore and fog nozzles","Skill: Inspect, clean, and maintain hose","Remediation completed, or none needed"],"signLabel":"Academy week 11 complete","group":"academy"},{"id":"AC-12","title":"Academy — Ch. 14–15: Fire Suppression; Overhaul, Property Conservation, and Scene Preservation","suggestedCreditHours":10.5,"standard":"IFSTA Essentials of Fire Fighting, 8th ed., Firefighter I Ch. 14–15 (NFPA 1010 Firefighter I). Core focus: Suppression fundamentals, overhaul, extension checks, property conservation, evidence awareness, and post-incident contamination reduction. Each skill is demonstrated to the IFSTA skill sheet and the applicable JPR. Instructors may adjust delivery to the adopted standard edition and the District training plan.","week":12,"academy":true,"noAtt":true,"inst":true,"checks":["Attendance (Monday class and Saturday skills day)","Assigned reading and knowledge check (Ch. 14–15)","Skill: Interior structure fire attack (live fire per NFPA 1403 / 1400)","Skill: Exterior Class A fire attack","Skill: Vehicle fire attack","Skill: Ground cover fire attack","Skill: Control building utilities (gas, electric, water)","Skill: Operate scene lighting and power equipment","Skill: Overhaul and check for extension","Skill: Salvage covers and water removal","Skill: Preserve the scene and evidence","Firefighter I written assessment passed","Remediation completed, or none needed"],"signLabel":"Academy week 12 complete","group":"academy"},{"id":"P1-01","title":"Welcome Aboard Manual Review","suggestedCreditHours":0.5,"standard":"Read the current CCFD13 Welcome Aboard Manual in its entirety. Identify and explain the two key phrases embedded in the reading material. Record the phrases below and discuss their meaning with the shift lead.","week":13,"fields":[["kp1","Key phrase 1"],["kp2","Key phrase 2"]],"group":"operational-proficiency"},{"id":"P1-02","title":"SCBA Full-Face Respirator Fit Testing","suggestedCreditHours":1,"standard":"Complete the required medical clearance and fit-testing process for the assigned full-face SCBA facepiece. Demonstrate correct donning, doffing, seal-check procedures, care, and limitations as directed by the fit-test administrator. Record fit-test documentation in the designated District process.","week":15,"fields":[["mm","Facepiece make / model / size"],["fd","Fit-test date"],["fa","Fit-test administrator"],["rr","Record reference"]],"group":"operational-proficiency"},{"id":"P1-03","title":"Half-Mask N95 Respirator Fit Testing","suggestedCreditHours":0.75,"standard":"Complete required medical clearance and fit testing for the assigned half-mask N95 respirator. Demonstrate correct selection, donning, doffing, user seal check, limitations, and care. A fit test must be completed for the specific make, model, and size as required by the respiratory protection program.","week":15,"fields":[["mm","Respirator make / model / size"],["fd","Fit-test date"],["fa","Fit-test administrator"],["rr","Record reference"]],"group":"operational-proficiency"},{"id":"P1-04","title":"Medical Program Director Respirator Approval","suggestedCreditHours":0.25,"standard":"This is an administrative approval checkpoint, not a member self-certification. Obtain and verify the returned Medical Program Director (MPD) approval for respirator use. Only Division Chief Andrus or Division Chief Boyce may complete the District approval sign-off, and only after the MPD office approval has been received and documented.","week":15,"fields":[["md","MPD approval received — date"],["mr","Reference / record"]],"signNote":"Sign-off by Division Chief Andrus or Division Chief Boyce only.","group":"operational-proficiency"},{"id":"P1-05","title":"Department Email and Agency Network Access","suggestedCreditHours":0.5,"standard":"Request a department-specific agency email account through the NCEMS IT administrator (BC of Operations). With a fire shift supervisor, successfully access the assigned department email and authorized agency network resources. Demonstrate basic login, password and security practices, and the ability to locate approved District resources. Do not share passwords.","week":13,"group":"operational-proficiency"},{"id":"P1-06","title":"Turnout Gear Inspection and Care","suggestedCreditHours":0.5,"standard":"Identify each component of issued structural PPE. Demonstrate routine inspection for damage and contamination, correct storage, reporting deficiencies, and separation of contaminated PPE. Follow District procedures and manufacturer instructions.","week":15,"group":"operational-proficiency"},{"id":"P1-07","title":"Turnout Gear Washing and Decontamination","suggestedCreditHours":1,"standard":"Demonstrate the District-approved gross decontamination and laundering process, including when to wash, proper handling and bagging, approved washer/extractor and detergent settings, drying, documentation, and prevention of cross-contamination. Do not use household laundering methods unless specifically authorized.","week":15,"group":"operational-proficiency"},{"id":"P1-08","title":"Station Daily Schedule and Member Responsibilities","suggestedCreditHours":0.25,"standard":"Explain the daily station schedule, assigned duties, training expectations, station readiness responsibilities, and how to communicate schedule conflicts or absences. Locate the current schedule and identify the shift lead.","week":13,"group":"operational-proficiency"},{"id":"P1-09","title":"Station Opening, Closing, and Security","suggestedCreditHours":0.5,"standard":"Demonstrate applicable station opening and closing procedures, access control, securing doors and bays, visitor awareness, alarm and security procedures, and notification of facility issues.","week":14,"group":"operational-proficiency"},{"id":"P1-10","title":"Telephone Answering and Message Handling","suggestedCreditHours":0.5,"standard":"Answer the station telephone professionally using the District-approved greeting. Obtain caller name, callback number, reason for call, urgency, and message details; route calls appropriately. Do not disclose protected information or make unauthorized operational commitments.","week":14,"group":"operational-proficiency"},{"id":"P1-11","title":"Customer Service and Public Interaction","suggestedCreditHours":0.5,"standard":"Demonstrate respectful, professional interaction with residents and visitors. Explain how to receive a concern, remain within role and authority, protect confidential information, document or relay the issue, and notify a supervisor when needed.","week":14,"group":"operational-proficiency"},{"id":"P1-12","title":"Apparatus Daily Inspection — Exterior and Cab","suggestedCreditHours":1.5,"standard":"With an authorized operator, locate and inspect assigned apparatus compartments, exterior condition, tires, wheels, lights, mirrors, windows, cab safety equipment, seat belts, and obvious damage or leaks. Identify and report deficiencies. Do not operate apparatus unless separately authorized.","week":16,"group":"operational-proficiency"},{"id":"P1-13","title":"Apparatus Inventory and Equipment Familiarization","suggestedCreditHours":1,"standard":"Locate assigned tools and equipment, identify their intended use, verify inventory against the District checklist, identify missing or damaged equipment, and return equipment to its designated location. Do not remove equipment or alter inventory without authorization.","week":16,"group":"operational-proficiency"},{"id":"P1-14","title":"Apparatus Start-Up and Equipment Checks (Supervised)","suggestedCreditHours":1.5,"standard":"Under direct supervision and only as permitted by District policy, identify the apparatus start-up and check sequence, warning indicators, fluid and air checks, pump or auxiliary equipment locations, and required documentation. This task does not authorize driving or independent apparatus operation.","week":16,"group":"operational-proficiency"},{"id":"P1-15","title":"Station Cleaning and Sanitation","suggestedCreditHours":0.5,"standard":"Demonstrate assigned daily and weekly cleaning responsibilities, correct product use, safe handling, cleaning of high-touch surfaces, restroom and kitchen care, and separation of clean and contaminated areas. Follow SDS and District infection-control procedures.","week":16,"group":"operational-proficiency"},{"id":"P1-16","title":"Radio and Station Communications","suggestedCreditHours":0.5,"standard":"Identify assigned radios, channels and talkgroups, call signs, radio discipline, emergency traffic priority, and procedures for requesting clarification. Demonstrate a clear, concise radio transmission in a training setting.","week":16,"group":"operational-proficiency"},{"id":"P1-17","title":"Incident Report and Records Awareness","suggestedCreditHours":0.5,"standard":"Locate the District-approved process for incident documentation and records handling. Explain the member's responsibility to provide accurate, timely information and to protect confidential, medical, and personally identifiable information.","week":14,"group":"operational-proficiency"},{"id":"P1-18","title":"PPE, Exposure Reporting, and Infection Control","suggestedCreditHours":0.75,"standard":"Explain exposure recognition, immediate notification, reporting pathways, contaminated equipment handling, hand hygiene, and applicable infection-control practices. Demonstrate the District process for reporting a suspected exposure.","week":15,"group":"operational-proficiency"},{"id":"P1-19","title":"Public Education and Visitor/Tour Procedures","suggestedCreditHours":0.5,"standard":"Explain how to greet visitors, maintain a safe station environment, obtain supervisor direction, protect restricted areas and records, and support approved public education or station tours.","week":14,"group":"operational-proficiency"},{"id":"P1-20","title":"Emergency Notifications and Station Response Readiness","suggestedCreditHours":0.5,"standard":"Explain how station personnel receive and acknowledge dispatch and notifications, move safely to assigned response positions, maintain situational awareness, and follow the shift lead's direction. Demonstrate only in a controlled drill.","week":16,"group":"operational-proficiency"},{"id":"P1-21","title":"District Geography, Stations, and Response Area Familiarization","suggestedCreditHours":0.5,"standard":"Identify District stations, the primary response area, major roads, key landmarks, water sources and hydrants where applicable, and the process for using approved mapping and dispatch resources.","week":13,"group":"operational-proficiency"},{"id":"P1-22","title":"Tools, Equipment, and Deficiency Reporting","suggestedCreditHours":1,"standard":"Demonstrate safe handling, basic inspection, cleaning, storage, and deficiency reporting for assigned hand tools and equipment. Identify equipment that requires specialized training or authorization before use.","week":16,"group":"operational-proficiency"},{"id":"P1-23","title":"Hydration, Rehab, and Member Wellness Procedures","suggestedCreditHours":0.5,"standard":"Explain the District's expectations for hydration, rehabilitation, fatigue reporting, heat and cold stress recognition, and seeking assistance. Identify the supervisor notification process.","week":15,"group":"operational-proficiency"},{"id":"P1-24","title":"Chain of Command and Conduct","suggestedCreditHours":0.25,"standard":"Identify the District chain of command, shift lead responsibilities, expectations for professional conduct, conflict resolution, reporting concerns, and the requirement to follow lawful orders and District policy.","week":13,"group":"operational-proficiency"},{"id":"P1-25","title":"SCBA Facepiece (Mask) Cleaning and Sanitizing","suggestedCreditHours":0.5,"standard":"After use, remove the SCBA facepiece, wash it with District-approved cleaner and water, rinse, disinfect, and air dry per the manufacturer's instructions. Inspect the lens, head harness, exhalation valve, and voice amplifier for damage, report deficiencies, and return the facepiece to its assigned bag or location ready for service. Never share an unsanitized facepiece.","week":15,"group":"operational-proficiency"},{"id":"P1-SO","title":"Phase One Completion Sign-Off","suggestedCreditHours":0,"standard":"Confirm orientation, the academy, and all Operational Proficiency tasks are complete before the member moves to Phase Two.","noAtt":true,"phase":true,"checks":["Pre-academy orientation delivered and acknowledged (P1-00)","All 12 academy weeks signed off (Firefighter I skills) and records attached","All 25 Operational Proficiency tasks signed off (Weeks 13–16)","Respiratory protection sequence complete"],"memberAck":"I acknowledge completion of Phase One.","group":"phase-signoff"}]},{"key":"P2","name":"Phase Two","subtitle":"Months 5–8 · Company integration & special hazards rescue","description":"Firefighter I skills are covered in the Phase One academy. Phase Two integrates the member into the assigned company and adds special hazards rescue: vehicle extrication, low-angle rope rescue, and water rescue. All practical work is in a training setting or under direct supervision.","tasks":[{"id":"P2-01","title":"Crew Communication, Accountability, and Officer Direction","suggestedCreditHours":1,"standard":"During a supervised drill, use the District accountability system correctly, stay with the assigned crew, and acknowledge and repeat back orders from the officer or shift lead. Respond to a personnel accountability report (PAR) request, report task completion and changing conditions, and identify when and how to transmit emergency traffic."},{"id":"P2-02","title":"Roadway Incident Scene Safety","suggestedCreditHours":1,"standard":"Wear high-visibility apparel, exit the apparatus on the protected side, and explain blocking apparatus placement and the safe work zone. Deploy cones or other traffic-control devices as directed and identify vehicle hazards (fuel leaks, airbags, alternative-fuel and electric vehicles) to report to the officer."},{"id":"P2-03","title":"Response Area Water Supply, Maps, and Mutual-Aid Interfaces","suggestedCreditHours":1,"standard":"Building on P1-21, use District maps or mobile data to route to five addresses chosen by the evaluator and name the nearest hydrant or water source for each. Identify neighboring agencies, their apparatus designations, and the radio channels and procedures used on mutual- or automatic-aid incidents."},{"id":"P2-04","title":"On-Scene Contamination Reduction and Rehab","suggestedCreditHours":0.75,"standard":"After a training evolution, perform on-scene gross decontamination of PPE and SCBA, clean exposed skin with District-provided wipes, and bag contaminated gear for transport. Report to rehab, hydrate, and explain the signs that require a member to stay in rehab or seek medical evaluation."},{"id":"P2-05","title":"Vehicle Extrication — Special Hazards Rescue","suggestedCreditHours":4,"standard":"Prerequisite: P2-02 signed off. As part of a rescue crew, size up a vehicle collision, control hazards, and stabilize the vehicle on its wheels, side, and roof. Manage glass, gain access, and create space using District hand and hydraulic tools. Identify airbag, SRS, high-strength steel, and electric or hybrid vehicle hazards, and protect the patient throughout.","checks":["Scene size-up and hazard control (traffic, fuel, battery)","Vehicle stabilization: on wheels, on side, on roof","Glass management","Door removal","Roof flap or removal","Dash roll or lift","Hydraulic tool operation and safety","Airbag / SRS and EV or hybrid vehicle hazards identified","Patient protection during extrication"],"pre":["P2-02"]},{"id":"P2-06","title":"Low Angle Rope Rescue (LARRO) — Setup, Use, and Operations","suggestedCreditHours":4,"standard":"Prerequisite: Academy Week 6 (ropes and knots) signed off. Using the District LARRO rope bag, identify each piece of equipment and explain its purpose, ratings, inspection, and limits. As part of a rope team, build a 3:1 and a 5:1 mechanical advantage system, each with a change of direction, using a snatch block where directed. Fit and check rescuer and patient harnesses. Complete a full system safety check before loading, then haul a load on a low-angle slope using standard commands. Break down, inspect, and repack the bag to District standard.","checks":["Orientation to the LARRO rope bag — layout and contents","Equipment identification and knowledge — purpose, ratings, inspection, limits","3:1 system built with change of direction","5:1 system built with change of direction","Snatch block use — placement and change of direction","Rescuer and patient harnesses — donned, adjusted, and checked","System safety check completed before loading","Hauling a load — commands, team roles, controlled haul","Equipment broken down, inspected, and repacked"],"pre":["AC-06"]},{"id":"P2-07","title":"Swift Water Rescue Awareness","suggestedCreditHours":4,"standard":"Complete District swift water rescue awareness training. Explain the awareness-level role: recognize the hazard, secure the scene, call for qualified water rescue resources, and perform only shore-based actions. Identify moving-water hazards (low-head dams and hydraulics, strainers, foot entrapment, undercut banks, cold water, debris) and read the water (eddies, upstream and downstream V's, current speed). Explain the rescue sequence of talk, reach, throw, row, go, and why structural turnouts are never worn near moving water.","checks":["Awareness-level role and when to call for qualified water rescue resources","Moving-water hazards identified","Reading the water: eddies, V's, current","Rescue sequence: talk, reach, throw, row, go","Water rescue PPE: PFD and helmet; no turnouts near water","Scene control: upstream spotter, downstream safety, keeping bystanders back"]},{"id":"P2-08","title":"Water Rescue Hands-On Skills Day — Moulton Falls Park","suggestedCreditHours":8,"standard":"Prerequisite: P2-07 signed off. At the East Fork Lewis River, Moulton Falls Park, under the lead instructor's site safety plan (upstream spotter, downstream safety, qualified instructors), don and check the water rescue PFD and helmet, deploy a throw bag to the target at the distance the evaluator sets, belay and tend a rope from shore, and use reach tools. Any water entry, such as the defensive swimming position, takes place only as the lead instructor's safety plan allows. Move and care for the subject once ashore, and clean and inspect equipment afterward.","checks":["Site safety briefing attended","PFD and helmet donned and checked","Throw bag deployment hits the target at the set distance","Shore-based belay and rope tending","Reach tool use","Defensive swimming position (only if the safety plan allows water entry)","Subject moved and cared for once ashore","Equipment cleaned, inspected, and returned to service"],"checksOptional":true,"fields":[["lead","Lead instructor"],["cond","River conditions and water temperature"]],"pre":["P2-07"]},{"id":"P2-09","title":"Training Documentation and Authorization Review","suggestedCreditHours":0.5,"standard":"Enter training and response participation in the District records system as permitted by policy, and confirm Phase Two skill sheets and knowledge checks are filed. With the Training Officer, list tasks that need additional training, credentialing, or separate written authorization before the member may perform them.","log":{"name":"Tasks requiring separate authorization","cols":["Task","Requirement","Target date"]}},{"id":"P2-SO","title":"Phase Two Completion Sign-Off","suggestedCreditHours":0,"standard":"Confirm all Phase Two tasks are complete before the member moves to Phase Three.","noAtt":true,"phase":true,"checks":["All 9 Phase Two tasks signed off","Special hazards rescue skill sheets filed","Authorization gaps listed (P2-09)"],"memberAck":"I acknowledge completion of Phase Two."}]},{"key":"P3","name":"Phase Three","subtitle":"Months 9–12 · Operational competency","description":"The member shows consistent, safe performance of assigned duties at the level trained and evaluated, completes wildland and course requirements, and closes out the task book.","tasks":[{"id":"P3-01","title":"Wildland and Wildland-Urban Interface Awareness","suggestedCreditHours":1.5,"standard":"Inspect and don District wildland PPE and carry a fire shelter if issued. Explain LCES (lookouts, communications, escape routes, safety zones) and how fuel, weather, and topography drive fire behavior. As part of a crew, deploy a wildland hose lay or hand line and mop up a training area as directed."},{"id":"P3-02","title":"Post-Incident Equipment Restoration and Exposure Reporting","suggestedCreditHours":1,"standard":"After an incident or full-scale drill, return the apparatus to service: clean, inspect, and restock tools, hose, SCBA, and medical supplies, and report damage. Decontaminate PPE per P1-07, shower within the District time window, and complete the exposure or activity log required by District policy."},{"id":"P3-03","title":"Supervised Incident Response Log","suggestedCreditHours":1,"standard":"Record each emergency response attended during probation within current qualifications. At the end of Phase Three, the Training Officer reviews the log for variety of incident types and safe performance, then signs off.","noAtt":true,"fields":[["min","Minimum responses required (set by Training Officer)"]],"log":{"name":"Responses","cols":["Date","Incident no.","Incident type","Assigned role / tasks","Supervising officer"]},"signLabel":"Log reviewed and meets District requirement"},{"id":"P3-04","title":"Required Certifications — FEMA ICS/NIMS and CPR/AED","suggestedCreditHours":0.5,"standard":"Complete the four FEMA Emergency Management Institute independent-study courses (IS-100, IS-200, IS-700, IS-800) and hold a current American Red Cross CPR/AED card at the Healthcare Provider level (Basic Life Support for healthcare providers). Turn in each completion certificate or card. A Chief Officer scans or uploads each one, verifies the course name, the member's name, and the dates, then checks it off. Only Chief Officers may check off these items and sign this task.","noAtt":true,"checks":["IS-100 Introduction to the Incident Command System","IS-200 Basic ICS for Initial Response","IS-700 An Introduction to the National Incident Management System","IS-800 National Response Framework, An Introduction","American Red Cross CPR/AED — Healthcare Provider level (BLS) card, current"],"chiefChecks":true,"certs":true,"fields":[["cprexp","CPR/AED card expiration date"]],"signLabel":"Required certifications verified"},{"id":"P3-05","title":"Phase Three Scenario Evaluation","suggestedCreditHours":2,"standard":"In a multi-company training scenario chosen by the Training Officer (for example, a residential structure fire with a reported victim), perform as a crew member from dispatch through return to service. Every category below must be rated acceptable to pass.","checks":["Response and scene safety — acceptable","PPE, SCBA, and air management — acceptable","Accountability and crew integrity — acceptable","Radio communications — acceptable","Assigned fireground tasks — acceptable","Return to service and decontamination — acceptable"]},{"id":"P3-06","title":"Other District-Assigned Courses","suggestedCreditHours":0.5,"standard":"Complete any other courses the Training Officer assigns to this member and file the completion certificates. Check off only the courses that apply.","noAtt":true,"checks":["Hazardous materials awareness / operations","First aid / EMS credential (as required)"],"checksOptional":true,"certs":true,"fields":[["oth","Other District-assigned courses (name, date)",1]],"signLabel":"Assigned courses verified"},{"id":"P3-SO","title":"Phase Three Completion Sign-Off","suggestedCreditHours":0,"standard":"Confirm all Phase Three tasks are complete and the member is ready for final review, or open a Phase Four plan.","noAtt":true,"phase":true,"checks":["All 6 Phase Three tasks signed off","Consistent station readiness, customer service, and professional conduct observed","Ready for final review (or Phase Four plan opened)"],"memberAck":"I acknowledge completion of Phase Three."}]},{"key":"P4","name":"Phase Four","subtitle":"Months 13–18 · Extension & final review (if needed)","description":"Use Phase Four only when competencies remain incomplete at the 12-month target or command staff has approved an extension. It is not automatic and does not reduce standards.","tasks":[{"id":"P4-01","title":"Outstanding Competency Remediation Plan","suggestedCreditHours":0,"standard":"List each outstanding task or competency, why it remains incomplete, and the training or practice plan, mentor or evaluator, and target date to close it. The plan is signed by the Training Officer and acknowledged by the member before work begins.","noAtt":true,"fields":[["ext","Extension approved by / date"],["ntd","New target completion date"]],"log":{"name":"Plan items","cols":["Task no.","Outstanding competency","Reason incomplete","Training / practice plan","Mentor / evaluator","Target date","Closed (date)"]},"signLabel":"Plan approved","memberAck":"I have reviewed this remediation plan."},{"id":"P4-02","title":"Extension Progress Reviews","suggestedCreditHours":0,"standard":"Meet at least every 30 days during the extension to review progress against the P4-01 plan. Record whether the member is on track and any changes to the plan.","noAtt":true,"log":{"name":"Reviews","cols":["Date","Items closed since last review","On track? (Y/N)","Plan changes / notes"]},"signLabel":"Extension reviews complete"},{"id":"P4-03","title":"Final Records Verification and Recommendation","suggestedCreditHours":0,"standard":"Verify task-book items, certifications, course completions, medical approvals, and fit-test records in the appropriate District systems. Confirm safe, professional, reliable performance within current qualifications and authorization. The Training Officer or designee gives a written recommendation to the Fire Chief or authorized command representative.","noAtt":true,"checks":["Phase One, Two, and Three task pages and phase sign-offs complete","P4-01 plan items closed (if Phase Four was used)","FEMA ICS certificates and CPR/AED Healthcare Provider card (P3-04) and other course completions (P3-06) verified","Medical clearance, fit-test, and MPD records verified in the secure record system","Response log reviewed (P3-03)"],"fields":[["rec","Training Officer recommendation",0,["","Recommend successful completion","Extend with plan","Do not recommend"]],["why","Written recommendation / rationale",1],["dc","Division Chief / command review (name, date)"],["fc","Fire Chief / authorized approval (name, date)"]],"signLabel":"Records verified and recommendation made"}]},{"key":"FIN","name":"Closeout","subtitle":"Final acknowledgment & records check","description":"A completed task-book item does not by itself authorize driving or operating apparatus, a specialized function, independent equipment use, or acting outside current training, certification, medical clearance, or District authorization.","tasks":[{"id":"FINAL","title":"Final Probationary Member Acknowledgment and Records Check","suggestedCreditHours":0,"standard":"I acknowledge that this task book records training, supervised practice, and evaluation completed during my probationary period with Clark County Fire District 13. I am responsible for asking questions when unsure, following District policies and supervisor direction, maintaining qualifications, and promptly reporting safety concerns, exposures, injuries, and equipment deficiencies.","noAtt":true,"checks":["Task book filed in member training record","Academy records attached","Fit-test / MPD documentation verified in secure record system","Final review recorded"],"fields":[["adm","Administrative notes",1]],"signLabel":"Final approval","memberAck":"I acknowledge the statement above and that a completed task-book item does not by itself authorize me to act outside my current training, certification, medical clearance, or District authorization."}]}],"totals":{"tasks":60,"checklistItems":175,"approvedEvaluations":235,"suggestedCreditHours":175}};
// TB_CATALOG:END

const TB_LV = { basic: 1, super: 2, chief: 3 };
const TB_LVNAME = { 1: 'Basic Evaluator', 2: 'Shift Supervisor', 3: 'Chief Officer' };
const TB_GATE = { P2: 'P1', P3: 'P2', P4: 'P3', FIN: 'P3' };
const TB_NEXT = { P1: 'P2', P2: 'P3', P3: 'FIN' };
const TB_KINDS = ['inst', 'att', 'practice', 'check', 'signoff', 'field', 'logrow', 'comment', 'ack', 'advance', 'advclear'];
const tbReady = new WeakSet();
const TB_CERT_MAX = 20 * 1024 * 1024;
const TB_EXT = { 'application/pdf': 'pdf', 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/heic': 'heic' };
// The file type comes from the file's first bytes, never from the name or what the phone says.
function tbFileType(b) {
  const s = (i, n) => String.fromCharCode(...b.slice(i, i + n));
  if (s(0, 5) === '%PDF-') return 'application/pdf';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x89 && s(1, 3) === 'PNG') return 'image/png';
  if (s(0, 4) === 'RIFF' && s(8, 4) === 'WEBP') return 'image/webp';
  if (s(4, 4) === 'ftyp' && /^(heic|heix|hevc|mif1|msf1)$/.test(s(8, 4))) return 'image/heic';
  return null;
}


const TB = (() => {
  const phases = TB_CATALOG.phases.map(p => ({ key: p.key, name: p.name, tasks: p.tasks.map(t => Object.assign({}, t, { phase_key: p.key })) }));
  const byId = {}; phases.forEach(p => p.tasks.forEach(t => { byId[t.id] = t; }));
  const src = String(TB_CATALOG.source || '');
  const v = (src.match(/version\s+(\d+)/) || [])[1], d = (src.match(/(\d{4}-\d{2}-\d{2})/) || [])[1];
  return { phases, byId, version: 'v' + (v || '0') + (d ? '-' + d : '') };
})();

// Port of the prototype's rules (HANDOFF §6). Do not change them without Chief Andrus.
function tbReqLevel(t) {
  if (t.id === 'P1-04' || t.id === 'P3-04' || t.id === 'P3-SO' || t.id === 'FINAL' || t.phase_key === 'P4') return 3;
  if (t.phase || t.academy || t.id === 'P1-00' || t.phase_key === 'P2' || t.phase_key === 'P3') return 2;
  return 1;
}
function tbItemLevel(t) { return t.chiefChecks ? 3 : tbReqLevel(t); }
function tbIsSkill(t, i) {
  if (t.phase || t.certs || t.id === 'P1-00' || t.id === 'P3-05' || t.phase_key === 'P4' || t.phase_key === 'FIN') return false;
  return !/^(Attendance|Assigned reading|Remediation|Firefighter I written)/.test(t.checks[i]);
}
function tbPracticeable(t) { return !t.checks && !t.noAtt && !t.phase; }

// The person's evaluator level in the task book. The Training Officer counts as a Chief Officer.
// On a shared computer nobody has a level.
function tbMyLevel(me, shared) {
  if (shared) return 0;
  const l = TB_LV[me.level] || 0;
  return me.training_officer ? 3 : l;
}
function tbCanManage(me, shared) { return !shared && (!!me.training_officer || me.level === 'chief' || !!me.admin); }
function tbCanSeeAll(me, shared) { return !shared && (tbMyLevel(me, shared) >= 1 || !!me.admin); }

function tbInitials(name) {
  const parts = String(name || '').replace(/[,.]/g, ' ').split(/\s+/).filter(Boolean)
    .filter(w => !/^(lt|capt|cpt|dc|bc|chief|ff|eng|ems|div|batt|lieut|captain|lieutenant|mr|mrs|ms|dr)$/i.test(w));
  if (String(name || '').includes(',') && parts.length > 1) parts.push(parts.shift()); // "Andrus, Charles" -> CA
  return parts.slice(0, 3).map(w => w[0].toUpperCase()).join('') || '?';
}
function tbHours(v, max) {
  if (v === undefined || v === null || v === '') return null;
  const n = Number(v);
  if (!isFinite(n) || n < 0 || n > (max || 24)) throw fail('bad-value', 'Enter hours from 0 to ' + (max || 24) + '.');
  return (Math.round(n * 100) / 100).toFixed(2);
}
function tbDate(v, today) {
  const s = clean(v, 10);
  if (!s) return today;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s) || isNaN(Date.parse(s + 'T12:00:00Z'))) throw fail('bad-value', 'Enter the date as YYYY-MM-DD.');
  if (s > today) throw fail('bad-value', 'The date cannot be in the future.');
  return s;
}

async function ensureTaskbook(db) {
  if (tbReady.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS taskbook_assignment (book_id TEXT PRIMARY KEY, person_id TEXT NOT NULL UNIQUE, catalog_version TEXT NOT NULL,
      start_date TEXT, target_date TEXT, mentor_person_id TEXT, archived_at TEXT, created_at TEXT NOT NULL, created_by TEXT NOT NULL, updated_at TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS taskbook_entry (id INTEGER PRIMARY KEY AUTOINCREMENT, book_id TEXT NOT NULL, task_id TEXT NOT NULL, kind TEXT NOT NULL,
      item TEXT, data TEXT NOT NULL, by_person TEXT NOT NULL, by_name TEXT, by_level INTEGER NOT NULL DEFAULT 0, self INTEGER NOT NULL DEFAULT 0, at TEXT NOT NULL,
      voided_at TEXT, voided_by TEXT, voided_by_name TEXT, void_reason TEXT)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS taskbook_entry_book ON taskbook_entry(book_id, task_id)`),
    // Only one live check per item, one live sign-off per task, one live member initial per task.
    db.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS taskbook_entry_one_live ON taskbook_entry(book_id, task_id, kind, item) WHERE voided_at IS NULL AND kind IN ('check','signoff','ack')`),
    db.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS taskbook_entry_one_cert ON taskbook_entry(book_id, task_id, kind, item) WHERE voided_at IS NULL AND kind = 'cert'`)
  ]);
  tbReady.add(db);
}

// Fold the rows of one book into the state of each task.
function tbFold(rows) {
  const st = {}; const adv = {};
  const get = id => st[id] || (st[id] = { inst: [], att: [], practice: {}, checks: {}, signoff: null, fields: {}, log: [], comments: [], ack: null, certs: {} });
  for (const r of rows) {
    if (r.voided_at) continue;
    const d = JSON.parse(r.data || '{}');
    const e = { id: r.id, at: r.at, by: r.by_person, by_name: r.by_name, level: r.by_level, self: !!r.self, data: d };
    if (r.kind === 'advance' || r.kind === 'advclear') { (adv[r.task_id] || (adv[r.task_id] = { req: null, clear: null }))[r.kind === 'advance' ? 'req' : 'clear'] = r.at; continue; }
    const s = get(r.task_id);
    if (r.kind === 'inst') s.inst.push(e);
    else if (r.kind === 'att') s.att.push(e);
    else if (r.kind === 'practice') (s.practice[r.item] || (s.practice[r.item] = [])).push(e);
    else if (r.kind === 'check') s.checks[r.item] = e;
    else if (r.kind === 'signoff') s.signoff = e;
    else if (r.kind === 'field') s.fields[r.item] = e;     // the latest live row wins
    else if (r.kind === 'logrow') s.log.push(e);
    else if (r.kind === 'comment') s.comments.push(e);
    else if (r.kind === 'ack') s.ack = e;
    else if (r.kind === 'cert') s.certs[r.item] = e;   // a scanned certificate for one item (the file is in R2)
  }
  return { st, adv };
}

function tbBookState(rows) {
  const { st, adv } = tbFold(rows);
  const rec = id => st[id] || null;
  const signed = id => !!(st[id] && st[id].signoff);
  const phaseDone = k => k === 'P4' ? TB.phases.find(p => p.key === 'P4').tasks.every(t => signed(t.id)) : signed(k === 'FIN' ? 'FINAL' : k + '-SO');
  const unlocked = k => !TB_GATE[k] || phaseDone(TB_GATE[k]);
  const missing = k => TB.phases.find(p => p.key === k).tasks.filter(t => !t.phase && !signed(t.id)).map(t => t.id);
  const advRequest = k => { const a = adv[k]; return a && a.req && !(a.clear && a.clear >= a.req) ? a.req : null; };
  const status = t => {
    const r = rec(t.id);
    if (r && r.signoff) return 'done';
    if (!unlocked(t.phase_key)) return 'lock';
    if (!t.phase && advRequest(t.phase_key)) return 'missing';
    const att = (r && r.att) || [];
    if (!t.noAtt && att.length >= 5 && !att.some(a => a.data.result === 'Pass')) return 'review';
    if (r && (r.inst.length || att.length || r.log.length || Object.keys(r.checks).length || Object.keys(r.practice).length || Object.values(r.fields).some(f => f.data.v))) return 'prog';
    return 'none';
  };
  const blockers = t => {
    const r = rec(t.id) || { checks: {}, att: [] };
    const out = [];
    if (t.checks && !t.checksOptional) { const left = t.checks.filter((_, i) => !r.checks[i]).length; if (left) out.push('All ' + t.checks.length + ' checklist items (' + left + ' left)'); }
    if (t.phase) missing(t.phase_key).forEach(id => out.push(id));
    if (t.id === 'FINAL') { ['P1', 'P2', 'P3'].forEach(k => missing(k).forEach(id => out.push(id))); ['P1', 'P2', 'P3'].forEach(k => { if (!phaseDone(k)) out.push(k + '-SO'); }); }
    return out;
  };
  const progress = () => {
    const o = { tasks: 0, signed: 0, items: 0, checked: 0, phases: [] };
    TB.phases.forEach(p => {
      const ph = { key: p.key, name: p.name, tasks: 0, signed: 0, items: 0, checked: 0, suggested: 0, logged: 0, done: phaseDone(p.key), unlocked: unlocked(p.key), advance: TB_NEXT[p.key] ? advRequest(p.key) : null, missing: missing(p.key) };
      p.tasks.forEach(t => {
        const r = rec(t.id) || {}; ph.tasks++; if (r.signoff) ph.signed++;
        ph.suggested += Number(t.suggestedCreditHours) || 0;
        if (t.checks) { ph.items += t.checks.length; t.checks.forEach((_, i) => { if ((r.checks && r.checks[i]) || r.signoff) ph.checked++; }); }
        ph.logged += tbLogged(r);
      });
      ph.total = ph.tasks + ph.items; ph.approved = ph.signed + ph.checked; ph.pct = ph.total ? ph.approved / ph.total : 0;
      ph.suggested = Math.round(ph.suggested * 100) / 100; ph.logged = Math.round(ph.logged * 100) / 100;
      o.phases.push(ph); o.tasks += ph.tasks; o.signed += ph.signed; o.items += ph.items; o.checked += ph.checked;
    });
    o.total = o.tasks + o.items; o.approved = o.signed + o.checked; o.pct = o.total ? o.approved / o.total : 0;
    o.percent = Math.round(o.pct * 100);
    return o;
  };
  const hours = () => {
    const h = { instruction: 0, practice: 0, checks: 0, suggested: 0 };
    TB.phases.forEach(p => p.tasks.forEach(t => {
      const r = rec(t.id); h.suggested += Number(t.suggestedCreditHours) || 0; if (!r) return;
      r.inst.forEach(x => h.instruction += +x.data.hours || 0);
      r.att.forEach(x => h.checks += +x.data.hours || 0);
      Object.values(r.checks).forEach(x => h.checks += +x.data.evalHrs || 0);
      Object.values(r.practice).forEach(l => l.forEach(x => h.practice += +x.data.hrs || 0));
    }));
    Object.keys(h).forEach(k => h[k] = (Math.round(h[k] * 100) / 100).toFixed(2));
    return h;
  };
  return { st, rec, signed, phaseDone, unlocked, missing, advRequest, status, blockers, progress, hours };
}
function tbLogged(r) {
  let n = 0; if (!r || !r.inst) return 0;
  r.inst.forEach(x => n += +x.data.hours || 0); r.att.forEach(x => n += +x.data.hours || 0);
  Object.values(r.checks).forEach(x => n += +x.data.evalHrs || 0);
  Object.values(r.practice).forEach(l => l.forEach(x => n += +x.data.hrs || 0));
  return n;
}

async function tbLoadBook(db, bookId) {
  const book = await db.prepare('SELECT * FROM taskbook_assignment WHERE book_id = ?').bind(bookId).first();
  if (!book) return null;
  const rows = (await db.prepare('SELECT * FROM taskbook_entry WHERE book_id = ? ORDER BY id').bind(bookId).all()).results || [];
  return { book, rows };
}

// The CPR/AED card expiry (P3-04 field cprexp). Warn from 60 days before; "expired" after the date.
const TB_CPR_WARN_DAYS = 60;
function tbParseDate(v) {
  const s = String(v || '').trim(); let m;
  if ((m = s.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/))) return m[1] + '-' + m[2].padStart(2, '0') + '-' + m[3].padStart(2, '0');
  if ((m = s.match(/^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{2}|\d{4})$/))) { const y = m[3].length === 2 ? '20' + m[3] : m[3]; return y + '-' + m[1].padStart(2, '0') + '-' + m[2].padStart(2, '0'); }
  return null;
}
function tbCpr(s) {
  const r = s.rec('P3-04'); const f = r && r.fields && r.fields.cprexp && r.fields.cprexp.data.v;
  if (!f) return null;
  const d = tbParseDate(f); if (!d || isNaN(Date.parse(d + 'T12:00:00Z'))) return { raw: String(f).slice(0, 40), date: null, days: null, state: 'unreadable' };
  const days = Math.round((Date.parse(d + 'T12:00:00Z') - Date.parse(pacDate(Date.now()) + 'T12:00:00Z')) / 86400000);
  return { date: d, days, state: days < 0 ? 'expired' : days <= TB_CPR_WARN_DAYS ? 'soon' : 'ok' };
}
function tbBookSummary(book, person, s) {
  const pr = s.progress();
  return { book_id: book.book_id, person_id: book.person_id, name: person ? person.display_name : '?', member_number: person ? person.member_number : null, shift: person ? person.shift : null,
    archived: !!book.archived_at, percent: pr.percent, approved: pr.approved, total: pr.total, signed: pr.signed, tasks: pr.tasks, checked: pr.checked, items: pr.items,
    phase: (pr.phases.find(p => p.unlocked && !p.done) || pr.phases[pr.phases.length - 1]).key,
    advance: pr.phases.filter(p => p.advance).map(p => ({ phase: p.key, missing: p.missing.length })),
    review: TB.phases.flatMap(p => p.tasks).filter(t => s.status(t) === 'review').map(t => t.id),
    cpr: tbCpr(s) };
}

// The wall TV: counts only, no names (README §4 item 6: names are off until the Chief turns them on).
async function taskbookTv(request, db) {
  await ensureTaskbook(db);
  const books = (await db.prepare('SELECT book_id FROM taskbook_assignment WHERE archived_at IS NULL').all()).results || [];
  const byPhase = { P1: 0, P2: 0, P3: 0, P4: 0, FIN: 0, done: 0 }; let sum = 0;
  for (const b of books) {
    const rows = (await db.prepare('SELECT * FROM taskbook_entry WHERE book_id = ? ORDER BY id').bind(b.book_id).all()).results || [];
    const s = tbBookState(rows); const pr = s.progress(); sum += pr.percent;
    if (s.signed('FINAL')) byPhase.done++; else byPhase[(pr.phases.find(p => p.unlocked && !p.done) || { key: 'FIN' }).key]++;
  }
  return json(request, 200, { recruits: books.length, averagePercent: books.length ? Math.round(sum / books.length) : 0, byPhase, names: false });
}

async function taskbookRoute(request, env, db, path, m, me, actor, tok) {
  await ensureTaskbook(db);
  const lvl = tbMyLevel(me, tok.shared), manage = tbCanManage(me, tok.shared), seeAll = tbCanSeeAll(me, tok.shared);
  const today = pacDate(Date.now());
  let mm;

  // The catalog: every signed-in person may read the blank book.
  if (path === '/api/taskbook/v1/catalog' && m === 'GET') {
    return json(request, 200, { version: TB.version, phases: TB.phases.map(p => ({ key: p.key, name: p.name, tasks: p.tasks.map(t => Object.assign({}, t, { reqLevel: tbReqLevel(t), itemLevel: tbItemLevel(t), skills: t.checks ? t.checks.map((_, i) => tbIsSkill(t, i)) : null, practiceable: tbPracticeable(t) })) })),
      levels: TB_LVNAME, totals: TB_CATALOG.totals });
  }

  // The books. Evaluators and officers see every book; a member sees only their own.
  if (path === '/api/taskbook/v1/books' && m === 'GET') {
    const books = (await db.prepare('SELECT b.*, p.display_name, p.member_number, p.shift FROM taskbook_assignment b JOIN people p ON p.person_id = b.person_id ORDER BY p.display_name COLLATE NOCASE').all()).results || [];
    const mine = books.filter(b => b.person_id === me.person_id);
    const list = seeAll ? books : mine;
    const out = [];
    for (const b of list) {
      const rows = (await db.prepare('SELECT * FROM taskbook_entry WHERE book_id = ? ORDER BY id').bind(b.book_id).all()).results || [];
      out.push(tbBookSummary(b, b, tbBookState(rows)));
    }
    return json(request, 200, { books: out, mine: mine[0] ? mine[0].book_id : null, level: lvl, levelName: TB_LVNAME[lvl] || null, canManage: manage, canSeeAll: seeAll, version: TB.version });
  }

  // Give a person a task book. The Training Officer, a chief or an administrator does this.
  if (path === '/api/taskbook/v1/books' && m === 'POST') {
    if (!manage) return say(request, 403, 'Only the Training Officer, a chief or an administrator can give a person a task book.');
    const b = await readBody(request);
    const p = b.person_id && await db.prepare('SELECT * FROM people WHERE person_id = ?').bind(String(b.person_id)).first();
    if (!p || p.status === 'archived') return say(request, 404, 'This person is not in the app.');
    const mentor = b.mentor_person_id ? await db.prepare('SELECT person_id FROM people WHERE person_id = ? AND status != ?').bind(String(b.mentor_person_id), 'archived').first() : null;
    if (b.mentor_person_id && !mentor) return say(request, 404, 'The mentor is not in the app.');
    const t = nowIso();
    const rec = { book_id: 'tb_' + newId().slice(2), person_id: p.person_id, catalog_version: TB.version, start_date: tbOptDate(b.start_date), target_date: tbOptDate(b.target_date), mentor_person_id: mentor ? mentor.person_id : null, archived_at: null, created_at: t, created_by: me.person_id, updated_at: t };
    const cols = Object.keys(rec);
    const r = await db.prepare('INSERT OR IGNORE INTO taskbook_assignment (' + cols.join(',') + ') VALUES (' + cols.map(() => '?').join(',') + ')').bind(...cols.map(k => rec[k])).run();
    if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'This person already has a task book.');
    await auditStmt(db, actor, 'taskbook', 'taskbook_assignment', rec.book_id, 'taskbook.book.created', null, rec).run();
    return json(request, 200, { book: rec });
  }

  if ((mm = path.match(/^\/api\/taskbook\/v1\/books\/(tb_[a-z0-9]{10,24})(\/[a-z]+)?$/))) {
    const loaded = await tbLoadBook(db, mm[1]);
    if (!loaded) return say(request, 404, 'This task book is not in the app.');
    const { book, rows } = loaded;
    const own = book.person_id === me.person_id;
    if (!seeAll && !own) return say(request, 403, 'You can see only your own task book.');
    const sub = mm[2] || '';

    if (sub === '' && m === 'GET') {
      const person = await db.prepare('SELECT display_name, member_number, shift, agency FROM people WHERE person_id = ?').bind(book.person_id).first();
      const mentor = book.mentor_person_id ? await db.prepare('SELECT display_name FROM people WHERE person_id = ?').bind(book.mentor_person_id).first() : null;
      const s = tbBookState(rows);
      const tasks = {};
      TB.phases.forEach(p => p.tasks.forEach(t => { tasks[t.id] = Object.assign({ status: s.status(t), blockers: s.blockers(t) }, s.rec(t.id) || {}); }));
      // Drill attendance hours: read only, never counted as practice and never a sign-off (README §4 item 7).
      await ensureDrills(db);
      const dh = await db.prepare("SELECT SUM(CAST(hours_credited AS REAL)) AS n FROM drills_attendance WHERE person_id = ? AND status = 'present' AND voided_at IS NULL").bind(book.person_id).first();
      const hours = Object.assign(s.hours(), { drills: (Math.round(((dh && dh.n) || 0) * 100) / 100).toFixed(2) });
      return json(request, 200, { book, person, mentor: mentor ? mentor.display_name : null, version: TB.version, progress: s.progress(), hours, tasks, cpr: tbCpr(s),
        me: { level: lvl, levelName: TB_LVNAME[lvl] || null, own, canManage: manage, initials: tbInitials(me.display_name), name: me.display_name } });
    }

    // Change the dates or the mentor, or archive / restore the book.
    if (sub === '/update' && m === 'POST') {
      if (!manage) return say(request, 403, 'Only the Training Officer, a chief or an administrator can change a task book.');
      const b = await readBody(request); const f = {};
      if ('start_date' in b) f.start_date = tbOptDate(b.start_date);
      if ('target_date' in b) f.target_date = tbOptDate(b.target_date);
      if ('mentor_person_id' in b) {
        if (b.mentor_person_id) { const x = await db.prepare('SELECT person_id FROM people WHERE person_id = ? AND status != ?').bind(String(b.mentor_person_id), 'archived').first(); if (!x) return say(request, 404, 'The mentor is not in the app.'); f.mentor_person_id = x.person_id; }
        else f.mentor_person_id = null;
      }
      if ('archived' in b) f.archived_at = b.archived ? (book.archived_at || nowIso()) : null;
      const keys = Object.keys(f).filter(k => f[k] !== book[k]);
      if (!keys.length) return json(request, 200, { book, unchanged: true });
      const t = nowIso(), b4 = {}, af = {}; keys.forEach(k => { b4[k] = book[k]; af[k] = f[k]; });
      const r = await db.prepare('UPDATE taskbook_assignment SET ' + keys.map(k => k + ' = ?').join(', ') + ', updated_at = ? WHERE book_id = ? AND updated_at = ?').bind(...keys.map(k => f[k]), t, book.book_id, book.updated_at).run();
      if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'Someone else changed this task book. Look again, then try again.');
      await auditStmt(db, actor, 'taskbook', 'taskbook_assignment', book.book_id, 'taskbook.book.updated', b4, af).run();
      return json(request, 200, { book: Object.assign({}, book, f, { updated_at: t }) });
    }

    // Attach a scanned certificate to one item (P3-04, P3-06). The member or an evaluator may attach.
    // The file goes to R2 (private bucket); the record keeps only its key, type, size and fingerprint.
    if (sub === '/cert' && m === 'POST') {
      if (!env.FILES) return say(request, 503, 'Certificate storage is not set up yet.');
      if (book.archived_at) return say(request, 400, 'This task book is archived. Restore it first.');
      if (!own && lvl < 1) return say(request, 403, 'Only the member or an evaluator can attach a certificate.');
      const q = new URL(request.url).searchParams;
      const t = TB.byId[q.get('task') || ''], i = Number(q.get('item'));
      if (!t || !t.certs || !t.checks || q.get('item') === null || !Number.isInteger(i) || i < 0 || i >= t.checks.length) return say(request, 400, 'This item does not take a certificate.');
      const s = tbBookState(rows), r = s.rec(t.id) || { checks: {}, certs: {} };
      if (!s.unlocked(t.phase_key)) return say(request, 403, 'This phase is locked.');
      if (r.signoff || r.checks[i]) return say(request, 400, 'This item is already checked off.');
      if (r.certs && r.certs[i]) return say(request, 409, 'This item already has a certificate. Remove it first.');
      const len = Number(request.headers.get('content-length') || 0);
      if (len > TB_CERT_MAX) return say(request, 413, 'The file is too big. The limit is 20 MB.');
      const buf = new Uint8Array(await request.arrayBuffer());
      if (!buf.length) return say(request, 400, 'The file is empty.');
      if (buf.length > TB_CERT_MAX) return say(request, 413, 'The file is too big. The limit is 20 MB.');
      const type = tbFileType(buf);
      if (!type) return say(request, 415, 'Attach a photo (JPEG, PNG, HEIC or WebP) or a PDF.');
      const sha = b64u(await crypto.subtle.digest('SHA-256', buf));
      const key = 'taskbook/' + book.book_id + '/' + t.id + '/' + newId().slice(2) + '.' + TB_EXT[type];
      await env.FILES.put(key, buf, { httpMetadata: { contentType: type } });
      const name = (clean(q.get('name'), 80) || 'certificate').replace(/[^A-Za-z0-9 ._()-]/g, '_');
      const data = { key, type, size: buf.length, sha256: sha, name };
      try {
        await db.batch([db.prepare('INSERT INTO taskbook_entry (book_id, task_id, kind, item, data, by_person, by_name, by_level, self, at) VALUES (?,?,?,?,?,?,?,?,?,?)')
          .bind(book.book_id, t.id, 'cert', String(i), JSON.stringify(data), me.person_id, me.display_name, lvl, own ? 1 : 0, nowIso()),
          auditStmt(db, actor, 'taskbook', 'taskbook_entry', book.book_id + '/' + t.id, 'taskbook.cert.attached', null, { task: t.id, item: i, type, size: buf.length, sha256: sha })]);
      } catch (e) { if (/UNIQUE/i.test(String(e.message))) return say(request, 409, 'Someone else attached a certificate first. Look again.'); throw e; }
      return json(request, 200, { ok: true });
    }
    // View a certificate: only people who may see this book. The file is never public.
    if (sub === '/file' && m === 'GET') {
      if (!env.FILES) return say(request, 503, 'Certificate storage is not set up yet.');
      const row = rows.find(r => r.id === Number(new URL(request.url).searchParams.get('entry')) && r.kind === 'cert');
      if (!row) return say(request, 404, 'This certificate is not in the task book.');
      const d = JSON.parse(row.data);
      const obj = await env.FILES.get(d.key);
      if (!obj) return say(request, 404, 'The file is missing from storage.');
      return new Response(obj.body, { status: 200, headers: Object.assign({ 'Content-Type': TB_EXT[d.type] ? d.type : 'application/octet-stream', 'Content-Disposition': 'inline; filename="certificate.' + (TB_EXT[d.type] || 'bin') + '"',
        'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'" }, cors(request)) });
    }

    // Write one record.
    if (sub === '/entry' && m === 'POST') {
      if (book.archived_at) return say(request, 400, 'This task book is archived. Restore it first.');
      const b = await readBody(request);
      const kind = TB_KINDS.includes(b.kind) ? b.kind : null;
      if (!kind) return say(request, 400, 'The app sent a record the server does not know.');
      const s = tbBookState(rows);
      const out = tbCheckEntry({ kind, b, s, lvl, own, me, today });
      if (out.error) return say(request, out.status || 400, out.error);
      const t = nowIso();
      const stmts = out.rows.map(x => db.prepare('INSERT INTO taskbook_entry (book_id, task_id, kind, item, data, by_person, by_name, by_level, self, at) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .bind(book.book_id, x.task, x.kind, x.item ?? null, JSON.stringify(x.data), me.person_id, me.display_name, lvl, own ? 1 : 0, t));
      out.rows.forEach(x => stmts.push(auditStmt(db, actor, 'taskbook', 'taskbook_entry', book.book_id + '/' + x.task, tbEvent(x.kind), null, { task: x.task, item: x.item ?? null, data: x.data })));
      try { await db.batch(stmts); }
      catch (e) { if (/UNIQUE/i.test(String(e.message))) return say(request, 409, 'Someone else recorded this first. Look again.'); throw e; }
      return json(request, 200, { ok: true });
    }

    // Void (undo) one record. The row stays, marked void with the reason.
    if (sub === '/void' && m === 'POST') {
      if (book.archived_at) return say(request, 400, 'This task book is archived. Restore it first.');
      const b = await readBody(request);
      const reason = clean(b.reason, 300);
      if (!reason) return say(request, 400, 'Say why you undo this record.');
      const row = rows.find(r => r.id === Number(b.entry_id));
      if (!row || row.voided_at) return say(request, 404, 'This record is not in the task book, or it is already undone.');
      const s = tbBookState(rows);
      const t = TB.byId[row.task_id];
      const err = tbCheckVoid({ row, t, s, lvl, own, me });
      if (err) return say(request, 403, err);
      const at = nowIso();
      const r = await db.prepare('UPDATE taskbook_entry SET voided_at = ?, voided_by = ?, voided_by_name = ?, void_reason = ? WHERE id = ? AND voided_at IS NULL').bind(at, me.person_id, me.display_name, reason, row.id).run();
      if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'Someone else undid this record first.');
      await auditStmt(db, actor, 'taskbook', 'taskbook_entry', String(row.id), 'taskbook.' + row.kind + '.voided', { task: row.task_id, item: row.item, data: JSON.parse(row.data) }, { reason }).run();
      return json(request, 200, { ok: true });
    }
  }

  return say(request, 404, 'This address is not in the app.');
}

function tbOptDate(v) {
  const s = clean(v, 10); if (!s) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s) || isNaN(Date.parse(s + 'T12:00:00Z'))) throw fail('bad-value', 'Enter the date as YYYY-MM-DD.');
  return s;
}

// Decide if one record may be written, and build the rows. Returns { rows } or { error, status }.
function tbCheckEntry({ kind, b, s, lvl, own, me, today }) {
  const no = (error, status) => ({ error, status: status || 403 });
  const evalKinds = ['inst', 'att', 'check', 'signoff', 'field', 'comment', 'advclear'];

  // Advance requests are per phase, not per task.
  if (kind === 'advance' || kind === 'advclear') {
    const k = String(b.phase || '');
    if (!TB_NEXT[k]) return no('Choose Phase One, Two or Three.', 400);
    if (!s.unlocked(k)) return no('This phase is locked.');
    if (kind === 'advance') {
      if (!own && lvl < 1) return no('Only the member or an evaluator can ask to advance.');
      if (s.phaseDone(k)) return no('This phase is already complete.', 400);
      return { rows: [{ task: k, kind, data: { missing: s.missing(k) } }] };
    }
    if (own) return no('You cannot clear a request in your own task book.');
    if (lvl < 2) return no('Only a Shift Supervisor or a Chief Officer can clear a request.');
    if (!s.advRequest(k)) return no('There is no open request for this phase.', 400);
    return { rows: [{ task: k, kind, data: {} }] };
  }

  const t = TB.byId[String(b.task || '')];
  if (!t) return no('This task is not in the task book.', 400);
  if (!s.unlocked(t.phase_key)) return no('This phase is locked. Nothing can be recorded in it yet.');
  if (evalKinds.includes(kind) && own) return no('You cannot sign or record evaluations in your own task book.');
  const r = s.rec(t.id) || { checks: {}, att: [], inst: [], signoff: null, ack: null, fields: {}, practice: {} };
  const signedNow = !!r.signoff;
  const notesOk = v => clean(v, 1000);

  if (kind === 'comment') {
    if (lvl < 1) return no('Only an evaluator can add a comment.');
    const text = clean(b.text, 2000); if (!text) return no('Write the comment.', 400);
    return { rows: [{ task: t.id, kind, data: { text } }] };
  }
  if (kind === 'ack') {
    if (!own) return no('Only the member can initial their own task book.');
    if (!signedNow) return no('This task is not signed off yet.', 400);
    if (r.ack) return no('You already initialed this task.', 400);
    return { rows: [{ task: t.id, kind, data: { initials: clean(b.initials, 6) || tbInitials(me.display_name), date: today } }] };
  }
  if (signedNow) return no('This task is signed off. Undo the sign-off first to change it.', 400);

  if (kind === 'inst') {
    if (lvl < 1) return no('Only an evaluator on the roster can log instruction.');
    return { rows: [{ task: t.id, kind, data: { date: tbDate(b.date, today), shift: pick(b.shift || null, SHIFTS) || null, who: clean(b.who, 80) || me.display_name, time: clean(b.time, 20), hours: tbHours(b.hours) || '0.00' } }] };
  }
  if (kind === 'att') {
    if (lvl < 1) return no('Only an evaluator on the roster can record a proficiency check.');
    if (t.noAtt) return no('This task has no proficiency check.', 400);
    const result = b.result === 'Pass' ? 'Pass' : b.result === 'Not yet' ? 'Not yet' : null;
    if (!result) return no('Choose Pass or Not yet.', 400);
    return { rows: [{ task: t.id, kind, data: { date: tbDate(b.date, today), shift: pick(b.shift || null, SHIFTS) || null, who: clean(b.who, 80) || me.display_name, time: clean(b.time, 20), hours: tbHours(b.hours) || '0.00', result, notes: notesOk(b.notes) } }] };
  }
  if (kind === 'practice') {
    if (lvl < 1 && !own) return no('Only an evaluator or the member can log practice.');
    const key = String(b.item || '');
    const m = key.match(/^i(\d{1,2})$/);
    if (m) { const i = +m[1]; if (!t.checks || i >= t.checks.length || !tbIsSkill(t, i)) return no('This item does not take practice time.', 400); }
    else if (key !== 't' || !tbPracticeable(t)) return no('This task does not take practice time.', 400);
    const hrs = tbHours(b.hrs); if (!hrs || hrs === '0.00') return no('Enter the practice hours.', 400);
    return { rows: [{ task: t.id, kind, item: key, data: { date: tbDate(b.date, today), hrs, note: clean(b.note, 300), self: own } }] };
  }
  if (kind === 'check') {
    const need = tbItemLevel(t);
    if (lvl < need) return no('Only a ' + tbNeedText(need) + ' can check off this item.');
    const i = Number(b.item);
    if (!t.checks || !Number.isInteger(i) || i < 0 || i >= t.checks.length) return no('This item is not on the task.', 400);
    if (r.checks[i]) return no('This item is already checked off.', 409);
    if (t.chiefChecks && !(r.certs && r.certs[i])) return no('Attach the certificate for this item first.', 400);
    return { rows: [{ task: t.id, kind, item: String(i), data: { date: tbDate(b.date, today), initials: clean(b.initials, 6) || tbInitials(me.display_name), printed: me.display_name, level: lvl, evalHrs: tbHours(b.evalHrs) || '0.00' } }] };
  }
  if (kind === 'field') {
    const need = tbReqLevel(t);
    if (lvl < need) return no('Only a ' + tbNeedText(need) + ' can fill in this field.');
    const f = (t.fields || []).find(x => x[0] === b.item);
    if (!f) return no('This field is not on the task.', 400);
    let v = clean(b.value, f[2] ? 2000 : 300);
    if (f[3] && v && !f[3].includes(v)) return no('Choose one of the listed answers.', 400);
    return { rows: [{ task: t.id, kind, item: f[0], data: { v } }] };
  }
  if (kind === 'logrow') {
    if (!t.log) return no('This task has no table.', 400);
    if (lvl < 1 && !(own && t.id === 'P3-03')) return no('Only an evaluator can add a row here.');
    const v = Array.isArray(b.values) ? b.values.slice(0, t.log.cols.length).map(x => clean(x, 300) || '') : [];
    if (!v.some(Boolean)) return no('Fill in the row.', 400);
    while (v.length < t.log.cols.length) v.push('');
    return { rows: [{ task: t.id, kind, data: { v } }] };
  }
  if (kind === 'signoff') {
    const need = tbReqLevel(t);
    if (lvl < need) return no('Only a ' + tbNeedText(need) + ' can sign this task.');
    const bl = s.blockers(t);
    if (bl.length) return no('Before you sign, complete: ' + bl.join(', ') + '.', 400);
    const rows = [];
    const pass = r.att.some(a => a.data.result === 'Pass');
    if (!t.noAtt && !pass) {
      if (!b.quick) return no('Record a passing proficiency check first.', 400);
      // The full-book quick sign records one passing check with the hours given.
      rows.push({ task: t.id, kind: 'att', data: { date: tbDate(b.date, today), shift: null, who: me.display_name, time: null, hours: tbHours(b.hours) || '0.00', result: 'Pass', notes: 'Recorded with the quick sign-off.' } });
    }
    rows.push({ task: t.id, kind, data: { date: tbDate(b.date, today), initials: clean(b.initials, 6) || tbInitials(me.display_name), printed: me.display_name, level: lvl } });
    return { rows };
  }
  return no('The app sent a record the server does not know.', 400);
}
// Event names agreed in the handoff README §5.1 (<module>.<thing>.<action>).
function tbEvent(kind) { return kind === 'check' ? 'taskbook.check.recorded' : kind === 'advance' ? 'taskbook.advance.requested' : kind === 'advclear' ? 'taskbook.advance.cleared' : 'taskbook.' + kind + '.created'; }
function tbNeedText(l) { return l === 1 ? 'listed evaluator' : l === 2 ? 'Shift Supervisor or Chief Officer' : 'Chief Officer'; }

// Who may undo a record.
function tbCheckVoid({ row, t, s, lvl, own, me }) {
  if (row.kind === 'ack') return own ? null : 'Only the member can undo their own initials.';
  if (row.kind === 'advance') return (row.by_person === me.person_id || (!own && lvl >= 2)) ? null : 'Only the person who asked, a Shift Supervisor or a Chief Officer can undo this.';
  // A certificate can be removed only before its item is checked off: by the person who attached it, or a Shift Supervisor or higher.
  if (row.kind === 'cert') {
    if (s.signed(t.id) || (s.rec(t.id) && s.rec(t.id).checks[row.item])) return 'This item is checked off. The certificate stays.';
    return (row.by_person === me.person_id || (!own && lvl >= 2)) ? null : 'Only the person who attached it, a Shift Supervisor or a Chief Officer can remove it.';
  }
  // A member may undo their own self-reported practice and their own response-log rows, until the task is signed.
  if (own && row.by_person === me.person_id && (row.kind === 'practice' || row.kind === 'logrow')) return (t && s.signed(t.id)) ? 'This task is signed off. Ask an evaluator.' : null;
  if (own) return 'You cannot undo evaluations in your own task book.';
  if (!t) return lvl >= 2 ? null : 'Only a Shift Supervisor or a Chief Officer can undo this.';
  const signed = s.signed(t.id);
  if (row.kind === 'signoff') {
    if (lvl < tbReqLevel(t)) return 'Only a ' + tbNeedText(tbReqLevel(t)) + ' can undo this sign-off.';
    return null;
  }
  if (signed && row.kind !== 'comment') return 'This task is signed off. Undo the sign-off first.';
  if (row.kind === 'check') return lvl >= tbItemLevel(t) ? null : 'Only a ' + tbNeedText(tbItemLevel(t)) + ' can undo this check-off.';
  if (row.kind === 'advclear') return lvl >= 2 ? null : 'Only a Shift Supervisor or a Chief Officer can undo this.';
  return (row.by_person === me.person_id || lvl >= 2) ? null : 'Only the person who wrote this record, a Shift Supervisor or a Chief Officer can undo it.';
}
// =================== END TASK BOOK MODULE ===================

// ===================== SCHEDULE MODULE =====================
// Who is on Engine 50, 51 and 52, from Aladtec through the NCEMS schedule API (features/OPEN-SHIFTS-FEATURES.md §1).
// Only this Worker reads the feed. The key is the Worker secret SCHED_API_KEY; it is never in a file or a browser.
// The feed is trimmed before it is saved: no reasons, notes, requests, hours or phone numbers are ever stored.
const SCHED_UNITS = ['E51', 'E52', 'E50'];
const SCHED_HOST = 'https://ncems-schedule';
const SCHED_MAX_BYTES = 16 * 1024 * 1024;
const SCHED_MIN_GAP_MS = 25 * 60 * 1000;      // check the feed every 30 minutes at most
const SCHED_E51_MIN = 2;                        // Engine 51 with 2 people is a whole shift (Derek)
const SCHED_KINDS = ['Sick', 'Vacation', 'Leave'];
const schedReady = new WeakSet();

async function ensureSchedule(db) {
  if (schedReady.has(db)) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS schedule_view (id INTEGER PRIMARY KEY CHECK (id = 1), generated_at TEXT NOT NULL, pulled_at TEXT NOT NULL, data TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS schedule_mine (person_id TEXT PRIMARY KEY, generated_at TEXT NOT NULL, data TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS schedule_status (id INTEGER PRIMARY KEY CHECK (id = 1), last_try TEXT, last_ok TEXT, last_error TEXT, generated_at TEXT, names_sig TEXT)'),
    db.prepare('INSERT OR IGNORE INTO schedule_status (id) VALUES (1)')
  ]);
  schedReady.add(db);
}

// "Andrus, Charles" and "Charles Andrus" are the same name. Nicknames are not matched.
function schedName(s) {
  let t = String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
  if (t.includes(',')) { const [last, first] = t.split(',', 2); t = (first.trim() + ' ' + last.trim()).trim(); }
  return t.replace(/[^a-z0-9' -]/g, '').replace(/\s+/g, ' ');
}
const sStr = (v, n) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, n || 80) : '');
const sTime = v => (/^\d{2}:\d{2}$/.test(v || '') ? v : '');

// The feed time "2026-12-03 16:21" is Pacific.
function schedGenMs(g) {
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}):?(\d{2})/.exec(g || ''); if (!m) return NaN;
  return Date.parse(m[1] + 'T' + m[2] + ':' + m[3] + ':00' + pacOffset(m[1]));
}

// Trim the feed to what this app may keep. Throws on a feed with the wrong shape.
function schedTrim(feed, people, today) {
  if (!feed || typeof feed !== 'object' || !feed.meta || typeof feed.days !== 'object' || !feed.days || Array.isArray(feed.days)) throw new Error('feed has the wrong shape');
  const gen = sStr(feed.meta.generated_at, 20);
  if (isNaN(schedGenMs(gen))) throw new Error('feed has no generated_at');
  const from = (() => { const d = new Date(today + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() - 7); return d.toISOString().slice(0, 10); })();
  const unitsMeta = {};
  for (const u of SCHED_UNITS) {
    const m = (feed.meta.units && feed.meta.units[u]) || {};
    const seats = {};
    (Array.isArray(m.seats) ? m.seats : []).forEach(s => { if (s && s.seat_id && !/PMA/i.test(s.seat_id) && !/EMS51/i.test(s.seat_id)) seats[sStr(s.seat_id, 40)] = sStr(s.label || s.slot, 40); });
    unitsMeta[u] = { name: sStr(m.name, 40) || u.replace(/^E/, 'Engine '), seats };
  }
  const days = {}; const fireNames = new Set();
  let nDays = 0;
  for (const [date, d] of Object.entries(feed.days)) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !d || typeof d !== 'object') continue;
    nDays++;
    if (date < from) continue;
    const taken = {}; (Array.isArray(d.trades) ? d.trades : []).forEach(t => { if (t && t.status === 'taken' && t.person) taken[schedName(t.person)] = sStr(t.trade_for); });
    const out = { dow: sStr(d.dow, 3), shift: sStr(d.shift, 2), units: {}, off: [] };
    for (const u of SCHED_UNITS) {
      const rows = (d.units && Array.isArray(d.units[u])) ? d.units[u] : [];
      out.units[u] = rows.filter(r => r && r.status === 'filled' && typeof r.person === 'string' && r.person.trim() && !/PMA/i.test(r.seat_id || '') && !/EMS51/i.test(r.seat_id || ''))
        .map(r => { const p = sStr(r.person); fireNames.add(schedName(p)); const tr = r.origin === 'trade' || r.deviation === 'trade';
          return [sStr(r.seat_id, 40), p, sTime(r.start), sTime(r.end), tr ? 'trade' : '', tr ? (taken[schedName(p)] || '') : '']; });
    }
    out._off = (Array.isArray(d.time_off) ? d.time_off : []).filter(t => t && t.person && SCHED_KINDS.includes(t.kind))
      .map(t => [sStr(t.person), sTime(t.start), sTime(t.end), t.kind]);   // only the kind: never the reason or any other field
    days[date] = out;
  }
  if (!nDays) throw new Error('feed has no days');
  // Time off: keep only people of this district (on a fire seat in the feed, or in this app).
  const ours = new Set(fireNames); people.forEach(p => { if (p.schedule_name) ours.add(schedName(p.schedule_name)); ours.add(schedName(p.display_name)); });
  for (const d of Object.values(days)) { d.off = d._off.filter(o => ours.has(schedName(o[0]))); delete d._off; }

  // "My shifts": for each linked person, their next shifts on every unit (their own data only).
  const mine = {};
  const linked = people.filter(p => p.schedule_name);
  if (linked.length) {
    const byName = {}; linked.forEach(p => { (byName[schedName(p.schedule_name)] = byName[schedName(p.schedule_name)] || []).push(p.person_id); });
    const unitName = u => (feed.meta.units && feed.meta.units[u] && sStr(feed.meta.units[u].name, 40)) || u;
    for (const [date, d] of Object.entries(feed.days)) {
      if (date < today || !d || !d.units) continue;
      for (const [u, rows] of Object.entries(d.units)) {
        if (!Array.isArray(rows)) continue;
        for (const r of rows) {
          if (!r || r.status !== 'filled' || !r.person || /PMA/i.test(r.seat_id || '') || /EMS51/i.test(r.seat_id || '')) continue;
          const ids = byName[schedName(r.person)]; if (!ids) continue;
          const seatLabel = (((feed.meta.units[u] || {}).seats || []).find(s => s.seat_id === r.seat_id) || {}).label || '';
          ids.forEach(id => (mine[id] = mine[id] || []).push([date, sStr(d.dow, 3), sStr(u, 10), unitName(u), sStr(seatLabel || r.slot || r.seat_id, 40), sTime(r.start), sTime(r.end), r.origin === 'trade' ? 'trade' : '']));
        }
      }
    }
    Object.values(mine).forEach(l => l.sort((a, b) => (a[0] + a[5]).localeCompare(b[0] + b[5])));
  }
  return { view: { generated_at: gen, units: unitsMeta, days }, mine };
}

function schedNamesSig(people) { return people.filter(p => p.schedule_name).map(p => p.person_id + '=' + schedName(p.schedule_name)).sort().join('|'); }

// Pull the feed if it changed. Safe to call from the timer and from a request.
async function schedPull(env, db, opts) {
  await ensureSchedule(db);
  if (!env.SCHED || !env.SCHED_API_KEY) return { ok: false, error: 'not-set-up' };
  const now = Date.now();
  const st = await db.prepare('SELECT * FROM schedule_status WHERE id = 1').first();
  if (!(opts && opts.force) && st.last_try && now - Date.parse(st.last_try) < SCHED_MIN_GAP_MS) return { ok: true, skipped: 'recent' };
  // Record the attempt first, so two runs at the same moment do not both pull.
  const tryAt = new Date(now).toISOString();
  const claim = await db.prepare("UPDATE schedule_status SET last_try = ? WHERE id = 1 AND COALESCE(last_try, '') = ?").bind(tryAt, st.last_try || '').run();
  if (!(claim.meta && claim.meta.changes === 1)) return { ok: true, skipped: 'busy' };
  const fail = async msg => { await db.prepare('UPDATE schedule_status SET last_error = ? WHERE id = 1').bind(String(msg).slice(0, 300)).run(); return { ok: false, error: msg }; };
  try {
    const people = (await db.prepare("SELECT person_id, display_name, schedule_name FROM people WHERE status != 'archived'").all()).results || [];
    const sig = schedNamesSig(people);
    const hr = await env.SCHED.fetch(SCHED_HOST + '/health', { redirect: 'manual', signal: AbortSignal.timeout(10000) });
    if (hr.status !== 200) return fail('health ' + hr.status);
    const health = await hr.json();
    const gen = sStr(health && health.generated_at, 20);
    const have = await db.prepare('SELECT generated_at FROM schedule_view WHERE id = 1').first();
    if (have && have.generated_at === gen && st.names_sig === sig) { await db.prepare('UPDATE schedule_status SET last_ok = ?, last_error = NULL WHERE id = 1').bind(tryAt).run(); return { ok: true, skipped: 'same' }; }
    // The key goes only to this one address. A redirect is refused, so the key is never sent anywhere else.
    const r = await env.SCHED.fetch(SCHED_HOST + '/schedule.json', { headers: { 'X-API-Key': env.SCHED_API_KEY }, redirect: 'manual', signal: AbortSignal.timeout(15000) });
    if (r.status !== 200) return fail('schedule ' + r.status);
    const len = Number(r.headers.get('content-length') || 0); if (len > SCHED_MAX_BYTES) return fail('schedule too big');
    const text = await r.text(); if (text.length > SCHED_MAX_BYTES) return fail('schedule too big');
    let feed; try { feed = JSON.parse(text); } catch (e) { return fail('schedule is not JSON'); }
    let t; try { t = schedTrim(feed, people, pacDate(now)); } catch (e) { return fail(e.message); }
    const stmts = [db.prepare('INSERT INTO schedule_view (id, generated_at, pulled_at, data) VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET generated_at = excluded.generated_at, pulled_at = excluded.pulled_at, data = excluded.data').bind(t.view.generated_at, tryAt, JSON.stringify(t.view)),
      db.prepare('DELETE FROM schedule_mine')];   // a cache of the feed, rebuilt each pull; not a record
    for (const [pid, list] of Object.entries(t.mine)) stmts.push(db.prepare('INSERT INTO schedule_mine (person_id, generated_at, data) VALUES (?, ?, ?)').bind(pid, t.view.generated_at, JSON.stringify(list)));
    stmts.push(db.prepare('UPDATE schedule_status SET last_ok = ?, last_error = NULL, generated_at = ?, names_sig = ? WHERE id = 1').bind(tryAt, t.view.generated_at, sig));
    await db.batch(stmts);
    return { ok: true, pulled: true, generated_at: t.view.generated_at };
  } catch (e) { return fail(e && e.name === 'TimeoutError' ? 'timed out' : (e && e.message) || 'error'); }
}

async function scheduleRoute(request, env, db, path, m, me, tok, actor) {
  await ensureSchedule(db);
  if (path === '/api/schedule/v1/days' && m === 'GET') {
    let v = await db.prepare('SELECT * FROM schedule_view WHERE id = 1').first();
    if (!v) { await schedPull(env, db, { force: true }); v = await db.prepare('SELECT * FROM schedule_view WHERE id = 1').first(); }
    const st = await db.prepare('SELECT last_ok, last_error FROM schedule_status WHERE id = 1').first();
    if (!v) return json(request, 200, { ready: false, message: env.SCHED_API_KEY ? 'The schedule is not available yet. Try again later.' : 'The schedule is not set up yet.' });
    const u = new URL(request.url);
    const today = pacDate(Date.now());
    const from = /^\d{4}-\d{2}-\d{2}$/.test(u.searchParams.get('from') || '') ? u.searchParams.get('from') : today;
    const n = Math.min(14, Math.max(1, parseInt(u.searchParams.get('n') || '7', 10) || 7));
    const data = JSON.parse(v.data);
    const myName = me.schedule_name ? schedName(me.schedule_name) : null;
    const days = [];
    const d0 = new Date(from + 'T12:00:00Z');
    for (let i = 0; i < n; i++) {
      const d = new Date(d0); d.setUTCDate(d.getUTCDate() + i); const k = d.toISOString().slice(0, 10);
      const day = data.days[k];
      if (!day) { days.push({ date: k, missing: true }); continue; }
      const units = {};
      for (const un of SCHED_UNITS) units[un] = (day.units[un] || []).map(r => ({ seat: r[0], label: (data.units[un].seats || {})[r[0]] || r[0], person: r[1], start: r[2], end: r[3], trade: r[4] === 'trade', trade_for: r[5] || null, you: !!myName && schedName(r[1]) === myName }));
      // Chief 52 rides on the Engine 51 list but does not count toward the minimum crew (Derek).
      const e51 = new Set(units.E51.filter(r => !/chief/i.test(r.label) && !/chief|c52/i.test(r.seat)).map(r => schedName(r.person))).size;
      days.push({ date: k, dow: day.dow, shift: day.shift, units, off: day.off.map(o => ({ person: o[0], start: o[1], end: o[2], kind: o[3], you: !!myName && schedName(o[0]) === myName })), e51: { people: e51, min: SCHED_E51_MIN } });
    }
    const ageH = (Date.now() - schedGenMs(v.generated_at)) / 36e5;
    return json(request, 200, { ready: true, generated_at: v.generated_at, stale: ageH > 24, pull_failed: !!(st && st.last_error), today, units: Object.fromEntries(SCHED_UNITS.map(k => [k, data.units[k].name])), order: SCHED_UNITS, days, linked: !!myName, range: { first: Object.keys(data.days).sort()[0], last: Object.keys(data.days).sort().pop() } });
  }
  // Administrators: match people to their Aladtec names. The list of names comes from the saved schedule
  // (fire rigs and district time off only); a name that is not in the list can be typed.
  if (path === '/api/schedule/v1/names' && m === 'GET') {
    if (!me.admin || tok.shared) return say(request, 403, 'Only an administrator can do this.');
    const v = await db.prepare('SELECT data FROM schedule_view WHERE id = 1').first();
    const names = new Map();
    if (v) { const d = JSON.parse(v.data); for (const day of Object.values(d.days)) { for (const rows of Object.values(day.units)) rows.forEach(r => names.set(schedName(r[1]), r[1])); day.off.forEach(o => names.set(schedName(o[0]), o[0])); } }
    const list = [...names.values()].sort((a, b) => a.localeCompare(b));
    const ps = (await db.prepare("SELECT person_id, display_name, schedule_name, schedule_none, updated_at FROM people WHERE status != 'archived' ORDER BY display_name COLLATE NOCASE").all()).results || [];
    const parts = n => schedName(n).split(' ');
    const suggest = p => {
      const k = schedName(p.display_name); if (names.has(k)) return { name: names.get(k), how: 'same' };
      const [f, ...rest] = parts(p.display_name); const l = rest.pop(); if (!f || !l) return null;
      const close = list.filter(n => { const q = parts(n); return q[q.length - 1] === l && q[0] && (q[0].startsWith(f.slice(0, 2)) || f.startsWith(q[0].slice(0, 2))); });
      return close.length === 1 ? { name: close[0], how: 'close' } : null;
    };
    return json(request, 200, { ready: !!v, names: list, people: ps.map(p => ({ person_id: p.person_id, name: p.display_name, schedule_name: p.schedule_name || null, none: !!p.schedule_none, updated_at: p.updated_at,
      suggest: p.schedule_name || p.schedule_none ? null : suggest(p) })) });
  }
  if (path === '/api/schedule/v1/names' && m === 'POST') {
    if (!me.admin || tok.shared) return say(request, 403, 'Only an administrator can do this.');
    const b = await readBody(request);
    const list = Array.isArray(b.matches) ? b.matches.slice(0, 300) : [];
    if (!list.length) return say(request, 400, 'Nothing to save.');
    const t = nowIso(), stmts = []; let n = 0;
    for (const x of list) {
      const p = await db.prepare('SELECT person_id, schedule_name, schedule_none, updated_at FROM people WHERE person_id = ?').bind(String(x.person_id || '')).first();
      if (!p) return say(request, 404, 'A person on the list is not in the app.');
      if (x.updated_at && x.updated_at !== p.updated_at) return say(request, 409, 'Someone else changed a person on this list. Look again, then save.');
      const none = x.none === true, name = none ? null : (clean(x.schedule_name, 80) || null);
      if (!none && !name) continue;
      stmts.push(db.prepare('UPDATE people SET schedule_name = ?, schedule_none = ?, updated_at = ? WHERE person_id = ?').bind(name, none ? 1 : 0, t, p.person_id),
        auditStmt(db, actor, 'core', 'people', p.person_id, 'core.person.schedule_name', { schedule_name: p.schedule_name, schedule_none: p.schedule_none }, { schedule_name: name, schedule_none: none ? 1 : 0 }));
      n++;
    }
    if (stmts.length) await db.batch(stmts);
    return json(request, 200, { ok: true, saved: n });
  }
  if (path === '/api/schedule/v1/mine' && m === 'GET') {
    let r = await db.prepare('SELECT * FROM schedule_mine WHERE person_id = ?').bind(me.person_id).first();
    if (!r && me.schedule_name) {
      // A schedule name was just set: rebuild the lists now instead of at the next check (at most once a minute).
      const st = await db.prepare('SELECT names_sig, last_try FROM schedule_status WHERE id = 1').first();
      const people = (await db.prepare("SELECT person_id, display_name, schedule_name FROM people WHERE status != 'archived'").all()).results || [];
      if (st && st.names_sig !== schedNamesSig(people) && (!st.last_try || Date.now() - Date.parse(st.last_try) > 60000)) {
        await schedPull(env, db, { force: true });
        r = await db.prepare('SELECT * FROM schedule_mine WHERE person_id = ?').bind(me.person_id).first();
      }
    }
    const today = pacDate(Date.now());
    const list = r ? JSON.parse(r.data).filter(x => x[0] >= today).slice(0, 40).map(x => ({ date: x[0], dow: x[1], unit: x[2], unit_name: x[3], seat: x[4], start: x[5], end: x[6], trade: x[7] === 'trade' })) : [];
    return json(request, 200, { linked: !!me.schedule_name, shifts: list, generated_at: r ? r.generated_at : null });
  }
  return say(request, 404, 'This address is not in the app.');
}
// =================== END SCHEDULE MODULE ===================

// ===================== MESSAGES MODULE =====================
// Announcements with one-tap answers, sent by administrators only (Derek, 2026-12-20). Not a chat: nobody replies with text.
// Same method as the Open Shifts app (features/MESSAGE-RETENTION.md): messages are public records (RCW 42.56), so NOTHING
// here is ever deleted. A message leaves the screens after 30 days; administrators can download the full archive as text.
// Each answer is appended to msg_answer, so a changed answer never erases the first one.
// Notifications: Web Push (RFC 8030 / 8291 / 8292). The private key is the Worker secret VAPID_KEY (a P-256 JWK).
const MSG_SHOW_MS = 30 * 86400000;
const MSG_TARGETS = { all: 'Everyone', volunteer: 'Volunteers', probationary: 'Probationary', career: 'Career', officers: 'Officers', pick: 'Chosen people' };
const MSG_KINDS = ['general', 'drill', 'help'];
const MSG_NUDGE_GAP_MS = 10 * 60000;
const PUSH_HOSTS = /^(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|[a-z0-9.-]+\.push\.apple\.com|[a-z0-9.-]+\.notify\.windows\.com|[a-z0-9.-]+\.push\.services\.mozilla\.com)$/;
const VAPID_SUBJECT = 'https://crew.clarkfire13.org';
const msgReady = new WeakSet();

async function ensureMessages(db) {
  if (msgReady.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS msg (id TEXT PRIMARY KEY, at TEXT NOT NULL, by_person TEXT NOT NULL, by_name TEXT NOT NULL, target TEXT NOT NULL,
      target_label TEXT NOT NULL, text TEXT NOT NULL, ask INTEGER NOT NULL DEFAULT 0, a1 TEXT, a2 TEXT, urgent INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'general', ref TEXT, last_nudge TEXT)`),
    // name_at_send: the person's name as it was when the message went out (the archive shows it, even after a name change)
    db.prepare(`CREATE TABLE IF NOT EXISTS msg_to (msg_id TEXT NOT NULL, person_id TEXT NOT NULL, name_at_send TEXT NOT NULL, answer INTEGER, answered_at TEXT, via TEXT, PRIMARY KEY (msg_id, person_id))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS msg_answer (id INTEGER PRIMARY KEY AUTOINCREMENT, msg_id TEXT NOT NULL, person_id TEXT NOT NULL, name TEXT NOT NULL, answer INTEGER NOT NULL, at TEXT NOT NULL, via TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS msg_export (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, by_person TEXT NOT NULL, by_name TEXT NOT NULL, after_key TEXT, n INTEGER NOT NULL)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS msg_at ON msg(at)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS msg_to_person ON msg_to(person_id)`),
    // A phone's notification address. Not a record: a dead address is marked dead_at and never used again.
    db.prepare(`CREATE TABLE IF NOT EXISTS push_sub (id TEXT PRIMARY KEY, person_id TEXT NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL,
      device TEXT, created_at TEXT NOT NULL, last_ok TEXT, dead_at TEXT)`),
    // What the push service answered, for each send. Never the message text, never the address or its keys.
    db.prepare(`CREATE TABLE IF NOT EXISTS push_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, person_id TEXT NOT NULL, sub_id TEXT NOT NULL, tag TEXT NOT NULL, status INTEGER NOT NULL, note TEXT)`)
  ]);
  msgReady.add(db);
}

// ---- Web Push crypto ----
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(s).length + 3) % 4)), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; a.forEach(x => { o.set(x, i); i += x.length; }); return o; };
const te8 = s => new TextEncoder().encode(s);
let vapidMemo = null;
async function vapidKeys(env) {
  if (!env.VAPID_KEY) return null;
  if (vapidMemo && vapidMemo.raw === env.VAPID_KEY) return vapidMemo;
  let j; try { j = JSON.parse(env.VAPID_KEY); } catch (e) { return null; }
  if (j.kty !== 'EC' || j.crv !== 'P-256' || !j.d || !j.x || !j.y) return null;
  const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: j.x, y: j.y, d: j.d }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  vapidMemo = { raw: env.VAPID_KEY, key, pub: b64u(cat(new Uint8Array([4]), unb64u(j.x), unb64u(j.y))) };
  return vapidMemo;
}
async function vapidAuth(env, endpoint) {
  const v = await vapidKeys(env);
  const aud = new URL(endpoint).origin;
  const head = b64u(te8(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const body = b64u(te8(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: VAPID_SUBJECT })));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, v.key, te8(head + '.' + body));
  return 'vapid t=' + head + '.' + body + '.' + b64u(sig) + ', k=' + v.pub;
}
async function hkdf(salt, ikm, info, bits) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits));
}
// RFC 8291, aes128gcm, one record.
async function pushEncrypt(p256dh, authSecret, plaintext) {
  const ua = unb64u(p256dh), auth = unb64u(authSecret);
  const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, shared, cat(te8('WebPush: info\0'), ua, asPub), 256);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te8('Content-Encoding: aes128gcm\0'), 128);
  const nonce = await hkdf(salt, ikm, te8('Content-Encoding: nonce\0'), 96);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(te8(plaintext), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([asPub.length]), asPub, ct);   // record size 4096
}

// Send one notice to every live device of each person. Returns how many devices the push service accepted.
async function pushTo(env, db, personIds, note) {
  if (!personIds.length || !(await vapidKeys(env))) return 0;
  const subs = [];
  for (let i = 0; i < personIds.length; i += 80) {
    const part = personIds.slice(i, i + 80);
    subs.push(...(((await db.prepare(`SELECT * FROM push_sub WHERE dead_at IS NULL AND person_id IN (${part.map(() => '?').join(',')})`).bind(...part).all()).results) || []));
  }
  const payload = JSON.stringify(note);
  const now = nowIso(); let ok = 0; const stmts = [];
  await Promise.all(subs.map(async s => {
    let status = 0, n = '';
    try {
      if (!PUSH_HOSTS.test(new URL(s.endpoint).hostname)) { status = -2; n = 'address not allowed'; }
      else {
        const body = await pushEncrypt(s.p256dh, s.auth, payload);
        const r = await fetch(s.endpoint, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000), body,
          headers: { Authorization: await vapidAuth(env, s.endpoint), TTL: '86400', Urgency: note.h ? 'high' : 'normal', 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', Topic: String(note.g || 'fd13').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32) } });
        status = r.status; if (status < 200 || status > 299) n = (await r.text().catch(() => '')).slice(0, 120);
      }
    } catch (e) { status = 0; n = e && e.name === 'TimeoutError' ? 'timed out' : 'could not reach the push service'; }
    if (status >= 200 && status <= 299) { ok++; stmts.push(db.prepare('UPDATE push_sub SET last_ok = ? WHERE id = ?').bind(now, s.id)); }
    if (status === 404 || status === 410 || status === -2) stmts.push(db.prepare('UPDATE push_sub SET dead_at = ? WHERE id = ?').bind(now, s.id));
    stmts.push(db.prepare('INSERT INTO push_log (at, person_id, sub_id, tag, status, note) VALUES (?, ?, ?, ?, ?, ?)').bind(now, s.person_id, s.id, String(note.g || '').slice(0, 60), status, n || null));
  }));
  if (stmts.length) await db.batch(stmts);
  return ok;
}

function msgGroups(p) {
  const officer = !!p.admin || !!p.training_officer || p.level === 'chief' || p.level === 'super';
  return { all: true, volunteer: p.member_type === 'volunteer', probationary: p.member_type === 'probationary', career: p.member_type === 'career', officers: officer };
}
const msgTextClean = (v, n) => { const s = clean(v, 2000); return s ? s.replace(/\s+/g, ' ').slice(0, n) : null; };

async function msgView(db, m, me, isAdmin) {
  const v = { id: m.id, at: m.at, by: m.by_name, target: m.target, target_label: m.target_label, text: m.text, ask: !!m.ask, a1: m.a1 || '', a2: m.a2 || '', urgent: !!m.urgent, kind: m.kind, ref: m.ref || null };
  const mine = await db.prepare('SELECT answer, answered_at FROM msg_to WHERE msg_id = ? AND person_id = ?').bind(m.id, me.person_id).first();
  v.mine = mine ? { answer: mine.answer || 0, at: mine.answered_at || null } : null;
  if (isAdmin) {
    const to = (await db.prepare('SELECT t.person_id, t.name_at_send, t.answer, t.answered_at, t.via FROM msg_to t WHERE t.msg_id = ? ORDER BY t.name_at_send COLLATE NOCASE').bind(m.id).all()).results || [];
    const pl = (await db.prepare('SELECT person_id, MAX(CASE WHEN status BETWEEN 200 AND 299 THEN 1 ELSE 0 END) AS ok FROM push_log WHERE tag = ? GROUP BY person_id').bind('msg-' + m.id).all()).results || [];
    const reached = new Map(pl.map(x => [x.person_id, x.ok ? 'sent' : 'failed']));
    const on = new Set((((await db.prepare('SELECT DISTINCT person_id FROM push_sub WHERE dead_at IS NULL').all()).results) || []).map(x => x.person_id));
    v.to = to.map(t => ({ person_id: t.person_id, name: t.name_at_send, answer: t.answer || 0, at: t.answered_at || null, via: t.via || null, push: reached.get(t.person_id) || (on.has(t.person_id) ? 'failed' : 'off') }));
    v.counts = { n: to.length, a1: to.filter(t => t.answer === 1).length, a2: to.filter(t => t.answer === 2).length, none: to.filter(t => !t.answer).length, reached: v.to.filter(t => t.push === 'sent').length };
    v.can_nudge = !!m.ask && v.counts.none > 0 && (!m.last_nudge || Date.now() - Date.parse(m.last_nudge) > MSG_NUDGE_GAP_MS);
  }
  return v;
}

// Plain-text archive (MESSAGE-RETENTION.md §2): oldest first, 90 messages a page, paged on (at, id), Pacific dates, CR LF, BOM.
const MSG_PAGE = 90;
function msgStamp(iso) {
  if (!iso) return '';
  return new Date(iso).toLocaleString('en-US', { timeZone: 'America/Los_Angeles', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }) + ' Pacific';
}
const plain = s => String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ');

async function messagesRoute(request, env, db, path, m, me, actor, tok, isAdmin) {
  await ensureMessages(db);
  const now = Date.now(), since = new Date(now - MSG_SHOW_MS).toISOString();
  const u = new URL(request.url);

  if (path === '/api/msg/v1/push/key' && m === 'GET') {
    const v = await vapidKeys(env);
    return json(request, 200, { key: v ? v.pub : null });
  }
  // A phone turns notifications on. The address must be a known push service.
  if (path === '/api/msg/v1/push/subscribe' && m === 'POST') {
    const b = await readBody(request);
    const ep = typeof b.endpoint === 'string' ? b.endpoint.slice(0, 1000) : '';
    let host = ''; try { const x = new URL(ep); if (x.protocol === 'https:') host = x.hostname; } catch (e) {}
    const k = b.keys || {};
    if (!host || !PUSH_HOSTS.test(host) || !/^[A-Za-z0-9_-]{80,100}$/.test(k.p256dh || '') || !/^[A-Za-z0-9_-]{16,30}$/.test(k.auth || '')) return say(request, 400, 'This phone gave a notification address the app does not accept.');
    const t = nowIso(), device = clean(b.device, 60);
    // One address belongs to one person: a shared phone moves to whoever turned notifications on last.
    await db.prepare(`INSERT INTO push_sub (id, person_id, endpoint, p256dh, auth, device, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(endpoint) DO UPDATE SET person_id = excluded.person_id, p256dh = excluded.p256dh, auth = excluded.auth, device = excluded.device, dead_at = NULL`)
      .bind('ps_' + newId().slice(2), me.person_id, ep, k.p256dh, k.auth, device ?? null, t).run();
    return json(request, 200, { ok: true });
  }
  if (path === '/api/msg/v1/push/unsubscribe' && m === 'POST') {
    const b = await readBody(request);
    await db.prepare('UPDATE push_sub SET dead_at = ? WHERE endpoint = ? AND person_id = ? AND dead_at IS NULL').bind(nowIso(), String(b.endpoint || ''), me.person_id).run();
    return json(request, 200, { ok: true });
  }
  if (path === '/api/msg/v1/push/test' && m === 'POST') {
    if (!(await vapidKeys(env))) return say(request, 503, 'Notifications are not set up yet.');
    const n = await pushTo(env, db, [me.person_id], { t: 'Fire District 13 Crew', b: 'Test: notifications work on this device.', u: '/#/messages', g: 'test' });
    return json(request, 200, { ok: true, reached: n });
  }

  // The list: administrators see every message of the last 30 days; anyone else only the ones sent to them.
  if (path === '/api/msg/v1/list' && m === 'GET') {
    const rows = isAdmin
      ? (await db.prepare('SELECT * FROM msg WHERE at > ? ORDER BY at DESC LIMIT 100').bind(since).all()).results || []
      : (await db.prepare('SELECT m.* FROM msg m JOIN msg_to t ON t.msg_id = m.id WHERE t.person_id = ? AND m.at > ? ORDER BY m.at DESC LIMIT 100').bind(me.person_id, since).all()).results || [];
    const out = []; for (const r of rows) out.push(await msgView(db, r, me, isAdmin));
    const on = await db.prepare('SELECT COUNT(*) AS n FROM push_sub WHERE person_id = ? AND dead_at IS NULL').bind(me.person_id).first();
    return json(request, 200, { msgs: out, canSend: isAdmin, pushReady: !!(await vapidKeys(env)), myDevices: on ? on.n : 0 });
  }

  // Administrators: who could get a message, by group.
  if (path === '/api/msg/v1/people' && m === 'GET') {
    if (!isAdmin) return say(request, 403, 'Only an administrator can send messages.');
    const ps = (await db.prepare("SELECT person_id, display_name, member_type, level, admin, training_officer, status, oid FROM people WHERE status != 'archived' ORDER BY display_name COLLATE NOCASE").all()).results || [];
    const on = new Set((((await db.prepare('SELECT DISTINCT person_id FROM push_sub WHERE dead_at IS NULL').all()).results) || []).map(x => x.person_id));
    return json(request, 200, { people: ps.filter(p => p.person_id !== me.person_id).map(p => ({ person_id: p.person_id, name: p.display_name, active: p.status === 'active', signed_in: !!p.oid, on: on.has(p.person_id), groups: msgGroups(p) })), targets: MSG_TARGETS });
  }

  // Administrators: send. Who it goes to is worked out here, never taken from the page (picked names are checked against the people table).
  if (path === '/api/msg/v1/send' && m === 'POST') {
    if (!isAdmin) return say(request, 403, 'Only an administrator can send messages.');
    const b = await readBody(request);
    const id = /^m_[a-z0-9]{12,24}$/.test(b.id || '') ? b.id : null;
    const target = Object.prototype.hasOwnProperty.call(MSG_TARGETS, b.to) ? b.to : null;
    const text = msgTextClean(b.text, 160);
    if (!id || !target) return say(request, 400, 'The app sent a message the server does not accept.');
    if (!text) return say(request, 400, 'Type a message.');
    const ask = b.ask === true, urgent = b.urgent === true;
    const a1 = ask ? (msgTextClean(b.a1, 20) || 'Yes') : null, a2 = ask ? (msgTextClean(b.a2, 20) || 'No') : null;
    if (ask && a1.toLowerCase() === a2.toLowerCase()) return say(request, 400, 'The two answers need different words.');
    const kind = MSG_KINDS.includes(b.kind) ? b.kind : 'general';
    const ref = clean(b.ref, 40) || null;
    const ps = (await db.prepare("SELECT * FROM people WHERE status != 'archived'").all()).results || [];
    const picked = new Set(Array.isArray(b.people) ? b.people.slice(0, 500).map(String) : []);
    const to = ps.filter(p => p.person_id !== me.person_id && (target === 'pick' ? picked.has(p.person_id) : p.status === 'active' && msgGroups(p)[target]));
    if (!to.length) return say(request, 400, 'Nobody to send it to.');
    const t = nowIso();
    const label = target === 'pick' ? (to.length === 1 ? to[0].display_name : to.length + ' chosen people') : MSG_TARGETS[target];
    const ins = await db.prepare('INSERT OR IGNORE INTO msg (id, at, by_person, by_name, target, target_label, text, ask, a1, a2, urgent, kind, ref) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .bind(id, t, me.person_id, me.display_name, target, label, text, ask ? 1 : 0, a1, a2, urgent ? 1 : 0, kind, ref).run();
    if (!(ins.meta && ins.meta.changes === 1)) return say(request, 409, 'This message was already sent.');
    for (let i = 0; i < to.length; i += 50) await db.batch(to.slice(i, i + 50).map(p => db.prepare('INSERT OR IGNORE INTO msg_to (msg_id, person_id, name_at_send) VALUES (?, ?, ?)').bind(id, p.person_id, p.display_name)));
    await auditStmt(db, actor, 'msg', 'msg', id, 'msg.message.sent', null, { target, n: to.length, ask, urgent, kind }).run();
    const reached = await pushTo(env, db, to.map(p => p.person_id), { t: (urgent ? '🚨 URGENT · ' : '') + 'From ' + me.display_name, b: text, u: '/#/messages/' + id, g: 'msg-' + id, h: urgent ? 1 : 0, ...(ask ? { a: [a1, a2] } : {}) });
    return json(request, 200, { ok: true, id, n: to.length, reached });
  }

  // Administrators: the full archive, a page at a time. Each page downloaded is recorded.
  if (path === '/api/msg/v1/archive' && m === 'GET') {
    if (!isAdmin) return say(request, 403, 'Only an administrator can download the archive.');
    const after = u.searchParams.get('after') || '';
    const am = after.match(/^(\d{4}-\d{2}-\d{2}T[0-9:.]+Z)\|(m_[a-z0-9]+)$/);
    const rows = am
      ? (await db.prepare('SELECT * FROM msg WHERE at > ? OR (at = ? AND id > ?) ORDER BY at, id LIMIT ?').bind(am[1], am[1], am[2], MSG_PAGE + 1).all()).results || []
      : (await db.prepare('SELECT * FROM msg ORDER BY at, id LIMIT ?').bind(MSG_PAGE + 1).all()).results || [];
    const more = rows.length > MSG_PAGE; const page = rows.slice(0, MSG_PAGE);
    const lines = [];
    if (!am) lines.push('FIRE DISTRICT 13 CREW: MESSAGES, FULL ARCHIVE', 'Downloaded ' + msgStamp(nowIso()) + ' by ' + plain(me.display_name),
      'No message, recipient or answer is deleted. The app shows a message for 30 days. This file holds all of them.', '');
    const bar = '-'.repeat(60);
    for (const r of page) {
      const to = (await db.prepare('SELECT * FROM msg_to WHERE msg_id = ? ORDER BY name_at_send COLLATE NOCASE').bind(r.id).all()).results || [];
      const hist = (await db.prepare('SELECT * FROM msg_answer WHERE msg_id = ? ORDER BY id').bind(r.id).all()).results || [];
      const word = a => a === 1 ? r.a1 : a === 2 ? r.a2 : '';
      lines.push(bar, 'Sent:        ' + msgStamp(r.at), 'From:        ' + plain(r.by_name), 'To:          ' + plain(r.target_label) + ' (' + to.length + ')',
        'Urgent:      ' + (r.urgent ? 'Yes' : 'No'), 'Question:    ' + (r.ask ? 'Yes. The two answers: "' + plain(r.a1) + '" or "' + plain(r.a2) + '"' : 'No answer was asked for'), 'Message:     ' + plain(r.text), 'Recipients:');
      for (const t of to) {
        lines.push('  ' + plain(t.name_at_send) + (r.ask ? (t.answer ? ': "' + plain(word(t.answer)) + '", ' + msgStamp(t.answered_at) + (t.via === 'push' ? ', from the notification' : ', in the app') : ': no answer') : ''));
        const hh = hist.filter(x => x.person_id === t.person_id);
        if (hh.length > 1) hh.forEach((x, i) => lines.push('      answer ' + (i + 1) + ' of ' + hh.length + ': "' + plain(word(x.answer)) + '", ' + msgStamp(x.at) + (x.via === 'push' ? ', from the notification' : ', in the app')));
      }
      lines.push('Record id:   ' + r.id, '');
    }
    if (!more) lines.push(bar, 'End of archive.', '');
    const next = more ? page[page.length - 1].at + '|' + page[page.length - 1].id : null;
    await db.prepare('INSERT INTO msg_export (at, by_person, by_name, after_key, n) VALUES (?, ?, ?, ?, ?)').bind(nowIso(), me.person_id, me.display_name, after || null, page.length).run();
    return json(request, 200, { text: (am ? '' : '\uFEFF') + lines.join('\r\n') + '\r\n', next, n: page.length });
  }

  let mm;
  if ((mm = path.match(/^\/api\/msg\/v1\/msg\/(m_[a-z0-9]{12,24})(\/[a-z]+)?$/))) {
    const r = await db.prepare('SELECT * FROM msg WHERE id = ? AND at > ?').bind(mm[1], since).first();
    const mine = r ? await db.prepare('SELECT * FROM msg_to WHERE msg_id = ? AND person_id = ?').bind(mm[1], me.person_id).first() : null;
    // One answer for "not found" and "not yours", so a guessed id tells nothing.
    if (!r || (!mine && !isAdmin)) return say(request, 404, 'This message is no longer here.');
    const sub = mm[2] || '';
    if (sub === '' && m === 'GET') return json(request, 200, { msg: await msgView(db, r, me, isAdmin) });
    if (sub === '/answer' && m === 'POST') {
      if (!mine) return say(request, 403, 'This message was not sent to you.');
      if (!r.ask) return say(request, 400, 'This message does not ask for an answer.');
      const b = await readBody(request);
      const ans = b.answer === 1 || b.answer === 2 ? b.answer : null;
      if (!ans) return say(request, 400, 'Choose one of the two answers.');
      const via = b.via === 'push' ? 'push' : 'app', t = nowIso();
      await db.batch([
        db.prepare('INSERT INTO msg_answer (msg_id, person_id, name, answer, at, via) VALUES (?, ?, ?, ?, ?, ?)').bind(r.id, me.person_id, me.display_name, ans, t, via),
        db.prepare('UPDATE msg_to SET answer = ?, answered_at = ?, via = ? WHERE msg_id = ? AND person_id = ?').bind(ans, t, via, r.id, me.person_id)]);
      if (mine.answer !== ans && r.by_person !== me.person_id) await pushTo(env, db, [r.by_person], { t: me.display_name + ' answered: ' + (ans === 1 ? r.a1 : r.a2), b: r.text, u: '/#/messages/' + r.id, g: 'msg-ans-' + r.id });
      return json(request, 200, { ok: true, answer: ans });
    }
    // Ask again: the notification goes again, only to the people who have not answered.
    if (sub === '/nudge' && m === 'POST') {
      if (!isAdmin) return say(request, 403, 'Only an administrator can do this.');
      if (!r.ask) return say(request, 400, 'This message does not ask for an answer.');
      if (r.last_nudge && now - Date.parse(r.last_nudge) < MSG_NUDGE_GAP_MS) return say(request, 429, 'You asked again a few minutes ago. Wait 10 minutes.');
      const left = ((await db.prepare('SELECT person_id FROM msg_to WHERE msg_id = ? AND answer IS NULL').bind(r.id).all()).results || []).map(x => x.person_id);
      if (!left.length) return say(request, 400, 'Everyone has answered.');
      const c = await db.prepare("UPDATE msg SET last_nudge = ? WHERE id = ? AND COALESCE(last_nudge, '') = ?").bind(nowIso(), r.id, r.last_nudge || '').run();
      if (!(c.meta && c.meta.changes === 1)) return say(request, 409, 'Someone else asked again just now.');
      await auditStmt(db, actor, 'msg', 'msg', r.id, 'msg.message.nudged', null, { n: left.length }).run();
      const reached = await pushTo(env, db, left, { t: (r.urgent ? '🚨 URGENT · ' : '') + 'Waiting for your answer · ' + r.by_name, b: r.text, u: '/#/messages/' + r.id, g: 'msg-' + r.id, h: r.urgent ? 1 : 0, a: [r.a1, r.a2] });
      return json(request, 200, { ok: true, n: left.length, reached });
    }
  }
  return say(request, 404, 'This address is not in the app.');
}

// Unanswered questions for the badge, and drill answers for the roll call.
async function msgUnanswered(db, personId) {
  await ensureMessages(db);
  const r = await db.prepare('SELECT COUNT(*) AS n FROM msg m JOIN msg_to t ON t.msg_id = m.id WHERE t.person_id = ? AND m.ask = 1 AND t.answer IS NULL AND m.at > ?').bind(personId, new Date(Date.now() - 2 * 86400000).toISOString()).first();
  return r ? r.n : 0;
}
async function msgDrillAnswers(db, sessionId) {
  await ensureMessages(db);
  const m = await db.prepare("SELECT id FROM msg WHERE kind = 'drill' AND ref = ? AND ask = 1 ORDER BY at DESC LIMIT 1").bind(sessionId).first();
  if (!m) return {};
  const rows = (await db.prepare('SELECT person_id, answer FROM msg_to WHERE msg_id = ? AND answer IS NOT NULL').bind(m.id).all()).results || [];
  return Object.fromEntries(rows.map(r => [r.person_id, r.answer === 1 ? 'yes' : 'no']));
}
// =================== END MESSAGES MODULE ===================

// ===================== OPEN SHIFTS MODULE =====================
// Shift pickup (features/OPEN-SHIFTS-FEATURES.md §4, Derek 2026-12-20): an administrator posts an open shift, people raise a
// hand or pass, an administrator picks one person, that person confirms, and a to-do line says to put it in Aladtec.
// Aladtec stays the schedule of record. Nothing is deleted: a shift taken down is marked removed; every step is in shift_log.
const SH_UNITS = { E51: 'Engine 51', E52: 'Engine 52', E50: 'Engine 50' };
const SH_PORTIONS = { whole: 'whole shift', day: 'day half', night: 'night half' };
const shReady = new WeakSet();

async function ensureShifts(db) {
  if (shReady.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS shift (id TEXT PRIMARY KEY, date TEXT NOT NULL, unit TEXT NOT NULL, start TEXT NOT NULL, end TEXT NOT NULL, halves INTEGER NOT NULL DEFAULT 0,
      label TEXT, urgent INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open', assignee TEXT, assignee_name TEXT, assignee_portion TEXT, assigned_at TEXT,
      picked_by TEXT, todo TEXT, todo_at TEXT, todo_by TEXT, removed_reason TEXT, created_at TEXT NOT NULL, created_by TEXT NOT NULL, created_by_name TEXT NOT NULL, updated_at TEXT NOT NULL)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS shift_date ON shift(date)`),
    // One row per person per shift. status: active (hand up), passed, withdrawn, asked (picked, waiting for them), declined, awarded, not_awarded
    db.prepare(`CREATE TABLE IF NOT EXISTS shift_offer (shift_id TEXT NOT NULL, person_id TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL, portion TEXT, at TEXT NOT NULL,
      asked_at TEXT, asked_by TEXT, asked_by_name TEXT, answered_at TEXT, PRIMARY KEY (shift_id, person_id))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS shift_log (id INTEGER PRIMARY KEY AUTOINCREMENT, shift_id TEXT NOT NULL, at TEXT NOT NULL, by_person TEXT, by_name TEXT, action TEXT NOT NULL, detail TEXT)`)
  ]);
  shReady.add(db);
}
const shLog = (db, id, me, action, detail) => db.prepare('INSERT INTO shift_log (shift_id, at, by_person, by_name, action, detail) VALUES (?, ?, ?, ?, ?, ?)')
  .bind(id, nowIso(), me ? me.person_id : null, me ? me.display_name : 'the app', action, detail ? JSON.stringify(detail) : null);
const shWhen = s => SH_UNITS[s.unit] + ' · ' + new Date(s.date + 'T12:00:00Z').toLocaleDateString('en-US', { weekday: 'short', month: 'numeric', day: 'numeric', timeZone: 'UTC' }) + ' · ' + s.start + ' to ' + s.end;
function shPortionHours(s, p) { if (!s.halves || !p || p === 'whole') return s.start + ' to ' + s.end; return p === 'day' ? s.start + ' to 19:30' : '19:30 to ' + s.end; }

// Who is on each fire rig, per day, from the saved schedule; and whether Engine 51 is under 2 (Chief 52 does not count).
async function shScheduleDays(db) {
  await ensureSchedule(db);
  const v = await db.prepare('SELECT data FROM schedule_view WHERE id = 1').first();
  return v ? JSON.parse(v.data) : null;
}
function shCrew(view, date) {
  const d = view && view.days[date]; if (!d) return null;
  const out = {}; for (const u of Object.keys(SH_UNITS)) out[u] = [...new Set((d.units[u] || []).map(r => r[1]))];
  const e51 = new Set((d.units.E51 || []).filter(r => !/chief|c52/i.test(r[0]) && !/chief/i.test((view.units.E51.seats || {})[r[0]] || '')).map(r => schedName(r[1]))).size;
  return { units: out, e51 };
}
// Is this person already on the schedule that day (any rig, from their own My shifts list, or on a fire rig by name)?
async function shAlreadyWorking(db, view, personIds, date) {
  const out = {};
  const ps = personIds.length ? ((await db.prepare(`SELECT person_id, schedule_name, display_name FROM people WHERE person_id IN (${personIds.map(() => '?').join(',')})`).bind(...personIds).all()).results || []) : [];
  for (const p of ps) {
    const mine = await db.prepare('SELECT data FROM schedule_mine WHERE person_id = ?').bind(p.person_id).first();
    const hits = mine ? JSON.parse(mine.data).filter(x => x[0] === date).map(x => x[3] + (x[4] ? ' ' + x[4] : '') + ' ' + x[5] + ' to ' + x[6]) : [];
    if (!hits.length && view && view.days[date]) {
      const names = new Set([p.schedule_name, p.display_name].filter(Boolean).map(schedName));
      for (const [u, rows] of Object.entries(view.days[date].units)) rows.forEach(r => { if (names.has(schedName(r[1]))) hits.push(SH_UNITS[u] + ' ' + r[2] + ' to ' + r[3]); });
    }
    if (hits.length) out[p.person_id] = hits;
  }
  return out;
}
// A to-do line goes away by itself when the schedule shows the person on that rig that day.
async function shAutoTodo(db, view) {
  if (!view) return;
  const open = (await db.prepare("SELECT s.*, p.schedule_name, p.display_name FROM shift s LEFT JOIN people p ON p.person_id = s.assignee WHERE s.status = 'assigned' AND s.todo = 'open'").all()).results || [];
  for (const s of open) {
    const d = view.days[s.date]; if (!d) continue;
    const names = new Set([s.schedule_name, s.display_name].filter(Boolean).map(schedName));
    if ((d.units[s.unit] || []).some(r => names.has(schedName(r[1])))) {
      const t = nowIso();
      await db.batch([db.prepare("UPDATE shift SET todo = 'auto', todo_at = ?, updated_at = ? WHERE id = ? AND todo = 'open'").bind(t, t, s.id), shLog(db, s.id, null, 'todo.cleared_by_schedule', null)]);
    }
  }
}
function shPublic(s, myOffer) {
  return { id: s.id, date: s.date, unit: s.unit, unit_name: SH_UNITS[s.unit], start: s.start, end: s.end, halves: !!s.halves, label: s.label || null, urgent: !!s.urgent,
    status: s.status, assignee_name: s.status === 'assigned' ? s.assignee_name : null, assignee_portion: s.assignee_portion || null,
    mine: myOffer ? { status: myOffer.status, portion: myOffer.portion, asked_by: myOffer.asked_by_name || null } : null };
}

async function shiftsRoute(request, env, db, path, m, me, actor, tok, isAdmin) {
  await ensureShifts(db); await ensureMessages(db);
  const u = new URL(request.url), today = pacDate(Date.now());
  const body = m === 'POST' ? await readBody(request) : {};
  const getShift = async id => /^sh_[a-z0-9]{8,24}$/.test(id || '') ? db.prepare('SELECT * FROM shift WHERE id = ?').bind(id).first() : null;

  // The month: who is on each fire rig (from Aladtec), Engine 51 short days, and the open shifts. Everyone signed in.
  if (path === '/api/shift/v1/month' && m === 'GET') {
    const mo = /^\d{4}-\d{2}$/.test(u.searchParams.get('month') || '') ? u.searchParams.get('month') : today.slice(0, 7);
    const first = mo + '-01', last = new Date(Date.UTC(+mo.slice(0, 4), +mo.slice(5, 7), 0)).toISOString().slice(0, 10);
    const view = await shScheduleDays(db); await shAutoTodo(db, view);
    const myName = me.schedule_name ? schedName(me.schedule_name) : null;
    const shifts = (await db.prepare("SELECT * FROM shift WHERE date >= ? AND date <= ? AND status != 'removed' ORDER BY date, start").bind(first, last).all()).results || [];
    const offers = shifts.length ? ((await db.prepare(`SELECT * FROM shift_offer WHERE person_id = ? AND shift_id IN (${shifts.map(() => '?').join(',')})`).bind(me.person_id, ...shifts.map(s => s.id)).all()).results || []) : [];
    const days = [];
    for (let d = new Date(first + 'T12:00:00Z'); d.toISOString().slice(0, 10) <= last; d.setUTCDate(d.getUTCDate() + 1)) {
      const k = d.toISOString().slice(0, 10), c = shCrew(view, k);
      days.push({ date: k, known: !!c, units: c ? Object.fromEntries(Object.entries(c.units).map(([un, names]) => [un, names.map(n => ({ name: n, you: !!myName && schedName(n) === myName }))])) : null,
        short: !!c && c.e51 < 2 && k >= today, e51: c ? c.e51 : null,
        shifts: shifts.filter(s => s.date === k).map(s => shPublic(s, offers.find(o => o.shift_id === s.id))) });
    }
    if (isAdmin && shifts.length) {
      const cnt = (await db.prepare(`SELECT shift_id, SUM(status = 'active') AS hands, SUM(status = 'asked') AS asked FROM shift_offer WHERE shift_id IN (${shifts.map(() => '?').join(',')}) GROUP BY shift_id`).bind(...shifts.map(s => s.id)).all()).results || [];
      days.forEach(d => d.shifts.forEach(s => { const c = cnt.find(x => x.shift_id === s.id) || {}; s.hands = c.hands || 0; s.asked = !!c.asked; }));
    }
    return json(request, 200, { month: mo, today, days, schedule: !!view, canPost: isAdmin });
  }

  // Open shifts from today on, with my answer. Everyone signed in.
  if (path === '/api/shift/v1/open' && m === 'GET') {
    const rows = (await db.prepare("SELECT * FROM shift WHERE date >= ? AND status != 'removed' ORDER BY date, start LIMIT 200").bind(addDaysIso(today, -1)).all()).results || [];
    const mine = rows.length ? ((await db.prepare(`SELECT * FROM shift_offer WHERE person_id = ? AND shift_id IN (${rows.map(() => '?').join(',')})`).bind(me.person_id, ...rows.map(s => s.id)).all()).results || []) : [];
    const hands = rows.length ? ((await db.prepare(`SELECT shift_id, COUNT(*) AS n FROM shift_offer WHERE status IN ('active','asked') AND shift_id IN (${rows.map(() => '?').join(',')}) GROUP BY shift_id`).bind(...rows.map(s => s.id)).all()).results || []) : [];
    const out = rows.filter(s => s.status === 'open' || (s.status === 'assigned' && s.assignee === me.person_id && s.date >= today))
      .map(s => Object.assign(shPublic(s, mine.find(o => o.shift_id === s.id)), isAdmin ? { hands: (hands.find(h => h.shift_id === s.id) || {}).n || 0 } : {}));
    return json(request, 200, { shifts: out, canPost: isAdmin });
  }

  // Raise a hand / pass / take my hand down.
  if ((path === '/api/shift/v1/hand' || path === '/api/shift/v1/pass' || path === '/api/shift/v1/withdraw') && m === 'POST') {
    const s = await getShift(body.shift_id);
    if (!s || s.status === 'removed') return say(request, 404, 'This open shift is no longer here.');
    if (s.status !== 'open') return say(request, 400, 'This shift is already filled.');
    if (s.date < today) return say(request, 400, 'This shift is in the past.');
    const cur = await db.prepare('SELECT * FROM shift_offer WHERE shift_id = ? AND person_id = ?').bind(s.id, me.person_id).first();
    if (cur && cur.status === 'asked') return say(request, 409, 'An officer picked you for this shift. Answer the question: yes or I can\'t.');
    const t = nowIso();
    if (path.endsWith('/hand')) {
      const portion = s.halves && SH_PORTIONS[body.portion] ? body.portion : 'whole';
      await db.batch([db.prepare(`INSERT INTO shift_offer (shift_id, person_id, name, status, portion, at) VALUES (?, ?, ?, 'active', ?, ?)
        ON CONFLICT(shift_id, person_id) DO UPDATE SET status = 'active', portion = excluded.portion, at = excluded.at, asked_at = NULL, asked_by = NULL, asked_by_name = NULL, answered_at = NULL`)
        .bind(s.id, me.person_id, me.display_name, portion, t), shLog(db, s.id, me, 'hand.raised', { portion })]);
      return json(request, 200, { ok: true });
    }
    if (path.endsWith('/pass')) {
      await db.batch([db.prepare(`INSERT INTO shift_offer (shift_id, person_id, name, status, at) VALUES (?, ?, ?, 'passed', ?)
        ON CONFLICT(shift_id, person_id) DO UPDATE SET status = 'passed', at = excluded.at`).bind(s.id, me.person_id, me.display_name, t), shLog(db, s.id, me, 'passed', null)]);
      return json(request, 200, { ok: true });
    }
    if (!cur || cur.status !== 'active') return say(request, 400, 'Your hand is not up for this shift.');
    await db.batch([db.prepare("UPDATE shift_offer SET status = 'withdrawn', at = ? WHERE shift_id = ? AND person_id = ?").bind(t, s.id, me.person_id), shLog(db, s.id, me, 'hand.withdrawn', null)]);
    return json(request, 200, { ok: true });
  }

  // The picked person answers. One answer only: the claim is one statement that can succeed one time.
  if (path === '/api/shift/v1/confirm' && m === 'POST') {
    const s = await getShift(body.shift_id);
    if (!s || s.status === 'removed') return say(request, 404, 'This open shift is no longer here.');
    const yes = body.answer === 'yes', no = body.answer === 'no';
    if (!yes && !no) return say(request, 400, 'Answer yes or I can\'t.');
    const t = nowIso(), via = body.via === 'push' ? 'push' : 'app';
    const claim = await db.prepare(`UPDATE shift_offer SET status = ?, answered_at = ? WHERE shift_id = ? AND person_id = ? AND status = 'asked'`).bind(yes ? 'awarded' : 'declined', t, s.id, me.person_id).run();
    if (!(claim.meta && claim.meta.changes === 1)) return say(request, 409, 'There is no question waiting for you on this shift.');
    const off = await db.prepare('SELECT * FROM shift_offer WHERE shift_id = ? AND person_id = ?').bind(s.id, me.person_id).first();
    if (no) {
      await shLog(db, s.id, me, 'pick.declined', { via }).run();
      if (off.asked_by) await pushTo(env, db, [off.asked_by], { t: me.display_name + " can't take it", b: shWhen(s), u: '/#/schedule/shifts', g: 'shift-ans-' + s.id });
      return json(request, 200, { ok: true, answer: 'no' });
    }
    const give = await db.prepare("UPDATE shift SET status = 'assigned', assignee = ?, assignee_name = ?, assignee_portion = ?, assigned_at = ?, picked_by = ?, todo = 'open', updated_at = ? WHERE id = ? AND status = 'open'")
      .bind(me.person_id, me.display_name, off.portion || 'whole', t, off.asked_by, t, s.id).run();
    if (!(give.meta && give.meta.changes === 1)) {   // the shift changed under us: undo our claim
      await db.prepare("UPDATE shift_offer SET status = 'not_awarded' WHERE shift_id = ? AND person_id = ?").bind(s.id, me.person_id).run();
      return say(request, 409, 'This shift was filled or taken down a moment ago.');
    }
    const others = ((await db.prepare("SELECT person_id FROM shift_offer WHERE shift_id = ? AND person_id != ? AND status IN ('active','asked')").bind(s.id, me.person_id).all()).results || []).map(x => x.person_id);
    await db.batch([db.prepare("UPDATE shift_offer SET status = 'not_awarded' WHERE shift_id = ? AND person_id != ? AND status IN ('active','asked')").bind(s.id, me.person_id),
      shLog(db, s.id, me, 'pick.accepted', { via, portion: off.portion }), auditStmt(db, actor, 'shift', 'shift', s.id, 'shift.assigned', null, { person: me.person_id, portion: off.portion })]);
    if (off.asked_by) await pushTo(env, db, [off.asked_by], { t: me.display_name + ' said yes', b: shWhen(s) + '. Put it in Aladtec.', u: '/#/schedule/shifts', g: 'shift-ans-' + s.id });
    if (others.length) await pushTo(env, db, others, { t: 'Open shift filled', b: shWhen(s) + ' went to someone else. Thank you for raising your hand.', u: '/#/schedule', g: 'shift-' + s.id });
    return json(request, 200, { ok: true, answer: 'yes' });
  }

  // ---- administrators only from here ----
  if (!isAdmin) return say(request, 403, 'Only an administrator can do this.');

  if (path === '/api/shift/v1/post' && m === 'POST') {
    const id = /^sh_[a-z0-9]{8,24}$/.test(body.id || '') ? body.id : null;
    const unit = SH_UNITS[body.unit] ? body.unit : null, date = /^\d{4}-\d{2}-\d{2}$/.test(body.date || '') ? body.date : null;
    const start = /^([01]\d|2[0-3]):[0-5]\d$/.test(body.start || '') ? body.start : null, end = /^([01]\d|2[0-3]):[0-5]\d$/.test(body.end || '') ? body.end : null;
    if (!id || !unit || !date || !start || !end) return say(request, 400, 'Choose the rig, the date and the hours.');
    if (date < today) return say(request, 400, 'The date is in the past.');
    const halves = body.halves === true && start === '07:30' && end === '07:30';
    const label = clean(body.label, 80) || null, urgent = body.urgent === true, t = nowIso();
    const ins = await db.prepare('INSERT OR IGNORE INTO shift (id, date, unit, start, end, halves, label, urgent, status, created_at, created_by, created_by_name, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .bind(id, date, unit, start, end, halves ? 1 : 0, label, urgent ? 1 : 0, 'open', t, me.person_id, me.display_name, t).run();
    if (!(ins.meta && ins.meta.changes === 1)) return say(request, 409, 'This shift was already posted.');
    await db.batch([shLog(db, id, me, 'posted', { unit, date, start, end, halves, label, urgent }), auditStmt(db, actor, 'shift', 'shift', id, 'shift.posted', null, { unit, date, start, end })]);
    // Ask a group: worked out here from the people table, never from the page (picked names are checked).
    let n = 0, reached = 0;
    const target = Object.prototype.hasOwnProperty.call(MSG_TARGETS, body.ask) ? body.ask : null;
    if (target) {
      const ps = (await db.prepare("SELECT * FROM people WHERE status != 'archived'").all()).results || [];
      const picked = new Set(Array.isArray(body.people) ? body.people.slice(0, 500).map(String) : []);
      const to = ps.filter(p => p.person_id !== me.person_id && (target === 'pick' ? picked.has(p.person_id) : p.status === 'active' && msgGroups(p)[target]));
      n = to.length;
      const s = await getShift(id);
      const soon = date === today ? 'today' : date === addDaysIso(today, 1) ? 'tomorrow' : null;
      reached = await pushTo(env, db, to.map(p => p.person_id), { t: urgent ? '🚨 URGENT: Open shift' + (soon ? ' ' + soon : '') : 'Open shift: can you work it?', b: shWhen(s) + (label ? ' · ' + label : ''), u: '/#/schedule/shift/' + id, g: 'shift-' + id, h: urgent ? 1 : 0, a: ['Raise hand', 'Pass'] });
      await shLog(db, id, me, 'asked', { target, n, reached }).run();
    }
    return json(request, 200, { ok: true, id, n, reached });
  }

  // Everything that waits for an administrator.
  if (path === '/api/shift/v1/admin' && m === 'GET') {
    const view = await shScheduleDays(db); await shAutoTodo(db, view);
    const shifts = (await db.prepare("SELECT * FROM shift WHERE (status = 'open' AND date >= ?) OR (status = 'assigned' AND todo = 'open') ORDER BY date, start LIMIT 300").bind(addDaysIso(today, -1)).all()).results || [];
    const offers = shifts.length ? ((await db.prepare(`SELECT * FROM shift_offer WHERE shift_id IN (${shifts.map(() => '?').join(',')}) ORDER BY at`).bind(...shifts.map(s => s.id)).all()).results || []) : [];
    const out = [];
    for (const s of shifts) {
      const os = offers.filter(o => o.shift_id === s.id);
      const busy = await shAlreadyWorking(db, view, os.filter(o => ['active', 'asked'].includes(o.status)).map(o => o.person_id), s.date);
      out.push(Object.assign(shPublic(s, null), { todo: s.todo, assignee_id: s.assignee, assigned_at: s.assigned_at,
        offers: os.map(o => ({ person_id: o.person_id, name: o.name, status: o.status, portion: o.portion, at: o.at, asked_at: o.asked_at, asked_by: o.asked_by_name, working: busy[o.person_id] || null })) }));
    }
    return json(request, 200, { shifts: out });
  }

  if (path === '/api/shift/v1/pick' && m === 'POST') {
    const s = await getShift(body.shift_id);
    if (!s || s.status !== 'open') return say(request, 400, 'This shift is not open.');
    const pid = String(body.person_id || '');
    if (pid === me.person_id) return say(request, 403, 'You cannot give a shift to yourself.');
    const busy = await db.prepare("SELECT name FROM shift_offer WHERE shift_id = ? AND status = 'asked'").bind(s.id).first();
    if (busy) return say(request, 409, busy.name + ' was already asked. Take it back first.');
    const t = nowIso();
    const r = await db.prepare("UPDATE shift_offer SET status = 'asked', asked_at = ?, asked_by = ?, asked_by_name = ? WHERE shift_id = ? AND person_id = ? AND status = 'active'").bind(t, me.person_id, me.display_name, s.id, pid).run();
    if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'This person does not have a hand up now.');
    const o = await db.prepare('SELECT * FROM shift_offer WHERE shift_id = ? AND person_id = ?').bind(s.id, pid).first();
    await shLog(db, s.id, me, 'picked', { person: pid, portion: o.portion }).run();
    const reached = await pushTo(env, db, [pid], { t: me.display_name + ' picked you', b: SH_UNITS[s.unit] + ' · ' + shWhen(s).split(' · ')[1] + ' · ' + shPortionHours(s, o.portion) + '. Can you take it?', u: '/#/schedule/shift/' + s.id, g: 'pick-' + s.id, h: s.urgent ? 1 : 0, a: ["Yes, I'll take it", "I can't"] });
    return json(request, 200, { ok: true, reached });
  }
  if (path === '/api/shift/v1/takeback' && m === 'POST') {
    const s = await getShift(body.shift_id);
    if (!s || s.status !== 'open') return say(request, 400, 'This shift is not open.');
    const r = await db.prepare("UPDATE shift_offer SET status = 'active', asked_at = NULL, asked_by = NULL, asked_by_name = NULL WHERE shift_id = ? AND status = 'asked'").bind(s.id).run();
    if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'Nobody is waiting to answer on this shift.');
    await shLog(db, s.id, me, 'pick.taken_back', null).run();
    return json(request, 200, { ok: true });
  }
  if (path === '/api/shift/v1/done' && m === 'POST') {
    const s = await getShift(body.shift_id), t = nowIso();
    const r = s ? await db.prepare("UPDATE shift SET todo = 'done', todo_at = ?, todo_by = ?, updated_at = ? WHERE id = ? AND status = 'assigned' AND todo = 'open'").bind(t, me.person_id, t, s.id).run() : null;
    if (!(r && r.meta && r.meta.changes === 1)) return say(request, 409, 'This to-do is already done.');
    await shLog(db, s.id, me, 'todo.done', null).run();
    return json(request, 200, { ok: true });
  }
  if (path === '/api/shift/v1/remove' && m === 'POST') {
    const s = await getShift(body.shift_id), reason = clean(body.reason, 200);
    if (!s || s.status !== 'open') return say(request, 400, 'Only an open shift can be taken down.');
    if (!reason) return say(request, 400, 'Say why you take it down.');
    const t = nowIso();
    const r = await db.prepare("UPDATE shift SET status = 'removed', removed_reason = ?, updated_at = ? WHERE id = ? AND status = 'open'").bind(reason, t, s.id).run();
    if (!(r.meta && r.meta.changes === 1)) return say(request, 409, 'Someone else changed this shift. Look again.');
    const hands = ((await db.prepare("SELECT person_id FROM shift_offer WHERE shift_id = ? AND status IN ('active','asked')").bind(s.id).all()).results || []).map(x => x.person_id);
    await db.batch([db.prepare("UPDATE shift_offer SET status = 'not_awarded' WHERE shift_id = ? AND status IN ('active','asked')").bind(s.id), shLog(db, s.id, me, 'removed', { reason }),
      auditStmt(db, actor, 'shift', 'shift', s.id, 'shift.removed', null, { reason })]);
    if (hands.length) await pushTo(env, db, hands, { t: 'Open shift taken down', b: shWhen(s) + ' is no longer open.', u: '/#/schedule', g: 'shift-' + s.id });
    return json(request, 200, { ok: true });
  }
  return say(request, 404, 'This address is not in the app.');
}
function addDaysIso(d, n) { const x = new Date(d + 'T12:00:00Z'); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); }
// Badge counts: an administrator's waiting work; anyone's "picked you, please confirm".
async function shiftBadge(db, me, isAdmin) {
  await ensureShifts(db);
  const today = pacDate(Date.now());
  const ask = await db.prepare("SELECT COUNT(*) AS n FROM shift_offer o JOIN shift s ON s.id = o.shift_id WHERE o.person_id = ? AND o.status = 'asked' AND s.status = 'open'").bind(me.person_id).first();
  let admin = 0;
  if (isAdmin) {
    const a = await db.prepare("SELECT COUNT(DISTINCT s.id) AS n FROM shift s JOIN shift_offer o ON o.shift_id = s.id WHERE s.status = 'open' AND s.date >= ? AND o.status = 'active' AND NOT EXISTS (SELECT 1 FROM shift_offer x WHERE x.shift_id = s.id AND x.status = 'asked')").bind(today).first();
    const t = await db.prepare("SELECT COUNT(*) AS n FROM shift WHERE status = 'assigned' AND todo = 'open'").first();
    admin = (a ? a.n : 0) + (t ? t.n : 0);
  }
  return { confirm: ask ? ask.n : 0, admin };
}
// =================== END OPEN SHIFTS MODULE ===================

async function route(request, env, url) {
  const db = env.DB; await ensureSchema(db);
  const path = url.pathname.replace(/\/+$/, '');
  const m = request.method;

  if (path === '/api/core/v1/version' && m === 'GET') return json(request, 200, { version: VERSION });

  // The wall TV and other screens: no sign-in, and no personal data at all.
  if (path.startsWith('/api/drills/v1/tv/') && m === 'GET') return drillsTv(request, db, path);
  if (path === '/api/taskbook/v1/tv/crew-progress' && m === 'GET') return taskbookTv(request, db);

  const isAdminRoute = (/^\/api\/core\/v1\/(people|signins|export)/.test(path) && !(path === '/api/core/v1/people' && m === 'GET')) || /^\/api\/msg\/v1\/(send|people|archive|msg\/m_[a-z0-9]+\/nudge)$/.test(path) || path === '/api/schedule/v1/names' || /^\/api\/shift\/v1\/(post|admin|pick|takeback|done|remove)$/.test(path);
  // A shared station computer may only: say who is signed in, and take attendance.
  const sharedOk = (path === '/api/core/v1/me' && m === 'GET') || (path === '/api/drills/v1/roll' && m === 'GET') || (path === '/api/drills/v1/attendance' && m === 'POST') || (path === '/api/drills/v1/sessions' && m === 'GET');
  const tok = await verifyToken(request, env, isAdminRoute ? { maxAuthAgeDays: 30 } : { allowShared: sharedOk });
  const me = await whoIs(db, env, tok);
  if (!me) return say(request, 403, 'An officer must approve you before you can use the app.', { pending: true, name: tok.name, email: tok.email });
  if (me.status === 'archived') return say(request, 403, 'Your account is closed. Speak to the Training Officer.', { pending: true, name: tok.name, email: tok.email });
  const actor = { person_id: me.person_id, oid: tok.oid };
  // On a shared computer the PIN alone was enough, so nobody has administrator or officer powers there.
  const isAdmin = !tok.shared && !!me.admin, isOfficer = !tok.shared && (isAdmin || !!me.training_officer || me.level === 'chief');
  const R = roles(me, tok.shared);

  // Who am I, and what may I do?
  if (path === '/api/core/v1/me' && m === 'GET') {
    const waiting = isAdmin ? (await db.prepare('SELECT COUNT(*) AS n FROM signins WHERE dismissed_at IS NULL AND oid NOT IN (SELECT oid FROM people WHERE oid IS NOT NULL)').first()).n : 0;
    const notices = R.drillsAll ? (await drillsState(db, env)).notices.filter(n => !n.done).length : 0;
    return json(request, 200, { version: VERSION, me: publicPerson(me, true), shared: !!tok.shared, can: { admin: isAdmin, officer: isOfficer, takeAttendance: R.takeAttendance, excuse: R.excuse, drillsAll: R.drillsAll, drillsShift: R.drillsShift, editSchedule: R.editSchedule, taskbookLevel: tbMyLevel(me, tok.shared), taskbookManage: tbCanManage(me, tok.shared), taskbookAll: tbCanSeeAll(me, tok.shared) }, waiting, drillNotices: notices, msgUnanswered: tok.shared ? 0 : await msgUnanswered(db, me.person_id), shifts: tok.shared ? { confirm: 0, admin: 0 } : await shiftBadge(db, me, isAdmin) });
  }

  if (path.startsWith('/api/drills/v1/')) return drillsRoute(request, env, db, path, m, me, actor, R, tok);
  if (path.startsWith('/api/taskbook/v1/')) return taskbookRoute(request, env, db, path, m, me, actor, tok);
  if (path.startsWith('/api/schedule/v1/')) return scheduleRoute(request, env, db, path, m, me, tok, actor);
  if (path.startsWith('/api/msg/v1/')) return messagesRoute(request, env, db, path, m, me, actor, tok, isAdmin);
  if (path.startsWith('/api/shift/v1/')) return shiftsRoute(request, env, db, path, m, me, actor, tok, isAdmin);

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
  if ((mm = path.match(/^\/api\/core\/v1\/export\/(people|mentors|audit_log|drills_session|drills_attendance|drills_affiliation_action|taskbook_assignment|taskbook_entry)$/)) && m === 'GET') {
    await ensureDrills(db); await ensureTaskbook(db);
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
  },
  // The timer: check the schedule feed (every 30 minutes at most).
  async scheduled(event, env, ctx) {
    ctx.waitUntil(schedPull(env, env.DB).then(r => { if (!r.ok) console.log('schedule pull', r.error); }));
  }
};
