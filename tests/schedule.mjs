// Schedule module (features/OPEN-SHIFTS-FEATURES.md §1.8). Runs the REAL Worker against a stand-in D1 and a stand-in schedule API.
// Run: node tests/schedule.mjs
import { DatabaseSync } from 'node:sqlite';
import { webcrypto as crypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import worker from '../fd13-worker.js';

const realNow = Date.now;
function setToday(iso, hhmm = '20:00') { const t = new Date(iso + 'T' + hhmm + ':00-08:00').getTime(); Date.now = () => t; }
function makeD1() { const db = new DatabaseSync(':memory:'); const st = (sql, a = []) => ({ bind: (...x) => st(sql, x), first: async () => db.prepare(sql).get(...a) ?? null, all: async () => ({ results: db.prepare(sql).all(...a) }), run: async () => ({ meta: { changes: Number(db.prepare(sql).run(...a).changes) } }), _x() { return db.prepare(sql).run(...a); } });
  return { raw: db, prepare: s => st(s), batch: async l => { db.exec('BEGIN'); try { const o = l.map(s => s._x()); db.exec('COMMIT'); return o; } catch (e) { db.exec('ROLLBACK'); throw e; } } }; }
const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
const ID = { fetch: async () => new Response(JSON.stringify({ keys: [{ kty: 'EC', crv: 'P-256', kid: 'k1', x: pub.x, y: pub.y }] })) };
const b64u = b => Buffer.from(b).toString('base64url');
async function token(c) { const now = Math.floor(Date.now() / 1000); const d = b64u(JSON.stringify({ alg: 'ES256', kid: 'k1' })) + '.' + b64u(JSON.stringify(Object.assign({ iss: 'ncems-id', aud: 'fd13', iat: now - 5, exp: now + 3600, auth_time: now - 60 }, c)));
  return d + '.' + b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, new TextEncoder().encode(d))); }
const ORIGIN = 'https://crew.clarkfire13.org';
let env;
async function call(method, path, who, body) {
  const h = { Origin: ORIGIN }; if (who) h.Authorization = 'Bearer ' + await token(who); if (body) h['Content-Type'] = 'application/json';
  const r = await worker.fetch(new Request('https://x' + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined }), env);
  let j; const t = await r.text(); try { j = JSON.parse(t); } catch (e) { j = t; } return { s: r.status, j };
}
// made-up people and a made-up feed (the shape the schedule chat described on 2026-12-16)
const U = { admin: { sub: 'o-admin', name: 'Alex Admin', email: 'a@example.org' }, lt: { sub: 'o-lt', name: 'Lee Tenant', email: 'l@example.org' }, vol: { sub: 'o-vo', name: 'Val Volunteer', email: 'v@example.org' }, ny: { sub: 'o-ny', name: 'Nico Young', email: 'n@example.org' } };
const KEY = 'test-key-123';
let feedGen = '2027-03-31 16:00', feedBody = null, calls = [], healthStatus = 200, schedStatus = 200, schedHeaders = {};
function feed() {
  const day = (date, extra) => Object.assign({ dow: 'Wed', shift: 'B', units: {
    E51: [ { seat_id: 'E51.CHIEF52', slot: 'Chief 52', person: 'Cal Chief', start: '07:30', end: '17:30', status: 'filled', origin: 'rotation' },
           { seat_id: 'E51.LT', slot: 'Fire Lieutenant', person: 'Tenant, Lee', start: '07:30', end: '07:30', status: 'filled', origin: 'rotation', deviation: 'ok', notes: 'SECRET-NOTE' },
           { seat_id: 'E51.V1', slot: 'Volunteer 1', person: 'Val Volunteer', start: '07:30', end: '19:30', status: 'filled', origin: 'trade', deviation: 'trade', detail: 'x' },
           { seat_id: 'E51.V1', slot: 'Volunteer 1', person: 'Pat Partner', start: '19:30', end: '07:30', status: 'filled', origin: 'manual' },
           { seat_id: 'E51.EMS51', slot: 'EMS 51', person: 'Bad Row', start: '07:30', end: '07:30', status: 'filled' },
           { seat_id: 'E51.PMA', slot: 'PMA', person: 'Ride Along', start: '07:30', end: '07:30', status: 'filled' } ],
    E50: [ { seat_id: 'E50.V1', slot: 'Volunteer 1', person: '', start: '07:30', end: '07:30', status: 'open' } ],
    E52: [],
    M52: [ { seat_id: 'M52.C1', slot: 'C1', person: 'Lee Tenant', start: '07:30', end: '07:30', status: 'filled', origin: 'manual' }, { seat_id: 'M52.C2', slot: 'C2', person: 'Medic Only', start: '07:30', end: '07:30', status: 'filled' } ] },
    time_off: [ { person: 'Nico Young', start: '07:30', end: '07:30', kind: 'Sick', reason: 'SECRET-REASON flu' }, { person: 'NCEMS Stranger', start: '07:30', end: '07:30', kind: 'Vacation', reason: 'SECRET-REASON beach' }, { person: 'Val Volunteer', kind: 'Other', reason: 'SECRET-REASON' } ],
    trades: [ { person: 'Val Volunteer', trade_for: 'Pat Partner', status: 'taken', start: '07:30', end: '19:30' }, { person: 'Someone', trade_for: 'Else', status: 'posted' } ],
    sign_ups: [ { person: 'SECRET-SIGNUP' } ] }, extra || {});
  return { meta: { generated_at: feedGen, units: { E51: { name: 'Engine 51', seats: [{ seat_id: 'E51.CHIEF52', label: 'Chief 52' }, { seat_id: 'E51.LT', label: 'Fire Lieutenant' }, { seat_id: 'E51.V1', label: 'Volunteer 1' }] }, E50: { name: 'Engine 50', seats: [] }, E52: { name: 'Engine 52', seats: [] }, M52: { name: 'Medic 52', seats: [{ seat_id: 'M52.C1', label: 'Paramedic' }] } } },
    days: { '2027-03-20': day('2027-03-20'), '2027-03-31': day('2027-03-31'), '2027-04-01': day('2027-04-01', { dow: 'Thu', shift: 'C' }), '2027-04-02': day('2027-04-02', { units: { E51: [ { seat_id: 'E51.LT', person: 'Pat Partner', start: '07:30', end: '07:30', status: 'filled' } ], E50: [], E52: [] } }) },
    requests: { pending: [ { person: 'SECRET-REQUEST' } ] }, hours: { people: { 'Lee Tenant': { secret: 'SECRET-HOURS' } } } };
}
const SCHED = { fetch: async (url, init = {}) => {
  const u = new URL(typeof url === 'string' ? url : url.url); calls.push({ path: u.pathname, key: (init.headers || {})['X-API-Key'] || null, redirect: init.redirect });
  if (u.pathname === '/health') return new Response(JSON.stringify({ ok: true, generated_at: feedGen }), { status: healthStatus });
  if (u.pathname === '/schedule.json') { if (schedStatus === 302) return new Response('', { status: 302, headers: { Location: 'https://evil.example/steal' } });
    if ((init.headers || {})['X-API-Key'] !== KEY) return new Response('no', { status: 401 });
    return new Response(feedBody != null ? feedBody : JSON.stringify(feed()), { status: schedStatus, headers: schedHeaders }); }
  return new Response('no', { status: 404 });
} };
const P = {};
async function fresh(withKey = true) {
  env = { DB: makeD1(), ID, ADMIN_OIDS: 'o-admin', SCHED, SCHED_API_KEY: withKey ? KEY : undefined }; setToday('2027-03-31', '19:00');
  feedGen = '2027-03-31 16:00'; feedBody = null; calls = []; healthStatus = 200; schedStatus = 200; schedHeaders = {};
  await call('GET', '/api/core/v1/me', U.admin);
  const add = async (k, f) => { const r = await call('POST', '/api/core/v1/people', U.admin, Object.assign({ display_name: U[k].name, email: U[k].email }, f)); P[k] = r.j.person.person_id; await call('GET', '/api/core/v1/me', U[k]); };
  await add('lt', { schedule_name: 'Lee Tenant', member_type: 'career', shift: 'B' }); await add('vol', { member_type: 'volunteer' }); await add('ny', { member_type: 'volunteer' });
}
async function runTimer() { let pr; await worker.scheduled({ cron: '*/30 * * * *' }, env, { waitUntil: p => { pr = p; } }); await pr; }
const allText = () => env.DB.raw.prepare("SELECT data FROM schedule_view UNION ALL SELECT data FROM schedule_mine UNION ALL SELECT COALESCE(last_error,'') FROM schedule_status").all().map(r => r.data).join('\n');
const tests = []; const test = (n, f) => tests.push([n, f]);
const eq = (a, b, w) => { if (a !== b) throw new Error((w || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
const ok = (v, w) => { if (!v) throw new Error(w || 'not true'); };
const advance = min => { const t = Date.now() + min * 60000; Date.now = () => t; };

test('The timer pulls the feed and keeps only the fire rigs, with no reasons, notes, requests or hours', async () => {
  await runTimer();
  const t = allText(); ok(t.length > 50, 'nothing saved');
  for (const bad of ['SECRET-REASON', 'SECRET-NOTE', 'SECRET-REQUEST', 'SECRET-HOURS', 'SECRET-SIGNUP', 'Medic Only', 'Bad Row', 'Ride Along', 'NCEMS Stranger']) ok(!t.includes(bad), bad + ' was stored');
  const r = await call('GET', '/api/schedule/v1/days?from=2027-03-31&n=3', U.vol); eq(r.s, 200); const s = JSON.stringify(r.j);
  ok(!s.includes('SECRET'), 'secret in reply'); eq(r.j.ready, true); eq(r.j.days.length, 3); eq(r.j.order.join(), 'E51,E52,E50');
});
test('The key goes only with the schedule request, and redirects are never followed', async () => {
  await runTimer();
  const h = calls.find(c => c.path === '/health'), s = calls.find(c => c.path === '/schedule.json');
  eq(h.key, null, 'key sent to /health'); eq(s.key, KEY); ok(calls.every(c => c.redirect === 'manual'), 'redirect not manual');
});
test('A redirect from the API is refused, and the key is not sent a second time', async () => {
  schedStatus = 302; await runTimer();
  eq(calls.filter(c => c.path === '/schedule.json').length, 1); ok(!calls.some(c => /evil/.test(c.path)), 'followed');
  ok(/302/.test(env.DB.raw.prepare('SELECT last_error FROM schedule_status').get().last_error), 'error not recorded');
});
test('The same generated_at causes no second pull; a new one causes one pull', async () => {
  await runTimer(); eq(calls.filter(c => c.path === '/schedule.json').length, 1);
  advance(31); await runTimer(); eq(calls.filter(c => c.path === '/schedule.json').length, 1, 'pulled again with the same generated_at');
  advance(31); feedGen = '2027-03-31 20:00'; await runTimer(); eq(calls.filter(c => c.path === '/schedule.json').length, 2);
  advance(5); feedGen = '2027-03-31 21:00'; await runTimer(); eq(calls.filter(c => c.path === '/schedule.json').length, 2, 'checked again within 30 minutes');
});
test('A feed with the wrong shape keeps the old data', async () => {
  await runTimer(); const before = env.DB.raw.prepare('SELECT data FROM schedule_view').get().data;
  advance(31); feedGen = '2027-03-31 20:00'; feedBody = JSON.stringify({ hello: 'world' }); await runTimer();
  eq(env.DB.raw.prepare('SELECT data FROM schedule_view').get().data, before); ok(/shape/.test(env.DB.raw.prepare('SELECT last_error FROM schedule_status').get().last_error), 'no error');
  advance(31); feedGen = '2027-03-31 21:00'; feedBody = 'not json {'; await runTimer(); eq(env.DB.raw.prepare('SELECT data FROM schedule_view').get().data, before);
  advance(31); feedGen = '2027-03-31 22:00'; feedBody = null; schedHeaders = { 'content-length': String(17 * 1024 * 1024) }; await runTimer(); eq(env.DB.raw.prepare('SELECT data FROM schedule_view').get().data, before, 'too big accepted');
  const r = await call('GET', '/api/schedule/v1/days', U.vol); eq(r.j.pull_failed, true); eq(r.j.ready, true);
});
test('A seat with 2 rows shows 2 lines with hours; a trade shows whose shift it was', async () => {
  await runTimer();
  const r = await call('GET', '/api/schedule/v1/days?from=2027-03-31&n=1', U.vol); const e51 = r.j.days[0].units.E51;
  const v1 = e51.filter(x => x.seat === 'E51.V1'); eq(v1.length, 2); eq(v1[0].start + '-' + v1[0].end, '07:30-19:30'); eq(v1[0].trade, true); eq(v1[0].trade_for, 'Pat Partner');
  eq(e51.find(x => x.seat === 'E51.LT').label, 'Fire Lieutenant'); eq(r.j.days[0].units.E50.length, 0, 'an open seat is not a person'); eq(r.j.days[0].e51.people, 3, 'Chief 52 counted'); ok(e51.some(x => x.label === 'Chief 52'), 'Chief 52 not shown');
});
test('Time off shows the kind only, and only for people of this district', async () => {
  await runTimer();
  const r = await call('GET', '/api/schedule/v1/days?from=2027-03-31&n=1', U.vol); const off = r.j.days[0].off;
  eq(off.length, 1); eq(off[0].person, 'Nico Young'); eq(off[0].kind, 'Sick'); ok(!('reason' in off[0]), 'reason field');
});
test('"You" marks the person\'s own name, matched in "Last, First" form', async () => {
  await runTimer();
  const me = await call('GET', '/api/schedule/v1/days?from=2027-03-31&n=1', U.lt); const lt = me.j.days[0].units.E51.find(x => x.seat === 'E51.LT');
  eq(lt.you, true); eq(me.j.linked, true);
  const other = await call('GET', '/api/schedule/v1/days?from=2027-03-31&n=1', U.vol); ok(other.j.days[0].units.E51.every(x => !x.you), 'You for a person not linked'); eq(other.j.linked, false);
});
test('A person gets their own "My shifts" list (all units), and no other person\'s list', async () => {
  await runTimer();
  const r = await call('GET', '/api/schedule/v1/mine', U.lt); eq(r.s, 200);
  ok(r.j.shifts.some(x => x.unit === 'M52' && x.unit_name === 'Medic 52' && x.seat === 'Paramedic'), 'NCEMS shift missing'); ok(r.j.shifts.some(x => x.unit === 'E51'), 'fire shift missing');
  ok(r.j.shifts.every(x => x.date >= '2027-03-31'), 'past shift'); ok(!JSON.stringify(r.j).includes('Medic Only'), 'other person');
  const v = await call('GET', '/api/schedule/v1/mine', U.vol); eq(v.j.shifts.length, 0); eq(v.j.linked, false);
  eq(env.DB.raw.prepare('SELECT COUNT(*) n FROM schedule_mine').get().n, 1, 'lists for people not linked');
});
test('Setting a schedule name makes the next check pull again', async () => {
  await runTimer(); eq(calls.filter(c => c.path === '/schedule.json').length, 1);
  await call('POST', '/api/core/v1/people/' + P.vol + '/update', U.admin, Object.assign({ schedule_name: 'Val Volunteer' }, { updated_at: env.DB.raw.prepare('SELECT updated_at FROM people WHERE person_id=?').get(P.vol).updated_at }));
  advance(31); await runTimer(); eq(calls.filter(c => c.path === '/schedule.json').length, 2);
  ok((await call('GET', '/api/schedule/v1/mine', U.vol)).j.shifts.length > 0, 'no list after linking');
});
test('Nobody signed in gets nothing; a shared computer gets nothing', async () => {
  await runTimer();
  eq((await call('GET', '/api/schedule/v1/days')).s, 401); eq((await call('GET', '/api/schedule/v1/mine')).s, 401);
  eq((await call('GET', '/api/schedule/v1/days', Object.assign({ shared: true }, U.vol))).s, 401);
});
test('With no key set, the app says the schedule is not set up and calls nothing', async () => {
  await fresh(false); await runTimer(); eq(calls.length, 0);
  const r = await call('GET', '/api/schedule/v1/days', U.vol); eq(r.j.ready, false); ok(/not set up/.test(r.j.message), r.j.message);
});
test('The first request pulls when nothing is saved yet', async () => {
  const r = await call('GET', '/api/schedule/v1/days?from=2027-03-31&n=2', U.vol); eq(r.j.ready, true); eq(r.j.days[1].dow, 'Thu'); eq(r.j.days[1].shift, 'C');
});
test('Old days drop out: only the last 7 days and the future are kept', async () => {
  await runTimer(); const d = JSON.parse(env.DB.raw.prepare('SELECT data FROM schedule_view').get().data);
  ok(!d.days['2027-03-20'], 'kept a day 11 days old'); ok(d.days['2027-03-31'], 'today missing');
});
test('The schedule is marked out of date after 24 hours', async () => {
  await runTimer(); advance(60 * 25); healthStatus = 500;
  const r = await call('GET', '/api/schedule/v1/days', U.vol); eq(r.j.stale, true);
});

test('Aladtec names: administrators get the names from the feed and suggestions; nobody else does', async () => {
  await runTimer();
  eq((await call('GET', '/api/schedule/v1/names', U.vol)).s, 403); eq((await call('GET', '/api/schedule/v1/names', Object.assign({ shared: true }, U.admin))).s, 401);
  const r = await call('GET', '/api/schedule/v1/names', U.admin); eq(r.s, 200);
  ok(r.j.names.includes('Tenant, Lee') && r.j.names.includes('Pat Partner') && r.j.names.includes('Nico Young'), r.j.names.join('|'));
  ok(!r.j.names.includes('Medic Only') && !r.j.names.includes('NCEMS Stranger') && !r.j.names.includes('Bad Row'), 'names from outside the district');
  const vol = r.j.people.find(p => p.name === 'Val Volunteer'); eq(vol.suggest.how, 'same'); eq(vol.suggest.name, 'Val Volunteer');
  const lt = r.j.people.find(p => p.name === 'Lee Tenant'); eq(lt.schedule_name, 'Lee Tenant'); eq(lt.suggest, null);
});
test('Aladtec names: saving matches links the person; "not in Aladtec" is kept; changes are audited', async () => {
  await runTimer();
  const r = await call('GET', '/api/schedule/v1/names', U.admin);
  const v = r.j.people.find(p => p.name === 'Val Volunteer'), n = r.j.people.find(p => p.name === 'Nico Young');
  eq((await call('POST', '/api/schedule/v1/names', U.vol, { matches: [{ person_id: P.vol, schedule_name: 'Val Volunteer' }] })).s, 403);
  advance(1); const s = await call('POST', '/api/schedule/v1/names', U.admin, { matches: [{ person_id: v.person_id, schedule_name: 'Val Volunteer', updated_at: v.updated_at }, { person_id: n.person_id, none: true, updated_at: n.updated_at }] });
  eq(s.s, 200); eq(s.j.saved, 2);
  const row = env.DB.raw.prepare('SELECT schedule_name, schedule_none FROM people WHERE person_id = ?').get(n.person_id); eq(row.schedule_none, 1);
  eq((await call('POST', '/api/schedule/v1/names', U.admin, { matches: [{ person_id: v.person_id, schedule_name: 'X', updated_at: v.updated_at }] })).s, 409, 'stale save');
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM audit_log WHERE action = 'core.person.schedule_name'").get().n === 2, 'not audited');
  const again = await call('GET', '/api/schedule/v1/names', U.admin); eq(again.j.people.find(p => p.name === 'Nico Young').none, true);
  advance(2); ok((await call('GET', '/api/schedule/v1/mine', U.vol)).j.shifts.length > 0, 'My shifts not built after saving');
});

let pass = 0, failn = 0;
for (const [n, f] of tests) {
  try { await fresh(); await f(); pass++; console.log('  ok  ' + n); }
  catch (e) { failn++; console.log('FAIL  ' + n + '\n      ' + (e.stack || e).toString().split('\n').slice(0, 3).join('\n      ')); }
}
Date.now = realNow;
console.log(`${pass} passed, ${failn} failed`); process.exit(failn ? 1 : 0);
