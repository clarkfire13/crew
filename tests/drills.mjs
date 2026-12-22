// Drill Tracker rules. Runs the REAL Worker against a stand-in D1. "Today" is fixed by replacing Date.now.
// Run: node tests/drills.mjs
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
// made-up people
const U = { admin: { sub: 'o-admin', name: 'Alex Admin', email: 'a@example.org' }, to: { sub: 'o-to', name: 'Tara Training', email: 't@example.org' }, sup: { sub: 'o-sup', name: 'Sid Super', email: 's@example.org' },
  basic: { sub: 'o-basic', name: 'Bea Basic', email: 'b@example.org' }, bo: { sub: 'o-bo', name: 'Bo Duke', email: 'bo@example.org' }, morgan: { sub: 'o-mo', name: 'Morgan Champ', email: 'mo@example.org' },
  wyatt: { sub: 'o-wy', name: 'Wyatt And', email: 'wy@example.org' }, dillon: { sub: 'o-di', name: 'Dillon Danger', email: 'di@example.org' } };
const P = {};
async function fresh() {
  env = { DB: makeD1(), ID, ADMIN_OIDS: 'o-admin' }; setToday('2027-03-31');
  await call('GET', '/api/core/v1/me', U.admin);
  const add = async (k, f) => { const r = await call('POST', '/api/core/v1/people', U.admin, Object.assign({ display_name: U[k].name, email: U[k].email }, f)); P[k] = r.j.person.person_id; await call('GET', '/api/core/v1/me', U[k]); };
  await add('to', { training_officer: true, member_type: 'career' }); await add('sup', { level: 'super', shift: 'X', member_type: 'career' }); await add('basic', { level: 'basic', member_type: 'volunteer', shift: 'Y' });
  await add('bo', { member_type: 'volunteer', shift: 'X' }); await add('morgan', { member_type: 'volunteer', shift: 'X' }); await add('wyatt', { member_type: 'volunteer', shift: 'Y' }); await add('dillon', { member_type: 'probationary', shift: 'X' });
}
// Load Chuck's made-up example attendance (expected: Bo reminder due, Morgan inactive review, Wyatt and Dillon active, latest miss Mar 31).
async function loadExample() {
  const ex = JSON.parse(readFileSync(new URL('./fixtures/example-attendance.json', import.meta.url)));
  const map = { 'Bo Duke': 'bo', 'Morgan Champ': 'morgan', 'Wyatt And': 'wyatt', 'Dillon Danger': 'dillon' };
  for (const r of ex.records) { setToday(r.date); const res = await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-' + r.date, person_id: P[map[r.personDisplayName]], status: r.status, excuse_reason: r.status === 'absent_excused' ? 'Arranged with the Training Officer' : undefined }); if (res.s !== 200) throw new Error('load ' + JSON.stringify(res.j)); }
  setToday('2027-03-31');
}
const tests = []; const test = (n, f) => tests.push([n, f]);
const eq = (a, b, w) => { if (a !== b) throw new Error((w || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
const ok = (v, w) => { if (!v) throw new Error(w || 'not true'); };

test('The 2027 schedule has 52 nights with OTEP on the 3rd Wednesday', async () => {
  const r = await call('GET', '/api/drills/v1/sessions', U.bo); eq(r.s, 200); eq(r.j.sessions.length, 52);
  const otep = r.j.sessions.filter(s => s.type === 'otep').map(s => s.date.slice(5)); eq(otep.join(','), '01-20,02-17,03-17,04-21,05-19,06-16,07-21,08-18,09-15,10-20,11-17,12-15');
  eq(r.j.sessions[0].starts_at, '2027-01-06T18:30:00-08:00'); eq(r.j.sessions.find(s => s.date === '2027-07-07').starts_at, '2027-07-07T18:30:00-07:00');
});
test("Chuck's example data gives his expected standings", async () => {
  await loadExample(); const r = await call('GET', '/api/drills/v1/chart', U.to); eq(r.s, 200);
  const st = Object.fromEntries(r.j.people.map(p => [p.display_name, p.standing]));
  eq(st['Bo Duke'].status, 'reminder_due'); eq(st['Bo Duke'].latest_miss, '2027-03-31');
  eq(st['Morgan Champ'].status, 'inactive_review'); eq(st['Morgan Champ'].latest_miss, '2027-03-31'); eq(st['Morgan Champ'].pct, 77);
  eq(st['Wyatt And'].status, 'active'); eq(st['Dillon Danger'].status, 'active');
  eq(r.j.notices.length, 2); eq(r.j.notices[0].display_name, 'Morgan Champ'); eq(r.j.notices[0].need, 'review');
});
test('An excused absence neither adds to nor breaks a streak', async () => {
  for (const [d, s] of [['2027-03-03', 'absent_unexcused'], ['2027-03-10', 'absent_excused'], ['2027-03-17', 'absent_unexcused']]) { setToday(d); await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-' + d, person_id: P.bo, status: s, excuse_reason: 'Work' }); }
  setToday('2027-03-31'); const r = await call('GET', '/api/drills/v1/chart', U.to); const bo = r.j.people.find(p => p.display_name === 'Bo Duke'); eq(bo.standing.streak, 2); eq(bo.standing.pct, 33);
});
test('Attended resets the streak', async () => {
  for (const [d, s] of [['2027-03-10', 'absent_unexcused'], ['2027-03-17', 'absent_unexcused'], ['2027-03-24', 'present']]) { setToday(d); await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-' + d, person_id: P.bo, status: s }); }
  setToday('2027-03-31'); const r = await call('GET', '/api/drills/v1/chart', U.to); eq(r.j.people.find(p => p.display_name === 'Bo Duke').standing.status, 'active');
});
test('A volunteer sees only their own record, never the chart or the roll call', async () => {
  await loadExample();
  const me = await call('GET', '/api/drills/v1/me', U.bo); eq(me.s, 200); eq(me.j.standing.status, 'reminder_due'); ok(!JSON.stringify(me.j).includes('Morgan'), 'leaks another person');
  eq((await call('GET', '/api/drills/v1/chart', U.bo)).s, 403); eq((await call('GET', '/api/drills/v1/roll', U.bo)).s, 403);
});
test('A volunteer cannot record attendance, even with a hand-built request', async () => {
  eq((await call('POST', '/api/drills/v1/attendance', U.bo, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'present' })).s, 403);
});
test('A Shift Supervisor sees only the volunteers on their own shift', async () => {
  const r = await call('GET', '/api/drills/v1/chart', U.sup); eq(r.s, 200); eq(r.j.scope, 'shift');
  ok(r.j.people.every(p => p.shift === 'X'), 'other shift shown'); ok(!r.j.people.find(p => p.display_name === 'Wyatt And'), 'Wyatt (shift Y) shown'); eq(r.j.notices.length, 0);
});
test('A Basic Evaluator can take attendance on drill night only', async () => {
  eq((await call('POST', '/api/drills/v1/attendance', U.basic, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'present' })).s, 200);
  eq((await call('POST', '/api/drills/v1/attendance', U.basic, { session_id: 'drill-2027-03-24', person_id: P.bo, status: 'present' })).s, 403);
});
test('Nobody can record a drill night that has not happened yet', async () => {
  eq((await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-04-07', person_id: P.bo, status: 'present' })).s, 400);
});
test('Only the Training Officer or a chief can excuse an absence', async () => {
  eq((await call('POST', '/api/drills/v1/attendance', U.basic, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused', excuse_reason: 'Sick' })).s, 403);
  eq((await call('POST', '/api/drills/v1/attendance', U.sup, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused', excuse_reason: 'Sick' })).s, 403);
  eq((await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused', excuse_reason: 'Sick' })).s, 200);
});
const APR7 = 'drill-2027-04-07', excuse = (who, over) => call('POST', '/api/drills/v1/attendance', who, Object.assign({ session_id: APR7, person_id: P.bo, status: 'absent_excused', excuse_reason: 'Family trip' }, over));
const liveApr7 = () => env.DB.raw.prepare('SELECT * FROM drills_attendance WHERE session_id = ? AND voided_at IS NULL').all(APR7);
test('The Training Officer, a chief and an administrator can excuse an absence before the drill night', async () => {
  eq((await excuse(U.to)).s, 200); eq((await excuse(U.admin, { person_id: P.wyatt })).s, 200); eq(liveApr7().length, 2); eq(liveApr7()[0].hours_credited, '0.00');
  await call('POST', '/api/core/v1/people', U.admin, { display_name: 'Cam Chief', email: 'cam@example.org', level: 'chief', member_type: 'career' });
  const cam = { sub: 'o-cam', name: 'Cam Chief', email: 'cam@example.org' }; await call('GET', '/api/core/v1/me', cam); eq((await excuse(cam, { person_id: P.dillon })).s, 200);
});
test('A volunteer, a Basic Evaluator and a Shift Supervisor cannot excuse an absence ahead, for themselves or for another person', async () => {
  for (const [k, u] of [['bo', U.bo], ['basic', U.basic], ['sup', U.sup]]) { ok((await excuse(u)).s >= 400, k + ' excused another person'); ok((await excuse(u, { person_id: P[k] })).s >= 400, k + ' excused themselves'); }
  eq(liveApr7().length, 0);
});
test('A shared computer cannot excuse an absence ahead, even for the Training Officer', async () => { ok((await excuse(Object.assign({ shared: true }, U.to))).s >= 400); eq(liveApr7().length, 0); });
test('Before the drill night, nobody can record attended or unexcused, even over an excuse', async () => {
  await excuse(U.to); for (const status of ['present', 'absent_unexcused']) eq((await excuse(U.to, { status })).s, 400); eq(liveApr7()[0].status, 'absent_excused');
});
test('An excuse ahead needs a reason, a person on the roster and a night that is not cancelled', async () => {
  eq((await excuse(U.to, { excuse_reason: ' ' })).s, 400); eq((await excuse(U.to, { person_id: 'p_nobody' })).s, 404); eq((await excuse(U.to, { session_id: 'drill-2028-01-05' })).s, 404);
  await call('POST', '/api/drills/v1/sessions/' + APR7 + '/update', U.to, { status: 'cancelled', cancel_reason: 'Snow' }); eq((await excuse(U.to)).s, 400);
});
test('A replayed excuse and two taps at once give one live record', async () => {
  await Promise.all([1, 2, 3].map(() => excuse(U.to))); eq((await excuse(U.to)).j.unchanged, true); eq(liveApr7().length, 1);
});
test('Only a person who can excuse removes an excuse ahead; the record is kept with the reason', async () => {
  await excuse(U.to); for (const u of [U.bo, U.basic, U.sup, Object.assign({ shared: true }, U.to)]) ok((await excuse(u, { status: null })).s >= 400); eq(liveApr7().length, 1);
  eq((await excuse(U.to, { status: null, void_reason: 'Plans changed' })).s, 200); eq(liveApr7().length, 0);
  const row = env.DB.raw.prepare('SELECT voided_by, void_reason FROM drills_attendance WHERE session_id = ?').get(APR7); eq(row.void_reason, 'Plans changed'); eq(row.voided_by, P.to);
  const acts = env.DB.raw.prepare("SELECT action FROM audit_log WHERE entity_id = ? ORDER BY rowid").all(APR7 + '/' + P.bo).map(x => x.action); eq(acts.join(','), 'drills.attendance.recorded,drills.attendance.voided');
  eq((await excuse(U.to, { status: null })).j.unchanged, true);
});
test('An excuse ahead does not change the standing or the percentage before the night', async () => {
  await loadExample(); const get = async () => JSON.stringify((await call('GET', '/api/drills/v1/chart', U.to)).j.people.find(p => p.display_name === 'Bo Duke').standing);
  const b4 = await get(); await excuse(U.to); eq(await get(), b4);
});
test('On the night, the roll call shows the excuse without the reason, and an evaluator cannot change it', async () => {
  await excuse(U.to); setToday('2027-04-07');
  const r = await call('GET', '/api/drills/v1/roll', U.basic); eq(r.j.people.find(p => p.person_id === P.bo).status, 'absent_excused'); ok(!JSON.stringify(r.j).includes('Family trip'), 'reason shown');
  eq((await excuse(U.basic, { status: 'present' })).s, 403); eq((await excuse(U.to, { status: 'present' })).s, 200); eq(liveApr7()[0].status, 'present');
});
test('The reason of an excuse ahead goes only to the member and to people who can excuse', async () => {
  await excuse(U.to); const has = async (u, p) => JSON.stringify((await call('GET', p, u)).j).includes('Family trip');
  ok(await has(U.bo, '/api/drills/v1/me')); ok(await has(U.to, '/api/drills/v1/chart')); ok(!(await has(U.sup, '/api/drills/v1/chart')), 'supervisor sees it'); ok(!(await has(U.wyatt, '/api/drills/v1/me')), 'another volunteer sees it');
  for (const p of ['/api/drills/v1/tv/next', '/api/drills/v1/tv/schedule', '/api/drills/v1/sessions']) ok(!(await has(U.wyatt, p)), p);
});
test('An excused absence needs a reason', async () => { eq((await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused' })).s, 400); });
test('An evaluator cannot record their own attendance', async () => { eq((await call('POST', '/api/drills/v1/attendance', U.basic, { session_id: 'drill-2027-03-31', person_id: P.basic, status: 'present' })).s, 403); });
test('A Shift Supervisor does not see excuse reasons', async () => {
  await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused', excuse_reason: 'Family matter' });
  const r = await call('GET', '/api/drills/v1/chart', U.sup); ok(!JSON.stringify(r.j).includes('Family matter'), 'reason leaked');
  const t = await call('GET', '/api/drills/v1/chart', U.to); ok(JSON.stringify(t.j).includes('Family matter'), 'TO cannot see reason');
});
test('A change voids the old record and keeps it, with who and why', async () => {
  await call('POST', '/api/drills/v1/attendance', U.basic, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_unexcused' });
  await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'present', void_reason: 'Arrived late' });
  const rows = env.DB.raw.prepare("SELECT status, voided_at, void_reason FROM drills_attendance WHERE person_id = ? ORDER BY id").all(P.bo);
  eq(rows.length, 2); eq(rows[0].status, 'absent_unexcused'); ok(rows[0].voided_at); eq(rows[0].void_reason, 'Arrived late'); eq(rows[1].voided_at, null);
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM audit_log WHERE module='drills'").get().n >= 2);
});
test('Two taps at once give one live record', async () => {
  await Promise.all([1, 2, 3].map(() => call('POST', '/api/drills/v1/attendance', U.basic, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'present' })));
  eq(env.DB.raw.prepare("SELECT COUNT(*) n FROM drills_attendance WHERE person_id = ? AND voided_at IS NULL").get(P.bo).n, 1);
});
test('On a shared computer an evaluator can take tonight\'s attendance', async () => {
  const r = await call('POST', '/api/drills/v1/attendance', Object.assign({ shared: true }, U.basic), { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'present' }); eq(r.s, 200);
  eq(env.DB.raw.prepare("SELECT shared FROM drills_attendance WHERE person_id = ?").get(P.bo).shared, 1);
});
test('On a shared computer the Training Officer cannot excuse, correct earlier nights, see the chart or change topics', async () => {
  const sh = Object.assign({ shared: true }, U.to);
  eq((await call('POST', '/api/drills/v1/attendance', sh, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused', excuse_reason: 'x' })).s, 403);
  eq((await call('POST', '/api/drills/v1/attendance', sh, { session_id: 'drill-2027-03-24', person_id: P.bo, status: 'present' })).s, 403);
  eq((await call('GET', '/api/drills/v1/chart', sh)).s, 401);
  eq((await call('POST', '/api/drills/v1/sessions/drill-2027-04-07/update', sh, { topic: 'x' })).s, 401);
  eq((await call('POST', '/api/drills/v1/affiliation', sh, { person_id: P.bo, kind: 'reminder_sent' })).s, 401);
});
test('A shared-computer roll call shows names and status only', async () => {
  await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-03-31', person_id: P.bo, status: 'absent_excused', excuse_reason: 'Family matter' });
  const r = await call('GET', '/api/drills/v1/roll', Object.assign({ shared: true }, U.basic)); eq(r.s, 200); const s = JSON.stringify(r.j);
  ok(!s.includes('Family matter') && !s.includes('standing') && !s.includes('streak'), 'roll call leaks');
});
test('The Training Officer sets a topic; a volunteer cannot', async () => {
  eq((await call('POST', '/api/drills/v1/sessions/drill-2027-04-07/update', U.to, { topic: 'Ladders' })).s, 200);
  eq((await call('POST', '/api/drills/v1/sessions/drill-2027-04-07/update', U.bo, { topic: 'Nap' })).s, 403);
  const r = await call('GET', '/api/drills/v1/sessions', U.bo); eq(r.j.sessions.find(s => s.id === 'drill-2027-04-07').topic, 'Ladders');
});
test('A cancelled night does not count, and needs a reason', async () => {
  eq((await call('POST', '/api/drills/v1/sessions/drill-2027-03-24/update', U.to, { status: 'cancelled' })).s, 400);
  setToday('2027-03-24'); await call('POST', '/api/drills/v1/attendance', U.to, { session_id: 'drill-2027-03-24', person_id: P.bo, status: 'absent_unexcused' }); setToday('2027-03-31');
  eq((await call('POST', '/api/drills/v1/sessions/drill-2027-03-24/update', U.to, { status: 'cancelled', cancel_reason: 'Snow' })).s, 200);
  const r = await call('GET', '/api/drills/v1/chart', U.to); eq(r.j.people.find(p => p.display_name === 'Bo Duke').standing.streak, 0);
});
test('A recorded reminder closes the notice; the app never sets anyone inactive', async () => {
  await loadExample();
  eq((await call('POST', '/api/drills/v1/affiliation', U.to, { person_id: P.bo, kind: 'reminder_sent', method: 'phone' })).s, 200);
  const r = await call('GET', '/api/drills/v1/chart', U.to); const n = r.j.notices.find(x => x.display_name === 'Bo Duke'); ok(n.done && n.done.kind === 'reminder_sent', 'not closed');
  eq(env.DB.raw.prepare("SELECT status FROM people WHERE person_id = ?").get(P.bo).status, 'active');
  eq((await call('POST', '/api/drills/v1/affiliation', U.basic, { person_id: P.morgan, kind: 'set_inactive' })).s, 403);
});
test('The TV addresses carry no person, attendance, excuse or affiliation data', async () => {
  await loadExample(); await call('POST', '/api/drills/v1/sessions/drill-2027-04-07/update', U.to, { topic: 'Ladders' });
  for (const p of ['/api/drills/v1/tv/next', '/api/drills/v1/tv/schedule']) {
    const r = await call('GET', p); eq(r.s, 200); const s = JSON.stringify(r.j);
    for (const bad of ['person', 'Bo', 'Morgan', 'present', 'absent', 'excuse', 'streak', 'affiliation', 'p_']) ok(!s.includes(bad), p + ' contains ' + bad);
  }
  eq((await call('GET', '/api/drills/v1/tv/next')).j.next.date, '2027-03-31'); ok((await call('GET', '/api/drills/v1/tv/schedule')).j.sessions.find(x => x.date === '2027-04-07').topic === 'Ladders', 'topic missing');
});
test('My drills shows the next night and my history', async () => {
  await loadExample(); const r = await call('GET', '/api/drills/v1/me', U.wyatt); eq(r.j.next.date, '2027-03-31'); ok(r.j.history.length > 0); eq(r.j.on_roster, true);
});

let pass = 0, fail = 0;
for (const [n, f] of tests) { await fresh(); try { await f(); pass++; console.log('PASS  ' + n); } catch (e) { fail++; console.log('FAIL  ' + n + '\n      ' + e.message); } }
Date.now = realNow; console.log('\n' + pass + ' passed, ' + fail + ' failed'); process.exit(fail ? 1 : 0);
