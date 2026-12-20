// Open shifts module (shift pickup + the month calendar). Runs the REAL Worker against a stand-in D1 and stand-in push services.
// Run: node tests/shifts.mjs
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
const U = { admin: { sub: 'o-admin', name: 'Alex Admin', email: 'a@example.org' }, ad2: { sub: 'o-ad2', name: 'Bo Boss', email: 'bo@example.org' }, sup: { sub: 'o-sup', name: 'Sid Super', email: 's@example.org' },
  vol: { sub: 'o-vo', name: 'Val Volunteer', email: 'v@example.org' }, vol2: { sub: 'o-v2', name: 'Vic Volley', email: 'v2@example.org' }, rk: { sub: 'o-rk', name: 'Rory Rookie', email: 'r@example.org' }, car: { sub: 'o-car', name: 'Cass Career', email: 'c@example.org' } };
// A VAPID key, and a phone's push keys, made for the test.
const vk = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const VAPID = JSON.stringify(await crypto.subtle.exportKey('jwk', vk.privateKey));
const vpub = await crypto.subtle.exportKey('jwk', vk.publicKey);
async function phone(host = 'fcm.googleapis.com') {
  const k = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey)); const auth = crypto.getRandomValues(new Uint8Array(16));
  return { priv: k.privateKey, raw, auth, sub: { endpoint: 'https://' + host + '/fcm/send/' + b64u(crypto.getRandomValues(new Uint8Array(12))), keys: { p256dh: b64u(raw), auth: b64u(auth) } } };
}
async function hk(salt, ikm, info, bits) { const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']); return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits)); }
const te = s => new TextEncoder().encode(s); const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; a.forEach(x => { o.set(x, i); i += x.length; }); return o; };
// Decrypt what the Worker sent, the way the phone does (RFC 8291).
async function decrypt(ph, body) {
  const b = new Uint8Array(body); const salt = b.slice(0, 16), idlen = b[20], asPub = b.slice(21, 21 + idlen), ct = b.slice(21 + idlen);
  const asKey = await crypto.subtle.importKey('raw', asPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: asKey }, ph.priv, 256));
  const ikm = await hk(ph.auth, shared, cat(te('WebPush: info\0'), ph.raw, asPub), 256);
  const cek = await hk(salt, ikm, te('Content-Encoding: aes128gcm\0'), 128), nonce = await hk(salt, ikm, te('Content-Encoding: nonce\0'), 96);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['decrypt']);
  const pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, ct));
  if (pt[pt.length - 1] !== 2) throw new Error('bad padding'); return JSON.parse(new TextDecoder().decode(pt.slice(0, -1)));
}
let sent = [], pushStatus = 201; const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => { const u = String(url); sent.push({ url: u, init }); return new Response('', { status: typeof pushStatus === 'function' ? pushStatus(u) : pushStatus }); };
const P = {}, PH = {};
// A made-up schedule feed: Val works E51 days on 2027-04-01; Engine 51 has one person on 2027-04-02.
const row = (seat, person, s = '07:30', e = '07:30') => ({ seat_id: seat, slot: seat, person, start: s, end: e, status: 'filled', origin: 'rotation' });
let feedDays, feedGen = '2027-03-31 10:00';
const baseDays = () => ({
  '2027-03-31': { dow: 'Wed', units: { E51: [row('E51.CHIEF52', 'Cal Chief'), row('E51.LT', 'Tenant, Lee'), row('E51.V1', 'Cass Career')], E50: [], E52: [] }, time_off: [] },
  '2027-04-01': { dow: 'Thu', units: { E51: [row('E51.LT', 'Tenant, Lee'), row('E51.V1', 'Val Volunteer', '07:30', '19:30')], E50: [], E52: [row('E52.V1', 'Rory Rookie')] }, time_off: [] },
  '2027-04-02': { dow: 'Fri', units: { E51: [row('E51.CHIEF52', 'Cal Chief'), row('E51.LT', 'Tenant, Lee')], E50: [], E52: [] }, time_off: [] } });
const SCHED = { fetch: async (url, init = {}) => { const u = new URL(typeof url === 'string' ? url : url.url);
  if (u.pathname === '/health') return new Response(JSON.stringify({ generated_at: feedGen }));
  if (u.pathname === '/schedule.json') return new Response(JSON.stringify({ meta: { generated_at: feedGen, units: { E51: { name: 'Engine 51', seats: [{ seat_id: 'E51.CHIEF52', label: 'Chief 52' }, { seat_id: 'E51.LT', label: 'Fire Lieutenant' }, { seat_id: 'E51.V1', label: 'Volunteer 1' }] }, E50: { name: 'Engine 50', seats: [] }, E52: { name: 'Engine 52', seats: [{ seat_id: 'E52.V1', label: 'Volunteer 1' }] } } }, days: feedDays }));
  return new Response('no', { status: 404 }); } };
async function fresh(withKey = true) {
  env = { DB: makeD1(), ID, ADMIN_OIDS: 'o-admin', VAPID_KEY: withKey ? VAPID : undefined, SCHED, SCHED_API_KEY: 'k' }; feedDays = baseDays(); setToday('2027-03-31', '14:00'); sent = []; pushStatus = 201;
  await call('GET', '/api/core/v1/me', U.admin);
  const add = async (k, f) => { const r = await call('POST', '/api/core/v1/people', U.admin, Object.assign({ display_name: U[k].name, email: U[k].email }, f)); P[k] = r.j.person.person_id; await call('GET', '/api/core/v1/me', U[k]); };
  await add('ad2', { admin: true, member_type: 'career' }); await add('sup', { level: 'super', member_type: 'career' }); await add('vol', { member_type: 'volunteer' }); await add('vol2', { member_type: 'volunteer' });
  await add('rk', { member_type: 'probationary' }); await add('car', { member_type: 'career' });
  P.admin = env.DB.raw.prepare("SELECT person_id FROM people WHERE oid='o-admin'").get().person_id;
  for (const k of ['admin', 'vol', 'rk', 'sup']) { PH[k] = await phone(); const r = await call('POST', '/api/msg/v1/push/subscribe', U[k], PH[k].sub); if (r.s !== 200) throw new Error('subscribe ' + JSON.stringify(r.j)); }
  for (const k of ['vol', 'rk', 'car']) env.DB.raw.prepare('UPDATE people SET schedule_name = ? WHERE person_id = ?').run(U[k].name, P[k]);
  await call('GET', '/api/schedule/v1/days', U.admin);
  sent = [];
}

const tests = []; const test = (n, f) => tests.push([n, f]);
const eq = (a, b, w) => { if (a !== b) throw new Error((w || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
const ok = (v, w) => { if (!v) throw new Error(w || 'not true'); };
const sentTo = k => sent.filter(x => x.url === PH[k].sub.endpoint);
const sid = () => 'sh_' + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 6);
const post = (who, b) => call('POST', '/api/shift/v1/post', who, Object.assign({ id: sid(), unit: 'E51', date: '2027-04-02', start: '07:30', end: '07:30', halves: true, ask: 'volunteer' }, b));
const S = (p, who, b) => call('POST', '/api/shift/v1/' + p, who, b);
const row1 = id => env.DB.raw.prepare('SELECT * FROM shift WHERE id = ?').get(id);
const offer = (id, k) => env.DB.raw.prepare('SELECT * FROM shift_offer WHERE shift_id = ? AND person_id = ?').get(id, P[k]);

test('Only an administrator can post, pick, mark done or take down; not on a shared computer', async () => {
  eq((await post(U.sup)).s, 403); eq((await post(U.vol)).s, 403);
  eq((await post(Object.assign({ shared: true }, U.admin))).s, 401);
  const r = await post(U.admin); eq(r.s, 200);
  for (const p of ['pick', 'takeback', 'done', 'remove']) eq((await S(p, U.vol, { shift_id: r.j.id, person_id: P.vol, reason: 'x' })).s, 403, p);
  eq((await call('GET', '/api/shift/v1/admin', U.vol)).s, 403);
});
test('Bad input is refused: past date, made-up rig, bad hours, same id twice', async () => {
  eq((await post(U.admin, { date: '2027-03-30' })).s, 400); eq((await post(U.admin, { unit: 'M52' })).s, 400); eq((await post(U.admin, { start: '7:30' })).s, 400);
  const id = sid(); eq((await post(U.admin, { id })).s, 200); eq((await post(U.admin, { id })).s, 409);
  eq(row1((await post(U.admin, { start: '08:00', end: '16:00', halves: true })).j.id).halves, 0, 'halves only for 07:30 to 07:30');
});
test('Posting notifies the group (volunteers only, never the sender) with Raise hand / Pass', async () => {
  const r = await post(U.admin, { urgent: true }); eq(r.j.n, 2);
  eq(sentTo('vol').length, 1); eq(sentTo('rk').length, 0); eq(sentTo('admin').length, 0);
  const n = await decrypt(PH.vol, sentTo('vol')[0].init.body); ok(/URGENT/.test(n.t)); eq(n.a.join(), 'Raise hand,Pass'); eq(n.u, '/#/schedule/shift/' + r.j.id); eq(n.h, 1);
});
test('Raise a hand (a half), withdraw, pass; the admin list shows hands and who already works that day', async () => {
  const id = (await post(U.admin, { date: '2027-04-01' })).j.id;
  eq((await S('hand', U.vol, { shift_id: id, portion: 'night' })).s, 200); eq(offer(id, 'vol').portion, 'night');
  eq((await S('hand', U.rk, { shift_id: id })).s, 200); eq((await S('pass', U.car, { shift_id: id })).s, 200);
  const a = (await call('GET', '/api/shift/v1/admin', U.admin)).j.shifts.find(s => s.id === id);
  const v = a.offers.find(o => o.person_id === P.vol); ok(v.working && /Engine 51/.test(v.working[0]), 'Val works E51 that day');
  ok(a.offers.find(o => o.person_id === P.rk).working, 'Rory works E52 that day'); eq(a.offers.find(o => o.person_id === P.car).status, 'passed');
  eq((await S('withdraw', U.rk, { shift_id: id })).s, 200); eq(offer(id, 'rk').status, 'withdrawn');
  eq((await S('withdraw', U.rk, { shift_id: id })).s, 400);
});
test('Pick and confirm, the full path', async () => {
  const id = (await post(U.admin)).j.id;
  await S('hand', U.vol, { shift_id: id }); await S('hand', U.rk, { shift_id: id, portion: 'day' }); sent = [];
  eq((await S('pick', U.admin, { shift_id: id, person_id: P.car })).s, 409, 'no hand up');
  eq((await S('pick', U.admin, { shift_id: id, person_id: P.rk })).s, 200);
  const n = await decrypt(PH.rk, sentTo('rk')[0].init.body); eq(n.a.join(), "Yes, I'll take it,I can't"); ok(/07:30 to 19:30/.test(n.b), 'day half hours');
  eq((await S('pick', U.ad2, { shift_id: id, person_id: P.vol })).s, 409, 'already asked');
  eq((await S('withdraw', U.rk, { shift_id: id })).s, 409, 'cannot withdraw while asked');
  eq((await S('confirm', U.vol, { shift_id: id, answer: 'yes' })).s, 409, 'not asked');
  sent = [];
  const [a, b] = await Promise.all([S('confirm', U.rk, { shift_id: id, answer: 'yes', via: 'push' }), S('confirm', U.rk, { shift_id: id, answer: 'yes' })]);
  eq([a.s, b.s].sort().join(), '200,409', 'one answer only');
  const s = row1(id); eq(s.status, 'assigned'); eq(s.assignee, P.rk); eq(s.assignee_portion, 'day'); eq(s.todo, 'open');
  eq(offer(id, 'vol').status, 'not_awarded');
  const lost = await decrypt(PH.vol, sentTo('vol')[0].init.body); ok(!/Rory/.test(JSON.stringify(lost)), 'winner named to others');
  ok(sentTo('admin').length === 1, 'picker told');
  eq((await S('hand', U.vol, { shift_id: id })).s, 400, 'filled');
  eq(env.DB.raw.prepare("SELECT COUNT(*) n FROM audit_log WHERE action = 'shift.assigned'").get().n, 1);
});
test('"I can\'t" keeps it open; take back; a new pick works', async () => {
  const id = (await post(U.admin)).j.id;
  await S('hand', U.vol, { shift_id: id }); await S('hand', U.rk, { shift_id: id });
  await S('pick', U.admin, { shift_id: id, person_id: P.vol });
  eq((await S('confirm', U.vol, { shift_id: id, answer: 'no' })).s, 200); eq(row1(id).status, 'open'); eq(offer(id, 'vol').status, 'declined');
  await S('pick', U.admin, { shift_id: id, person_id: P.rk }); eq((await S('takeback', U.admin, { shift_id: id })).s, 200); eq(offer(id, 'rk').status, 'active');
  eq((await S('pick', U.admin, { shift_id: id, person_id: P.rk })).s, 200);
});
test('Nobody can pick themselves', async () => {
  const id = (await post(U.admin, { ask: null })).j.id; await S('hand', U.ad2, { shift_id: id });
  eq((await S('pick', U.ad2, { shift_id: id, person_id: P.ad2 })).s, 403); eq((await S('pick', U.admin, { shift_id: id, person_id: P.ad2 })).s, 200);
});
test('To-do clears when Aladtec shows the person on the rig, or when an admin taps Done (once)', async () => {
  const id = (await post(U.admin)).j.id; await S('hand', U.vol, { shift_id: id }); await S('pick', U.admin, { shift_id: id, person_id: P.vol }); await S('confirm', U.vol, { shift_id: id, answer: 'yes' });
  const id2 = (await post(U.admin)).j.id; await S('hand', U.rk, { shift_id: id2 }); await S('pick', U.admin, { shift_id: id2, person_id: P.rk }); await S('confirm', U.rk, { shift_id: id2, answer: 'yes' });
  eq((await call('GET', '/api/core/v1/me', U.admin)).j.shifts.admin, 2);
  feedDays['2027-04-02'].units.E51.push(row('E51.V1', 'Val Volunteer')); feedGen = '2027-03-31 12:00'; setToday('2027-03-31', '14:30');
  await worker.scheduled({}, env, { waitUntil: p => p }); await new Promise(r => setTimeout(r, 50));
  await call('GET', '/api/shift/v1/admin', U.admin); eq(row1(id).todo, 'auto'); eq(row1(id2).todo, 'open');
  eq((await S('done', U.admin, { shift_id: id2 })).s, 200); eq((await S('done', U.admin, { shift_id: id2 })).s, 409);
  eq((await call('GET', '/api/core/v1/me', U.admin)).j.shifts.admin, 0);
});
test('Take down needs a reason; nothing is deleted; hands are told', async () => {
  const id = (await post(U.admin)).j.id; await S('hand', U.vol, { shift_id: id }); sent = [];
  eq((await S('remove', U.admin, { shift_id: id })).s, 400); eq((await S('remove', U.admin, { shift_id: id, reason: 'Covered by a trade' })).s, 200);
  eq(row1(id).status, 'removed'); eq(sentTo('vol').length, 1); eq((await S('hand', U.vol, { shift_id: id })).s, 404);
  ok(env.DB.raw.prepare('SELECT COUNT(*) n FROM shift_log WHERE shift_id = ?').get(id).n >= 3);
});
test('Month: crew names per rig, "You", E51 short (Chief 52 not counted), shifts; no hand counts for staff', async () => {
  const id = (await post(U.admin)).j.id; await S('hand', U.vol, { shift_id: id });
  const m = (await call('GET', '/api/shift/v1/month?month=2027-04', U.vol)).j; eq(m.days.length, 30); eq(m.canPost, false);
  const d1 = m.days.find(d => d.date === '2027-04-01'); ok(d1.units.E51.find(x => x.name === 'Val Volunteer').you); eq(d1.short, false);
  const d2 = m.days.find(d => d.date === '2027-04-02'); eq(d2.short, true); eq(d2.e51, 1); eq(d2.shifts[0].mine.status, 'active'); eq(d2.shifts[0].hands, undefined);
  eq(m.days.find(d => d.date === '2027-04-10').known, false);
  const a = (await call('GET', '/api/shift/v1/month?month=2027-04', U.admin)).j; eq(a.days.find(d => d.date === '2027-04-02').shifts[0].hands, 1);
  ok(!JSON.stringify(m).includes('reason'), 'no reasons');
});
test('Confirm badge for the picked person', async () => {
  const id = (await post(U.admin)).j.id; await S('hand', U.vol, { shift_id: id }); await S('pick', U.admin, { shift_id: id, person_id: P.vol });
  eq((await call('GET', '/api/core/v1/me', U.vol)).j.shifts.confirm, 1);
  const o = (await call('GET', '/api/shift/v1/open', U.vol)).j.shifts.find(s => s.id === id); eq(o.mine.status, 'asked'); eq(o.mine.asked_by, 'Alex Admin');
});

let pass = 0, fail = 0;
for (const [n, f] of tests) { try { await fresh(); await f(); pass++; console.log('ok  ' + n); } catch (e) { fail++; console.log('FAIL ' + n + '\n     ' + (e.stack || e).toString().split('\n').slice(0, 3).join('\n     ')); } }
Date.now = realNow; globalThis.fetch = realFetch;
console.log(`\n${pass} passed, ${fail} failed`); if (fail) process.exit(1);
