// Messages module (announcements with answers, Web Push). Runs the REAL Worker against a stand-in D1 and stand-in push services.
// Run: node tests/messages.mjs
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
async function fresh(withKey = true) {
  env = { DB: makeD1(), ID, ADMIN_OIDS: 'o-admin', VAPID_KEY: withKey ? VAPID : undefined }; setToday('2027-03-31', '14:00'); sent = []; pushStatus = 201;
  await call('GET', '/api/core/v1/me', U.admin);
  const add = async (k, f) => { const r = await call('POST', '/api/core/v1/people', U.admin, Object.assign({ display_name: U[k].name, email: U[k].email }, f)); P[k] = r.j.person.person_id; await call('GET', '/api/core/v1/me', U[k]); };
  await add('ad2', { admin: true, member_type: 'career' }); await add('sup', { level: 'super', member_type: 'career' }); await add('vol', { member_type: 'volunteer' }); await add('vol2', { member_type: 'volunteer' });
  await add('rk', { member_type: 'probationary' }); await add('car', { member_type: 'career' });
  P.admin = env.DB.raw.prepare("SELECT person_id FROM people WHERE oid='o-admin'").get().person_id;
  for (const k of ['admin', 'vol', 'rk', 'sup']) { PH[k] = await phone(); const r = await call('POST', '/api/msg/v1/push/subscribe', U[k], PH[k].sub); if (r.s !== 200) throw new Error('subscribe ' + JSON.stringify(r.j)); }
  sent = [];
}
const mid = () => 'm_' + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 8);
const send = (who, body) => call('POST', '/api/msg/v1/send', who, Object.assign({ id: mid() }, body));
const tests = []; const test = (n, f) => tests.push([n, f]);
const eq = (a, b, w) => { if (a !== b) throw new Error((w || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
const ok = (v, w) => { if (!v) throw new Error(w || 'not true'); };
const sentTo = k => sent.filter(x => x.url === PH[k].sub.endpoint);

test('Only an administrator can send; a Shift Supervisor or a volunteer cannot', async () => {
  eq((await send(U.sup, { to: 'all', text: 'Hi' })).s, 403); eq((await send(U.vol, { to: 'all', text: 'Hi' })).s, 403);
  eq((await send(U.admin, { to: 'all', text: 'Hi' })).s, 200);
  eq((await send(Object.assign({ shared: true }, U.admin), { to: 'all', text: 'Hi' })).s, 401, 'shared computer');
});
test('Groups are worked out by the server: Volunteers gets only volunteers, never the sender', async () => {
  const r = await send(U.admin, { to: 'volunteer', text: 'Drill tonight' }); eq(r.j.n, 2);
  const names = env.DB.raw.prepare('SELECT name_at_send FROM msg_to WHERE msg_id = ?').all(r.j.id).map(x => x.name_at_send).sort().join(); eq(names, 'Val Volunteer,Vic Volley');
  const o = await send(U.admin, { to: 'officers', text: 'Officers' }); eq(env.DB.raw.prepare('SELECT COUNT(*) n FROM msg_to WHERE msg_id = ? AND person_id = ?').get(o.j.id, P.admin).n, 0, 'sender got it');
  ok(env.DB.raw.prepare('SELECT COUNT(*) n FROM msg_to WHERE msg_id = ?').get(o.j.id).n === 2, 'officers = Bo and Sid');
  const pk = await send(U.admin, { to: 'pick', text: 'Just you', people: [P.rk, 'p_madeupperson00'] }); eq(pk.j.n, 1, 'made-up id accepted');
});
test('The notification is encrypted for the phone, carries the answers, and is signed with the VAPID key', async () => {
  await send(U.admin, { to: 'volunteer', text: 'Drill tonight. Are you coming?', ask: true, urgent: true });
  const s = sentTo('vol'); eq(s.length, 1); const h = s[0].init.headers;
  eq(h.Urgency, 'high'); eq(h['Content-Encoding'], 'aes128gcm'); ok(!sentTo('rk').length, 'went to a probationary member');
  const note = await decrypt(PH.vol, s[0].init.body); eq(note.b, 'Drill tonight. Are you coming?'); ok(note.t.startsWith('🚨 URGENT · From Alex Admin'), note.t); eq(JSON.stringify(note.a), '["Yes","No"]'); ok(note.u.startsWith('/#/messages/m_'), note.u);
  const [, jwt] = h.Authorization.match(/^vapid t=([^,]+), k=/); const [hd, bd, sg] = jwt.split('.');
  const pubKey = await crypto.subtle.importKey('jwk', vpub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  ok(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pubKey, Buffer.from(sg, 'base64url'), te(hd + '.' + bd)), 'bad signature');
  const claims = JSON.parse(Buffer.from(bd, 'base64url')); eq(claims.aud, 'https://fcm.googleapis.com'); ok(!/@/.test(claims.sub), 'email in the token');
  ok(!s[0].init.body.toString().includes('Drill'), 'not encrypted');
});
test('An answer is kept; a changed answer keeps the first; the sender is told', async () => {
  const r = await send(U.admin, { to: 'volunteer', text: 'Coming?', ask: true, a1: 'Coming', a2: 'Not this time' }); sent = [];
  eq((await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol, { answer: 1, via: 'push' })).s, 200);
  const toAdmin = sentTo('admin'); eq(toAdmin.length, 1); eq((await decrypt(PH.admin, toAdmin[0].init.body)).t, 'Val Volunteer answered: Coming');
  await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol, { answer: 2 });
  const hist = env.DB.raw.prepare('SELECT answer, via FROM msg_answer WHERE msg_id = ? ORDER BY id').all(r.j.id); eq(hist.map(x => x.answer + x.via).join(), '1push,2app');
  const l = await call('GET', '/api/msg/v1/list', U.admin); const m = l.j.msgs.find(x => x.id === r.j.id); eq(m.counts.a2, 1); eq(m.counts.none, 1);
  eq((await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol, { answer: 3 })).s, 400);
});
test('A person sees only messages sent to them, with only their own answer; a guessed id tells nothing', async () => {
  const a = await send(U.admin, { to: 'volunteer', text: 'For volunteers', ask: true }); const b = await send(U.admin, { to: 'career', text: 'For career' });
  await call('POST', '/api/msg/v1/msg/' + a.j.id + '/answer', U.vol2, { answer: 1 });
  const l = await call('GET', '/api/msg/v1/list', U.vol); eq(l.j.msgs.length, 1); eq(l.j.msgs[0].text, 'For volunteers'); ok(!('to' in l.j.msgs[0]) && !('counts' in l.j.msgs[0]), 'others\' answers shown'); eq(l.j.canSend, false);
  const g1 = await call('GET', '/api/msg/v1/msg/' + b.j.id, U.vol), g2 = await call('GET', '/api/msg/v1/msg/m_doesnotexist00', U.vol);
  eq(g1.s, 404); eq(g2.s, 404); eq(JSON.stringify(g1.j), JSON.stringify(g2.j), 'different answers');
  eq((await call('POST', '/api/msg/v1/msg/' + b.j.id + '/answer', U.vol, { answer: 1 })).s, 404);
});
test('Ask again goes only to people who have not answered, and not twice in 10 minutes', async () => {
  const r = await send(U.admin, { to: 'all', text: 'Coming?', ask: true }); await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol, { answer: 1 }); sent = [];
  const n = await call('POST', '/api/msg/v1/msg/' + r.j.id + '/nudge', U.admin); eq(n.s, 200);
  ok(!sentTo('vol').length, 'answered person nudged'); ok(sentTo('rk').length === 1, 'unanswered person missed');
  eq((await call('POST', '/api/msg/v1/msg/' + r.j.id + '/nudge', U.admin)).s, 429);
  eq((await call('POST', '/api/msg/v1/msg/' + r.j.id + '/nudge', U.sup)).s, 403);
});
test('Nothing is deleted: after 30 days a message leaves the screens but stays in the store and the archive', async () => {
  const r = await send(U.admin, { to: 'all', text: 'Old message', ask: true }); await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol, { answer: 2 });
  setToday('2027-05-15', '10:00');
  eq((await call('GET', '/api/msg/v1/list', U.admin)).j.msgs.length, 0); eq((await call('GET', '/api/msg/v1/msg/' + r.j.id, U.vol)).s, 404);
  eq(env.DB.raw.prepare('SELECT COUNT(*) n FROM msg').get().n, 1);
  const a = await call('GET', '/api/msg/v1/archive', U.admin); eq(a.s, 200); ok(a.j.text.startsWith('\uFEFF'), 'no BOM'); ok(a.j.text.includes('\r\n'), 'no CR LF');
  ok(a.j.text.includes('Old message') && a.j.text.includes('Val Volunteer: "No"') && a.j.text.includes('Pacific'), a.j.text.slice(0, 600)); eq(a.j.next, null);
  eq(env.DB.raw.prepare('SELECT COUNT(*) n FROM msg_export').get().n, 1, 'download not recorded');
  eq((await call('GET', '/api/msg/v1/archive', U.sup)).s, 403); eq((await call('GET', '/api/msg/v1/archive', Object.assign({ shared: true }, U.admin))).s, 401);
});
test('The archive pages 90 at a time, oldest first, with no message twice and none missing', async () => {
  for (let i = 0; i < 95; i++) { setToday('2027-03-01', String(10 + Math.floor(i / 60)).padStart(2, '0') + ':' + String(i % 60).padStart(2, '0')); await send(U.admin, { to: 'pick', people: [P.vol], text: 'Message ' + i }); }
  const p1 = await call('GET', '/api/msg/v1/archive', U.admin); eq(p1.j.n, 90); ok(p1.j.next, 'no next');
  const p2 = await call('GET', '/api/msg/v1/archive?after=' + encodeURIComponent(p1.j.next), U.admin); eq(p2.j.n, 5); eq(p2.j.next, null);
  const all = (p1.j.text + p2.j.text).match(/Message: {5}Message \d+/g).map(s => +s.split(' ').pop());
  eq(all.length, 95); eq(new Set(all).size, 95); eq(all[0], 0); eq(all[94], 94); ok(!p2.j.text.startsWith('\uFEFF'), 'BOM on page 2');
});
test('The archive keeps the name as it was when the message was sent', async () => {
  await send(U.admin, { to: 'pick', people: [P.vol], text: 'Before the rename' });
  const pr = env.DB.raw.prepare('SELECT updated_at FROM people WHERE person_id = ?').get(P.vol);
  await call('POST', '/api/core/v1/people/' + P.vol + '/update', U.admin, { display_name: 'Valerie Volunteer-Smith', updated_at: pr.updated_at });
  ok((await call('GET', '/api/msg/v1/archive', U.admin)).j.text.includes('  Val Volunteer'), 'name changed in the archive');
});
test('Dead phone addresses stop being used; addresses that are not push services are refused', async () => {
  pushStatus = u => u === PH.vol.sub.endpoint ? 410 : 201;
  await send(U.admin, { to: 'volunteer', text: 'One' }); ok(env.DB.raw.prepare('SELECT dead_at FROM push_sub WHERE endpoint = ?').get(PH.vol.sub.endpoint).dead_at, 'not marked dead');
  sent = []; await send(U.admin, { to: 'volunteer', text: 'Two' }); eq(sentTo('vol').length, 0, 'dead address used');
  const bad = await phone('evil.example.com'); eq((await call('POST', '/api/msg/v1/push/subscribe', U.vol2, bad.sub)).s, 400);
  const http = await phone(); http.sub.endpoint = http.sub.endpoint.replace('https:', 'http:'); eq((await call('POST', '/api/msg/v1/push/subscribe', U.vol2, http.sub)).s, 400);
  eq((await call('POST', '/api/msg/v1/push/subscribe', U.vol2, Object.assign({}, (await phone()).sub, { keys: { p256dh: 'short', auth: 'x' } }))).s, 400);
});
test('The push log never holds the message text or the address', async () => {
  await send(U.admin, { to: 'all', text: 'SECRET words here' });
  const rows = JSON.stringify(env.DB.raw.prepare('SELECT * FROM push_log').all()); ok(rows.length > 10, 'nothing logged'); ok(!rows.includes('SECRET') && !rows.includes('fcm.googleapis.com'), rows.slice(0, 300));
});
test('Bad input is refused', async () => {
  for (const [b, c] of [[{ to: 'all', text: '' }, 400], [{ to: 'everyone', text: 'x' }, 400], [{ to: 'all', text: 'x', id: 'bad id' }, 400], [{ to: 'all', text: 'x', ask: true, a1: 'Yes', a2: 'yes' }, 400], [{ to: 'pick', text: 'x', people: [] }, 400]])
    eq((await call('POST', '/api/msg/v1/send', U.admin, Object.assign({ id: mid() }, b))).s, c, JSON.stringify(b));
  const id = mid(); eq((await call('POST', '/api/msg/v1/send', U.admin, { id, to: 'all', text: 'x' })).s, 200); eq((await call('POST', '/api/msg/v1/send', U.admin, { id, to: 'all', text: 'x' })).s, 409, 'sent twice');
  const long = await send(U.admin, { to: 'all', text: 'a'.repeat(400) }); eq(env.DB.raw.prepare('SELECT length(text) n FROM msg WHERE id = ?').get(long.j.id).n, 160);
});
test('With no VAPID key, messages still go into the app; nothing is sent to push services', async () => {
  await fresh(false); sent = []; const r = await send(U.admin, { to: 'all', text: 'No key' }); eq(r.s, 200); eq(r.j.reached, 0); eq(sent.length, 0);
  eq((await call('GET', '/api/msg/v1/list', U.vol)).j.msgs.length, 1); eq((await call('GET', '/api/msg/v1/push/key', U.vol)).j.key, null);
});
test('"Are you coming?" answers show on the roll call for that drill night', async () => {
  const s = (await call('GET', '/api/drills/v1/sessions', U.admin)).j.sessions.find(x => x.date === '2027-03-31');
  const r = await send(U.admin, { to: 'volunteer', text: 'Drill tonight. Are you coming?', ask: true, kind: 'drill', ref: s.id });
  await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol, { answer: 1 }); await call('POST', '/api/msg/v1/msg/' + r.j.id + '/answer', U.vol2, { answer: 2 });
  setToday('2027-03-31', '19:00'); const roll = await call('GET', '/api/drills/v1/roll', U.sup);
  const said = Object.fromEntries(roll.j.people.map(p => [p.display_name, p.said])); eq(said['Val Volunteer'], 'yes'); eq(said['Vic Volley'], 'no'); eq(said['Rory Rookie'], null);
});
test('The badge counts questions waiting for an answer', async () => {
  await send(U.admin, { to: 'volunteer', text: 'Q1', ask: true }); await send(U.admin, { to: 'volunteer', text: 'Note' });
  eq((await call('GET', '/api/core/v1/me', U.vol)).j.msgUnanswered, 1); eq((await call('GET', '/api/core/v1/me', U.car)).j.msgUnanswered, 0);
});

let pass = 0, failn = 0;
for (const [n, f] of tests) {
  try { await fresh(); await f(); pass++; console.log('  ok  ' + n); }
  catch (e) { failn++; console.log('FAIL  ' + n + '\n      ' + (e.stack || e).toString().split('\n').slice(0, 3).join('\n      ')); }
}
Date.now = realNow; globalThis.fetch = realFetch;
console.log(`${pass} passed, ${failn} failed`); process.exit(failn ? 1 : 0);
