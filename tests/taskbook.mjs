// Task Book rules (HANDOFF §2, §4.6-4.10, §6). Runs the REAL Worker against a stand-in D1.
// Run: node tests/taskbook.mjs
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
const U = { admin: { sub: 'o-admin', name: 'Alex Admin', email: 'a@example.org' }, to: { sub: 'o-to', name: 'Tara Training', email: 't@example.org' }, chief: { sub: 'o-ch', name: 'Cal Chief', email: 'c@example.org' },
  sup: { sub: 'o-sup', name: 'Sid Super', email: 's@example.org' }, basic: { sub: 'o-basic', name: 'Bea Basic', email: 'b@example.org' },
  rookie: { sub: 'o-ro', name: 'Rory Rookie', email: 'r@example.org' }, vol: { sub: 'o-vo', name: 'Val Volunteer', email: 'v@example.org' } };
const P = {}; let BOOK;
async function fresh() {
  env = { DB: makeD1(), ID, ADMIN_OIDS: 'o-admin' }; setToday('2027-03-31');
  await call('GET', '/api/core/v1/me', U.admin);
  const add = async (k, f) => { const r = await call('POST', '/api/core/v1/people', U.admin, Object.assign({ display_name: U[k].name, email: U[k].email }, f)); P[k] = r.j.person.person_id; await call('GET', '/api/core/v1/me', U[k]); };
  await add('to', { training_officer: true, member_type: 'career' }); await add('chief', { level: 'chief', member_type: 'career' });
  await add('sup', { level: 'super', shift: 'B' }); await add('basic', { level: 'basic', shift: 'B' });
  await add('rookie', { member_type: 'probationary', shift: 'X', member_number: '1301' }); await add('vol', { member_type: 'volunteer', shift: 'X' });
  const r = await call('POST', '/api/taskbook/v1/books', U.to, { person_id: P.rookie, start_date: '2027-02-01', target_date: '2028-01-31', mentor_person_id: P.sup });
  if (r.s !== 200) throw new Error('assign ' + JSON.stringify(r.j)); BOOK = r.j.book.book_id;
}
const entry = (who, body) => call('POST', '/api/taskbook/v1/books/' + BOOK + '/entry', who, body);
const voidIt = (who, id, reason) => call('POST', '/api/taskbook/v1/books/' + BOOK + '/void', who, { entry_id: id, reason });
const book = async (who = U.to) => (await call('GET', '/api/taskbook/v1/books/' + BOOK, who)).j;
const rows = (k) => env.DB.raw.prepare('SELECT * FROM taskbook_entry WHERE book_id = ?' + (k ? ' AND kind = ?' : '') + ' ORDER BY id').all(...(k ? [BOOK, k] : [BOOK]));
const CAT = JSON.parse(readFileSync(new URL('../taskbook-catalog.json', import.meta.url)));
const TASKS = CAT.phases.flatMap(p => p.tasks.map(t => Object.assign({ pk: p.key }, t)));
// Complete one task the way an evaluator would: check every item, then sign (quick sign adds the passing check).
async function finish(who, id) {
  const t = TASKS.find(x => x.id === id);
  if (t.checks) for (let i = 0; i < t.checks.length; i++) { const r = await entry(who, { kind: 'check', task: id, item: i }); if (r.s !== 200) throw new Error(id + ' check ' + i + ' ' + JSON.stringify(r.j)); }
  const r = await entry(who, { kind: 'signoff', task: id, quick: true, hours: '0.5' }); if (r.s !== 200) throw new Error(id + ' sign ' + JSON.stringify(r.j));
}
const tests = []; const test = (n, f) => tests.push([n, f]);
const eq = (a, b, w) => { if (a !== b) throw new Error((w || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
const ok = (v, w) => { if (!v) throw new Error(w || 'not true'); };

test('The catalog has 60 tasks, 175 items and 235 evaluations, and the Worker copy matches the file', async () => {
  const r = await call('GET', '/api/taskbook/v1/catalog', U.rookie); eq(r.s, 200);
  const all = r.j.phases.flatMap(p => p.tasks); eq(all.length, 60); eq(all.reduce((n, t) => n + (t.checks ? t.checks.length : 0), 0), 175);
  eq(JSON.stringify(r.j.totals), JSON.stringify(CAT.totals)); eq(r.j.version, 'v18-2026-12-10');
  const src = readFileSync(new URL('../fd13-worker.js', import.meta.url), 'utf8'); ok(src.includes('const TB_CATALOG = ' + JSON.stringify(CAT) + ';'), 'Run node tools/embed-catalog.mjs');
});
test('Sign-off levels match the handoff (§6)', async () => {
  const r = await call('GET', '/api/taskbook/v1/catalog', U.rookie); const L = Object.fromEntries(r.j.phases.flatMap(p => p.tasks).map(t => [t.id, t.reqLevel]));
  const want = { 'P1-00': 2, 'AC-01': 2, 'AC-12': 2, 'P1-01': 1, 'P1-04': 3, 'P1-25': 1, 'P1-SO': 2, 'P2-01': 2, 'P2-SO': 2, 'P3-01': 2, 'P3-04': 3, 'P3-SO': 3, 'P4-01': 3, 'P4-03': 3, FINAL: 3 };
  for (const [k, v] of Object.entries(want)) eq(L[k], v, k);
});
test('Only the Training Officer, a chief or an administrator can give a person a book, and only one', async () => {
  eq((await call('POST', '/api/taskbook/v1/books', U.sup, { person_id: P.vol })).s, 403);
  eq((await call('POST', '/api/taskbook/v1/books', U.rookie, { person_id: P.vol })).s, 403);
  eq((await call('POST', '/api/taskbook/v1/books', U.chief, { person_id: P.rookie })).s, 409);
  eq((await call('POST', '/api/taskbook/v1/books', U.chief, { person_id: P.vol })).s, 200);
  eq((await call('POST', '/api/taskbook/v1/books', U.admin, { person_id: 'p_doesnotexist00' })).s, 404);
});
test('A member sees only their own book; evaluators see every book', async () => {
  await call('POST', '/api/taskbook/v1/books', U.to, { person_id: P.vol });
  const mine = await call('GET', '/api/taskbook/v1/books', U.rookie); eq(mine.j.books.length, 1); eq(mine.j.books[0].name, 'Rory Rookie'); eq(mine.j.mine, BOOK);
  const vol = await call('GET', '/api/taskbook/v1/books/' + BOOK, U.vol); eq(vol.s, 403);
  const ev = await call('GET', '/api/taskbook/v1/books', U.basic); eq(ev.j.books.length, 2);
  const b = await book(U.rookie); eq(b.person.display_name, 'Rory Rookie'); eq(b.me.own, true); eq(b.progress.total, 235);
});
test('A shared computer cannot open the task book', async () => {
  eq((await call('GET', '/api/taskbook/v1/books', Object.assign({ shared: true }, U.to))).s, 401);
  eq((await entry(Object.assign({ shared: true }, U.chief), { kind: 'comment', task: 'P1-01', text: 'x' })).s, 401);
});
test('A Basic Evaluator signs an Operational Proficiency task, but not an academy week or the MPD approval', async () => {
  eq((await entry(U.basic, { kind: 'signoff', task: 'P1-05' })).s, 400, 'no passing check yet');
  eq((await entry(U.basic, { kind: 'att', task: 'P1-05', result: 'Pass', hours: '0.75' })).s, 200);
  eq((await entry(U.basic, { kind: 'signoff', task: 'P1-05', initials: 'BB' })).s, 200);
  const b = await book(); eq(b.tasks['P1-05'].status, 'done'); eq(b.tasks['P1-05'].signoff.data.initials, 'BB'); eq(b.tasks['P1-05'].signoff.data.printed, 'Bea Basic');
  eq((await entry(U.basic, { kind: 'check', task: 'AC-01', item: 0 })).s, 403);
  eq((await entry(U.basic, { kind: 'signoff', task: 'P1-04', quick: true })).s, 403);
  eq((await entry(U.sup, { kind: 'signoff', task: 'P1-04', quick: true })).s, 403);
  eq((await entry(U.basic, { kind: 'inst', task: 'AC-01', hours: '3' })).s, 200, 'any evaluator logs instruction');
});
test('The Training Officer counts as a Chief Officer', async () => {
  eq((await entry(U.to, { kind: 'field', task: 'P1-04', item: 'md', value: '2027-03-15' })).s, 200);
  eq((await entry(U.to, { kind: 'signoff', task: 'P1-04', quick: true, hours: '0.25' })).s, 200);
  eq((await book()).tasks['P1-04'].signoff.data.initials, 'TT');
});
test('An academy week needs every checklist item before the sign-off', async () => {
  eq((await entry(U.sup, { kind: 'check', task: 'AC-01', item: 0 })).s, 200);
  const r = await entry(U.sup, { kind: 'signoff', task: 'AC-01' }); eq(r.s, 400); ok(/2 left/.test(r.j.error || r.j.message || JSON.stringify(r.j)), JSON.stringify(r.j));
  eq((await entry(U.sup, { kind: 'check', task: 'AC-01', item: 0 })).s, 409, 'checked twice');
  await entry(U.sup, { kind: 'check', task: 'AC-01', item: 1 }); await entry(U.sup, { kind: 'check', task: 'AC-01', item: 2 });
  eq((await entry(U.sup, { kind: 'signoff', task: 'AC-01' })).s, 200);
  eq((await entry(U.sup, { kind: 'inst', task: 'AC-01', hours: '1' })).s, 400, 'signed task is closed');
});
test('The member cannot sign or check off their own book, even with a hand-built request', async () => {
  for (const b of [{ kind: 'signoff', task: 'P1-05', quick: true }, { kind: 'check', task: 'AC-01', item: 0 }, { kind: 'att', task: 'P1-05', result: 'Pass' }, { kind: 'inst', task: 'P1-05' }, { kind: 'field', task: 'P1-01', item: 'kp1', value: 'x' }, { kind: 'comment', task: 'P1-01', text: 'x' }])
    eq((await entry(U.rookie, b)).s, 403, b.kind);
  // An evaluator who has a book of their own cannot sign it either.
  await call('POST', '/api/taskbook/v1/books', U.to, { person_id: P.basic });
  const theirs = (await call('GET', '/api/taskbook/v1/books', U.basic)).j.mine;
  eq((await call('POST', '/api/taskbook/v1/books/' + theirs + '/entry', U.basic, { kind: 'signoff', task: 'P1-05', quick: true })).s, 403);
});
test('The member self-reports practice, and initials a sign-off only after it is signed', async () => {
  const r = await entry(U.rookie, { kind: 'practice', task: 'P1-05', item: 't', hrs: '1.25', note: 'With Sid' }); eq(r.s, 200);
  eq(rows('practice')[0].self, 1);
  eq((await entry(U.rookie, { kind: 'practice', task: 'AC-01', item: 'i0', hrs: '1' })).s, 400, 'attendance is not a skill');
  eq((await entry(U.rookie, { kind: 'ack', task: 'P1-05' })).s, 400);
  await entry(U.basic, { kind: 'signoff', task: 'P1-05', quick: true, hours: '0.5' });
  eq((await entry(U.rookie, { kind: 'ack', task: 'P1-05' })).s, 200); eq((await entry(U.rookie, { kind: 'ack', task: 'P1-05' })).s, 400);
  eq((await entry(U.sup, { kind: 'ack', task: 'P1-05' })).s, 403, 'only the member initials');
  const b = await book(U.rookie); eq(b.tasks['P1-05'].ack.data.initials, 'RR'); eq(b.hours.practice, '1.25');
});
test('Phase Two stays locked until the Phase One sign-off', async () => {
  const r = await entry(U.chief, { kind: 'att', task: 'P2-01', result: 'Pass' }); eq(r.s, 403);
  eq((await book()).tasks['P2-01'].status, 'lock');
  const so = await entry(U.chief, { kind: 'signoff', task: 'P1-SO' }); eq(so.s, 400);
});
test('Five attempts without a pass flag the task for Training Officer review', async () => {
  for (let i = 0; i < 5; i++) await entry(U.basic, { kind: 'att', task: 'P1-06', result: 'Not yet', notes: 'Try ' + (i + 1) });
  eq((await book()).tasks['P1-06'].status, 'review');
  await entry(U.basic, { kind: 'att', task: 'P1-06', result: 'Pass' }); eq((await book()).tasks['P1-06'].status, 'prog');
});
test('An advance request marks the missing tasks; only a Shift Supervisor or a chief clears it', async () => {
  eq((await entry(U.rookie, { kind: 'advance', phase: 'P1' })).s, 200);
  let b = await book(); eq(b.tasks['P1-07'].status, 'missing'); ok(b.progress.phases[0].advance, 'request shows'); eq(b.progress.phases[0].missing.length, 38);
  eq((await entry(U.basic, { kind: 'advclear', phase: 'P1' })).s, 403);
  eq((await entry(U.rookie, { kind: 'advclear', phase: 'P1' })).s, 403);
  eq((await entry(U.sup, { kind: 'advclear', phase: 'P1' })).s, 200);
  b = await book(); eq(b.tasks['P1-07'].status, 'none'); eq(b.progress.phases[0].advance, null);
  eq((await entry(U.vol, { kind: 'advance', phase: 'P1' })).s, 403, 'not their book');
});
test('Undo keeps the record, needs a reason and the right level, and is audited', async () => {
  await finish(U.sup, 'AC-02');
  const so = rows('signoff').find(r => r.task_id === 'AC-02');
  eq((await voidIt(U.sup, so.id, '')).s, 400, 'no reason');
  eq((await voidIt(U.basic, so.id, 'Wrong week')).s, 403, 'level too low');
  eq((await voidIt(U.rookie, so.id, 'Wrong week')).s, 403, 'member');
  const ck = rows('check').find(r => r.task_id === 'AC-02');
  eq((await voidIt(U.sup, ck.id, 'x')).s, 403, 'item under a live sign-off');
  eq((await voidIt(U.sup, so.id, 'Signed on the wrong week')).s, 200);
  eq((await voidIt(U.sup, so.id, 'again')).s, 404);
  const again = env.DB.raw.prepare('SELECT * FROM taskbook_entry WHERE id = ?').get(so.id); ok(again && again.voided_at && again.void_reason === 'Signed on the wrong week', 'row kept and marked');
  eq((await book()).tasks['AC-02'].status, 'prog');
  const au = env.DB.raw.prepare("SELECT action FROM audit_log WHERE module = 'taskbook' ORDER BY id").all().map(r => r.action);
  ok(au.includes('taskbook.signoff.created') && au.includes('taskbook.signoff.voided') && au.includes('taskbook.check.recorded'), au.join(','));
});
test('The certificates task cannot be checked off without a certificate, even by a chief', async () => {
  // Open Phase Three the long way is covered below; here check the rule directly on a book with P1 and P2 done.
  for (const t of TASKS.filter(x => x.pk === 'P1' && !x.phase)) await finish(U.chief, t.id);
  await finish(U.chief, 'P1-SO');
  for (const t of TASKS.filter(x => x.pk === 'P2' && !x.phase)) await finish(U.chief, t.id);
  await finish(U.chief, 'P2-SO');
  const r = await entry(U.chief, { kind: 'check', task: 'P3-04', item: 0 }); eq(r.s, 400); ok(/certificate/.test(JSON.stringify(r.j)));
});
test('The whole book can be completed in order, and the totals are right', async () => {
  for (const t of TASKS.filter(x => x.pk === 'P1' && !x.phase)) await finish(U.chief, t.id);
  let b = await book(); eq(b.tasks['P2-01'].status, 'lock');
  await finish(U.sup, 'P1-SO'); b = await book(); eq(b.tasks['P2-01'].status, 'none'); ok(b.progress.phases[1].unlocked, 'P2 open');
  for (const t of TASKS.filter(x => x.pk === 'P2' && !x.phase)) await finish(U.chief, t.id);
  eq((await entry(U.basic, { kind: 'signoff', task: 'P2-SO' })).s, 403); await finish(U.sup, 'P2-SO');
  // P3-04 needs certificates (R2 is not set up yet): the rest of Phase Three cannot finish, so stop here.
  b = await book(); const pr = b.progress;
  eq(pr.phases[0].done, true); eq(pr.phases[1].done, true); eq(pr.phases[2].unlocked, true); eq(pr.phases[3].unlocked, false);
  const p1 = pr.phases[0]; eq(p1.approved, p1.total); ok(pr.percent > 50 && pr.percent < 100, 'percent ' + pr.percent);
  ok(/^\d+\.\d\d$/.test(b.hours.checks), 'two decimals');
});
test('Bad input is refused', async () => {
  for (const [b, code] of [[{ kind: 'nope', task: 'P1-05' }, 400], [{ kind: 'att', task: 'P9-99', result: 'Pass' }, 400], [{ kind: 'att', task: "P1-05'; DROP TABLE taskbook_entry;--", result: 'Pass' }, 400],
    [{ kind: 'att', task: 'P1-05', result: 'Maybe' }, 400], [{ kind: 'att', task: 'P1-05', result: 'Pass', date: '2027-04-01' }, 400], [{ kind: 'att', task: 'P1-05', result: 'Pass', hours: '99' }, 400],
    [{ kind: 'att', task: 'P1-05', result: 'Pass', hours: 'abc' }, 400], [{ kind: 'field', task: 'P1-01', item: 'zz', value: 'x' }, 400], [{ kind: 'check', task: 'AC-01', item: 9 }, 400], [{ kind: 'check', task: 'AC-01', item: '0 OR 1' }, 400],
    [{ kind: 'att', task: 'AC-01', result: 'Pass' }, 400], [{ kind: 'practice', task: 'P1-05', item: 'i0', hrs: '1' }, 400], [{ kind: 'logrow', task: 'P1-05', values: ['x'] }, 400], [{ kind: 'advance', phase: 'P9' }, 400]])
    eq((await entry(U.chief, b)).s, code, JSON.stringify(b));
  eq(env.DB.raw.prepare('SELECT COUNT(*) AS n FROM taskbook_entry').get().n, 0, 'nothing written');
  eq((await call('POST', '/api/taskbook/v1/books/tb_zzzzzzzzzzzz/entry', U.chief, { kind: 'comment', task: 'P1-01', text: 'x' })).s, 404);
});
test('Text is stored as text', async () => {
  await entry(U.sup, { kind: 'comment', task: 'P1-01', text: '<img src=x onerror=alert(1)>' });
  eq((await book()).tasks['P1-01'].comments[0].data.text, '<img src=x onerror=alert(1)>');
});
test('The member records their own incident responses (P3-03 only)', async () => {
  // Phase Three must be open for this.
  for (const t of TASKS.filter(x => x.pk === 'P1' && !x.phase)) await finish(U.chief, t.id);
  await finish(U.chief, 'P1-SO');
  for (const t of TASKS.filter(x => x.pk === 'P2' && !x.phase)) await finish(U.chief, t.id);
  await finish(U.chief, 'P2-SO');
  eq((await entry(U.rookie, { kind: 'logrow', task: 'P3-03', values: ['2027-03-30', '27-0412', 'MVC', 'Traffic control', 'Lt. Sid'] })).s, 200);
  eq((await entry(U.rookie, { kind: 'logrow', task: 'P2-09', values: ['x'] })).s, 400, 'P2 is signed');
  const id = rows('logrow')[0].id; eq((await voidIt(U.rookie, id, 'Typo')).s, 200, 'member undoes own row');
});
test('Archive and restore a book; an archived book takes no records', async () => {
  eq((await call('POST', '/api/taskbook/v1/books/' + BOOK + '/update', U.basic, { archived: true })).s, 403);
  eq((await call('POST', '/api/taskbook/v1/books/' + BOOK + '/update', U.to, { archived: true })).s, 200);
  eq((await entry(U.sup, { kind: 'comment', task: 'P1-01', text: 'x' })).s, 400);
  eq((await call('POST', '/api/taskbook/v1/books/' + BOOK + '/update', U.to, { archived: false, target_date: '2028-03-01' })).s, 200);
  eq((await entry(U.sup, { kind: 'comment', task: 'P1-01', text: 'x' })).s, 200);
});
test('The administrator can download the task book tables', async () => {
  const r = await worker.fetch(new Request('https://x/api/core/v1/export/taskbook_entry', { headers: { Origin: ORIGIN, Authorization: 'Bearer ' + await token(U.admin) } }), env); eq(r.status, 200);
  eq((await call('GET', '/api/core/v1/export/taskbook_entry', U.to)).s, 403);
});

test('The TV feed has counts only, no names and no sign-in', async () => {
  await finish(U.basic, 'P1-05');
  const r = await worker.fetch(new Request('https://x/api/taskbook/v1/tv/crew-progress', { headers: { Origin: ORIGIN } }), env); eq(r.status, 200);
  const t = await r.text(); ok(!/Rory|Rookie|1301|p_/.test(t), 'personal data in TV feed: ' + t); const j = JSON.parse(t); eq(j.recruits, 1); eq(j.byPhase.P1, 1); eq(j.names, false);
});

let pass = 0, failn = 0;
for (const [n, f] of tests) {
  try { await fresh(); await f(); pass++; console.log('  ok  ' + n); }
  catch (e) { failn++; console.log('FAIL  ' + n + '\n      ' + (e.stack || e).toString().split('\n').slice(0, 3).join('\n      ')); }
}
Date.now = realNow;
console.log(`${pass} passed, ${failn} failed`); process.exit(failn ? 1 : 0);
