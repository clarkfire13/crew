// Page test: drives the REAL index.html in a headless browser against the REAL fd13-worker.js (stand-in D1).
// The shared sign-in is replaced by a stand-in that hands out test tokens. Needs puppeteer-core and Chrome.
// Run: node tests/page.mjs   (screenshots go to tests/out/)
import puppeteer from 'puppeteer-core';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { webcrypto as crypto } from 'node:crypto';
import path from 'node:path';
import worker from '../fd13-worker.js';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
mkdirSync(ROOT + '/tests/out', { recursive: true });
function makeD1() { const db = new DatabaseSync(':memory:'); const st = (sql, a = []) => ({ bind: (...x) => st(sql, x), first: async () => db.prepare(sql).get(...a) ?? null, all: async () => ({ results: db.prepare(sql).all(...a) }), run: async () => ({ meta: { changes: Number(db.prepare(sql).run(...a).changes) } }), _x() { return db.prepare(sql).run(...a); } });
  return { raw: db, prepare: s => st(s), batch: async l => { db.exec('BEGIN'); try { const o = l.map(s => s._x()); db.exec('COMMIT'); return o; } catch (e) { db.exec('ROLLBACK'); throw e; } } }; }
const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
// A stand-in schedule API with a made-up feed for the fire rigs.
const SCHED_FEED = (() => { const days = {}; const names = [['Tenant, Lee', 'Val Volunteer'], ['Pat Partner', 'Kim Rivers'], ['Tenant, Lee', 'Jo Ortiz', 'Val Volunteer', 'Connor O\'Donnell-Fieldhouse', 'Wala Ben Abdallah-Longname']];
  for (let i = -2; i < 20; i++) { const d = new Date(Date.UTC(2027, 2, 31 + i, 12)); const k = d.toISOString().slice(0, 10); const n = names[(i + 3) % 3];
    days[k] = { dow: d.toUTCString().slice(0, 3), shift: 'ABC'[(i + 30) % 3], units: { E51: n.map((p, j) => ({ seat_id: j ? 'E51.V' + j : 'E51.LT', person: p, start: '07:30', end: '07:30', status: 'filled', origin: i === 0 && j === 1 ? 'trade' : 'rotation' })), E52: i === 3 ? [{ seat_id: 'E52.V1', person: 'Sam Hill', start: '07:30', end: '07:30', status: 'filled' }] : [], E50: [{ seat_id: 'E50.V1', person: '', status: 'open' }],
      M52: [{ seat_id: 'M52.C1', person: 'Lee Tenant', start: '07:30', end: '07:30', status: 'filled' }] },
      time_off: i === 0 ? [{ person: 'Nico New', start: '07:30', end: '07:30', kind: 'Sick', reason: 'SECRET' }] : [], trades: i === 0 ? [{ person: 'Val Volunteer', trade_for: 'Pat Partner', status: 'taken' }] : [] }; }
  return { meta: { generated_at: '2027-03-31 16:00', units: { E51: { name: 'Engine 51', seats: [{ seat_id: 'E51.LT', label: 'Fire Lieutenant' }, { seat_id: 'E51.V1', label: 'Volunteer 1' }, { seat_id: 'E51.V2', label: 'Volunteer 2' }] }, E52: { name: 'Engine 52', seats: [{ seat_id: 'E52.V1', label: 'Volunteer 1' }] }, E50: { name: 'Engine 50', seats: [] }, M52: { name: 'Medic 52', seats: [{ seat_id: 'M52.C1', label: 'Paramedic' }] } } }, days }; })();
const SCHED = { fetch: async (url, init = {}) => { const u = new URL(url); if (u.pathname === '/health') return new Response(JSON.stringify({ generated_at: '2027-03-31 16:00' }));
  if (u.pathname === '/schedule.json' && (init.headers || {})['X-API-Key'] === 'k') return new Response(JSON.stringify(SCHED_FEED)); return new Response('no', { status: 401 }); } };
const R2 = new Map(); const FILES = { put: async (k, v, o) => { R2.set(k, new Uint8Array(v)); }, get: async k => R2.has(k) ? { body: R2.get(k) } : null };
const env = { FILES, SCHED, SCHED_API_KEY: 'k', DB: makeD1(), ADMIN_OIDS: 'oid-admin', ID: { fetch: async () => new Response(JSON.stringify({ keys: [{ kty: 'EC', crv: 'P-256', kid: 'k1', x: pub.x, y: pub.y }] })) } };
const b64u = b => Buffer.from(b).toString('base64url');
async function token(who) { const now = Math.floor(Date.now() / 1000); const d = b64u(JSON.stringify({ alg: 'ES256', kid: 'k1' })) + '.' + b64u(JSON.stringify(Object.assign({ iss: 'ncems-id', aud: 'fd13', iat: now, exp: now + 3600, auth_time: now }, who)));
  return d + '.' + b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, new TextEncoder().encode(d))); }
const REAL_NOW = Date.now; const FIXED = new Date('2027-03-31T19:00:00-07:00').getTime(); Date.now = () => FIXED;
const PEOPLE = { admin: { sub: 'oid-admin', name: 'Alex Admin', email: 'a.admin@example.org' }, vol: { sub: 'oid-vol', name: 'Val Volunteer', email: 'v.vol@example.org' }, new: { sub: 'oid-new', name: 'Nico New', email: 'n.new@example.org' },
  to: { sub: 'oid-to', name: 'Tara Training', email: 't@example.org' }, sup: { sub: 'oid-sup', name: 'Sid Super', email: 's@example.org' }, bea: { sub: 'oid-bea', name: 'Bea Basic', email: 'bea@example.org' },
  bo: { sub: 'oid-bo', name: 'Bo Duke', email: 'bo@example.org' }, mo: { sub: 'oid-mo', name: 'Morgan Champ', email: 'mo@example.org' }, wy: { sub: 'oid-wy', name: 'Wyatt And', email: 'wy@example.org' }, di: { sub: 'oid-di', name: 'Dillon Danger', email: 'di@example.org' },
  sharedBea: { sub: 'oid-bea', name: 'Bea Basic', email: 'bea@example.org', shared: true } };
const FAKE_SIGNIN = who => `window.NCEMSSignIn={_c:null,_live:false,_w:[],init(o){this._c=o;setTimeout(async()=>{const r=await o.onSignedIn({token:'__TOKEN__'});if(r&&r.pending){const d=document.createElement('div');d.id='pending';d.textContent=r.title+': '+r.text;document.body.append(d);return;}this._live=true;this._w.forEach(f=>f('__TOKEN__'));this._w=[];},0)},
  getToken(){return this._live?Promise.resolve('__TOKEN__'):new Promise(r=>this._w.push(r))},setTheme(){},lock(){this._c.onLocked()},signOut(){this._c.onSignedOut('signout')},changePin(){return Promise.resolve(false)},session(){return null}};`;
const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css', json: 'application/json', png: 'image/png', woff2: 'font/woff2' };

const b = await puppeteer.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
let pass = 0, fail = 0; const errors = [];
async function wcall(method, pth, whoKey, body) { const r = await worker.fetch(new Request('https://fd13-api.d-langdon.workers.dev' + pth, { method, headers: Object.assign({ Origin: 'https://crew.clarkfire13.org', Authorization: 'Bearer ' + await token(PEOPLE[whoKey]) }, body ? { 'Content-Type': 'application/json' } : {}), body: body ? JSON.stringify(body) : undefined }), env); return { s: r.status, j: await r.json().catch(() => null) }; }
async function open(whoKey, hash, width = 1440, height = 900, dark = false) {
  const p = await b.newPage(); await p.setViewport({ width, height, deviceScaleFactor: 1 });
  await p.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }]);
  p.on('pageerror', e => errors.push(whoKey + ': ' + e.message));
  const tok = await token(PEOPLE[whoKey]);
  await p.setRequestInterception(true);
  p.on('request', async req => {
    const u = new URL(req.url());
    try {
      if (u.host === 'fd13-api.d-langdon.workers.dev') {
        const hd = Object.assign({}, req.headers(), { origin: 'https://crew.clarkfire13.org' });
        const r = await worker.fetch(new Request(req.url(), { method: req.method(), headers: hd, body: ['GET', 'HEAD'].includes(req.method()) ? undefined : (req.postData() ?? (req.hasPostData && req.hasPostData() ? await req.fetchPostData() : undefined)) }), env);
        const h = {}; r.headers.forEach((v, k) => h[k] = v); return req.respond({ status: r.status, headers: h, body: Buffer.from(await r.arrayBuffer()) });
      }
      if (u.host === 'crew.clarkfire13.org') {
        if (u.pathname === '/signin/ncems-signin.js') return req.respond({ status: 200, contentType: 'text/javascript', body: FAKE_SIGNIN().replaceAll('__TOKEN__', tok) });
        const f = u.pathname === '/' ? '/index.html' : u.pathname; const ext = f.split('.').pop();
        return req.respond({ status: 200, contentType: TYPES[ext] || 'application/octet-stream', body: readFileSync(ROOT + f) });
      }
      return req.abort();
    } catch (e) { return req.respond({ status: 404, body: 'no' }); }
  });
  await p.goto('https://crew.clarkfire13.org/' + (hash || ''), { waitUntil: 'networkidle0' });
  await new Promise(r => setTimeout(r, 400));
  return p;
}

const eq2 = (a, b, w) => { if (a !== b) throw new Error((w || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
// ---- the drill tracker: made-up people and Chief Andrus's made-up example attendance (Jan to Mar 2027) ----
const PID = {};
async function seedDrills() {
  await wcall('GET', '/api/core/v1/me', 'admin');
  const add = async (k, f) => { const r = await wcall('POST', '/api/core/v1/people', 'admin', Object.assign({ display_name: PEOPLE[k].name, email: PEOPLE[k].email }, f)); PID[k] = r.j.person.person_id; await wcall('GET', '/api/core/v1/me', k); };
  await add('to', { training_officer: true, member_type: 'career' }); await add('sup', { level: 'super', shift: 'X', member_type: 'career' }); await add('bea', { level: 'basic', shift: 'Y', member_type: 'volunteer' });
  await add('bo', { member_type: 'volunteer', shift: 'X' }); await add('mo', { member_type: 'volunteer', shift: 'X' }); await add('wy', { member_type: 'volunteer', shift: 'Y' }); await add('di', { member_type: 'probationary', shift: 'X' });
  const ex = JSON.parse(readFileSync(ROOT + '/tests/fixtures/example-attendance.json')); const map = { 'Bo Duke': 'bo', 'Morgan Champ': 'mo', 'Wyatt And': 'wy', 'Dillon Danger': 'di' };
  for (const r of ex.records) { if (r.date === '2027-03-31') continue; const res = await wcall('POST', '/api/drills/v1/attendance', 'to', { session_id: 'drill-' + r.date, person_id: PID[map[r.personDisplayName]], status: r.status, excuse_reason: r.status === 'absent_excused' ? 'Arranged ahead' : undefined }); if (res.s !== 200) throw new Error(JSON.stringify(res.j)); }
  for (const [k, st] of [['bo', 'absent_unexcused'], ['mo', 'absent_unexcused']]) await wcall('POST', '/api/drills/v1/attendance', 'to', { session_id: 'drill-2027-03-31', person_id: PID[k], status: st });
  await wcall('POST', '/api/drills/v1/sessions/drill-2027-04-07/update', 'to', { topic: 'Ladder raises' });
}
async function test(name, fn) { try { await fn(); pass++; console.log('PASS  ' + name); } catch (e) { fail++; console.log('FAIL  ' + name + '\n      ' + e.message); } }
const ok = (v, m) => { if (!v) throw new Error(m || 'not true'); };
const text = p => p.evaluate(() => document.body.innerText);

await test('A person who is not approved sees "Almost there" and no part of the app', async () => {
  const p = await open('new'); const t = await text(p); ok(t.includes('Almost there'), t.slice(0, 200)); ok(await p.$eval('#f-app', e => e.hidden), 'app visible'); await p.close();
});
await test('The first administrator opens the app and sees the People section', async () => {
  const p = await open('admin', '#/people'); const t = await text(p); ok(t.includes('People') && t.includes('Waiting for approval'), t.slice(0, 300));
  await p.screenshot({ path: ROOT + '/tests/out/people-desktop.png' }); await p.close();
});
await test('The administrator approves a waiting sign-in through the panel', async () => {
  const p = await open('admin', '#/people'); const t = await text(p); ok(t.includes('Nico New'), 'stranger not listed: ' + t.slice(0, 400));
  const btns = await p.$$('button'); for (const bt of btns) { if ((await bt.evaluate(e => e.textContent)) === 'Approve') { await bt.click(); break; } }
  await new Promise(r => setTimeout(r, 300)); await p.screenshot({ path: ROOT + '/tests/out/approve-panel.png' });
  await p.select('select[name=member_type]', 'volunteer'); await p.select('select[name=shift]', 'X');
  const go = await p.$$('.f-pf button'); await go[0].click(); await new Promise(r => setTimeout(r, 600));
  const t2 = await text(p); ok(!t2.includes('Nobody waits') ? t2.includes('Nobody waits for approval') : true);
  const row = env.DB.raw.prepare("SELECT member_type, shift FROM people WHERE oid='oid-new'").get(); ok(row && row.member_type === 'volunteer' && row.shift === 'X', JSON.stringify(row)); await p.close();
});
await test('The administrator adds a person by email; that person is linked at first sign-in', async () => {
  const p = await open('admin', '#/people'); const add = (await p.$$('button')).find ? null : null;
  for (const bt of await p.$$('button')) if ((await bt.evaluate(e => e.textContent)) === 'Add a person') { await bt.click(); break; }
  await p.type('input[name=display_name]', 'Val Volunteer'); await p.type('input[name=email]', 'v.vol@example.org');
  await (await p.$$('.f-pf button'))[0].click(); await new Promise(r => setTimeout(r, 500)); await p.close();
  const q = await open('vol'); const t = await text(q); ok(!t.includes('Almost there'), 'volunteer still pending'); ok(!t.includes('Waiting for approval'), 'volunteer sees approvals'); 
  ok(!(await q.$('a[href="#/people"]')), 'volunteer sees People'); await q.close();
});
await test('A volunteer who types the People address sees the drills page, not the people list', async () => {
  const q = await open('vol', '#/people'); const t = await text(q); ok(!t.includes('Members'), 'people list shown'); await q.close();
});
await test('When the app locks, no name and no record stay on the screen', async () => {
  const p = await open('admin', '#/people'); await p.evaluate(() => NCEMSSignIn.lock()); await new Promise(r => setTimeout(r, 200));
  const t = await p.evaluate(() => document.getElementById('f-main').innerText + document.getElementById('f-layer').innerText); ok(!t.includes('Alex') && !t.includes('Nico') && !t.includes('Val'), t); await p.close();
});
await test('The phone layout at 360 and 393 pixels has no sideways scroll', async () => {
  for (const w of [360, 393]) { const p = await open('admin', '#/people', w, 800); const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= w, w + ' scrolls to ' + sw);
    await p.screenshot({ path: ROOT + '/tests/out/people-phone-' + w + '.png' }); await p.close(); }
});
await test('The dark theme draws without errors', async () => {
  const p = await open('admin', '#/settings', 1440, 900, true); ok(await p.evaluate(() => document.documentElement.classList.contains('fd13-dark')), 'not dark');
  await p.screenshot({ path: ROOT + '/tests/out/settings-dark.png' }); await p.close();
});

await seedDrills();
await test('The Training Officer sees the chart with the two people who need action', async () => {
  const p = await open('to', '#/drills'); const t = await text(p);
  ok(t.includes('Affiliation') && t.includes('2 people need you'), t.slice(0, 500));
  const months = await p.$$eval('.f-mh th[colspan]', a => a.map(x => x.textContent)); ok(months.join(',') === 'Jan,Feb,Mar,Apr,May,Jun,Jul,Aug,Sep,Oct,Nov,Dec', 'months out of order: ' + months.join(','));
  const firstDays = await p.$$eval('.f-dh th', a => a.slice(1, 4).map(x => x.textContent)); ok(firstDays.join(',') === '6,13,20', 'first nights: ' + firstDays.join(',')); ok(t.includes('Morgan Champ') && t.includes('Inactive review') && t.includes('Reminder due'), 'standings missing');
  await p.screenshot({ path: ROOT + '/tests/out/drills-chart-desktop.png' }); await p.close();
});
await test('The Training Officer records the reminder for Bo Duke', async () => {
  const p = await open('to', '#/drills');
  for (const bt of await p.$$('button')) if ((await bt.evaluate(e => e.textContent)) === 'Record the reminder') { await bt.click(); break; }
  await new Promise(r => setTimeout(r, 300)); await p.screenshot({ path: ROOT + '/tests/out/drills-reminder-panel.png' });
  await (await p.$$('.f-pf button'))[0].click(); await new Promise(r => setTimeout(r, 700));
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM drills_affiliation_action WHERE kind='reminder_sent'").get().n === 1, 'not recorded'); await p.close();
});
await test('The schedule view lists the topics', async () => {
  const p = await open('to', '#/drills');
  for (const bt of await p.$$('.f-sw button')) if ((await bt.evaluate(e => e.textContent)) === 'Schedule') { await bt.click(); break; }
  await new Promise(r => setTimeout(r, 300)); const t = await text(p); ok(t.includes('Ladder raises'), 'topic missing'); await p.screenshot({ path: ROOT + '/tests/out/drills-schedule.png' }); await p.close();
});
await test('A Basic Evaluator takes attendance on drill night with one tap per person', async () => {
  const p = await open('bea', '#/drills'); const t = await text(p); ok(t.includes('My drills') && t.includes('Take attendance'), t.slice(0, 300));
  for (const bt of await p.$$('button')) if ((await bt.evaluate(e => e.textContent)) === 'Take attendance') { await bt.click(); break; }
  await new Promise(r => setTimeout(r, 500));
  const rows = await p.$$('.f-roll'); ok(rows.length >= 3, 'roll call rows: ' + rows.length);
  const wyBtn = await p.evaluateHandle(() => [...document.querySelectorAll('.f-row')].find(r => r.textContent.includes('Wyatt And')).querySelector('button[data-v=present]')); await wyBtn.click();
  await new Promise(r => setTimeout(r, 500)); await p.screenshot({ path: ROOT + '/tests/out/drills-roll-desktop.png' });
  const row = env.DB.raw.prepare("SELECT status FROM drills_attendance WHERE person_id=? AND session_id='drill-2027-03-31' AND voided_at IS NULL").get(PID.wy); ok(row && row.status === 'present', JSON.stringify(row));
  ok(!(await text(p)).includes('Excused'), 'basic evaluator offered Excused'); await p.close();
});
await test('A volunteer sees only My drills, on a phone', async () => {
  const p = await open('wy', '#/drills', 393, 852); const t = await text(p); ok(t.includes('My drills') && t.includes('My standing'), t.slice(0, 200)); ok(!t.includes('Morgan'), 'sees another person');
  await p.screenshot({ path: ROOT + '/tests/out/drills-my-phone.png', fullPage: true }); await p.close();
});
await test('A Shift Supervisor sees only shift X', async () => {
  const p = await open('sup', '#/drills'); const t = await text(p); ok(t.includes('Bo Duke') && !t.includes('Wyatt And'), 'wrong scope'); ok(!t.includes('Affiliation'), 'sees affiliation'); await p.close();
});
await test('A shared computer shows only the roll call, and Done locks it', async () => {
  const p = await open('sharedBea', ''); const t = await text(p); ok(t.includes('Take attendance') && t.includes('shared computer'), t.slice(0, 300));
  ok(!(await p.$('a[href="#/people"]')) || (await p.$eval('#f-rail', e => e.hidden)), 'navigation shown');
  await p.screenshot({ path: ROOT + '/tests/out/drills-shared.png' });
  for (const bt of await p.$$('button')) if ((await bt.evaluate(e => e.textContent)) === 'Done') { await bt.click(); break; }
  await new Promise(r => setTimeout(r, 200)); ok(!(await p.evaluate(() => document.getElementById('f-main').innerText)).includes('Bo'), 'names stay after Done'); await p.close();
});
await test('The chart on a phone scrolls inside the card, not the page', async () => {
  for (const w of [360, 393]) { const p = await open('to', '#/drills', w, 800); const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= w, w + ' page scrolls to ' + sw);
    await p.screenshot({ path: ROOT + '/tests/out/drills-chart-phone-' + w + '.png', fullPage: true }); await p.close(); }
});
await test('The Training Officer excuses an absence ahead on a phone, changes it, and removes it', async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms)), click = async (p, txt) => { for (const bt of await p.$$('button')) if ((await bt.evaluate(e => e.textContent.trim())) === txt) { await bt.click(); return; } throw new Error('no button: ' + txt); };
  const live = () => env.DB.raw.prepare("SELECT excuse_reason FROM drills_attendance WHERE session_id = 'drill-2027-04-07' AND voided_at IS NULL").all();
  const p = await open('to', '#/drills', 393, 852); await click(p, 'Excuse an absence'); await wait(200);
  await click(p, 'Save the excused absence'); ok((await text(p)).includes('Choose the person.'), 'saved with no person'); await p.select('select[name=person_id]', PID.wy);
  await click(p, 'Save the excused absence'); ok((await text(p)).includes('Enter the reason'), 'saved with no reason');
  eq2(await p.$eval('select[name=session_id]', e => e.value), 'drill-2027-04-07'); await p.type('input[name=excuse_reason]', 'Family trip');
  await p.screenshot({ path: ROOT + '/tests/out/drills-excuse-panel.png' }); await click(p, 'Save the excused absence'); await wait(800);
  eq2(live().length, 1); const card = await p.$eval('#f-ahead', e => e.innerText); ok(card.includes('Wyatt And') && card.includes('Family trip') && card.includes('Apr 7'), card);
  ok((await p.evaluate(() => document.documentElement.scrollWidth)) <= 393, 'page scrolls sideways'); await p.screenshot({ path: ROOT + '/tests/out/drills-excused-ahead.png' });
  await click(p, 'Change'); await wait(200); await click(p, 'Remove the excuse'); ok((await text(p)).includes('Enter why you change'), 'removed with no reason');
  await p.$eval('input[name=excuse_reason]', e => { e.value = ''; }); await p.type('input[name=excuse_reason]', 'Work shift'); await p.type('input[name=void_reason]', 'Wrong reason'); await click(p, 'Save the change'); await wait(800); eq2(live()[0].excuse_reason, 'Work shift');
  await click(p, 'Change'); await wait(200); await p.type('input[name=void_reason]', 'Plans changed'); await p.screenshot({ path: ROOT + '/tests/out/drills-ahead-change.png' }); await click(p, 'Remove the excuse'); await wait(800);
  eq2(live().length, 0); ok(!(await p.$('#f-ahead')), 'card stays'); await p.close();
});
await test('A Shift Supervisor and a volunteer do not get the excuse button', async () => {
  for (const k of ['sup', 'wy']) { const p = await open(k, '#/drills'); ok(!(await text(p)).includes('Excuse an absence'), k + ' has the button'); await p.close(); }
});
await test('The chart in the dark theme', async () => { const p = await open('to', '#/drills', 1440, 900, true); await p.screenshot({ path: ROOT + '/tests/out/drills-chart-dark.png' }); await p.close(); });

// ---- the task book: Dillon Danger (made-up, probationary) gets a book ----
let BOOK;
const clickText = async (p, sel, txt) => { for (const bt of await p.$$(sel)) if ((await bt.evaluate(e => e.textContent.trim())) === txt) { await bt.click(); return true; } return false; };
let SHIFT = null;
const wait = ms => new Promise(r => setTimeout(r, ms));
await test('Task book: seed a book with some records', async () => {
  const r = await wcall('POST', '/api/taskbook/v1/books', 'to', { person_id: PID.di, start_date: '2027-02-01', target_date: '2028-01-31', mentor_person_id: PID.sup }); ok(r.s === 200, JSON.stringify(r.j)); BOOK = r.j.book.book_id;
  const e = (who, body) => wcall('POST', '/api/taskbook/v1/books/' + BOOK + '/entry', who, body);
  for (let i = 0; i < 4; i++) await e('sup', { kind: 'check', task: 'P1-00', item: i }); ok((await e('sup', { kind: 'signoff', task: 'P1-00' })).s === 200, 'P1-00');
  for (let i = 0; i < 3; i++) await e('sup', { kind: 'check', task: 'AC-01', item: i }); await e('sup', { kind: 'inst', task: 'AC-01', hours: '10.5', shift: 'X' }); await e('sup', { kind: 'signoff', task: 'AC-01' });
  await e('sup', { kind: 'check', task: 'AC-05', item: 0 }); await e('sup', { kind: 'check', task: 'AC-05', item: 1 }); await e('di', { kind: 'practice', task: 'AC-05', item: 'i2', hrs: '1.5', note: 'Station drill' });
  await e('bea', { kind: 'att', task: 'P1-07', result: 'Not yet', hours: '0.5', notes: 'Missed the boots' });
});
await test('Task book: the Training Officer sees crew progress', async () => {
  const p = await open('to', '#/taskbook'); const t = await text(p); ok(t.includes('Crew progress') && t.includes('Dillon Danger') && t.includes('Give a task book'), t.slice(0, 400));
  await p.screenshot({ path: ROOT + '/tests/out/tb-crew.png' }); await p.close();
});
await test('Task book: the book opens, and a task shows its skills and sign-off', async () => {
  const p = await open('to', '#/taskbook/' + BOOK, 1440, 1600); let t = await text(p); ok(t.includes('Dillon Danger') && t.includes('approved evaluations') && t.includes('Pre-academy orientation'), JSON.stringify(t.slice(0, 600)));
  await (await p.$('#tb-AC-05')).click(); await wait(400); t = await text(p); ok(t.includes('Skills: practice time and proficiency check-off') && t.includes('Member (self-reported)') && t.includes('Sign-off'), 'open task: ' + t.slice(0, 200));
  await p.screenshot({ path: ROOT + '/tests/out/tb-book-desktop.png' }); await p.close();
});
await test('Task book: a Shift Supervisor marks a skill proficient through the panel', async () => {
  const p = await open('sup', '#/taskbook/' + BOOK); await (await p.$('#tb-AC-05')).click(); await wait(400);
  ok(await clickText(p, '.tb-sk button', 'Proficient'), 'no Proficient button'); await wait(300); await p.screenshot({ path: ROOT + '/tests/out/tb-check-panel.png' });
  await (await p.$$('.f-pf button'))[0].click(); await wait(700);
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM taskbook_entry WHERE task_id='AC-05' AND kind='check' AND voided_at IS NULL").get().n === 3, 'not checked'); await p.close();
});
await test('Task book: a Basic Evaluator signs a station task from the full book, and sees no academy sign-off', async () => {
  const p = await open('bea', '#/taskbook/' + BOOK, 1440, 1200); await clickText(p, '.f-sw button', 'Full book'); await wait(400);
  ok(await clickText(p, '.tb-q', 'Pass, initial & date'), 'no quick sign'); await wait(300); await (await p.$$('.f-pf button'))[0].click(); await wait(700);
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM taskbook_entry WHERE kind='signoff' AND by_name='Bea Basic' AND voided_at IS NULL").get().n === 1, 'not signed');
  await (await p.$('#tb-AC-05')).click(); await wait(400); ok(!(await clickText(p, '.tb-sign button', 'Sign off')), 'basic offered an academy sign-off'); await p.close();
});
await test('Task book: the member sees only their own book on a phone, initials sign-offs, and has no sign-off button', async () => {
  const p = await open('di', '#/taskbook', 393, 852); let t = await text(p); ok(t.includes('My task book') && t.includes('wait for your initials'), t.slice(0, 300));
  await p.screenshot({ path: ROOT + '/tests/out/tb-mine-phone.png', fullPage: true });
  await clickText(p, 'button', 'Initial them'); await wait(1500);
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM taskbook_entry WHERE kind='ack' AND voided_at IS NULL").get().n >= 2, 'not initialed');
  await (await p.$('#tb-AC-05')).click(); await wait(400); t = await text(p); ok(!/Proficient\b(?! —)|Check off/.test(t.replace('proficiency check-off', '')) , 'member sees evaluator buttons');
  const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= 393, 'phone scrolls to ' + sw); await p.close();
});
await test('Task book: a volunteer with no book sees no other book', async () => {
  const p = await open('wy', '#/taskbook'); let t = await text(p); ok(t.includes('You have no task book') && !t.includes('Dillon'), t.slice(0, 300)); await p.close();
  const q = await open('wy', '#/taskbook/' + BOOK); t = await text(q); ok(!t.includes('Dillon') && !t.includes('approved evaluations'), 'other book shown'); await q.close();
});
await test('Task book: the book on a 360 phone and in the dark theme', async () => {
  const p = await open('to', '#/taskbook/' + BOOK, 360, 800); await (await p.$('#tb-AC-05')).click(); await wait(400);
  const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= 360, 'scrolls to ' + sw); await p.screenshot({ path: ROOT + '/tests/out/tb-book-phone-360.png', fullPage: true }); await p.close();
  const d = await open('to', '#/taskbook/' + BOOK, 1440, 900, true); await d.screenshot({ path: ROOT + '/tests/out/tb-book-dark.png' });
  await d.evaluate(() => NCEMSSignIn.lock()); await wait(200); ok(!(await d.evaluate(() => document.body.innerText)).includes('Dillon'), 'name stays after lock'); await d.close();
});

await test('Schedule: it opens first, shows Engine 51 with a trade, "You", time off and the week ahead', async () => {
  const pid = env.DB.raw.prepare("SELECT person_id, updated_at FROM people WHERE oid='oid-sup'").get();
  const u = await wcall('POST', '/api/core/v1/people/' + pid.person_id + '/update', 'admin', { schedule_name: 'Lee Tenant', updated_at: pid.updated_at }); ok(u.s === 200, JSON.stringify(u.j));
  env.DB.raw.exec('UPDATE schedule_status SET last_try = NULL');   // the test clock does not move; let a minute pass
  const p = await open('sup', '', 1440, 1300); await wait(500); const t = await text(p);
  ok(t.includes('Engine 51') && t.includes('Lee Tenant') && t.includes('You') && t.includes('Trade, for Pat Partner') && t.includes('Off today') && t.includes('The week ahead') && t.includes('My next shifts') && t.includes('Medic 52'), JSON.stringify(t.slice(0, 900)));
  ok(!t.includes('SECRET'), 'reason shown'); ok(t.includes('from Aladtec'), 'no source time');
  await p.screenshot({ path: ROOT + '/tests/out/schedule-desktop.png' });
  await p.keyboard.press('ArrowRight'); await wait(500); ok((await text(p)).includes('Kim Rivers'), 'arrow key did not move a day'); await p.close();
});
await test('Schedule: no sideways scroll on computer widths, even with long names', async () => {
  for (const w of [1024, 1280, 1860]) { const p = await open('sup', '#/schedule', w, 900); await wait(400); const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= w, w + ' scrolls to ' + sw); await p.close(); }
});
await test('Schedule: on a phone, one column and no week ahead; a person not linked sees no "You"', async () => {
  const p = await open('bea', '#/schedule', 393, 852); await wait(500); const t = await text(p); ok(t.includes('Engine 51') && !t.includes('The week ahead') && !/\nYou\n/.test(t) && !t.includes('My next shifts'), JSON.stringify(t.slice(0, 600)));
  const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= 393, 'scrolls to ' + sw);
  await p.screenshot({ path: ROOT + '/tests/out/schedule-phone.png', fullPage: true });
  await p.evaluate(() => NCEMSSignIn.lock()); await wait(200); ok(!(await p.evaluate(() => document.body.innerText)).includes('Lee Tenant'), 'names stay after lock'); await p.close();
});

// ---- messages ----
let MSG;
await test('Messages: the administrator writes "Drill tonight" from a quick start and sends it to volunteers', async () => {
  const p = await open('admin', '#/messages', 1440, 1000); await wait(400);
  ok(await clickText(p, 'button', 'Write a message'), 'no Write button'); await wait(600);
  ok(await clickText(p, '.mg-seg button', 'Drill tonight'), 'no quick start'); await wait(200);
  const t = await p.$eval('textarea[name=text]', e => e.value); ok(/^Drill tonight at 18:30/.test(t) && t.endsWith('Are you coming?'), t);
  await p.screenshot({ path: ROOT + '/tests/out/msg-compose.png' });
  await (await p.$$('.f-pf button'))[0].click(); await wait(800);
  const m = env.DB.raw.prepare("SELECT * FROM msg ORDER BY at DESC LIMIT 1").get(); ok(m && m.kind === 'drill' && m.ref === 'drill-2027-03-31' && m.ask === 1 && m.a1 === 'Coming', JSON.stringify(m)); MSG = m.id;
  ok(env.DB.raw.prepare('SELECT COUNT(*) n FROM msg_to WHERE msg_id = ?').get(m.id).n >= 4, 'not the volunteers'); await p.close();
});
await test('Messages: a volunteer answers on a phone with one tap; the badge clears', async () => {
  const p = await open('bo', '#/messages', 393, 852); await wait(500);
  ok((await text(p)).includes('Drill tonight'), 'no question'); ok(await p.$('.f-ct'), 'no badge');
  await p.screenshot({ path: ROOT + '/tests/out/msg-phone.png', fullPage: true });
  ok(await clickText(p, '.mg-qc .qb button', 'Coming'), 'no answer button'); await wait(800);
  ok(env.DB.raw.prepare('SELECT answer FROM msg_to WHERE msg_id = ? AND person_id = ?').get(MSG, PID.bo).answer === 1, 'answer not saved');
  ok((await text(p)).includes('You answered Coming'), 'answer not shown');
  const sw = await p.evaluate(() => document.documentElement.scrollWidth); ok(sw <= 393, 'phone scrolls to ' + sw); await p.close();
});
await test('Messages: a tap on a notification answer button records the answer "from the notification"', async () => {
  const p = await open('mo', '?answer=a2#/messages/' + MSG, 393, 852); await wait(900);
  const r = env.DB.raw.prepare('SELECT answer, via FROM msg_to WHERE msg_id = ? AND person_id = ?').get(MSG, PID.mo); ok(r.answer === 2 && r.via === 'push', JSON.stringify(r)); await p.close();
});
await test('Messages: the roll call shows who said they are coming', async () => {
  const p = await open('sup', '#/drills', 1440, 900); await wait(300); await clickText(p, 'button', 'Take attendance'); await wait(600);
  const t = await text(p); ok(t.includes('Said yes') && t.includes('Said no'), JSON.stringify(t.slice(0, 500)));
  await p.screenshot({ path: ROOT + '/tests/out/msg-roll-said.png' }); await p.close();
});
await test('Messages: the administrator sees each answer; others never see the Write button or other answers', async () => {
  const p = await open('admin', '#/messages/' + MSG, 1440, 1000); await wait(1200); await p.screenshot({ path: ROOT + '/tests/out/msg-answers.png' }); const t = await p.evaluate(() => document.getElementById('f-layer').textContent);
  ok(t.includes('Answers') && t.includes('Bo Duke') && t.includes('Coming') && t.includes('from the notification') && t.includes('Ask again'), JSON.stringify(t.slice(0, 700)));
  await p.close();
  const q = await open('sup', '#/messages', 1440, 900); await wait(400); const u = await text(q); ok(!u.includes('Write a message') && !u.includes('Drill tonight'), 'supervisor sees send or others\' messages'); await q.close();
});
await test('Messages: a phone shows 5 buttons at the bottom; People is on the More page', async () => {
  const p = await open('admin', '#/schedule', 393, 852); await wait(300);
  const n = await p.$$eval('#f-bar .f-ri', a => a.map(x => x.textContent.replace(/\d+$/, '').trim())); ok(n.join(',') === 'Schedule,Messages,Drills,Task book,More', n.join(','));
  await p.goto('https://crew.clarkfire13.org/#/settings'); await wait(500); ok((await text(p)).includes('People'), 'People not on More'); await p.close();
});

await test('Task book: a member attaches a certificate photo; a Chief Officer views it and checks the item off', async () => {
  const cat = JSON.parse(readFileSync(ROOT + '/taskbook-catalog.json', 'utf8')); const all = cat.phases.flatMap(p => p.tasks.map(t => Object.assign({ pk: p.key }, t)));
  const e = (who, b) => wcall('POST', '/api/taskbook/v1/books/' + BOOK + '/entry', who, b);
  const fin = async id => { const t = all.find(x => x.id === id); if (t.checks) for (let i = 0; i < t.checks.length; i++) await e('to', { kind: 'check', task: id, item: i }); const r = await e('to', { kind: 'signoff', task: id, quick: true }); if (r.s !== 200 && !/already|signed off/i.test(JSON.stringify(r.j))) throw new Error(id + JSON.stringify(r.j)); };
  for (const k of ['P1', 'P2']) { for (const t of all.filter(x => x.pk === k && !x.phase)) await fin(t.id); await fin(k + '-SO'); }
  const p = await open('di', '#/taskbook', 393, 852); await wait(400);
  await clickText(p, '.f-sw button', 'Three'); await wait(300); await (await p.$('#tb-P3-04')).click(); await wait(400);
  const [chooser] = await Promise.all([p.waitForFileChooser(), clickText(p, '.tb-sk button', 'Attach certificate')]);
  writeFileSync('/tmp/fd13-card.pdf', '%PDF-1.4\n% made-up test certificate\n%%EOF\n'); await chooser.accept(['/tmp/fd13-card.pdf']); await wait(1200);
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM taskbook_entry WHERE kind = 'cert' AND voided_at IS NULL").get().n === 1, 'not attached');
  await p.screenshot({ path: ROOT + '/tests/out/tb-cert-phone.png', fullPage: true }); await p.close();
  const q = await open('to', '#/taskbook/' + BOOK, 1440, 1000); await wait(400); await clickText(q, '.f-sw button', 'Phase Three'); await wait(300); await (await q.$('#tb-P3-04')).click(); await wait(400);
  ok(await clickText(q, '.tb-sk button', 'View certificate'), 'no View button'); await wait(800);
  ok((await q.evaluate(() => document.getElementById('f-layer').textContent)).includes('This certificate is a PDF'), 'viewer not shown'); await q.screenshot({ path: ROOT + '/tests/out/tb-cert-view.png' });
  await q.keyboard.press('Escape'); await wait(200);
  ok(await clickText(q, '.tb-sk button', 'Check off'), 'no Check off button'); await wait(300); await (await q.$$('.f-pf button'))[0].click(); await wait(700);
  ok(env.DB.raw.prepare("SELECT COUNT(*) n FROM taskbook_entry WHERE kind = 'check' AND task_id = 'P3-04' AND voided_at IS NULL").get().n === 1, 'not checked'); await q.close();
});

await test('Aladtec names: an administrator types a name and marks one person "Not in Aladtec"; both save', async () => {
  const p = await open('admin', '#/people', 1440, 900); await wait(400);
  ok(await clickText(p, 'a.f-btn', 'Aladtec names'), 'no Aladtec names button'); await wait(700);
  const rows = await p.$$('.al-row'); ok(rows.length >= 2, 'rows: ' + rows.length);
  const nameOf = async r => r.$eval('.f-n', e => e.textContent);
  let typed = null, noned = null;
  for (const r of rows) { const n = await nameOf(r); if (n === 'Bo Duke' && !typed) { const i = await r.$('input'); await i.click({ clickCount: 3 }); await i.type('Duke, Bo'); typed = n; } else if (n === 'Morgan Champ' && !noned) { await (await r.$('button')).click(); noned = n; } }
  ok(typed && noned, 'people not found'); await p.screenshot({ path: ROOT + '/tests/out/aladtec-names.png' });
  ok(await clickText(p, '.f-top button', 'Save 2 matches') || await clickText(p, '.f-top button', 'Save 3 matches') || await clickText(p, '.f-top button', 'Save 4 matches'), 'no Save button'); await wait(800);
  eq2(env.DB.raw.prepare('SELECT schedule_name FROM people WHERE person_id = ?').get(PID.bo).schedule_name, 'Duke, Bo');
  eq2(env.DB.raw.prepare('SELECT schedule_none FROM people WHERE person_id = ?').get(PID.mo).schedule_none, 1); await p.close();
  const q = await open('sup', '#/aladtec', 1440, 900); await wait(400); ok(!(await text(q)).includes('Not matched yet'), 'non-admin saw the page'); await q.close();
});
await test('Task book: the CPR card warning shows on the crew page and in the book', async () => {
  const r = await wcall('POST', '/api/taskbook/v1/books/' + BOOK + '/entry', 'to', { kind: 'field', task: 'P3-04', item: 'cprexp', value: '2027-04-20' }); ok(r.s === 200, JSON.stringify(r.j));
  const p = await open('to', '#/taskbook', 1440, 900); await wait(500); ok((await text(p)).includes('CPR card expires'), 'no warning on the crew page'); await p.screenshot({ path: ROOT + '/tests/out/tb-cpr-crew.png' }); await p.close();
  const q = await open('di', '#/taskbook', 393, 852); await wait(500); ok((await text(q)).includes('CPR card expires'), 'no warning in the book'); await q.close();
});
await test('Task book: the printable book shows every phase, the sign-offs and the certificates, and prints without the app around it', async () => {
  const p = await open('to', '#/taskbook/' + BOOK, 1440, 900); await wait(400);
  ok(await clickText(p, 'a.f-btn', 'Print or save as PDF'), 'no print button'); await wait(800);
  const t = await text(p); ok(t.includes('Probationary Firefighter Task Book') && t.includes('P1-00') && t.includes('Phase Four') && t.includes('Certificates') && t.includes('SHA-256') && t.includes('Catalog v18'), JSON.stringify(t.slice(0, 400)));
  await p.screenshot({ path: ROOT + '/tests/out/tb-print.png' });
  await p.emulateMediaType('print'); const hidden = await p.evaluate(() => ['.f-rail', '.pr-bar'].every(sel => { const e = document.querySelector(sel); return !e || getComputedStyle(e).display === 'none'; })); ok(hidden, 'app shows in print');
  await p.pdf({ path: ROOT + '/tests/out/tb-print.pdf', format: 'Letter' }); await p.close();
  const q = await open('wy', '#/taskbook/' + BOOK + '/print'); await wait(500); ok(!(await text(q)).includes('Dillon'), 'another member printed the book'); await q.close();
});
await test('Open shifts: an administrator posts one from the Schedule panel', async () => {
  const vid = env.DB.raw.prepare("SELECT person_id FROM people WHERE oid='oid-vol'").get().person_id; PID.vol = vid;
  env.DB.raw.prepare('UPDATE people SET schedule_name = ? WHERE person_id = ?').run('Val Volunteer', vid);
  const p = await open('admin', '#/schedule', 1440, 900); await wait(400);
  ok(await clickText(p, '.sc-adm button', 'Post an open shift'), 'no post button'); await wait(300);
  await p.$eval('input[name=date]', e => { e.value = '2027-04-03'; }); await p.type('input[name=label]', 'Covers a sick call');
  await p.select('select[name=ask]', ''); await p.screenshot({ path: ROOT + '/tests/out/shift-post.png' });
  ok(await clickText(p, '.f-pf button', 'Post the shift'), 'no submit'); await wait(600);
  const s = env.DB.raw.prepare("SELECT * FROM shift WHERE date = '2027-04-03'").get(); ok(s && s.unit === 'E51' && s.halves === 1 && s.label === 'Covers a sick call', JSON.stringify(s)); SHIFT = s.id; await p.close();
});
await test('Open shifts: a volunteer sees it on the Day view and raises a hand for the night half', async () => {
  const p = await open('vol', '#/schedule', 393, 852); await wait(500);
  ok((await text(p)).includes('Open shifts'), 'no open shifts card');
  await (await p.$('.sc-os .sc-chip')).click(); await wait(300);
  ok(await clickText(p, '.f-panel button', 'Night half (19:30 to 07:30)'), 'no half button'); await wait(500);
  eq2(env.DB.raw.prepare('SELECT portion FROM shift_offer WHERE shift_id = ? AND person_id = ?').get(SHIFT, PID.vol).portion, 'night');
  await p.screenshot({ path: ROOT + '/tests/out/shift-phone-day.png' }); await p.close();
});
await test('Open shifts: the administrator page shows the hand and who already works; Pick asks the person', async () => {
  await wcall('POST', '/api/shift/v1/hand', 'bo', { shift_id: SHIFT });
  const p = await open('admin', '#/schedule/shifts', 1440, 900); await wait(500);
  const t = await text(p); ok(t.includes('Val Volunteer · Night half') && t.includes('Already works that day'), t.slice(0, 600));
  await p.screenshot({ path: ROOT + '/tests/out/shift-admin.png' });
  ok(await clickText(p, '.sc-adc button', 'Pick'), 'no pick'); await wait(600);
  eq2(env.DB.raw.prepare("SELECT person_id FROM shift_offer WHERE shift_id = ? AND status = 'asked'").get(SHIFT).person_id, PID.bo); await p.close();
});
await test('Open shifts: a notification button (?answer=a1) confirms; the to-do line shows; Done clears it', async () => {
  const p = await b.newPage(); await p.close();
  const q = await open('bo', '?answer=a1#/schedule/shift/' + SHIFT, 393, 852); await wait(800);
  eq2(env.DB.raw.prepare('SELECT status FROM shift WHERE id = ?').get(SHIFT).status, 'assigned'); await q.close();
  const a = await open('admin', '#/schedule/shifts', 1440, 900); await wait(500);
  ok((await text(a)).includes('To do in Aladtec'), 'no to-do'); ok(await clickText(a, '.f-rev button', 'Done'), 'no Done'); await wait(500);
  eq2(env.DB.raw.prepare('SELECT todo FROM shift WHERE id = ?').get(SHIFT).todo, 'done'); await a.close();
});
await test('Month view: crew names per day, "You", open-shift chips; a list on a phone; a staff member cannot open the admin page', async () => {
  await wcall('POST', '/api/shift/v1/post', 'admin', { id: 'sh_pagetest0001', unit: 'E52', date: '2027-04-08', start: '08:00', end: '16:00', ask: null });
  await wcall('POST', '/api/shift/v1/post', 'admin', { id: 'sh_pagetest0002', unit: 'E51', date: '2027-04-12', start: '07:30', end: '07:30', halves: true, urgent: true, ask: null });
  await wcall('POST', '/api/shift/v1/hand', 'vol', { shift_id: 'sh_pagetest0002' });
  const p = await open('admin', '#/schedule/month', 1440, 1000); await wait(600);
  ok((await text(p)).includes('March 2027'), 'not this month'); await (await p.$('button[aria-label="Month after"]')).click(); await wait(600);
  const t = await text(p); ok(t.includes('April 2027') && t.includes('E51'), t.slice(0, 300));
  ok(await p.$('.sc-mgrid .sc-chip.open'), 'no open chip'); ok(await p.$('.sc-mgrid .sc-chip.done'), 'no filled chip'); await p.screenshot({ path: ROOT + '/tests/out/shift-month.png' }); await p.close();
  const v = await open('vol', '#/schedule/month', 393, 852); await wait(600); await (await v.$('button[aria-label="Month after"]')).click(); await wait(600);
  ok(await v.$('.sc-ag'), 'no phone list'); ok((await text(v)).includes('You'), 'no You'); await v.screenshot({ path: ROOT + '/tests/out/shift-month-phone.png', fullPage: true }); await v.close();
  const d = await open('admin', '#/schedule/month', 1440, 1000, true); await wait(600); await (await d.$('button[aria-label="Month after"]')).click(); await wait(600); await d.screenshot({ path: ROOT + '/tests/out/shift-month-dark.png' }); await d.close();
  // An Engine 51 short day: an administrator taps the chip and gets the post panel for that date; staff open the day.
  const v0 = env.DB.raw.prepare('SELECT data FROM schedule_view WHERE id = 1').get(); const vd = JSON.parse(v0.data); vd.days['2027-04-06'].units.E51 = vd.days['2027-04-06'].units.E51.slice(0, 1);
  env.DB.raw.prepare('UPDATE schedule_view SET data = ? WHERE id = 1').run(JSON.stringify(vd));
  const x = await open('admin', '#/schedule/month', 1440, 1000); await wait(600); await (await x.$('button[aria-label="Month after"]')).click(); await wait(600);
  const sc = await x.$('.sc-mgrid button.sc-chip.short'); ok(sc, 'no short chip button'); await sc.click(); await wait(400);
  ok((await text(x)).includes('Post an open shift'), 'no post panel'); eq2(await x.$eval('input[name=date]', e => e.value), '2027-04-06'); await x.screenshot({ path: ROOT + '/tests/out/shift-short-post.png' }); await x.close();
  const y = await open('vol', '#/schedule/month', 1440, 1000); await wait(600); await (await y.$('button[aria-label="Month after"]')).click(); await wait(600);
  await (await y.$('.sc-mgrid button.sc-chip.short')).click(); await wait(800); ok(!(await text(y)).includes('Post an open shift'), 'staff got the post panel'); ok((await y.evaluate(() => location.hash)) === '#/schedule', 'staff did not open the day'); await y.close();
  const w = await open('vol', '#/schedule/shifts'); await wait(400); ok(!(await text(w)).includes('To do in Aladtec') && (await text(w)).includes('Only an administrator'), 'staff saw admin page'); await w.close();
});
await test('The page has no script errors', async () => { ok(!errors.length, errors.join('\n')); });
await b.close();
console.log('\n' + pass + ' passed, ' + fail + ' failed'); process.exit(fail ? 1 : 0);
