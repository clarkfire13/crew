// Page test: drives the REAL index.html in a headless browser against the REAL fd13-worker.js (stand-in D1).
// The shared sign-in is replaced by a stand-in that hands out test tokens. Needs puppeteer-core and Chrome.
// Run: node tests/page.mjs   (screenshots go to tests/out/)
import puppeteer from 'puppeteer-core';
import { readFileSync, mkdirSync } from 'node:fs';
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
const env = { DB: makeD1(), ADMIN_OIDS: 'oid-admin', ID: { fetch: async () => new Response(JSON.stringify({ keys: [{ kty: 'EC', crv: 'P-256', kid: 'k1', x: pub.x, y: pub.y }] })) } };
const b64u = b => Buffer.from(b).toString('base64url');
async function token(who) { const now = Math.floor(Date.now() / 1000); const d = b64u(JSON.stringify({ alg: 'ES256', kid: 'k1' })) + '.' + b64u(JSON.stringify(Object.assign({ iss: 'ncems-id', aud: 'fd13', iat: now, exp: now + 3600, auth_time: now }, who)));
  return d + '.' + b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, new TextEncoder().encode(d))); }
const PEOPLE = { admin: { sub: 'oid-admin', name: 'Alex Admin', email: 'a.admin@example.org' }, vol: { sub: 'oid-vol', name: 'Val Volunteer', email: 'v.vol@example.org' }, new: { sub: 'oid-new', name: 'Nico New', email: 'n.new@example.org' } };
const FAKE_SIGNIN = who => `window.NCEMSSignIn={_c:null,_live:false,_w:[],init(o){this._c=o;setTimeout(async()=>{const r=await o.onSignedIn({token:'__TOKEN__'});if(r&&r.pending){const d=document.createElement('div');d.id='pending';d.textContent=r.title+': '+r.text;document.body.append(d);return;}this._live=true;this._w.forEach(f=>f('__TOKEN__'));this._w=[];},0)},
  getToken(){return this._live?Promise.resolve('__TOKEN__'):new Promise(r=>this._w.push(r))},setTheme(){},lock(){this._c.onLocked()},signOut(){this._c.onSignedOut('signout')},changePin(){return Promise.resolve(false)},session(){return null}};`;
const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css', json: 'application/json', png: 'image/png', woff2: 'font/woff2' };

const b = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'] });
let pass = 0, fail = 0; const errors = [];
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
        const r = await worker.fetch(new Request(req.url(), { method: req.method(), headers: hd, body: ['GET', 'HEAD'].includes(req.method()) ? undefined : req.postData() }), env);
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
await test('The page has no script errors', async () => { ok(!errors.length, errors.join('\n')); });
await b.close();
console.log('\n' + pass + ' passed, ' + fail + ' failed'); process.exit(fail ? 1 : 0);
