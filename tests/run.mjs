// Test rig for fd13-worker.js. Runs the REAL Worker file in Node against a stand-in D1 (Node's built-in SQLite).
// Each test is one rule, written as a sentence. Run:  node tests/run.mjs
import { DatabaseSync } from 'node:sqlite';
import { webcrypto as crypto } from 'node:crypto';
import worker from '../fd13-worker.js';

// ---- stand-in D1 ------------------------------------------------------------------------------------
function makeD1() {
  const db = new DatabaseSync(':memory:');
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => { const r = db.prepare(sql).run(...args); return { meta: { changes: Number(r.changes) } }; },
    _exec() { return db.prepare(sql).run(...args); }
  });
  return {
    raw: db,
    prepare: sql => stmt(sql),
    batch: async list => { db.exec('BEGIN'); try { const out = list.map(s => s._exec()); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; } }
  };
}

// ---- stand-in ncems-id: its own signing key, served at /keys through the service binding ------------
const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
const KID = 'testkey00000001';
const otherKp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const ID = { fetch: async u => new URL(u).pathname === '/keys' ? new Response(JSON.stringify({ keys: [{ kty: 'EC', crv: 'P-256', kid: KID, x: pub.x, y: pub.y }] })) : new Response('no', { status: 404 }) };
const b64u = buf => Buffer.from(buf).toString('base64url');
async function token(claims, opt = {}) {
  const now = Math.floor(Date.now() / 1000);
  const h = { alg: opt.alg || 'ES256', kid: opt.kid || KID, typ: 'JWT' };
  const p = Object.assign({ iss: 'ncems-id', aud: 'fd13', iat: now, exp: now + 3600, auth_time: now - 60 }, claims);
  const data = b64u(JSON.stringify(h)) + '.' + b64u(JSON.stringify(p));
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, (opt.key || kp).privateKey, new TextEncoder().encode(data));
  return data + '.' + b64u(sig);
}

// ---- people for the tests (made up) -----------------------------------------------------------------
const ADMIN = { sub: 'oid-admin', name: 'Alex Admin', email: 'a.admin@example.org' };
const ADMIN2 = { sub: 'oid-admin2', name: 'Blair Boss', email: 'b.boss@example.org' };
const VOL = { sub: 'oid-vol', name: 'Val Volunteer', email: 'v.vol@example.org' };
const STRANGER = { sub: 'oid-stranger', name: 'Sam Stranger', email: 's.stranger@example.org' };
const ORIGIN = 'https://crew.clarkfire13.org';

let env;
function fresh() { env = { DB: makeD1(), ID, ADMIN_OIDS: 'oid-admin' }; }
async function call(method, path, who, body, extra = {}) {
  const headers = { Origin: extra.origin ?? ORIGIN };
  if (who) headers.Authorization = 'Bearer ' + (typeof who === 'string' ? who : await token(who, extra.tok));
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await worker.fetch(new Request('https://fd13-api.example' + path, { method, headers, body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)) }), env);
  let j = null; const t = await r.text(); try { j = JSON.parse(t); } catch (e) { j = t; }
  return { s: r.status, j, h: r.headers };
}

// ---- the tests --------------------------------------------------------------------------------------
const tests = [];
const test = (name, fn) => tests.push([name, fn]);
const eq = (a, b, why) => { if (a !== b) throw new Error((why || '') + ' expected ' + JSON.stringify(b) + ', got ' + JSON.stringify(a)); };
const ok = (v, why) => { if (!v) throw new Error(why || 'not true'); };

test('A request with no token is refused with 401', async () => { eq((await call('GET', '/api/core/v1/me')).s, 401); });
test('A made-up token is refused with 401', async () => { eq((await call('GET', '/api/core/v1/me', 'abc.def.ghi')).s, 401); });
test('A token signed by a different key is refused', async () => { eq((await call('GET', '/api/core/v1/me', ADMIN, undefined, { tok: { key: otherKp } })).s, 401); });
test('A token for another NCEMS app is refused', async () => { eq((await call('GET', '/api/core/v1/me', Object.assign({ aud: 'shifts' }, ADMIN))).s, 401); });
test('An expired token is refused', async () => { eq((await call('GET', '/api/core/v1/me', Object.assign({ exp: Math.floor(Date.now() / 1000) - 5 }, ADMIN))).s, 401); });
test('A token that says alg "none" is refused', async () => {
  const t = b64u(JSON.stringify({ alg: 'none', kid: KID })) + '.' + b64u(JSON.stringify({ iss: 'ncems-id', aud: 'fd13', sub: 'oid-admin', exp: 9999999999 })) + '.';
  eq((await call('GET', '/api/core/v1/me', t)).s, 401);
});
test('A token from another issuer is refused', async () => { eq((await call('GET', '/api/core/v1/me', Object.assign({ iss: 'someone' }, ADMIN))).s, 401); });
test('On a shared computer an administrator has no administrator powers', async () => {
  await call('GET', '/api/core/v1/me', ADMIN);
  const r = await call('GET', '/api/core/v1/me', Object.assign({ shared: true }, ADMIN)); eq(r.s, 200); eq(r.j.shared, true); eq(r.j.can.admin, false); eq(r.j.can.officer, false);
  eq((await call('GET', '/api/core/v1/people', Object.assign({ shared: true }, ADMIN))).s, 401);
  eq((await call('GET', '/api/core/v1/signins', Object.assign({ shared: true }, ADMIN))).s, 401);
  eq((await call('GET', '/api/core/v1/export/people', Object.assign({ shared: true }, ADMIN))).s, 401);
  eq((await call('GET', '/api/drills/v1/chart', Object.assign({ shared: true }, ADMIN))).s, 401);
});
test('A request from another web address is refused', async () => { eq((await call('GET', '/api/core/v1/me', ADMIN, undefined, { origin: 'https://evil.example' })).s, 403); });
test('The CORS header names only the app address', async () => { eq((await call('GET', '/api/core/v1/version')).h.get('Access-Control-Allow-Origin'), ORIGIN); });

test('The first administrator from ADMIN_OIDS gets a person record on first sign-in', async () => {
  const r = await call('GET', '/api/core/v1/me', ADMIN); eq(r.s, 200); eq(r.j.can.admin, true); eq(r.j.me.display_name, 'Alex Admin');
  const a = env.DB.raw.prepare("SELECT action FROM audit_log").all(); eq(a[0].action, 'core.person.bootstrapped');
});
test('Two sign-ins at once by the first administrator make one record, not two', async () => {
  await Promise.all([call('GET', '/api/core/v1/me', ADMIN), call('GET', '/api/core/v1/me', ADMIN)]);
  eq(env.DB.raw.prepare('SELECT COUNT(*) n FROM people').get().n, 1);
});
test('A valid sign-in by a stranger does not make them a member', async () => {
  const r = await call('GET', '/api/core/v1/me', STRANGER); eq(r.s, 403); eq(r.j.pending, true);
  eq(env.DB.raw.prepare('SELECT COUNT(*) n FROM people').get().n, 0);
});
test('A stranger cannot read the people list', async () => { eq((await call('GET', '/api/core/v1/people', STRANGER)).s, 403); });
test('A stranger waits in the approval list for the administrator', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('GET', '/api/core/v1/me', STRANGER);
  const r = await call('GET', '/api/core/v1/signins', ADMIN); eq(r.s, 200); eq(r.j.waiting.length, 1); eq(r.j.waiting[0].email, 's.stranger@example.org');
  eq((await call('GET', '/api/core/v1/me', ADMIN)).j.waiting, 1);
});
test('The administrator approves a sign-in, and that person can then use the app', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('GET', '/api/core/v1/me', VOL);
  const a = await call('POST', '/api/core/v1/signins/approve', ADMIN, { key: 'oid-vol', member_type: 'volunteer', shift: 'X' }); eq(a.s, 200);
  const r = await call('GET', '/api/core/v1/me', VOL); eq(r.s, 200); eq(r.j.can.admin, false); eq(r.j.me.shift, 'X');
});
test('Approving the same sign-in twice (a double tap) makes one person', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('GET', '/api/core/v1/me', VOL);
  const [x, y] = await Promise.all([call('POST', '/api/core/v1/signins/approve', ADMIN, { key: 'oid-vol' }), call('POST', '/api/core/v1/signins/approve', ADMIN, { key: 'oid-vol' })]);
  eq(env.DB.raw.prepare("SELECT COUNT(*) n FROM people WHERE oid = 'oid-vol'").get().n, 1); ok([x.s, y.s].includes(200));
});
test('A person the administrator added by email is linked on their first sign-in', async () => {
  await call('GET', '/api/core/v1/me', ADMIN);
  eq((await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', email: 'V.Vol@example.org', member_type: 'volunteer' })).s, 200);
  const r = await call('GET', '/api/core/v1/me', VOL); eq(r.s, 200); eq(r.j.me.display_name, 'Val Volunteer');
});
test('A member who is not an officer cannot read the people list', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', email: 'v.vol@example.org' });
  eq((await call('GET', '/api/core/v1/people', VOL)).s, 403);
});
test('A member who is not an administrator cannot add a person, even with a hand-built request', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', email: 'v.vol@example.org' });
  eq((await call('POST', '/api/core/v1/people', VOL, { display_name: 'Fake', admin: true })).s, 403);
});
test('A member cannot make themselves an administrator', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); const p = (await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', email: 'v.vol@example.org' })).j.person;
  eq((await call('POST', '/api/core/v1/people/' + p.person_id + '/update', VOL, { admin: true })).s, 403);
});
test('A member cannot download the export', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', email: 'v.vol@example.org' });
  eq((await call('GET', '/api/core/v1/export/people', VOL)).s, 403);
});
test('An administrator route needs a Microsoft sign-in in the last 30 days', async () => {
  await call('GET', '/api/core/v1/me', ADMIN);
  const old = Object.assign({ auth_time: Math.floor(Date.now() / 1000) - 31 * 86400 }, ADMIN);
  const r = await call('GET', '/api/core/v1/signins', old); eq(r.s, 401); eq(r.j.code, 'microsoft-needed');
});
test('An administrator cannot remove their own administrator access', async () => {
  const me = (await call('GET', '/api/core/v1/me', ADMIN)).j.me;
  eq((await call('POST', '/api/core/v1/people/' + me.person_id + '/update', ADMIN, { admin: false })).s, 400);
});
test('A change to a person is written to the audit log with before and after', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); const p = (await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', shift: 'A' })).j.person;
  eq((await call('POST', '/api/core/v1/people/' + p.person_id + '/update', ADMIN, { shift: 'B' })).s, 200);
  const a = env.DB.raw.prepare("SELECT * FROM audit_log WHERE action = 'core.person.updated'").get();
  eq(JSON.parse(a.before).shift, 'A'); eq(JSON.parse(a.after).shift, 'B'); ok(a.actor_person_id);
});
test('A bad shift, level or email is refused', async () => {
  await call('GET', '/api/core/v1/me', ADMIN);
  eq((await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'X', shift: 'Z' })).s, 400);
  eq((await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'X', level: 'god' })).s, 400);
  eq((await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'X', email: 'not an email' })).s, 400);
});
test('There is no delete: a DELETE request is refused', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); eq((await call('DELETE', '/api/core/v1/people', ADMIN)).s, 404);
});
test('An archived person cannot use the app', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); const p = (await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val Volunteer', email: 'v.vol@example.org' })).j.person;
  await call('GET', '/api/core/v1/me', VOL);
  await call('POST', '/api/core/v1/people/' + p.person_id + '/update', ADMIN, { status: 'archived' });
  eq((await call('GET', '/api/core/v1/me', VOL)).s, 403);
});
test('The export guards cells that a spreadsheet would run as a formula', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('POST', '/api/core/v1/people', ADMIN, { display_name: '=HYPERLINK("x")' });
  const r = await call('GET', '/api/core/v1/export/people', ADMIN); eq(r.s, 200); ok(String(r.j).includes("'=HYPERLINK"), 'formula not guarded');
});
test('The name on a record comes from the token, not from the request', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Val' });
  const a = env.DB.raw.prepare("SELECT actor_oid FROM audit_log WHERE action = 'core.person.created'").get(); eq(a.actor_oid, 'oid-admin');
});

test('An administrator can set the name as Aladtec writes it', async () => {
  await call('GET', '/api/core/v1/me', ADMIN); const p = (await call('POST', '/api/core/v1/people', ADMIN, { display_name: 'Mike Wagner', schedule_name: 'Michael Wagner' })).j.person;
  eq(p.schedule_name, 'Michael Wagner');
});
test('The export starts with a byte order mark so Excel reads it correctly', async () => {
  await call('GET', '/api/core/v1/me', ADMIN);
  const r = await worker.fetch(new Request('https://x/api/core/v1/export/people', { headers: { Origin: ORIGIN, Authorization: 'Bearer ' + await token(ADMIN) } }), env);
  const b = new Uint8Array(await r.arrayBuffer()); ok(b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf, 'no BOM');
});

let pass = 0, failN = 0;
for (const [name, fn] of tests) { fresh(); try { await fn(); pass++; console.log('PASS  ' + name); } catch (e) { failN++; console.log('FAIL  ' + name + '\n      ' + e.message); } }
console.log('\n' + pass + ' passed, ' + failN + ' failed');
process.exit(failN ? 1 : 0);
