import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import handler,{AuditStore} from '../src/app.js';
import {passwordHash,equalHash} from '../src/auth.js';

test('passwords use salted hashing',async()=>{const a=await passwordHash('fixture-long-password','salt-a'),b=await passwordHash('fixture-long-password','salt-b');assert.equal(a.length,64);assert.ok(!equalHash(a,b));assert.ok(equalHash(a,await passwordHash('fixture-long-password','salt-a')));});
test('signup and login, authorization-only request, isolation and no DNS gate',async()=>{
  const db=new DatabaseSync(':memory:');
  const sql={exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}};
  const store=new AuditStore({storage:{sql}},{APPROVED_HOSTS:'lexbench.net'},async()=>{throw Error('simulated browser failure')});
  const env={AUDITS:{idFromName:x=>x,get:()=>store}};
  const base='https://audit.lexbench.net';
  const call=(path,form,cookie,origin=base)=>handler.fetch(new Request(base+path,{method:form?'POST':'GET',headers:{...(form?{'content-type':'application/x-www-form-urlencoded',origin}:{}),...(cookie?{cookie}:{}),'cf-connecting-ip':'192.0.2.1'},...(form?{body:new URLSearchParams(form)}:{})}),env);
  let r=await call('/');assert.match(await r.text(),/href="\/signup">Sign up/);assert.equal(r.headers.get('referrer-policy'),'same-origin');
  r=await call('/signup',{username:'test-user',password:'fixture-long-password'},null,'https://example.org');assert.equal(r.status,403);
  r=await call('/signup',{username:'test-user',password:'fixture-long-password'});assert.equal(r.status,303);let cookie=r.headers.get('set-cookie').split(';')[0];assert.ok(r.headers.get('set-cookie').includes('HttpOnly'));
  r=await call('/request',{host:'lexbench.net'},cookie);assert.match(await r.text(),/Confirm that you are authorized/);
  assert.equal((await call('/request',{host:'lexbench.net',authorized:'yes'},cookie)).status,303);
  r=await call('/',null,cookie);const body=await r.text();assert.match(body,/Run homepage audit/);assert.doesNotMatch(body,/DNS TXT|Verify website ownership/);
  assert.equal((await call('/report',null)).status,404);
  assert.equal((await call('/logout',{},cookie)).status,303);
  r=await call('/login',{username:'test-user',password:'fixture-long-password'});assert.equal(r.status,303);cookie=r.headers.get('set-cookie').split(';')[0];
  assert.match(await (await call('/',null,cookie)).text(),/lexbench.net/);
  assert.equal((await call('/forget',{},cookie)).status,303);
  assert.equal((await call('/request',{host:'example.com',authorized:'yes'},cookie)).status,303);
  r=await call('/scan',{},cookie);assert.match(await r.text(),/not available/);assert.equal(db.prepare('SELECT scans FROM counters').get().scans,0);
  db.close();
});
