import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import handler,{AuditStore} from '../src/app.js';

test('guest flow, private reports, distinct visitors can scan the same host, limits and capacity',async()=>{
  const db=new DatabaseSync(':memory:');
  const sql={exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}};
  let launches=0,fail=false;
  const launch=async(_,opts)=>{launches++;if(fail)throw Error('fixture browser failure');return {close:async()=>{},newContext:async()=>({route:async()=>{},routeWebSocket:async()=>{},newPage:async()=>({on:()=>{},goto:async()=>({status:()=>200,allHeaders:async()=>({})}),url:()=>`https://${opts.guardrails.allowedDomains[0]}/`,evaluate:async()=>({domReadyMs:123,overflow:0,headings:1,titlePresent:true,descriptionPresent:true,languagePresent:true,viewportPresent:true}),setViewportSize:async()=>{}})})};};
  const store=new AuditStore({storage:{sql}},{APPROVED_HOSTS:'lexbench.net,www.lexbench.net'},launch);
  const env={AUDITS:{idFromName:x=>x,get:()=>store}};const base='https://audit.lexbench.net';
  const call=(path,form,cookie,ip='192.0.2.1',origin=base)=>handler.fetch(new Request(base+path,{method:form?'POST':'GET',headers:{...(form?{'content-type':'application/x-www-form-urlencoded',origin}:{}),...(cookie?{cookie}:{}),'cf-connecting-ip':ip},...(form?{body:new URLSearchParams(form)}:{})}),env);
  const request=async(ip,cookie,host='lexbench.net')=>{const r=await call('/request',{host,authorized:'yes'},cookie,ip);assert.equal(r.status,303);return r.headers.get('set-cookie').split(';')[0];};
  let r=await call('/');const landing=await r.text();assert.match(landing,/No account required/);assert.doesNotMatch(landing,/Example preview|href="\/signup"|href="\/login"|DNS TXT/);assert.equal(r.headers.get('referrer-policy'),'same-origin');
  assert.equal((await call('/signup')).status,303);assert.equal((await call('/request',{host:'lexbench.net',authorized:'yes'},null,'192.0.2.1','https://example.org')).status,403);
  assert.match(await (await call('/request',{host:'lexbench.net'})).text(),/Confirm that you are authorized/);
  const a=await request('192.0.2.1');assert.match(a,/__Host-lexbench-guest=/);
  assert.match(await (await call('/',null,a)).text(),/Run homepage audit/);
  r=await call('/scan',{},a);assert.match(await r.text(),/Completed/);assert.equal(launches,1);
  assert.equal((await call('/report',null,a)).status,200);assert.equal((await call('/report')).status,404);
  await call('/forget',{},a);await request('192.0.2.1',a,'www.lexbench.net');assert.match(await (await call('/scan',{},a)).text(),/free audit is used/);assert.equal(launches,1);
  const sameNetwork=await request('192.0.2.1');assert.match(await (await call('/scan',{},sameNetwork)).text(),/free audit is used/);
  const b=await request('192.0.2.2');assert.match(await (await call('/scan',{},b,'192.0.2.2')).text(),/cooling down/);
  db.exec('UPDATE counters SET last_scan=0');r=await call('/scan',{},b,'192.0.2.2');assert.match(await r.text(),/Completed/);assert.equal(launches,2);
  const c=await request('192.0.2.3');db.exec('UPDATE counters SET last_scan=0');fail=true;r=await call('/scan',{},c,'192.0.2.3');assert.match(await r.text(),/allowance was not used/);assert.equal(launches,3);db.exec('UPDATE counters SET last_scan=0');fail=false;r=await call('/scan',{},c,'192.0.2.3');assert.match(await r.text(),/Completed/);
  const d=await request('192.0.2.4',null,'example.com');assert.match(await (await call('/scan',{},d,'192.0.2.4')).text(),/not available/);
  db.exec('UPDATE counters SET scans=10,last_scan=0');const exhausted=await (await call('/',null,null,'192.0.2.5')).text();assert.match(exhausted,/Daily limit has been reached/);assert.doesNotMatch(exhausted,/action="\/request"/);assert.match(await (await call('/request',{host:'lexbench.net',authorized:'yes'},null,'192.0.2.5')).text(),/Daily limit has been reached/);assert.equal(launches,4);db.close();
});
