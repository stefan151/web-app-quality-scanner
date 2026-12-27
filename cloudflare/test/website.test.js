import test from 'node:test';
import assert from 'node:assert/strict';
import {scanPage} from '../src/scan.js';
import {captureMobileEvidence} from '../src/site-probe.js';
import {buildReport} from '../src/report.js';

test('observed 429 prevents more routed requests and is reported even without DOM observations',async()=>{
  let routeHandler,respond,closed=false,continued=0,aborted=0;
  const request={url:()=> 'https://lexbench.net/asset.css',method:()=> 'GET'};
  const route={request:()=>request,continue:async()=>{continued++;},abort:async()=>{aborted++;}};
  const page={on:(name,fn)=>{if(name==='response')respond=fn;},url:()=> 'https://lexbench.net/',
    goto:async()=>{await routeHandler(route);respond({status:()=>429,url:request.url});await routeHandler(route);return {status:()=>200,allHeaders:async()=>({})};},
    waitForLoadState:async()=>{},evaluate:async()=>({width:390,overflow:0,headings:1}),setViewportSize:async()=>{}};
  const launch=async()=>({close:async()=>{closed=true;},newContext:async()=>({route:async(_,fn)=>{routeHandler=fn;},routeWebSocket:async()=>{},newPage:async()=>page})});
  const report=await scanPage({BROWSER:{}},'lexbench.net',launch);
  assert.equal(continued,1);assert.equal(aborted,1);assert.ok(closed);assert.equal(report.blocked,1);
  assert.equal(report.checks.find(c=>c.title==='Website rate limit encountered').state,'review');
  assert.equal(report.checks.find(c=>c.title==='Extended website inspection').state,'limited');
  assert.equal(report.renderRestricted,true);
});

test('non-successful homepage does not generate misleading content passes or missing-metadata defects',()=>{
  const r=buildReport({host:'lexbench.net',status:503,desktop:{},mobile:{},network:{requests:1,blocked:0,httpErrors:1,loadComplete:true},headers:{}});
  assert.equal(r.summary.issue,1);assert.equal(r.summary.pass,0);assert.equal(r.summary.limited,1);
  assert.ok(r.timings.every(t=>t.state==='limited'));assert.ok(r.diagnostics.some(d=>d.detail.includes('HTTP 503')));
});

test('public screenshot is masked, bounded and gracefully unavailable on capture failure',async()=>{
  let options;const page={locator:s=>({selector:s}),screenshot:async o=>{options=o;return Buffer.from([255,216,255,217]);}};
  const depth={width:390,height:844,markers:[]};
  const result=await captureMobileEvidence(page,depth);
  assert.equal(result.width,390);assert.match(options.mask[0].selector,/input,select,textarea/);assert.equal(options.type,'jpeg');
  page.screenshot=async()=>Buffer.alloc(81921);assert.equal(await captureMobileEvidence(page,depth),null);
  page.screenshot=async()=>{throw Error('unavailable');};assert.equal(await captureMobileEvidence(page,depth),null);
});

test('optional browser inspection failures produce safe diagnostics and a usable report',async()=>{
  let closed=false;
  const page={on:()=>{},url:()=> 'https://lexbench.net/',goto:async()=>({status:()=>200,allHeaders:async()=>({}),headerValues:async()=>{throw Error('private-cookie-value');}}),waitForLoadState:async()=>{},setViewportSize:async()=>{},evaluate:async fn=>{if(fn.name!=='inspectDocument')throw Error('private-token-value');return {width:390,overflow:0,headings:1};}};
  const launch=async()=>({close:async()=>{closed=true;},newContext:async()=>({route:async()=>{},routeWebSocket:async()=>{},newPage:async()=>page})});
  const report=await scanPage({BROWSER:{}},'lexbench.net',launch);
  assert.ok(closed);assert.ok(report.diagnostics.length>=4);
  assert.ok(report.diagnostics.some(d=>d.stage==='Website depth inspection'&&d.state==='unavailable'));
  assert.equal(report.checks.find(c=>c.title==='Additional website quality inspection').state,'limited');
  assert.doesNotMatch(JSON.stringify(report),/private-token-value|private-cookie-value/);
});
