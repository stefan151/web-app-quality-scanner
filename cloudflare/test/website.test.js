import test from 'node:test';
import assert from 'node:assert/strict';
import {scanPage} from '../src/scan.js';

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
