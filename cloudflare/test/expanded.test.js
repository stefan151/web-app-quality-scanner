import test from 'node:test';
import assert from 'node:assert/strict';
import {timingSpecs,rate,timingResults} from '../src/timing.js';
import {buildReport} from '../src/report.js';
import {show} from '../src/ui.js';

test('performance labels include clear boundaries, unavailable values, and zero CLS',()=>{
  for(const spec of timingSpecs){
    assert.equal(rate(spec.good,spec).label,'Good');
    assert.equal(rate((spec.good+spec.poor)/2,spec).label,'Needs improvement');
    assert.equal(rate(spec.poor+(spec.unit?1:0.001),spec).label,'Poor');
    assert.equal(rate(null,spec).label,'Unavailable');
  }
  assert.equal(rate(0,timingSpecs.find(s=>s.key==='cls')).label,'Good');
  assert.equal(rate(0,timingSpecs.find(s=>s.key==='ttfbMs')).label,'Unavailable');
  assert.deepEqual(timingResults({ttfbMs:216,domReadyMs:628,fcpMs:676}).slice(0,3).map(t=>t.label),['Good','Good','Good']);
});

test('restricted run differentiates findings, review and limits; store and security evidence',async()=>{
  const summary=(count,examples=[])=>({count,examples});
  const d={width:1366,titlePresent:true,descriptionPresent:true,languagePresent:true,headings:1,viewportPresent:true,overflow:0,ttfbMs:216,domReadyMs:628,fcpMs:676,missingAlt:summary(1,['img#hero'])};
  const security={mixed:summary(1,['img#mixed']),badAction:summary(1,['form#unsafe']),getPassword:summary(1,['input#password']),externalAction:summary(1,['form#unsafe']),externalBase:summary(0),formCount:1,passwordCount:1};
  const commerce={type:'Shopify',products:1,offers:1,productLinks:2,cartLinks:1,cartForms:1,ctaCount:1,quantityCount:1,variantCount:1,emailCount:1,quantityIssues:summary(1,['input#quantity']),badVariants:summary(1,['select#variant']),duplicateVariants:summary(0),badEmail:summary(1,['input#email']),dummyCta:summary(0),brokenCta:summary(1,['a#buy']),badPrice:1,missingCurrency:1,reversedRange:1};
  const perf={lcpMs:5000,cls:0.3,longTasks:2,blockingMs:500,domElements:1700,imagesWithoutSize:summary(1,['img#hero'])};
  const network={requests:12,blocked:1,httpErrors:0,failed:0,jsErrors:0,consoleErrors:0,loadComplete:true,httpEvidence:[],failedEvidence:[],jsEvidence:[],consoleEvidence:[]};
  const r=buildReport({host:'lexbench.net',status:200,desktop:d,mobile:{...d,width:390},headers:{'content-security-policy':"default-src *",'strict-transport-security':'max-age=0','x-content-type-options':'bad'},network,expanded:{security,commerce,perf},cookies:[{secure:false,httpOnly:false,sameSite:true,sameSiteNone:true}]});
  const state=title=>r.checks.find(c=>c.title===title)?.state;
  assert.equal(state('HTTP resource errors'),'limited');
  assert.equal(state('Time to first byte'),'limited');assert.equal(r.timings[0].label,'Good');
  assert.equal(state('Largest contentful paint'),'review');assert.equal(r.timings.find(t=>t.key==='lcpMs').label,'Poor');
  assert.equal(state('HTTPS enforcement (HSTS)'),'issue');assert.equal(state('Content Security Policy'),'review');
  assert.equal(state('Password sent in URL'),'issue');assert.equal(state('Cookie transport flags'),'review');
  assert.equal(state('Offer price format'),'issue');assert.equal(state('Quantity boundary validation'),'review');assert.equal(state('Cart and checkout transactions'),'limited');
  assert.equal(Object.values(r.summary).reduce((a,b)=>a+b),r.checks.length);
  const html=await show({host:r.host,status:'complete',report:JSON.stringify(r)},{APPROVED_HOSTS:'lexbench.net'}).text();
  for(const text of ['Zero findings does not mean every check passed','Limited / not tested','Page type: Shopify','216 ms','628 ms','676 ms','Poor','Restricted browser result','img#mixed','input#quantity'])assert.ok(html.includes(text),text);
});
