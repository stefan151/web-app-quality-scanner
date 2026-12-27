import {requestAllowed} from './core.js';
import {buildReport} from './report.js';
import {inspectExpanded} from './expanded.js';
import {inspectWebsite} from './website.js';
import {inspectSiteDepth} from './site-depth.js';
import {captureMobileEvidence,inspectPublicMetadata} from './site-probe.js';

function safePath(raw){try{const u=new URL(raw);if(!['https:','http:'].includes(u.protocol))return '[non-web resource]';return `${u.hostname}${u.pathname.split('/').map(s=>s.length>64||/^[a-f0-9]{24,}$/i.test(s)?'[redacted]':s).join('/')}`.slice(0,220);}catch{return '[unknown resource]';}}

// Runs inside Chromium. No external libraries, remote scripts, or form actions.
export function inspectDocument(){
  const all=(s)=>Array.from(document.querySelectorAll(s));
  const selector=(el)=>{if(!el)return '(unknown element)';let current=el,parts=[];for(let i=0;i<4&&current&&current.nodeType===1;i++,current=current.parentElement){const tag=current.localName||'element';const id=current.id;if(id&&/^[a-z][a-z0-9_-]{0,35}$/i.test(id)&&!/[0-9]{7,}/.test(id)){parts.unshift(tag+'#'+CSS.escape(id));break;}let idx=1,prev=current.previousElementSibling;while(prev){if(prev.localName===tag)idx++;prev=prev.previousElementSibling;}parts.unshift(tag+':nth-of-type('+idx+')');}return parts.join(' > ').slice(0,220);};
  const summary=(nodes,label=selector)=>({count:nodes.length,examples:nodes.slice(0,8).map(label)});
  const present=el=>{if(!el)return false;const r=el.getBoundingClientRect(),s=getComputedStyle(el);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'&&!el.closest('[aria-hidden="true"], [hidden]');};
  const named=el=>!!(el.textContent?.trim()||el.getAttribute('aria-label')?.trim()||el.title?.trim()||el.getAttribute('aria-labelledby')?.trim().split(/\s+/).some(id=>document.getElementById(id)?.textContent?.trim())||Array.from(el.querySelectorAll('img[alt]')).some(img=>img.alt.trim())||(el instanceof HTMLInputElement&&['submit','button','reset'].includes(el.type)&&el.value));
  const images=all('img'),links=all('a[href]'),buttons=all('button,[role="button"],input[type="button"],input[type="submit"],input[type="reset"]');
  const controls=all('input:not([type="hidden"]):not([type="button"]):not([type="submit"]):not([type="reset"]):not([type="image"]),select,textarea').filter(present);
  const headings=all('h1,h2,h3,h4,h5,h6'),skips=[];let prev=0;for(const h of headings){const level=Number(h.localName.slice(1));if(prev&&level>prev+1)skips.push(h);prev=level;}
  const ids=new Map();for(const el of all('[id]'))if(el.id)ids.set(el.id,(ids.get(el.id)||[]).concat(el));
  const duplicateIds=Array.from(ids.values()).filter(v=>v.length>1);
  const fragments=links.filter(a=>{const href=a.getAttribute('href');if(!href?.startsWith('#')||href.length===1||href.startsWith('#:~:'))return false;try{const value=decodeURIComponent(href.slice(1));return !document.getElementById(value)&&!document.getElementsByName(value).length;}catch{return false;}});
  const brokenAria=all('[aria-labelledby],[aria-describedby]').filter(el=>['aria-labelledby','aria-describedby'].some(attr=>el.getAttribute(attr)?.trim().split(/\s+/).some(id=>id&&!document.getElementById(id))));
  const overflowExamples=[];for(const el of all('body *').slice(0,5000)){if(overflowExamples.length>=8)break;const r=el.getBoundingClientRect();if(r.width>0&&r.height>0&&r.right>innerWidth+2&&r.left<innerWidth&&getComputedStyle(el).position!=='fixed')overflowExamples.push(`${selector(el)} (${Math.round(r.width)} px wide, ${Math.round(r.right-innerWidth)} px past viewport)`);}
  const smallTargets=all('a[href],button,[role="button"],input[type="submit"]').filter(el=>{if(!present(el))return false;const r=el.getBoundingClientRect();return r.width<24||r.height<24;});
  const jsonLd=all('script[type="application/ld+json"]'),invalid=jsonLd.filter(el=>{try{JSON.parse(el.textContent);return false;}catch{return true;}});
  const canonical=document.querySelector('link[rel="canonical"]');let canonicalState='missing';if(canonical){try{const href=canonical.getAttribute('href');canonicalState=href&&['https:','http:'].includes(new URL(href,document.baseURI).protocol)?'valid':'invalid';}catch{canonicalState='invalid';}}
  const nav=performance.getEntriesByType('navigation')[0],resources=performance.getEntriesByType('resource'),fcp=performance.getEntriesByName('first-contentful-paint')[0];
  const path=(raw)=>{try{const u=new URL(raw,location.href);return `${u.hostname}${u.pathname.split('/').map(s=>s.length>64||/^[a-f0-9]{24,}$/i.test(s)?'[redacted]':s).join('/')}`.slice(0,170);}catch{return '[resource]';}};
  return {width:innerWidth,titlePresent:!!document.title.trim(),descriptionPresent:!!document.querySelector('meta[name="description"]')?.content?.trim(),languagePresent:!!document.documentElement.lang,headings:all('h1').length,headingExamples:all('h1').slice(0,8).map(selector),headingSkips:summary(skips),canonical:canonicalState,openGraph:!!document.querySelector('meta[property="og:title"]')?.content?.trim()&&!!document.querySelector('meta[property="og:description"]')?.content?.trim(),noindex:all('meta[name="robots"],meta[name="googlebot"]').some(el=>/\bnoindex\b/i.test(el.content||'')),jsonLd:{count:jsonLd.length,invalid:invalid.length,examples:invalid.slice(0,8).map(selector)},images:images.length,missingAlt:summary(images.filter(i=>!i.hasAttribute('alt'))),brokenImages:summary(images.filter(i=>i.complete&&i.naturalWidth===0&&!!(i.currentSrc||i.getAttribute('src'))),i=>`${selector(i)} — ${path(i.currentSrc||i.src)}`),unnamedButtons:summary(buttons.filter(b=>present(b)&&!named(b))),unnamedLinks:summary(links.filter(a=>present(a)&&!named(a))),unlabeledControls:summary(controls.filter(el=>!el.getAttribute('aria-label')?.trim()&&!el.getAttribute('aria-labelledby')?.trim().split(/\s+/).some(id=>document.getElementById(id)?.textContent?.trim())&&!Array.from(el.labels||[]).some(label=>label.textContent?.trim())&&!el.title?.trim())),positiveTabindex:summary(all('[tabindex]').filter(el=>Number(el.getAttribute('tabindex'))>0)),brokenAriaRefs:summary(brokenAria),brokenAnchors:summary(fragments),duplicateIds:summary(duplicateIds,group=>group.slice(0,3).map(selector).join(' / ')),overflow:Math.max(0,Math.max(document.documentElement.scrollWidth,document.body?.scrollWidth||0)-innerWidth),overflowExamples,smallTargets:summary(smallTargets,el=>{const r=el.getBoundingClientRect();return `${selector(el)} (${Math.round(r.width)} × ${Math.round(r.height)} px)`;}),viewportPresent:!!document.querySelector('meta[name="viewport"]'),domReadyMs:Math.round(nav?.domContentLoadedEventEnd||0),ttfbMs:Math.round(nav?.responseStart||0),fcpMs:Math.round(fcp?.startTime||0),resourceCount:resources.length,transferBytes:resources.reduce((sum,r)=>sum+(r.transferSize||0),nav?.transferSize||0),largeResources:resources.filter(r=>r.transferSize>250000).sort((a,b)=>b.transferSize-a.transferSize).slice(0,5).map(r=>`${path(r.name)} — ${Math.round(r.transferSize/1024)} KiB`)};
}

export async function scanPage(env,host,launch){
  const start=Date.now(),target=`https://${host}/`;let browser,ctx,closed=false;
  let stage='Browser startup';const diagnostics=[];
  const note=(stage,state,detail)=>{if(diagnostics.length<24)diagnostics.push({stage,state,detail});};
  const optional=async(label,action)=>{try{return await action();}catch(err){note(label,'unavailable',err?.name==='TimeoutError'?'Timed out within the scan budget.':'Browser observation failed; this check was not counted as passing.');return undefined;}};
  const network={blocked:0,failed:0,httpErrors:0,jsErrors:0,consoleErrors:0,requests:0,loadComplete:false,httpEvidence:[],failedEvidence:[],jsEvidence:[],consoleEvidence:[],assetResponses:0,uncachedAssets:0,uncompressedAssets:0,eligibleTextAssets:0,assetCacheEvidence:[],assetCompressionEvidence:[]};
  const blockedRequests=new WeakSet();const evidence=(list,item)=>{if(list.length<8&&!list.includes(item))list.push(item);};
  const run=async()=>{
    browser=await launch(env.BROWSER,{guardrails:{allowedDomains:[host]}});if(closed){await browser.close();throw Error('Scan timed out');}
    stage='Browser safety setup';
    ctx=await browser.newContext({viewport:{width:1366,height:768},serviceWorkers:'block',acceptDownloads:false});
    await ctx.route('**/*',async route=>{const req=route.request();network.requests++;if(network.rateLimited||network.requests>100||Date.now()-start>35000||!requestAllowed(req.url(),req.method(),host)){network.blocked++;blockedRequests.add(req);return route.abort();}return route.continue();});
    if(typeof ctx.routeWebSocket==='function')await ctx.routeWebSocket('**/*',ws=>ws.close());else throw Error('WebSocket blocking unavailable');
    const page=await ctx.newPage();
    page.on('pageerror',err=>{network.jsErrors++;evidence(network.jsEvidence,`${/^(TypeError|ReferenceError|SyntaxError|RangeError|EvalError|URIError)$/.test(err.name)?err.name:'JavaScript exception'} — homepage script`);});
    page.on('console',msg=>{if(msg.type()==='error'){network.consoleErrors++;const loc=msg.location();evidence(network.consoleEvidence,`${safePath(loc?.url||target)}${loc?.lineNumber>=0?':'+(loc.lineNumber+1):''} — console error`);}});
    page.on('requestfailed',req=>{if(!network.probing&&!blockedRequests.has(req)&&requestAllowed(req.url(),req.method(),host)){network.failed++;evidence(network.failedEvidence,`${safePath(req.url())} - ${req.resourceType()}`);}});
    page.on('response',r=>{
      if(r.status()===429)network.rateLimited=true;
      if(!network.probing&&r.status()>=400){network.httpErrors++;evidence(network.httpEvidence,`HTTP ${r.status()} - ${safePath(r.url())}`);}
      // Synchronous header view, no additional website requests or remote RPCs.
      if(!network.probing&&r.status()>=200&&r.status()<300&&typeof r.request==='function'&&typeof r.headers==='function')try{
        const type=r.request().resourceType(),h=r.headers();
        if(['script','stylesheet','image','font'].includes(type)&&h&&network.assetResponses<100){
          network.assetResponses++;
          if(!h['cache-control']){network.uncachedAssets++;evidence(network.assetCacheEvidence,safePath(r.url()));}
          if(['script','stylesheet'].includes(type)&&Number(h['content-length'])>=1024){network.eligibleTextAssets++;if(!h['content-encoding']){network.uncompressedAssets++;evidence(network.assetCompressionEvidence,safePath(r.url()));}}
        }
      }catch{if(!network.assetHeaderWarning){network.assetHeaderWarning=true;note('Asset headers','unavailable','Some browser response headers could not be inspected.');}}
    });
    stage='Homepage navigation';
    const nav=await page.goto(target,{waitUntil:'domcontentloaded',timeout:20000});if(!nav||!requestAllowed(page.url(),'GET',host))throw Error('Page redirected outside the approved website');
    if(typeof page.waitForLoadState==='function'){try{await page.waitForLoadState('load',{timeout:3000});network.loadComplete=true;}catch{note('Page load','limited','The load event was not observed within the allotted time.');}}
    stage='Desktop inspection';const desktop=await page.evaluate(inspectDocument);const expanded=await optional('Expanded performance and storefront inspection',()=>page.evaluate(inspectExpanded));
    stage='Mobile viewport setup';await page.setViewportSize({width:390,height:844});
    if(typeof page.waitForTimeout==='function')await page.waitForTimeout(250);
    stage='Mobile inspection';const mobile=await page.evaluate(inspectDocument);let depth,visual,probe;const website=await optional('Website accessibility and privacy inspection',()=>page.evaluate(inspectWebsite));
    if(nav.status()>=200&&nav.status()<300&&!network.rateLimited){
      depth=await optional('Website depth inspection',()=>page.evaluate(inspectSiteDepth));
      if(Date.now()-start<30000&&depth?.rules){visual=await captureMobileEvidence(page,depth);if(!visual)note('Mobile screenshot','limited','Masked screenshot unavailable or exceeded the capture size or time budget.');}else note('Mobile screenshot','limited','Screenshot skipped because of incomplete data or time budget.');
      network.renderBlocked=network.blocked;
      if(!network.rateLimited&&Date.now()-start<29500&&network.requests<94){
        network.probing=true;try{probe=await optional('Metadata and sampled link verification',()=>page.evaluate(inspectPublicMetadata,{origin:`https://${host}`,budgetMs:Math.min(5500,33500-(Date.now()-start))}));}finally{network.probing=false;}
      }else note('Metadata and sampled link verification','limited','Skipped due to the request/time budget or website rate limit.');
    }else note('Extended website inspection','limited','Homepage did not return a successful response or a rate limit was observed.');
    stage='Response header inspection';const headers=await nav.allHeaders();
    // Only flag presence/configuration, never retain cookie values or raw headers.
    let cookieHeaders=null;
    if(typeof nav.headerValues==='function')cookieHeaders=await optional('Cookie attribute inspection',()=>nav.headerValues('set-cookie'));
    const cookies=Array.isArray(cookieHeaders)?cookieHeaders.slice(0,100).map(v=>({secure:/;\s*secure(?:\s*;|\s*$)/i.test(v),httpOnly:/;\s*httponly(?:\s*;|\s*$)/i.test(v),sameSite:/;\s*samesite\s*=\s*(?:strict|lax|none)(?:\s*;|\s*$)/i.test(v),sameSiteNone:/;\s*samesite\s*=\s*none(?:\s*;|\s*$)/i.test(v)})):null;
    stage='Report generation';return buildReport({host,status:nav.status(),desktop,mobile,headers,network,expanded,cookies,website,depth,visual,probe,diagnostics});
  };
  let timer;try{return await Promise.race([run(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Scan time limit exceeded')),40000);})]);}catch(err){const failure=err instanceof Error?err:Error('Browser operation failed');failure.auditStage=stage;failure.auditCode=/quota|capacity|429/i.test(failure.message)?'BROWSER_CAPACITY':/timed?\s*out|time\s*limit|timeout/i.test(failure.message)?'TIME_LIMIT':'SCAN_FAILED';failure.auditDiagnostics=diagnostics.slice(0,24);throw failure;}finally{closed=true;clearTimeout(timer);if(browser){try{await browser.close();}catch{}}}
}
