import {requestAllowed} from './core.js';
// The browser service enforces an exact-domain HTTP(S) allowlist; a second
// Playwright route limits methods, origin, paths and request count.
export async function scanPage(env,host,launch){
  const start=Date.now(); let browser,ctx,closed=false,blocked=0,failed=0,httpErrors=0,jsErrors=0,requests=0;
  const target=`https://${host}/`;
  const run=async()=>{
    browser=await launch(env.BROWSER,{guardrails:{allowedDomains:[host]}});
    if(closed){await browser.close();throw new Error('Scan timed out');}
    ctx=await browser.newContext({viewport:{width:1366,height:768},serviceWorkers:'block',acceptDownloads:false});
    await ctx.route('**/*',async route=>{
      const req=route.request(); requests++;
      if(requests>100 || Date.now()-start>35000 || !requestAllowed(req.url(),req.method(),host)){blocked++;return route.abort();}
      return route.continue();
    });
    if(typeof ctx.routeWebSocket==='function')await ctx.routeWebSocket('**/*',ws=>ws.close());
    else throw new Error('WebSocket blocking unavailable');
    const page=await ctx.newPage();
    page.on('pageerror',()=>jsErrors++); page.on('requestfailed',()=>failed++); page.on('response',r=>{if(r.status()>=400)httpErrors++;});
    const nav=await page.goto(target,{waitUntil:'domcontentloaded',timeout:20000});
    if(!nav||!requestAllowed(page.url(),'GET',host))throw new Error('Page redirected outside the approved website');
    const inspect=()=>page.evaluate(()=>{
      const q=(s)=>[...document.querySelectorAll(s)];
      const navigation=performance.getEntriesByType('navigation')[0];
      return {titlePresent:!!document.title.trim(),descriptionPresent:!!document.querySelector('meta[name=description]')?.content?.trim(),languagePresent:!!document.documentElement.lang,headings:q('h1').length,images:q('img').length,missingAlt:q('img:not([alt])').length,brokenImages:q('img').filter(i=>i.complete&&i.naturalWidth===0).length,unnamedButtons:q('button').filter(b=>!(b.textContent?.trim()||b.getAttribute('aria-label')||b.getAttribute('aria-labelledby')||b.title)).length,overflow:Math.max(0,document.documentElement.scrollWidth-innerWidth),viewportPresent:!!document.querySelector('meta[name=viewport]'),domReadyMs:Math.round(navigation?.domContentLoadedEventEnd||0)};
    });
    const desktop=await inspect();await page.setViewportSize({width:390,height:844});const mobile=await inspect();
    const headers=await nav.allHeaders();const findings=[];
    const add=(category,detail)=>findings.push({category,detail});
    if(!desktop.titlePresent)add('SEO','Missing page title');if(!desktop.descriptionPresent)add('SEO','Missing meta description');if(desktop.headings!==1)add('SEO',`Page has ${desktop.headings} H1 headings`);
    if(!desktop.languagePresent)add('Accessibility','Missing document language');if(desktop.missingAlt)add('Accessibility',`${desktop.missingAlt} images missing an alt attribute`);if(desktop.unnamedButtons)add('Accessibility',`${desktop.unnamedButtons} buttons may lack an accessible name`);
    if(desktop.brokenImages)add('Reliability',`${desktop.brokenImages} images did not load`);if(httpErrors)add('Reliability',`${httpErrors} HTTP error responses`);if(jsErrors)add('Reliability',`${jsErrors} uncaught browser exceptions`);
    if(mobile.overflow>1)add('Responsive',`Mobile horizontal overflow: ${mobile.overflow}px`);if(!mobile.viewportPresent)add('Responsive','Missing viewport meta tag');
    for(const header of ['content-security-policy','x-content-type-options','strict-transport-security','referrer-policy'])if(!headers[header])add('Security configuration',`Observed response lacks ${header}`);
    return {host,at:new Date().toISOString(),status:nav.status(),desktop,mobile,requests,blocked,failed,httpErrors,jsErrors,findings,limitations:['Single homepage; no login, form submission, crawling or vulnerability testing.','Third-party assets are blocked; missing assets and layout results may differ from a normal browser.','Accessibility checks are indicators, not WCAG conformity.','Timing reflects this synthetic navigation only.']};
  };
  let timer;try{return await Promise.race([run(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('Scan time limit exceeded')),40000);})]);}finally{closed=true;clearTimeout(timer);if(browser){try{await browser.close();}catch{}}}
}
