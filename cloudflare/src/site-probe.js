// Extra public requests are deliberately limited to two metadata files and
// four HEAD requests to visible, query-free, conventional same-origin links.
// All requests also pass through the established browser route guardrails.
export async function inspectPublicMetadata({origin:approvedOrigin,budgetMs=5000}){
  const output={robots:{state:'limited',detail:'Not requested.'},sitemap:{state:'limited',detail:'Not requested.'},links:{attempted:0,ok:0,errors:0,uncertain:0,examples:[]},stopped:false};
  if(location.origin!==approvedOrigin)return output;
  const deadline=Date.now()+Math.min(6000,Math.max(0,budgetMs));
  const stopped=()=>output.stopped||Date.now()+200>=deadline;
  const safePath=p=>/^\/(?:[a-z0-9][a-z0-9_-]{0,55}\/){0,3}[a-z0-9][a-z0-9_-]{0,55}\/?$/i.test(p)&&!/(?:^|[/_.-])(?:admin|api|auth|account|login|logout|signout|signin|delete|remove|reset|activate|deactivate|approve|reject|purchase|payment|checkout|cart|unsubscribe|subscribe|publish|submit|save|update|confirm|download|export|token|session|invoice|order|user|destroy)(?:[/_.-]|$)/i.test(p)&&!/[0-9]{7,}|[a-f0-9]{24,}/i.test(p);
  const request=async(path,method,body=false)=>{
    if(stopped())return {state:'limited',status:0};
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),Math.min(1400,Math.max(200,deadline-Date.now())));
    try{
      const response=await fetch(approvedOrigin+path,{method,credentials:'omit',redirect:'manual',cache:'no-store',signal:controller.signal});
      if([429,503].includes(response.status)){output.stopped=true;return {status:response.status,state:'limited'};}
      if(!body||response.status!==200)return {status:response.status,state:response.type==='opaqueredirect'?'redirect':'received'};
      if(!response.body)return {status:200,state:'limited'};
      const reader=response.body.getReader(),decoder=new TextDecoder(),chunks=[];let size=0;
      while(true){let {done,value}=await reader.read();if(done)break;size+=value.length;if(size>65536){await reader.cancel();return {status:200,state:'too-large'};}chunks.push(decoder.decode(value,{stream:true}));}
      return {status:200,state:'received',text:chunks.join('')+decoder.decode()};
    }catch{return {status:0,state:'limited'};}finally{clearTimeout(timer);}
  };
  const robots=await request('/robots.txt','GET',true);let allowExtra=false,disallow=[],delay=false,complex=false;
  if(robots.status===404||robots.status===410){output.robots={state:'review',detail:`robots.txt returned HTTP ${robots.status}; no file available at the standard location.`};allowExtra=true;}
  else if(robots.status===200&&robots.text!==undefined){
    const lines=robots.text.split(/\r?\n/).map(x=>x.split('#',1)[0].trim()).filter(Boolean),agents=lines.filter(x=>/^user-agent\s*:/i.test(x)).length,declared=lines.filter(x=>/^sitemap\s*:/i.test(x)).length;
    disallow=lines.filter(x=>/^disallow\s*:/i.test(x)).map(x=>x.slice(x.indexOf(':')+1).trim()).filter(Boolean);
    complex=disallow.some(x=>/[*$%?]/.test(x));delay=lines.some(x=>/^crawl-delay\s*:/i.test(x)&&Number(x.split(':')[1])>0);
    const html=/^\s*(?:<!doctype\s+html|<html|<head|<body)/i.test(robots.text),recognized=agents>0||declared>0||!lines.length;
    allowExtra=!html&&recognized&&!delay&&!complex;
    output.robots={state:!html&&recognized?'pass':'review',detail:html?'The robots.txt endpoint returned HTML instead of recognizable robots directives.':`${agents} user-agent declarations, ${disallow.length} non-empty disallow directives and ${declared} sitemap declarations. Extra link checks ${allowExtra?'respect all simple disallow prefixes':'skipped because directives, crawl delay or response require review'}.`};
  }else output.robots={state:'limited',detail:robots.status?`robots.txt returned HTTP ${robots.status}; additional requests skipped.`:'robots.txt unavailable, redirected or exceeded the observation budget; additional requests skipped.'};
  const permitted=path=>allowExtra&&!disallow.some(x=>path.startsWith(x));
  if(permitted('/sitemap.xml')&&!stopped()){
    const sitemap=await request('/sitemap.xml','GET',true);
    if(sitemap.status===404||sitemap.status===410)output.sitemap={state:'review',detail:`Standard sitemap.xml returned HTTP ${sitemap.status}; an alternate sitemap may exist.`};
    else if(sitemap.status===200&&sitemap.text!==undefined){
      if(/<!DOCTYPE|<!ENTITY/i.test(sitemap.text))output.sitemap={state:'review',detail:'XML contains declarations not processed by this bounded scan.'};
      else{const doc=new DOMParser().parseFromString(sitemap.text,'application/xml'),root=doc.documentElement.localName;
        if(doc.querySelector('parsererror')||!['urlset','sitemapindex'].includes(root))output.sitemap={state:'issue',detail:'Standard sitemap.xml is not a parseable sitemap URL set or index.'};
        else{const entries=Array.from(doc.getElementsByTagNameNS('*','loc')).slice(0,500),invalid=entries.filter(e=>{try{const u=new URL(e.textContent.trim());return u.origin!==approvedOrigin||!['https:','http:'].includes(u.protocol)||u.username||u.password;}catch{return true;}}).length;
          output.sitemap={state:invalid?'review':entries.length?'pass':'review',detail:`${root}: ${entries.length} location entries sampled; ${invalid} invalid or outside the homepage origin. Child sitemaps and listed URLs were not fetched.`};}}
    }else output.sitemap={state:'limited',detail:sitemap.status?`Sitemap returned HTTP ${sitemap.status} or exceeded the size/time limit.`:'Sitemap unavailable or redirected.'};
  }else output.sitemap={state:'limited',detail:'Sitemap request skipped by robots directives, rate limit or time budget.'};
  if(!allowExtra||stopped())return output;
  const candidates=new Set();for(const a of Array.from(document.querySelectorAll('nav a[href],main a[href],a[href]')).slice(0,600)){
    if(candidates.size>=4)break;const r=a.getBoundingClientRect();if(!r.width||!r.height||getComputedStyle(a).visibility!=='visible'||a.hasAttribute('download')||a.closest('[hidden],[aria-hidden="true"]'))continue;
    try{const u=new URL(a.getAttribute('href'),document.baseURI);if(u.origin===approvedOrigin&&!u.search&&!u.hash&&!u.username&&!u.password&&u.pathname!==location.pathname&&safePath(u.pathname)&&permitted(u.pathname))candidates.add(u.pathname);}catch{}
  }
  for(const path of candidates){if(stopped())break;output.links.attempted++;const r=await request(path,'HEAD');if(r.status>=200&&r.status<300)output.links.ok++;else if([404,410].includes(r.status)){output.links.errors++;output.links.examples.push(`HTTP ${r.status} HEAD - ${path}`);}else output.links.uncertain++;}
  return output;
}

export async function captureMobileEvidence(page,depth){
  if(!depth||typeof page.screenshot!=='function'||typeof page.locator!=='function')return null;
  try{
    const buffer=await page.screenshot({type:'jpeg',quality:42,animations:'disabled',timeout:2500,mask:[page.locator('input,select,textarea,[contenteditable="true"]')]});
    if(!buffer?.length||buffer.length>81920)return null;
    return {jpeg:Buffer.from(buffer).toString('base64'),width:depth.width,height:depth.height,markers:depth.markers.slice(0,12)};
  }catch{return null;}
}

export function appendSiteDepth(add,depth,probe,visual,restricted){
  if(depth?.rules){for(const c of depth.rules){const render=['UI/UX','Performance','Accessibility','Website quality'].includes(c.category);add(c.category==='UI/UX'?'Responsive layout':c.category,c.title,render&&restricted&&c.state==='pass'?'limited':render&&restricted&&c.state==='issue'?'review':c.state,c.detail,c.fix,c.evidence,c.priority);}}
  else add('Website quality','Additional website quality inspection','limited','Extended website analysis was unavailable.');
  add('Website quality','Mobile screenshot evidence',visual?'pass':'limited',visual?`One masked initial mobile viewport screenshot with ${visual.markers.length} potential defect markers. Offscreen issues may have no markers.`:'Screenshot unavailable or exceeded capture limits.');
  for(const [key,title] of [['robots','Robots.txt analysis'],['sitemap','Sitemap XML analysis']]){const r=probe?.[key];add('SEO',title,r?.state||'limited',r?.detail||'Skipped because the page was unavailable or the request budget was exhausted.',r?.state==='review'||r?.state==='issue'?'Review the standard metadata file and intended indexing configuration.':'');}
  const l=probe?.links;
  add('Reliability','Sampled internal link destinations',l?.errors?'review':l?.attempted&&l.ok===l.attempted?'pass':'limited',l?`${l.attempted} HEAD requests: ${l.ok} successful, ${l.errors} returned 404/410, ${l.uncertain} inconclusive. HEAD can differ from GET. Redirects, action paths, query links and external origins are not followed.`:'No link verification attempted.','Confirm HEAD failures manually with an authorized browser and fix broken destinations.',l?.examples||[]);
}
