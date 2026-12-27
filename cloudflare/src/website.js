// Website-specific observations on the existing mobile viewport. No navigation,
// clicks, submissions, requests, or reads of form values are performed here.
export function inspectWebsite(){
  const limit=1000;
  const nodes=s=>Array.from(document.querySelectorAll(s)).slice(0,limit);
  const locationOf=el=>{
    const parts=[];for(let e=el;e&&e.nodeType===1&&parts.length<4;e=e.parentElement){let n=1;for(let p=e.previousElementSibling;p;p=p.previousElementSibling)if(p.localName===e.localName)n++;parts.unshift(`${e.localName}:nth-of-type(${n})`);}return parts.join(' > ');
  };
  const summary=(list,reason=locationOf)=>({count:list.length,examples:list.slice(0,5).map(reason)});
  const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility==='visible'&&s.display!=='none'&&!e.closest('[hidden],[aria-hidden="true"]');};
  const name=e=>!!(e.textContent?.trim()||e.getAttribute('aria-label')?.trim()||e.getAttribute('title')?.trim()||e.getAttribute('aria-labelledby')?.trim().split(/\s+/).some(id=>document.getElementById(id)?.textContent?.trim())||Array.from(e.querySelectorAll('img[alt]')).some(i=>i.alt.trim()));
  const url=raw=>{try{return new URL(raw,document.baseURI);}catch{return null;}};
  const web=u=>u&&['https:','http:'].includes(u.protocol);
  const external=u=>web(u)&&u.origin!==location.origin;
  const canonical=nodes('link[rel~="canonical" i]');
  const alternate=nodes('link[rel~="alternate" i][hreflang]');
  const hreflangs=new Map();
  for(const e of alternate){const lang=e.getAttribute('hreflang').trim().toLowerCase();if(lang){const list=hreflangs.get(lang)||[];list.push(e);hreflangs.set(lang,list);}}
  const conflicting=Array.from(hreflangs.values()).filter(group=>new Set(group.map(e=>url(e.getAttribute('href')||'')?.href)).size>1);
  const desc=document.querySelector('meta[name="description" i]');
  const social=nodes('meta[property="og:title"],meta[property="og:description"],meta[property="og:type"]');
  const validCanonicals=canonical.filter(e=>e.getAttribute('href')?.trim()&&web(url(e.getAttribute('href'))));
  const seo={titleLength:document.title.trim().length,descriptionLength:desc?.content.trim().length||0,canonicals:canonical.length,canonicalValid:validCanonicals.length,canonicalElsewhere:summary(validCanonicals.filter(e=>{const u=url(e.getAttribute('href'));return u.origin!==location.origin||u.pathname!==location.pathname;})),alternateCount:alternate.length,alternateInvalid:summary(alternate.filter(e=>!e.getAttribute('hreflang')?.trim()||!e.getAttribute('href')?.trim()||!web(url(e.getAttribute('href'))))),alternateConflicts:summary(conflicting,g=>locationOf(g[0])),socialCount:social.length,socialImage:nodes('meta[property="og:image"]').some(e=>e.content.trim()&&web(url(e.content)))};
  const headings=nodes('h1,h2,h3,h4,h5,h6,[role="heading"]').filter(visible);
  const mains=nodes('main,[role="main"]').filter(visible),frames=nodes('iframe').filter(visible);
  const tabCandidates=nodes('a[href],button,input,select,textarea,[tabindex],[contenteditable="true"]').filter(e=>e.tabIndex>=0&&!e.matches(':disabled')&&!e.closest('[inert],[hidden]'));
  const hiddenFocus=tabCandidates.filter(e=>e.closest('[aria-hidden="true"]')&&getComputedStyle(e).visibility==='visible'&&e.getBoundingClientRect().width>0&&e.getBoundingClientRect().height>0);
  const viewport=document.querySelector('meta[name="viewport" i]')?.content||'';
  const zoomRestricted=/(?:^|[,;\s])user-scalable\s*=\s*(?:no|0)(?:[,;\s]|$)/i.test(viewport)||Array.from(viewport.matchAll(/(?:^|[,;\s])maximum-scale\s*=\s*([\d.]+)/gi)).some(m=>Number(m[1])<2);
  // Deliberately conservative contrast screening for simple, opaque text and
  // solid backgrounds only. Gradients, images, overlays, alpha and shadow are
  // excluded or not verified; this is NOT a WCAG conformance test.
  const rgb=value=>{const m=String(value).match(/^rgba?\(\s*(\d+(?:\.\d+)?)[, ]+\s*(\d+(?:\.\d+)?)[, ]+\s*(\d+(?:\.\d+)?)(?:\s*[,/]\s*(\d+(?:\.\d+)?))?\s*\)$/);return m?[+m[1],+m[2],+m[3],m[4]===undefined?1:+m[4]]:null;};
  const luminance=c=>c.slice(0,3).map(x=>{const v=x/255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;}).reduce((n,x,i)=>n+x*[.2126,.7152,.0722][i],0);
  const textCandidates=nodes('p,span,a,button,label,li,h1,h2,h3,h4,h5,h6,td,th,small,strong,em,div').filter(e=>e.childElementCount===0&&e.textContent?.trim()&&visible(e));
  const contrast={eligible:0,skipped:0,issues:{count:0,examples:[]}};
  for(const e of textCandidates.slice(0,180)){
    const s=getComputedStyle(e),fg=rgb(s.color);let bg=null,complex=!fg||fg[3]!==1||s.textShadow!=='none';
    for(let p=e;p&&p.nodeType===1;p=p.parentElement){const x=getComputedStyle(p),c=rgb(x.backgroundColor);if(x.opacity!=='1'||x.backgroundImage!=='none'||x.filter!=='none'||x.mixBlendMode!=='normal'||x.backdropFilter&&x.backdropFilter!=='none'){complex=true;break;}if(!bg&&c?.[3]===1)bg=c;else if(!bg&&c&&c[3]>0){complex=true;break;}}
    if(complex||!bg){contrast.skipped++;continue;}
    contrast.eligible++;const a=luminance(fg),b=luminance(bg),ratio=(Math.max(a,b)+.05)/(Math.min(a,b)+.05),size=parseFloat(s.fontSize),bold=parseInt(s.fontWeight,10)>=700,threshold=size>=24||size>=18.667&&bold?3:4.5;
    if(ratio<threshold){contrast.issues.count++;if(contrast.issues.examples.length<5)contrast.issues.examples.push(`${locationOf(e)} - ${ratio.toFixed(2)}:1 (target ${threshold}:1)`);}
  }
  const a11y={headings:headings.length,emptyHeadings:summary(headings.filter(e=>!name(e))),mainCount:mains.length,frames:frames.length,untitledFrames:summary(frames.filter(e=>!e.title.trim()&&!name(e))),hiddenFocus:summary(hiddenFocus),focusCandidates:tabCandidates.length,zoomRestricted,contrast};
  const anchors=nodes('a[href]').filter(visible),forms=nodes('form').filter(visible);
  const controls=nodes('input[type="email" i],input[name="email" i],input[autocomplete="email" i]').filter(e=>visible(e)&&!e.disabled&&!e.readOnly);
  const emailIssues=controls.filter(e=>{const clone=document.createElement('input');for(const key of ['type','pattern','required','multiple'])if(e.hasAttribute(key))clone.setAttribute(key,e.getAttribute(key));clone.value='not-an-email';return clone.validity.valid;});
  const actionable=nodes('button,a[href],[role="button"]').filter(visible);
  const clipped=actionable.filter(e=>{const s=getComputedStyle(e);return ['hidden','clip'].includes(s.overflowX)&&e.clientWidth>0&&e.scrollWidth>e.clientWidth+3||['hidden','clip'].includes(s.overflowY)&&e.clientHeight>0&&e.scrollHeight>e.clientHeight+3;});
  const ux={links:anchors.length,placeholders:summary(anchors.filter(e=>['','#'].includes(e.getAttribute('href').trim()))),forms:forms.length,emailControls:controls.length,emailIssues:summary(emailIssues),controls:actionable.length,clipped:summary(clipped),noSubmit:summary(forms.filter(e=>!Array.from(e.elements).some(c=>!c.disabled&&['submit','image'].includes(c.type))))};
  const images=nodes('img').filter(e=>visible(e)&&e.complete&&e.naturalWidth>0);
  const oversized=images.filter(e=>{const r=e.getBoundingClientRect();return r.width>=32&&r.height>=32&&e.naturalWidth>r.width*3&&e.naturalHeight>r.height*3&&e.naturalWidth*e.naturalHeight>250000;});
  const lazyNearTop=images.filter(e=>{const r=e.getBoundingClientRect();return e.loading==='lazy'&&r.top>=0&&r.top<innerHeight&&r.width*r.height>=40000;});
  const blockers=nodes('head script[src]').filter(e=>!e.async&&!e.defer&&!['module','application/ld+json'].includes(e.type.toLowerCase())&&(!e.type||/javascript|ecmascript/i.test(e.type)));
  const perf={images:images.length,oversized:summary(oversized,e=>`${locationOf(e)} - intrinsic ${e.naturalWidth} x ${e.naturalHeight}, displayed ${Math.round(e.getBoundingClientRect().width)} x ${Math.round(e.getBoundingClientRect().height)}`),lazyNearTop:summary(lazyNearTop),blockingScripts:summary(blockers)};
  const resources=nodes('script[src],iframe[src],link[rel~="stylesheet" i][href],img[src]');
  const ext=resources.filter(e=>external(url(e.getAttribute('src')||e.getAttribute('href'))));
  const extScripts=ext.filter(e=>e.localName==='script');
  // Consent heuristics are based on controls in a visible, cookie-related
  // dialog/banner only. No acceptance/rejection, storage mutation or legal claim.
  const banners=nodes('[role="dialog"],[role="alertdialog"],[id*="cookie" i],[class*="cookie" i],[id*="consent" i],[class*="consent" i]').filter(e=>visible(e)&&/\b(cookies?|consent|tracking|privacy)\b/i.test((e.innerText||e.textContent||'').slice(0,2000))&&e.querySelector('button,a,[role="button"],input[type="button"]'));
  const candidates=banners.flatMap(e=>Array.from(e.querySelectorAll('button,a,[role="button"],input[type="button"]')).slice(0,30)).slice(0,120).filter(visible);
  const consent={banner:banners.length>0,accept:false,reject:false,preferences:false};
  for(const e of candidates){const label=(e.getAttribute('aria-label')||e.textContent||'').trim().slice(0,100);if(/\b(accept all|allow all|agree|accept cookies)\b/i.test(label))consent.accept=true;if(/\b(reject all|decline all|deny all|necessary only|essential only|reject cookies)\b/i.test(label))consent.reject=true;if(/\b(preferences|settings|customi[sz]e|manage cookies)\b/i.test(label))consent.preferences=true;}
  let cookies=null,storage=null;try{cookies=document.cookie?document.cookie.split(';').length:0;}catch{}try{storage=localStorage.length;}catch{}
  const privacy={externalReferences:ext.length,externalScripts:extScripts.length,missingIntegrity:summary(extScripts.filter(e=>!e.integrity.trim())),explicitOpener:summary(anchors.filter(e=>e.target==='_blank'&&e.relList.contains('opener')&&!e.relList.contains('noopener')&&!e.relList.contains('noreferrer'))),consent,cookies,storage};
  return {seo,a11y,ux,perf,privacy};
}

// Runs in the Worker; only bounded counts and structural evidence are retained.
export function websiteChecks(add,w,restricted,headers={},network={}){
  if(network.rateLimited)add('Reliability','Website rate limit encountered','review','An HTTP 429 response was observed. Further requests were blocked and coverage may be incomplete.','Respect the website’s rate limit; retry only when permitted.');
  if(!w?.seo||!w?.a11y||!w?.ux||!w?.perf||!w?.privacy){add('Website quality','Extended website inspection','limited','Additional website observations were unavailable.');return;}
  const rule=(category,title,x,applicable,good,bad,fix,{state='issue',priority='medium',render=false}={})=>{
    if(!applicable)return add(category,title,'limited','No applicable elements were observed in the sample.');
    if(x.count)return add(category,title,render&&restricted?'review':state,`${x.count} ${bad}`,fix,x.examples,priority);
    add(category,title,render&&restricted?'limited':'pass',good);
  };
  const info=(category,title,condition,good,bad,fix)=>add(category,title,condition?'pass':'review',condition?good:bad,condition?'':fix);
  const s=w.seo,a=w.a11y,u=w.ux,p=w.perf,v=w.privacy;
  info('SEO','Title length',s.titleLength>=15&&s.titleLength<=65,`${s.titleLength} characters; within the LexBench screening range (15–65).`,`${s.titleLength} characters; review title clarity and search snippet length. These are heuristic targets, not ranking rules.`,'Write a concise, descriptive title.');
  if(s.descriptionLength)info('SEO','Description length',s.descriptionLength>=70&&s.descriptionLength<=160,`${s.descriptionLength} characters; within the screening range (70–160).`,`${s.descriptionLength} characters; review snippet length (heuristic).`,'Use a useful description rather than padding text.');
  if(s.canonicals>1)add('SEO','Multiple canonical declarations','issue',`${s.canonicals} canonical links declared.`,'Use one intended canonical URL.',['head link[rel~="canonical"]']);else if(s.canonicals===1)add('SEO','Canonical uniqueness','pass','One canonical link declared.');
  rule('SEO','Canonical destination',s.canonicalElsewhere,s.canonicalValid>0,'Canonical target is on the current origin and path. Query variants are not assessed.','canonical link(s) point to another origin or path; this can be intentional.','Confirm that search engines should index the declared destination rather than this page.',{state:'review'});
  rule('SEO','Language alternate links',s.alternateInvalid,s.alternateCount>0,'Sampled language alternate links declare an HTTP(S) destination and language.','alternate language link(s) lack a language or valid web URL.','Correct hreflang markup; destination availability is not tested.');
  rule('SEO','Conflicting language alternates',s.alternateConflicts,s.alternateCount>0,'No language code mapped to multiple distinct URLs in the sample.','language code(s) map to multiple destinations.','Use one intended URL per language/region code.');
  if(s.socialCount)info('SEO','Social preview image',s.socialImage,'An HTTP(S) Open Graph image reference was found.','No valid Open Graph image reference found.','Provide an appropriate og:image URL.');
  const indexing=/(?:^|[\s,:])(?:noindex|none)(?:$|[\s,;])/i.test(String(headers['x-robots-tag']||''));
  add('SEO','HTTP indexing directive',indexing?'review':'pass',indexing?'An X-Robots-Tag noindex/none directive was observed; it may be intentional.':'No noindex/none directive observed in the homepage X-Robots-Tag.','Confirm indexing intentions.');
  rule('Accessibility','Empty headings',a.emptyHeadings,a.headings>0,'Sampled visible headings have detectable names.','visible heading(s) lack detectable text or accessible name.','Provide meaningful heading text.');
  add('Accessibility','Main landmark',a.mainCount===1?'pass':'review',`${a.mainCount} visible main landmarks found.`,a.mainCount===1?'':'Use one main landmark for the page’s principal content.');
  rule('Accessibility','Embedded frame titles',a.untitledFrames,a.frames>0,'Sampled visible frames have detectable names.','visible embedded frame(s) may lack a descriptive name.','Add a meaningful title or accessible name to each frame.');
  rule('Accessibility','Focusable content hidden from assistive technology',a.hiddenFocus,a.focusCandidates>0,'No potentially focusable descendants of aria-hidden found in the sample.','potentially focusable elements are inside aria-hidden content.','Keep interactive controls out of aria-hidden content; verify keyboard focus.',{state:'review'});
  add('Accessibility','Mobile zoom',a.zoomRestricted?'review':'pass',a.zoomRestricted?'Viewport metadata may restrict zoom.':'No user-scalable=no or maximum-scale below 2 observed.','Avoid restricting user zoom.');
  const c=a.contrast;
  add('Accessibility','Sampled text contrast',c.issues.count?'review':!c.eligible||restricted?'limited':'pass',`${c.eligible} simple text elements measured; ${c.issues.count} below the applicable 4.5:1/3:1 screening ratio; ${c.skipped} complex or unresolved samples excluded. Visual backgrounds and overlays may change actual contrast.`,c.issues.count?'Improve text/background contrast and verify in a normal browser.':'',c.issues.examples);
  rule('Website quality','Placeholder navigation links',u.placeholders,u.links>0,'No empty/hash-only destinations among sampled visible links.','visible link(s) use an empty or hash-only destination; scripts may handle them.','Confirm navigation or use a real button for actions.',{state:'review'});
  rule('Website quality','Contact and newsletter email validation',u.emailIssues,u.emailControls>0,'Sampled detached email controls reject a malformed address.','email field(s) accept malformed input in detached native validation.','Use appropriate native constraints and verify server-side validation in staging.',{state:'review'});
  rule('Website quality','Form submission controls',u.noSubmit,u.forms>0,'Each sampled visible form contains an enabled native submit control.','form(s) lack an enabled native submit control; script handlers or intentional states may apply.','Verify users can submit via keyboard and pointer.',{state:'review'});
  rule('Responsive layout','Potentially clipped mobile controls',u.clipped,u.controls>0,'No clipped overflow observed in sampled mobile controls.','mobile interactive control(s) have overflow clipped; inspect labels or icons.','Ensure controls fit the mobile viewport and remain readable.',{state:'review',render:true});
  rule('Performance','Oversized image dimensions',p.oversized,p.images>0,'No substantially over-dimensioned images among the sampled loaded images.','loaded image(s) have intrinsic dimensions over three times their displayed dimensions; consider device pixel ratio.','Serve responsive image sizes with srcset/sizes and suitable compression.',{state:'review',render:true});
  rule('Performance','Large above-fold lazy images',p.lazyNearTop,p.images>0,'No sampled large above-fold image is marked lazy.','large above-fold image(s) declare lazy loading and may delay visible content.','Avoid lazy loading the actual LCP/hero image; verify its priority.',{state:'review',render:true});
  rule('Performance','Potential parser-blocking head scripts',p.blockingScripts,true,'No classic external head scripts without async/defer observed in the sample.','classic external head script(s) lack async/defer; they may block parsing.','Defer noncritical scripts where compatible.',{state:'review'});
  rule('Security & privacy','Third-party script integrity',v.missingIntegrity,v.externalScripts>0,'Sampled external scripts declare integrity metadata; enforcement was not tested.','external script(s) lack integrity metadata; some dynamic providers cannot use SRI.','Review third-party dependencies and use SRI where appropriate.',{state:'review'});
  rule('Security & privacy','Explicit external-window opener access',v.explicitOpener,u.links>0,'No sampled links explicitly opt into opener access.','link(s) explicitly opt into opener access for a new tab.','Remove rel=opener unless it is intentionally required.',{state:'review'});
  add('Privacy & consent','Third-party resource references',v.externalReferences?'review':'pass',`${v.externalReferences} cross-origin resource references in sampled markup, including ${v.externalScripts} scripts. References are not proof of tracking or execution.`,v.externalReferences?'Review vendors, purpose and consent requirements.':'');
  const consent=v.consent;
  add('Privacy & consent','Cookie choice controls',!consent.banner?'limited':consent.accept&&consent.reject?'pass':'review',!consent.banner?'No recognizable visible cookie/consent panel detected. This does not establish whether consent is needed.':`Heuristic English-language consent controls: accept all ${consent.accept?'detected':'not detected'}, reject all ${consent.reject?'detected':'not detected'}, preferences ${consent.preferences?'detected':'not detected'}. No interaction or consent enforcement test was performed.`,consent.banner&&!consent.reject?'Confirm that applicable non-essential choices can be declined easily.':'');
  add('Privacy & consent','Initial browser storage','limited',`Before any scanner interaction: ${v.cookies??'unavailable'} script-readable cookies; ${v.storage??'unavailable'} local storage entries. HttpOnly cookies and storage purposes are not evaluated. No cookie or storage values retained.`);
}
