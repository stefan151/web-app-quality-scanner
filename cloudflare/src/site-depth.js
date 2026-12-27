/* Shared, read-only browser inspection. Does not navigate, submit, click, or fetch. */
export function inspectSiteDepth(){
  const cap=800,all=s=>Array.from(document.querySelectorAll(s)).slice(0,cap);
  const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility==='visible'&&s.display!=='none'&&!e.closest('[hidden],[aria-hidden="true"]');};
  const loc=e=>{let p=[];for(let x=e;x&&x.nodeType===1&&p.length<4;x=x.parentElement){let n=1;for(let y=x.previousElementSibling;y;y=y.previousElementSibling)if(y.localName===x.localName)n++;p.unshift(`${x.localName}:nth-of-type(${n})`);}return p.join(' > ');};
  const label=e=>(e.getAttribute('aria-label')||e.getAttribute('title')||e.innerText||e.textContent||'').trim();
  const url=v=>{try{return new URL(v,document.baseURI);}catch{return null;}};
  const rules=[],markers=[];
  const markElements=(items,title,state)=>{for(const e of items.slice(0,5)){
    const r=e.getBoundingClientRect(),left=Math.max(0,r.left),top=Math.max(0,r.top),right=Math.min(innerWidth,r.right),bottom=Math.min(innerHeight,r.bottom);
    if(right-left>=4&&bottom-top>=4&&markers.length<12)markers.push({x:Math.round(left),y:Math.round(top),w:Math.round(right-left),h:Math.round(bottom-top),label:title,state});
  }};
  const add=(category,title,state,detail,fix='',evidence=[],priority='medium')=>rules.push({category,title,state,detail,fix,evidence:evidence.slice(0,5),priority});
  const rule=(cat,title,items,applicable,good,bad,fix,state='review',mark=false)=>{
    if(!applicable){add(cat,title,'limited','No applicable elements were sampled.');return;}
    add(cat,title,items.length?state:'pass',items.length?`${items.length} ${bad}`:good,items.length?fix:'',items.slice(0,5).map(loc));
    if(mark)markElements(items,title,state);
  };
  const links=all('a[href]').filter(visible),navs=all('nav,[role="navigation"]').filter(visible);
  const navLinks=links.filter(e=>e.closest('nav,[role="navigation"]'));
  const internal=links.filter(e=>{const u=url(e.getAttribute('href'));return u&&u.origin===location.origin&&/^https?:$/.test(u.protocol);});
  const external=links.filter(e=>{const u=url(e.getAttribute('href'));return u&&u.origin!==location.origin&&/^https?:$/.test(u.protocol);});
  add('Website quality','Navigation structure',navs.length?'pass':'review',`${navs.length} visible navigation landmarks, ${navLinks.length} links within navigation, ${internal.length} same-origin and ${external.length} external web links sampled.`,navs.length?'':'Consider a semantic navigation landmark if this page contains site navigation.');
  rule('Accessibility','Distinct navigation landmark names',navs.length>1?navs.filter(e=>!e.getAttribute('aria-label')?.trim()&&!e.getAttribute('aria-labelledby')?.trim()):[],navs.length>1,'Sampled navigation landmarks have explicit labels.','navigation landmarks lack explicit names; their purpose may be ambiguous.','Give different navigation regions meaningful accessible names.');
  rule('Accessibility','Generic link text',links.filter(e=>/^(click here|read more|learn more|more|here)$/i.test(label(e))),links.length>0,'No generic-only visible link labels in the sample.','links have generic-only names; surrounding context may clarify them.','Use descriptive link names or verify context is available to assistive technologies.');
  const tables=all('table').filter(visible);
  rule('Accessibility','Table header structure',tables.filter(e=>e.querySelectorAll('tr').length>1&&!e.querySelector('th,[role="columnheader"],[role="rowheader"]')&&e.getAttribute('role')!=='presentation'&&e.getAttribute('role')!=='none'),tables.length>0,'Sampled tables contain headers or mark themselves as presentational.','tables with multiple rows have no identifiable header cells; layout tables may be intentional.','Use table headers for data tables and semantic layout for non-data content.');
  const aria=all('[aria-expanded],[aria-pressed],[aria-selected],[aria-checked]');
  rule('Accessibility','ARIA state values',aria.filter(e=>[['aria-expanded',['true','false','undefined']],['aria-selected',['true','false','undefined']],['aria-pressed',['true','false','mixed','undefined']],['aria-checked',['true','false','mixed','undefined']]].some(([attr,values])=>e.hasAttribute(attr)&&!values.includes(e.getAttribute(attr).trim().toLowerCase()))),aria.length>0,'Sampled ARIA state values are recognized.','elements have unrecognized ARIA state values.','Use valid ARIA state tokens appropriate to the element role.','issue',true);
  const refs=all('[aria-controls]');
  rule('Accessibility','ARIA control references',refs.filter(e=>e.getAttribute('aria-controls').trim().split(/\s+/).some(id=>id&&!document.getElementById(id))),refs.length>0,'Sampled aria-controls targets exist.','elements reference missing control targets; some dynamic controls may create targets later.','Check aria-controls targets and their creation timing.');
  const images=all('img').filter(visible),loaded=images.filter(e=>e.complete&&e.naturalWidth>0);
  markElements(images.filter(e=>!e.hasAttribute('alt')),'Missing image alternative text','issue');
  markElements(images.filter(e=>e.complete&&e.naturalWidth===0&&!!(e.currentSrc||e.getAttribute('src'))),'Image failed to render','review');
  rule('UI/UX','Distorted image aspect ratios',loaded.filter(e=>{const r=e.getBoundingClientRect(),a=r.width/r.height,b=e.naturalWidth/e.naturalHeight;return getComputedStyle(e).objectFit==='fill'&&r.width>20&&r.height>20&&Math.max(a/b,b/a)>1.8;}),loaded.length>0,'No substantially stretched loaded image observed.','loaded images appear stretched relative to intrinsic aspect ratio.','Preserve the intrinsic aspect ratio or choose object-fit.', 'review',true);
  rule('Performance','Offscreen eager image candidates',images.filter(e=>{const r=e.getBoundingClientRect();return r.top>innerHeight*1.5&&r.width*r.height>40000&&e.loading!=='lazy';}),images.length>0,'No large far-below-fold eager image candidates in the sample.','large below-fold images lack lazy loading; measure actual loading impact.','Consider lazy loading noncritical below-fold images.');
  rule('Performance','Responsive image source candidates',loaded.filter(e=>{const r=e.getBoundingClientRect();return e.naturalWidth>=1000&&e.naturalWidth>r.width*3&&r.width>=48&&!e.srcset&&!e.closest('picture')?.querySelector('source[srcset]');}),loaded.length>0,'No substantially oversized single-source image candidates among loaded images.','large images lack srcset or picture sources and may transfer excessive pixels.','Provide appropriately sized sources for different viewport widths and pixel densities.');
  let fontRules=0,noDisplay=0,sheetsSkipped=0;for(const sheet of Array.from(document.styleSheets).slice(0,40)){
    try{const rs=Array.from(sheet.cssRules).slice(0,500);for(const r of rs)if(r.constructor?.name==='CSSFontFaceRule'){fontRules++;if(!r.style.getPropertyValue('font-display').trim()||r.style.getPropertyValue('font-display').trim()==='auto')noDisplay++;}}catch{sheetsSkipped++;}
  }
  add('Performance','Web font display policy',!fontRules?'limited':noDisplay?'review':sheetsSkipped?'limited':'pass',`${fontRules} accessible top-level @font-face rules sampled; ${noDisplay} use automatic font-display behavior; ${sheetsSkipped} stylesheet(s) unreadable. Nested or cross-origin rules are not fully inspected.`,noDisplay?'Consider font-display: swap or optional where appropriate.':'');
  const fonts=performance.getEntriesByType('resource').filter(r=>/\.(?:woff2?|ttf|otf)(?:[?#]|$)/i.test(r.name)).slice(0,100),fontBytes=fonts.reduce((n,r)=>n+(r.transferSize||0),0);
  add('Performance','Observed font resource weight',!fonts.length||!fontBytes?'limited':fontBytes>200*1024?'review':'pass',`${fonts.length} font resource timing entries; ${Math.round(fontBytes/1024)} KiB observed transferred. Cached or blocked fonts may be missing. 200 KiB is a screening budget.`,fontBytes>200*1024?'Subset fonts, prefer WOFF2 and avoid unused variants.':'');
  const preloads=all('link[rel~="preload" i][as="font" i]');
  rule('Performance','Font preload cross-origin mode',preloads.filter(e=>!e.hasAttribute('crossorigin')||e.getAttribute('crossorigin')==='use-credentials'),preloads.length>0,'Sampled font preload declarations use anonymous CORS.','font preloads do not declare anonymous CORS and may be fetched twice.','Use crossorigin on font preloads when appropriate.');
  const forms=all('form').filter(visible),formFields=forms.flatMap(f=>Array.from(f.elements).slice(0,100)).filter(e=>visible(e)&&!e.disabled&&!e.readOnly&&['input','textarea','select'].includes(e.localName)&&!['hidden','button','submit','reset','image','checkbox','radio','file'].includes(e.type));
  const emailFields=formFields.filter(e=>e.type==='email'||/email/i.test(e.name||'')||e.autocomplete==='email');
  rule('Website quality','Contact email field semantics',emailFields.filter(e=>e.type!=='email'),emailFields.length>0,'Sampled contact/newsletter email fields use type=email.','email-like fields do not use type=email; custom validation may apply.','Use type=email when expecting an email address and validate server-side.');
  const required=formFields.filter(e=>e.required);
  rule('Accessibility','Required field communication',required.filter(e=>!e.getAttribute('aria-required')&&!Array.from(e.labels||[]).some(l=>/\*|\brequired\b/i.test(l.textContent||''))),required.length>0,'Sampled required fields include an explicit required label or ARIA signal.','required fields have no recognizable required indicator in their associated label; native semantics still apply.','Communicate which fields are required visually and accessibly.');
  const requiredLabels=formFields.filter(e=>Array.from(e.labels||[]).some(l=>/\brequired\b|\*/i.test(l.textContent||'')));
  rule('Website quality','Required field semantics',requiredLabels.filter(e=>!e.required&&e.getAttribute('aria-required')!=='true'),requiredLabels.length>0,'Sampled visibly required fields have native or ARIA required semantics.','fields marked required in labels lack native/ARIA required semantics.','Add required constraints as appropriate; confirm server-side validation.');
  const nativeRequired=required.filter(e=>['input','textarea'].includes(e.localName));
  rule('Website quality','Required field empty-input validation',nativeRequired.filter(e=>{const clone=document.createElement(e.localName);if(e.localName==='input')clone.type=e.type;clone.required=true;clone.value='';return clone.validity.valid;}),nativeRequired.length>0,'Sampled detached required text-like controls reject empty values.','required controls accept an empty value in detached native validation.','Verify required constraints and server-side validation in staging.');
  rule('Website quality','Form validation opt-out',forms.filter(e=>e.noValidate),forms.length>0,'Sampled forms do not opt out of native validation.','forms declare novalidate; custom validation may be fine.','Verify empty, invalid and boundary inputs in an authorized staging environment.');
  const calls=all('a[href],button,[role="button"],input[type="submit"]').filter(e=>visible(e)&&/\b(contact|get (?:a )?quote|request (?:a )?demo|book (?:a )?(?:call|demo)|start (?:a )?(?:trial|free trial)|sign up|buy now|shop now|subscribe|add to cart|learn more|get started)\b/i.test(label(e)));
  const above=calls.filter(e=>{const r=e.getBoundingClientRect();return r.top<innerHeight&&r.bottom>0;});
  add('Website quality','Landing-page action visibility',!calls.length?'limited':above.length?'pass':'review',`${calls.length} English-language CTA signals; ${above.length} intersect the initial viewport. Not a conversion measurement.`,calls.length&&!above.length?'Review if the primary action should be visible earlier.':'');
  const contact=links.some(e=>{const h=e.getAttribute('href')||'';return /^(mailto:|tel:)/i.test(h)||/\b(contact|support|get in touch)\b/i.test(label(e));});
  const privacy=links.some(e=>/\b(privacy|data protection|cookie policy)\b/i.test(label(e)));
  add('Website quality','Contact and privacy navigation signals',contact&&privacy?'pass':'review',`Contact/support link ${contact?'observed':'not recognized'}; privacy link ${privacy?'observed':'not recognized'} (English-language heuristics; not a legal assessment).`,contact&&privacy?'':'Review whether visitors can find relevant contact and privacy information.');
  const signatures=new Set(),markup=all('script[src],link[href],meta[name="generator" i]').map(e=>e.getAttribute('src')||e.getAttribute('href')||e.getAttribute('content')||'').join('\n').slice(0,100000);
  for(const [name,re] of [['WordPress',/wp-content|wp-includes|wordpress/i],['WooCommerce',/woocommerce/i],['Shopify',/cdn\.shopify\.com|\/cdn\/shop\/|shopifycloud/i],['Webflow',/webflow/i],['Wix',/wixstatic|wix\.com/i],['Squarespace',/squarespace/i],['Next.js',/\/_next\//i],['Nuxt',/\/_nuxt\//i],['Drupal',/\/sites\/default\/files|drupal/i]])if(re.test(markup))signatures.add(name);
  if(document.querySelector('script#__NEXT_DATA__'))signatures.add('Next.js');if(document.querySelector('[data-wf-page]'))signatures.add('Webflow');
  add('Website quality','Website technology signals',signatures.size?'pass':'limited',signatures.size?`Markup signals: ${Array.from(signatures).join(', ')}. Detection is heuristic; versions are not inferred.`:'No supported technology signature detected in sampled markup.');
  // A marker for clipped controls is visual evidence, not a new duplicate rule.
  for(const e of all('a[href],button,[role="button"]').filter(e=>visible(e)&&e.clientWidth>0&&['hidden','clip'].includes(getComputedStyle(e).overflowX)&&e.scrollWidth>e.clientWidth+4).slice(0,4)){
    const r=e.getBoundingClientRect(),left=Math.max(0,r.left),top=Math.max(0,r.top),right=Math.min(innerWidth,r.right),bottom=Math.min(innerHeight,r.bottom);
    if(right-left>=4&&bottom-top>=4&&markers.length<12)markers.push({x:Math.round(left),y:Math.round(top),w:Math.round(right-left),h:Math.round(bottom-top),label:'Potentially clipped control',state:'review'});
  }
  markElements(all('body *').filter(e=>{if(!visible(e))return false;const r=e.getBoundingClientRect();return r.left>=0&&r.left<innerWidth&&r.right>innerWidth+3&&getComputedStyle(e).position!=='fixed';}).slice(0,3),'Potential horizontal overflow','review');
  if(innerWidth<=480)markElements(all('a[href],button,[role="button"]').filter(e=>{if(!visible(e))return false;const r=e.getBoundingClientRect();return r.width<24||r.height<24;}).slice(0,3),'Small mobile touch target','review');
  return {rules,markers,width:innerWidth,height:innerHeight};
}
