/* Read-only browser observations. This function is serialized by Playwright,
 * so it must not rely on imports or outer-scope variables. */
export async function inspectExpanded(){
  const all=s=>Array.from(document.querySelectorAll(s)).slice(0,5000);
  const loc=el=>{
    const id=el.id;
    if(id&&/^[a-z][a-z0-9_-]{0,40}$/i.test(id)&&!/[0-9]{7,}/.test(id))return el.localName+'#'+CSS.escape(id);
    const parts=[];for(let e=el;e&&parts.length<4;e=e.parentElement){let n=1;for(let p=e.previousElementSibling;p;p=p.previousElementSibling)if(p.localName===e.localName)n++;parts.unshift(e.localName+':nth-of-type('+n+')');}
    return parts.join(' > ');
  };
  const observed=(items,label=loc)=>({count:items.length,examples:items.slice(0,8).map(label)});
  const visible=el=>{const r=el.getBoundingClientRect(),s=getComputedStyle(el);return r.width>0&&r.height>0&&s.visibility==='visible'&&!el.closest('[hidden],[aria-hidden="true"]');};
  const url=value=>{try{return new URL(value,document.baseURI);}catch{return null;}};
  const forms=all('form'),passwords=all('input[type=password]');
  const mixed=all('script[src],link[href][rel=stylesheet],img[src],iframe[src],video[src],audio[src],source[src]').filter(el=>url(el.getAttribute('src')||el.getAttribute('href'))?.protocol==='http:');
  const badAction=forms.filter(el=>url(el.getAttribute('action')||location.href)?.protocol==='http:');
  const getPassword=passwords.filter(el=>el.form&&el.form.method.toLowerCase()==='get');
  const extAction=forms.filter(el=>{const u=url(el.getAttribute('action')||location.href);return u&&/^https?:$/.test(u.protocol)&&u.origin!==location.origin;});
  const insecureBase=all('base[href]').filter(el=>url(el.getAttribute('href'))?.origin!==location.origin);
  const postForms=forms.filter(el=>el.method.toLowerCase()==='post');
  const csrfHintMissing=postForms.filter(el=>!Array.from(el.elements).some(o=>o.type==='hidden'&&/csrf|xsrf|authenticity.token|requestverificationtoken|nonce/i.test(o.name)));
  const security={postCount:postForms.length,csrfHintMissing:observed(csrfHintMissing),mixed:observed(mixed),badAction:observed(badAction),getPassword:observed(getPassword),externalAction:observed(extAction),externalBase:observed(insecureBase),formCount:forms.length,passwordCount:passwords.length};
  const links=all('a[href]'),cta=all('a[href],button,input[type=submit],[role=button]').filter(el=>visible(el)&&/\b(add to (?:cart|bag)|buy now|shop now|check\s*out|order now|get (?:a )?quote|request (?:a )?demo|book (?:a )?(?:demo|call)|start (?:a )?(?:free trial|trial)|subscribe now|purchase|view pricing)\b/i.test((el.getAttribute('aria-label')||el.textContent||el.value||'').trim().slice(0,140)));
  const shopify=!!window.Shopify||all('script[src],link[href]').some(el=>/cdn\.shopify\.com|\/cdn\/shop\/|shopifycloud|myshopify\.com/i.test(el.getAttribute('src')||el.getAttribute('href')||''));
  const cartForms=forms.filter(el=>/\/cart\/add(?:\.js)?\/?$/i.test(url(el.getAttribute('action')||'')?.pathname||''));
  const products=[];let schemaCapped=false;
  function walk(o,depth=0){if(!o||typeof o!=='object'||depth>7||products.length>=50)return;if(Array.isArray(o)){for(const v of o.slice(0,100))walk(v,depth+1);return;}if([o['@type']].flat().some(t=>typeof t==='string'&&/(^|\/)Product$/i.test(t)))products.push(o);for(const key of ['@graph','mainEntity','itemListElement','item','hasVariant'])walk(o[key],depth+1);}
  for(const script of all('script[type="application/ld+json"]').slice(0,30)){if((script.textContent||'').length>250000){schemaCapped=true;continue;}try{walk(JSON.parse(script.textContent));}catch{}}
  const offerList=products.flatMap(p=>[p.offers].flat().filter(o=>o&&typeof o==='object')).slice(0,100);
  const pricedOffers=offerList.filter(o=>o.price!=null||o.lowPrice!=null).length;
  const rangedOffers=offerList.filter(o=>o.lowPrice!=null&&o.highPrice!=null).length;
  const badPrice=offerList.filter(o=>{const v=o.price??o.lowPrice;if(v===undefined||v===null)return false;return String(v).trim()===''||!Number.isFinite(Number(v))||Number(v)<0;});
  const missingCurrency=offerList.filter(o=>(o.price!=null||o.lowPrice!=null)&&!(/^[A-Z]{3}$/.test(String(o.priceCurrency||''))));
  const reversedRange=offerList.filter(o=>o.lowPrice!=null&&o.highPrice!=null&&Number.isFinite(Number(o.lowPrice))&&Number.isFinite(Number(o.highPrice))&&Number(o.lowPrice)>Number(o.highPrice));
  const productLinks=links.filter(el=>/\/products?\/[^/]+/i.test(url(el.getAttribute('href'))?.pathname||''));
  const cartLinks=links.filter(el=>/\/(cart|checkout)(?:\/|$)/i.test(url(el.getAttribute('href'))?.pathname||''));
  const qty=all('input[name="quantity"],input[name*="[quantity]"],input.quantity__input').filter(el=>visible(el)&&!el.disabled&&!el.readOnly);
  const quantities=[];
  const detachedInput=el=>{const clone=document.createElement('input');for(const attr of ['type','min','max','step','pattern','required','multiple','minlength','maxlength'])if(el.hasAttribute(attr))clone.setAttribute(attr,el.getAttribute(attr));return clone;};
  const quantityTest=(el,value)=>{const clone=detachedInput(el);clone.value=String(value);return clone.validity.valid;};
  for(const el of qty.slice(0,50)){
    const failures=[];if(quantityTest(el,-1))failures.push('negative quantity accepted by native constraints');if(quantityTest(el,0))failures.push('zero accepted by native constraints');if(quantityTest(el,1.5))failures.push('fractional quantity accepted by native constraints');
    if(el.max!==''&&Number.isFinite(Number(el.max))&&quantityTest(el,Number(el.max)+1))failures.push('above declared maximum accepted');
    if(el.min!==''&&el.max!==''&&Number(el.min)>Number(el.max))failures.push('minimum exceeds maximum');
    if(failures.length)quantities.push(loc(el)+' — '+failures.join('; '));
  }
  const variants=all('select[name="id"],select[name^="options["],select[name*="variant"]').filter(el=>visible(el)&&!el.disabled);
  const badVariants=variants.filter(el=>!Array.from(el.options).some(o=>!o.disabled&&!o.closest('optgroup[disabled]')&&o.value.trim()));
  const duplicates=variants.filter(el=>{const v=Array.from(el.options).filter(o=>!o.disabled&&o.value.trim()).map(o=>o.value);return new Set(v).size!==v.length;});
  const email=all('input[type=email],input[name=email]').filter(el=>visible(el)&&!el.disabled&&!el.readOnly);
  const badEmail=email.filter(el=>{const clone=detachedInput(el);clone.value='invalid-email';return clone.validity.valid;});
  const dummyCta=cta.filter(el=>el.localName==='a'&&['','#'].includes((el.getAttribute('href')||'').trim()));
  const brokenCta=cta.filter(el=>{if(el.localName!=='a')return false;const h=el.getAttribute('href');if(!h?.startsWith('#')||h==='#'||h.toLowerCase()==='#top'||h.startsWith('#:~:'))return false;try{return !document.getElementById(decodeURIComponent(h.slice(1)))&&!document.getElementsByName(decodeURIComponent(h.slice(1))).length;}catch{return false;}});
  const commerce={type:shopify?'Shopify':products.length||cartForms.length||productLinks.length?'Storefront':cta.length?'Sales page':'Not detected',products:products.length,offers:offerList.length,pricedOffers,rangedOffers,productLinks:productLinks.length,cartLinks:cartLinks.length,cartForms:cartForms.length,ctaCount:cta.length,quantityCount:qty.length,variantCount:variants.length,emailCount:email.length,schemaCapped,badPrice:badPrice.length,missingCurrency:missingCurrency.length,reversedRange:reversedRange.length,quantityIssues:observed(quantities,x=>x),badVariants:observed(badVariants),duplicateVariants:observed(duplicates),badEmail:observed(badEmail),dummyCta:observed(dummyCta),brokenCta:observed(brokenCta)};
  // Buffered browser observations, not field data or a Lighthouse run.
  const entries=async type=>{if(!globalThis.PerformanceObserver?.supportedEntryTypes?.includes(type))return null;let list=[];let observer;try{observer=new PerformanceObserver(l=>list.push(...l.getEntries()));observer.observe({type,buffered:true});await new Promise(r=>setTimeout(r,60));list.push(...observer.takeRecords());return list;}catch{return null;}finally{observer?.disconnect();}};
  const [lcps,shifts,longTasks]=await Promise.all([entries('largest-contentful-paint'),entries('layout-shift'),entries('longtask')]);
  let cls=null;if(shifts){cls=0;let start=-Infinity,last=-Infinity,total=0;for(const e of shifts.filter(x=>!x.hadRecentInput).sort((a,b)=>a.startTime-b.startTime)){if(e.startTime-last>1000||e.startTime-start>5000){start=e.startTime;total=0;}last=e.startTime;total+=e.value;cls=Math.max(cls,total);}}
  const lcp=lcps?.at(-1);const nav=performance.getEntriesByType('navigation')[0];
  const perf={lcpMs:lcp?Math.round(lcp.startTime):null,cls:cls===null?null:Math.round(cls*1000)/1000,longTasks:longTasks?.length??null,blockingMs:longTasks?Math.round(longTasks.reduce((n,e)=>n+Math.max(0,e.duration-50),0)):null,loadMs:nav?.loadEventEnd>0?Math.round(nav.loadEventEnd):null,domElements:document.getElementsByTagName('*').length,imagesWithoutSize:observed(all('img').filter(el=>visible(el)&&!(el.hasAttribute('width')&&el.hasAttribute('height'))&&getComputedStyle(el).aspectRatio==='auto'))};
  return {security,commerce,perf};
}
