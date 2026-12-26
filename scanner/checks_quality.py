"""DOM-only checks for defects and review indicators; no browser interactions."""

from playwright.sync_api import Page

from .models import Finding, Severity, finding, safe_url

DOM_CHECKS = r"""() => {
  const selector = e => {
    const parts = [];
    while (e?.nodeType === 1 && parts.length < 6) {
      if (e.id && document.getElementById(e.id) === e) {
        parts.unshift('#' + CSS.escape(e.id)); break;
      }
      const index = e.parentElement ? [...e.parentElement.children].filter(x => x.localName === e.localName).indexOf(e)+1 : 1;
      parts.unshift(e.localName + ':nth-of-type(' + index + ')');
      e = e.parentElement;
    }
    return parts.join(' > ').slice(0, 180);
  };
  const visible = e => {
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility === 'visible' && !e.closest('[aria-hidden=true],[inert],[hidden]');
  };
  const textName = e => (e.innerText || '').trim() || (e.matches('img,input[type=image]') ? e.alt || '' : '') ||
    [...e.querySelectorAll('img[alt],svg title,[aria-label]')].slice(0,30).some(n=>
      !n.closest('[aria-hidden=true],[hidden]') && (n.getAttribute('alt')?.trim() || n.getAttribute('aria-label')?.trim() || (n.localName==='title' && n.textContent.trim())));
  const hasName = e => !!(
    e.getAttribute('aria-label')?.trim() || e.getAttribute('title')?.trim() ||
    (e.getAttribute('aria-labelledby') || '').split(/\s+/).some(id => document.getElementById(id)?.textContent.trim()) ||
    textName(e) || [...(e.labels || [])].some(l=>l.textContent.trim()) ||
    (e.matches('input[type=button],input[type=submit],input[type=reset]') && (e.value.trim() || e.type !== 'button')) ||
    ['::before','::after'].some(p=>!['none','normal','""',"''"].includes(getComputedStyle(e,p).content))
  );
  const controls = [...document.querySelectorAll('button,a[href],[role=button],[role=link],input[type=button],input[type=submit],input[type=reset],input[type=image]')].slice(0,500);
  const unnamed = controls.filter(e=>visible(e) && !e.matches(':disabled,[aria-disabled=true]') && !hasName(e)).slice(0,20).map(selector);
  const positiveTabindex = [...document.querySelectorAll('[tabindex]')].slice(0,500).filter(e=>visible(e)&&e.tabIndex>0).slice(0,20).map(e=>({selector:selector(e),tabindex:e.tabIndex}));
  const fragments = [];
  for (const a of [...document.querySelectorAll('a[href]')].slice(0,500)) {
    let target;
    try {target=new URL(a.href);} catch {continue;}
    if (!visible(a) || !target.hash || target.hash === '#' || target.hash.includes(':~:') ||
      target.origin !== location.origin || target.pathname !== location.pathname || target.search !== location.search) continue;
    let id;
    try {id=decodeURIComponent(target.hash.slice(1));} catch {continue;}
    if (id.toLowerCase()==='top' || !id || document.getElementById(id) || [...document.getElementsByName(id)].some(e=>e.localName==='a')) continue;
    fragments.push({selector:selector(a),fragment_length:id.length});
    if (fragments.length>=20) break;
  }
  const canonicals=[...document.querySelectorAll('head link[rel~=canonical i]')].slice(0,20).map(e=>e.getAttribute('href') || '');
  const noindex=[...document.querySelectorAll('meta[name=robots i],meta[name=googlebot i]')].some(e=>/(^|[\s,])(noindex|none)([\s,]|$)/i.test(e.content));
  const invalidJsonLd=[];
  for(const e of [...document.querySelectorAll('script[type="application/ld+json" i]')].slice(0,30)) {
    if(e.textContent.length>250000) continue;
    try { JSON.parse(e.textContent); } catch { invalidJsonLd.push(selector(e)); }
  }
  const color = value => {
    const match = value.match(/^rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\)$/);
    return match ? {rgb:match.slice(1,4).map(Number),alpha:match[4]===undefined?1:Number(match[4])} : null;
  };
  const lum = rgb => rgb.map(c=>{const s=c/255;return s<=0.04045?s/12.92:((s+0.055)/1.055)**2.4;}).reduce((v,c,i)=>v+c*[0.2126,0.7152,0.0722][i],0);
  const contrast=[];
  for(const e of [...document.querySelectorAll('p,span,label,button,a,h1,h2,h3,h4,h5,h6,li')].slice(0,600)) {
    if(!visible(e)||e.children.length||!e.textContent.trim()||e.matches(':disabled,[aria-disabled=true]'))continue;
    const style=getComputedStyle(e), fg=color(style.color), bg=color(style.backgroundColor);
    // Only inspect a directly painted solid background. Gradients, inherited backgrounds and transparency need manual review.
    if(!fg||!bg||fg.alpha!==1||bg.alpha!==1||style.textShadow!=='none'||style.backgroundClip==='text')continue;
    let simple=true;
    for(let n=e;n;n=n.parentElement){const s=getComputedStyle(n);if(s.opacity!=='1'||s.filter!=='none'||s.mixBlendMode!=='normal'||s.backgroundImage!=='none'||s.backdropFilter!=='none'){simple=false;break;}}
    if(!simple)continue;
    const size=parseFloat(style.fontSize), bold=parseInt(style.fontWeight,10)>=700;
    const minimum=size>=24||(size>=18.6667&&bold)?3:4.5;
    const l1=lum(fg.rgb),l2=lum(bg.rgb),ratio=(Math.max(l1,l2)+0.05)/(Math.min(l1,l2)+0.05);
    if(ratio<minimum)contrast.push({selector:selector(e),foreground:style.color,background:style.backgroundColor,ratio:Math.round(ratio*100)/100,minimum,font_px:size});
    if(contrast.length>=20)break;
  }
  return {unnamed,positiveTabindex,fragments,canonicals,noindex,invalidJsonLd,contrast,
    viewport:!!document.querySelector('head meta[name=viewport i]')?.content.trim()};
}"""


def check_quality(page: Page, url: str, headers: dict[str, str]) -> list[Finding]:
    data = page.evaluate(DOM_CHECKS)
    result: list[Finding] = []

    for key, category, severity, title, description, recommendation in (
        (
            "unnamed",
            "Accessibility",
            Severity.MEDIUM,
            "Interactive elements without a recognized name",
            "Visible buttons or links have no recognized accessible-name source in the DOM.",
            "Provide descriptive visible text or an accessible name; verify with assistive technology.",
        ),
        (
            "positiveTabindex",
            "Accessibility",
            Severity.LOW,
            "Positive tabindex values",
            "Positive tabindex can change the natural keyboard focus sequence.",
            "Use natural DOM order and test keyboard navigation.",
        ),
        (
            "fragments",
            "Reliability",
            Severity.MEDIUM,
            "Missing in-page link destinations",
            "Visible same-document links reference IDs or named anchors not found in the rendered DOM. Client-side routing may be intentional.",
            "Check the target anchor or verify the intended client-side behavior.",
        ),
        (
            "invalidJsonLd",
            "SEO",
            Severity.MEDIUM,
            "Invalid JSON-LD syntax",
            "Structured data scripts could not be parsed as JSON.",
            "Correct the JSON syntax and validate the structured data separately.",
        ),
        (
            "contrast",
            "Accessibility",
            Severity.MEDIUM,
            "Potential low text contrast",
            "Computed foreground and solid background colors fall below the text contrast threshold. Overlays and rendering effects require manual review.",
            "Adjust colors to achieve the applicable contrast ratio and verify visually.",
        ),
    ):
        if data[key]:
            result.append(finding(category, severity, title, url, description, recommendation, {"elements": data[key]}))

    if not data["viewport"]:
        result.append(
            finding(
                "UI/UX",
                Severity.LOW,
                "Missing viewport metadata",
                url,
                "No non-empty viewport declaration was found.",
                "Declare an appropriate mobile viewport and test on a real mobile browser.",
                {"selector": "head meta[name=viewport]"},
            )
        )
    if len(data["canonicals"]) > 1:
        result.append(
            finding(
                "SEO",
                Severity.LOW,
                "Multiple canonical declarations",
                url,
                "More than one canonical link was observed.",
                "Declare a single intended canonical URL.",
                {"count": len(data["canonicals"]), "canonical_urls": [safe_url(value) for value in data["canonicals"]]},
            )
        )
    # A noindex directive can be entirely intentional. Never count it as a failed check.
    robots = headers.get("x-robots-tag", "").lower().replace(",", " ").replace(":", " ").split()
    if data["noindex"] or {"noindex", "none"}.intersection(robots):
        result.append(
            finding(
                "SEO",
                Severity.INFO,
                "Indexing restricted by page directive",
                url,
                "A robots meta tag or response header contains noindex or none.",
                "Confirm whether this page is intended to appear in search results.",
                {"meta_noindex": data["noindex"], "header_noindex": bool({"noindex", "none"}.intersection(robots))},
            )
        )
    return result
