from playwright.sync_api import Page

from .models import Finding, Severity, finding, safe_url

VIEWPORTS = {"desktop": (1440, 900), "tablet": (768, 1024), "mobile": (390, 844)}


def check_ui(page: Page, url: str, viewport: str, excluded_resources: set[str] | None = None) -> list[Finding]:
    info = page.evaluate("""() => {
      const visible=e=>{const r=e.getBoundingClientRect();return r.width>0&&r.height>0&&getComputedStyle(e).visibility==='visible'};
      const label=e=>e.id?'#'+CSS.escape(e.id):e.tagName.toLowerCase()+':nth-of-type('+([...e.parentElement.children].filter(x=>x.tagName===e.tagName).indexOf(e)+1)+')';
      return {width:innerWidth,scroll:Math.max(document.documentElement.scrollWidth,document.body?.scrollWidth||0),
       images:[...document.images].filter(e=>e.complete&&visible(e)).map(e=>{const r=e.getBoundingClientRect();let natural=e.naturalWidth/e.naturalHeight, drawn=r.width/r.height;return {selector:label(e),source:e.currentSrc||e.src,naturalWidth:e.naturalWidth,naturalHeight:e.naturalHeight,width:Math.round(r.width),height:Math.round(r.height),ratio:Math.max(drawn/natural,natural/drawn),fit:getComputedStyle(e).objectFit}}),
       taps:[...document.querySelectorAll('a[href],button,input:not([type=hidden]),select,textarea,[role=button]')].slice(0,500).filter(e=>visible(e)&&!e.matches(':disabled,[aria-disabled=true]')&&!e.closest('[aria-hidden=true],[inert]')).map(e=>{let r=e.getBoundingClientRect();return {selector:label(e),width:Math.round(r.width),height:Math.round(r.height)}}).filter(r=>r.width<44||r.height<44).slice(0,30),
       clipped:[...document.querySelectorAll('button,[role=button],a[href]')].slice(0,500).filter(e=>{
         if(!visible(e)||!e.innerText?.trim()||e.clientWidth<=0||e.closest('[aria-hidden=true],[inert]'))return false;
         const s=getComputedStyle(e);return ['hidden','clip'].includes(s.overflowX)&&s.textOverflow!=='ellipsis'&&e.scrollWidth>e.clientWidth+4;
       }).slice(0,20).map(e=>({selector:label(e),visible_px:e.clientWidth,content_px:e.scrollWidth}))};
    }""")
    result: list[Finding] = []

    def add(title: str, severity: Severity, desc: str, rec: str, evidence: dict) -> None:
        result.append(finding("UI/UX", severity, title, url, desc, rec, {"viewport": viewport, **evidence}))

    if info["scroll"] > info["width"] + 2:
        add(
            "Horizontal overflow",
            Severity.HIGH,
            "Content extends beyond the viewport.",
            "Constrain overflowing layout elements.",
            {"viewport_px": info["width"], "document_px": info["scroll"]},
        )
    for img in info["images"][:100]:
        img["source"] = safe_url(img["source"])
        if img["naturalWidth"] == 0:
            if img["source"] in (excluded_resources or set()):
                continue  # A policy-blocked image is not a confirmed website defect.
            img.pop("ratio", None)
            add(
                "Broken image",
                Severity.MEDIUM,
                "A visible, completed image has no intrinsic width.",
                "Correct the image URL or loading behavior.",
                img,
            )
        elif img["ratio"] and img["ratio"] > 1.8 and img["fit"] == "fill":
            add(
                "Image aspect ratio distortion",
                Severity.MEDIUM,
                "Rendered and intrinsic aspect ratios differ by more than 1.8x.",
                "Preserve the image aspect ratio or use an appropriate object-fit.",
                img,
            )
    if viewport == "mobile" and info["taps"]:
        add(
            "Small mobile tap targets",
            Severity.LOW,
            "Visible interactive elements are smaller than the suggested 44×44 CSS pixel target.",
            "Increase hit areas; validate applicable accessibility exceptions.",
            {"targets": info["taps"], "threshold_px": 44},
        )
    if info["clipped"]:
        add(
            "Potentially clipped interactive labels",
            Severity.MEDIUM,
            "Interactive elements have text and hidden horizontal overflow; the label may be cut off.",
            "Inspect the screenshot and allow labels to wrap or expand where necessary.",
            {"elements": info["clipped"]},
        )
    return result
