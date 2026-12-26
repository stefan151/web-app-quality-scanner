from playwright.sync_api import Page

from .models import Finding, Severity, finding


def check_a11y_seo(page: Page, url: str) -> list[Finding]:
    d = page.evaluate("""() => {const sel=e=>e.tagName.toLowerCase()+(e.id?'#'+e.id:'');
      const named=e=>!!(e.getAttribute('aria-label')?.trim() || e.getAttribute('title')?.trim() || (e.getAttribute('aria-labelledby')||'').split(/\\s+/).some(id=>document.getElementById(id)?.textContent.trim()) || [...(e.labels||[])].some(l=>l.textContent.trim()) || (['submit','reset','button'].includes(e.type)&&e.value.trim()) || (e.type==='image'&&e.alt.trim()));
      return {lang:document.documentElement.getAttribute('lang'),alt:[...document.querySelectorAll('img:not([alt])')].map(sel).slice(0,30),
      unlabeled:[...document.querySelectorAll('input:not([type=hidden]),select,textarea')].filter(e=>!named(e)).map(sel).slice(0,30),
      headings:[...document.querySelectorAll('h1,h2,h3,h4,h5,h6')].map(e=>Number(e.tagName[1])),
      titles:[...document.querySelectorAll('title')].map(e=>e.textContent.trim().slice(0,200)),
      description:!!document.querySelector('meta[name=description i]')?.content.trim(),
      canonical:!!document.querySelector('link[rel=canonical i]')?.getAttribute('href')?.trim(),
      og:['og:title','og:description','og:image','og:url'].filter(p=>!document.querySelector('meta[property="'+p+'"]')?.content.trim())};}""")
    out: list[Finding] = []

    def add(cat: str, title: str, severity: Severity, desc: str, rec: str, proof: dict) -> None:
        out.append(finding(cat, severity, title, url, desc, rec, proof))

    if not (d["lang"] or "").strip():
        add(
            "Accessibility",
            "Missing document language",
            Severity.MEDIUM,
            "The HTML language is not declared.",
            "Set the correct lang attribute.",
            {"selector": "html", "lang": d["lang"]},
        )
    if d["alt"]:
        add(
            "Accessibility",
            "Missing image alt attributes",
            Severity.MEDIUM,
            "Images omit alternative text attributes.",
            "Provide meaningful alt text or empty alt for decorative images.",
            {"selectors": d["alt"]},
        )
    if d["unlabeled"]:
        add(
            "Accessibility",
            "Potentially unlabeled form controls",
            Severity.MEDIUM,
            "Controls have no recognized accessible-name source in this heuristic.",
            "Associate visible labels and verify accessible names manually.",
            {"selectors": d["unlabeled"]},
        )
    skips = [f"h{a} → h{b}" for a, b in zip(d["headings"], d["headings"][1:]) if b > a + 1]
    if skips:
        add(
            "Accessibility",
            "Skipped heading levels",
            Severity.LOW,
            "Heading hierarchy contains gaps.",
            "Review semantic heading order.",
            {"transitions": skips},
        )
    if not d["titles"] or not d["titles"][0] or len(d["titles"]) != 1:
        add(
            "SEO",
            "Missing or duplicate title element",
            Severity.MEDIUM,
            "Expected one non-empty document title.",
            "Provide a unique descriptive title.",
            {"title_count": len(d["titles"]), "titles": d["titles"]},
        )
    for key, title, selector in (
        ("description", "Missing meta description", "meta[name=description]"),
        ("canonical", "Missing canonical link", "link[rel=canonical]"),
    ):
        if not d[key]:
            add(
                "SEO",
                title,
                Severity.LOW,
                "Expected metadata is absent or empty.",
                "Add appropriate page-specific metadata where applicable.",
                {"selector": selector},
            )
    if d["og"]:
        add(
            "SEO",
            "Missing Open Graph metadata",
            Severity.INFO,
            "Social sharing metadata is incomplete.",
            "Provide relevant Open Graph tags for shareable pages.",
            {"missing": d["og"]},
        )
    return out
