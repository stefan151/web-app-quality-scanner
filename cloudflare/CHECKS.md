# LexBench free website scanner — implemented coverage

Scope: one approved public HTTPS homepage; Chromium desktop (1366 px) and mobile (390 px). Additional inspections reuse the rendered DOM. The two standard metadata requests and up to four sampled link HEAD requests are read-only, same-origin, time-bounded, and can be skipped by robots directives or resource limits. Conditional and unavailable checks are not represented as passes. The audit is screening, not a penetration test, full WCAG assessment or search-ranking guarantee.

## Reliability and functionality

- Homepage HTTP response status.
- HTTP 4xx/5xx responses for loaded resources.
- Failed allowed network requests.
- Uncaught JavaScript exceptions.
- Browser console errors (sanitized evidence and locations).
- Broken loaded image elements.
- Missing same-page anchor destinations.
- Duplicate HTML element IDs.
- Observed HTTP 429 and automatic stop of further routed requests.
- Sampled internal link verification: up to four safe same-origin query-free HEAD requests; 404/410 flagged for confirmation; redirects, access denials and inconclusive results separated.
- Scan execution diagnostics, including persisted fatal errors and optional-stage warnings (not website defect scores).

## SEO and discovery

- Missing/empty page title and title length screening.
- Missing/empty meta description and description length screening.
- Primary H1 count and skipped heading levels.
- Missing/malformed canonical URL, multiple canonical declarations, and canonical pointing to another origin/path.
- Open Graph title and description and social preview image URL presence/format.
- HTML meta robots/googlebot noindex and HTTP X-Robots-Tag indexing directives.
- JSON-LD existence and JSON parse validity.
- Hreflang alternate URL/language declaration validity and conflicting alternate destinations.
- Standard robots.txt availability, recognizable directives, sitemap declarations and conservative disallow/delay observations.
- Standard sitemap.xml availability, parseable URL set/sitemap index, sampled location count, invalid or off-origin URL entries; nested sitemap URLs are not fetched.

## Accessibility

- Document language declaration.
- Missing image alt attributes.
- Potentially unnamed buttons and links.
- Potentially unlabeled form controls.
- Positive tabindex.
- Missing aria-labelledby/aria-describedby and aria-controls targets.
- Empty visible headings and visible main landmark count.
- Potentially unnamed embedded frames.
- Potentially focusable elements in aria-hidden content.
- Viewport zoom restrictions.
- Sampled text contrast on simple opaque foreground/background colors (4.5:1 or 3:1 threshold where applicable).
- Explicit names for multiple navigation landmarks.
- Generic-only link names (e.g. “click here”).
- Data table header cell indicators.
- Valid ARIA expanded/pressed/selected/checked state tokens.
- Recognizable communication of required form fields.

## Responsive design and visual evidence

- Mobile viewport configuration.
- Desktop and mobile horizontal overflow.
- Small mobile touch targets (24 CSS-pixel screening threshold; spacing/exceptions not evaluated).
- Potentially clipped mobile interactive controls.
- Substantially distorted image aspect ratios.
- One initial mobile screenshot, masked form controls, numbered on-screen defect markers where available. Amber means review; red means observed issue. Screenshot capture is bounded and may be unavailable.

## Performance

- Rated TTFB, DOM ready, FCP, LCP, CLS, and page-load event time (single synthetic run).
- Observed resource count/transfer size and large assets (over 250 KB).
- Excessive DOM element count (screening threshold).
- Main-thread long tasks and observed excess duration (not Lighthouse TBT).
- Image layout stability: missing explicit size/aspect-ratio indicators.
- Static asset Cache-Control observations and text asset compression indicators where response headers are available.
- Excessive intrinsic image dimensions and responsive image source candidates (srcset/picture).
- Large above-fold lazy images and large far-below-fold eager-loading candidates.
- Potentially parser-blocking classic external head scripts.
- Font-display policy on accessible top-level CSS font-face declarations.
- Observed font resource transfer weight and anonymous-CORS font preload indicators.

## Security configuration

- HTTPS homepage access (no separate HTTP redirect probe).
- Enforced CSP presence, source directives and broad/unsafe script allowances.
- HSTS presence and enabled max-age.
- X-Content-Type-Options nosniff.
- X-Frame-Options or CSP frame-ancestors framing policy.
- Referrer-Policy and Permissions-Policy observations.
- Homepage Set-Cookie Secure, HttpOnly and SameSite attributes, including SameSite=None without Secure.
- Cross-origin response policy and wildcard CORS configuration indicators.
- Explicit mixed HTTP resource references.
- Insecure form destinations and cross-origin form actions.
- Password inputs associated with GET forms.
- Recognizable anti-CSRF hidden-field indicators in POST forms; server enforcement is not tested.
- Cross-origin base URL.
- Public cache declaration on a page containing a password input.
- Third-party script integrity metadata indicators.
- Explicit new-window opener access.

## Privacy and consent

- Cross-origin resource and external script reference counts (not evidence of tracking execution).
- Visible English-language cookie/consent UI signals and accept-all, reject-all and preference controls.
- Initial script-readable cookie count and localStorage entry count, without recording keys/values or performing consent interactions.

## Website quality, forms and conversion indicators

- Semantic navigation landmark and visible same-origin/external/navigation link counts.
- Placeholder empty/hash-only navigation links.
- Detached malformed-email validation for sampled email fields.
- Enabled native form submit controls.
- Contact/newsletter email field type semantics.
- Required fields: native/ARIA semantics, recognizable required label and detached empty-input validity.
- Form novalidate opt-out observation.
- Recognizable English-language calls to action and initial-viewport visibility (not a conversion measurement).
- Recognizable contact/support and privacy link signals.
- Heuristic markup detection of WordPress, WooCommerce, Shopify, Webflow, Wix, Squarespace, Next.js, Nuxt and Drupal; no versions or vulnerability conclusions.

## Conditional storefront and sales checks

- Shopify/storefront/sales-page signals, product links, cart forms, product/offer JSON-LD and calls to action.
- Broken same-page sales/checkout anchor targets and placeholder sales call-to-action links.
- Detached quantity validation for negative, zero, fractional and above-declared-maximum values, including inconsistent min/max.
- Variant options: no enabled non-empty option, duplicate enabled values.
- Detached malformed email validation.
- Negative/malformed structured product offer price, missing/invalid-format currency, reversed low/high price range.
- Actual cart mutation, checkout, coupons, inventory and payments are **not** exercised; result is explicitly limited.

## Report and safety

- Pass, issue, review and limited/not tested counts per category; evidence selectors and sanitized resource paths; recommended fixes; performance interpretation.
- Session-private report and JSON download; screenshot stored with the report when available; deletion available; existing seven-day expiration.
- Persistent sanitized scan diagnostics, including failed run stages. No raw stack traces, credentials, form values, cookie values or storage values retained; screenshots mask form controls but may contain public page content.
- One completed report per visitor/network per UTC day, ten global attempts per UTC day, one concurrent scan, 25-second cooldown and 40-second maximum scan time. No additional browser sessions, third-party crawling or paid infrastructure.
