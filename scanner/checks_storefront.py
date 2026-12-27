"""Read-only storefront checks shared with the hosted scanner."""
from importlib.resources import files

from playwright.sync_api import Page

from .models import Finding, Severity, finding


def check_storefront(page: Page, url: str) -> tuple[dict, list[Finding]]:
    source = files("scanner").joinpath("expanded_checks.js").read_text(encoding="utf-8-sig")
    data = page.evaluate("(" + source.replace("export async function", "async function", 1) + ")()")
    commerce = data["commerce"]
    security = data["security"]
    out: list[Finding] = []

    def add(category, title, severity, description, fix, evidence):
        out.append(finding(category, severity, title, url, description, fix, evidence))

    for key, title, sev, description, fix in (
        ("badAction", "Insecure form destination", Severity.HIGH,
         "A form targets HTTP.", "Use an HTTPS destination."),
        ("getPassword", "Password field associated with GET form", Severity.HIGH,
         "GET form credentials may appear in URLs.", "Use HTTPS POST and verify server handling."),
        ("externalBase", "Cross-origin base URL", Severity.LOW,
         "Relative URLs may resolve to a different origin.", "Verify the intended base URL."),
    ):
        if security[key]["count"]:
            add("Security", title, sev, description, fix, security[key])

    if commerce["type"] != "Not detected":
        for key, title, sev, description, fix in (
            ("quantityIssues", "Quantity boundary validation requires review", Severity.LOW,
             "Detached native controls accept unexpected quantities; custom or server validation may still exist.",
             "Verify negative, zero, fractional, and over-maximum values in an authorized staging flow."),
            ("badVariants", "No enabled non-empty variant options", Severity.LOW,
             "A selector has no selectable variant; the product may be sold out.",
             "Verify available variants and out-of-stock messaging."),
            ("duplicateVariants", "Duplicate variant option values", Severity.LOW,
             "Enabled variant options share identifiers.", "Check variant mappings."),
            ("badEmail", "Malformed email accepted by native constraints", Severity.LOW,
             "Detached native controls do not reject a malformed email; custom validation may exist.",
             "Verify client and server email validation."),
            ("dummyCta", "Placeholder purchase or sales CTA", Severity.LOW,
             "A sales link has an empty or hash-only destination; JavaScript may handle it.",
             "Verify the CTA's intended interaction."),
            ("brokenCta", "Sales CTA missing its anchor destination", Severity.MEDIUM,
             "A sales link references an ID not present in the rendered DOM.",
             "Correct the destination and verify the interaction."),
        ):
            if commerce[key]["count"]:
                add("Storefront & sales", title, sev, description, fix, commerce[key])
        for key, title, description in (
            ("badPrice", "Malformed or negative structured offer price", "Product metadata declares invalid or negative prices."),
            ("missingCurrency", "Missing or malformed offer currency", "Priced product offers lack a three-letter currency code."),
            ("reversedRange", "Reversed structured offer price range", "An offer low price exceeds its high price."),
        ):
            if commerce[key]:
                add("Storefront & sales", title, Severity.MEDIUM, description,
                    "Correct the Product JSON-LD offers and validate the page.", {"count": commerce[key]})
    # Keep only non-sensitive counts and sanitized element evidence, never form values.
    return commerce, out
