"""Run the locally installed axe engine without loading scripts from a CDN."""

from playwright.sync_api import Error, Page

from .models import Finding, Severity, finding, safe_message

IMPACT = {"critical": Severity.HIGH, "serious": Severity.MEDIUM, "moderate": Severity.LOW, "minor": Severity.LOW}
OVERLAPS = {
    "html-has-lang": {"Missing document language"},
    "image-alt": {"Missing image alt attributes"},
    "label": {"Potentially unlabeled form controls"},
    "heading-order": {"Skipped heading levels"},
    "button-name": {"Interactive elements without a recognized name"},
    "link-name": {"Interactive elements without a recognized name"},
    "color-contrast": {"Potential low text contrast"},
}


def run_axe(page: Page, url: str) -> tuple[list[Finding], dict]:
    try:
        from axe_playwright_python.sync_playwright import Axe
    except ImportError:
        return [], {"status": "unavailable", "reason": "axe dependency not installed"}
    try:
        data = Axe().run(page, options={"resultTypes": ["violations", "incomplete", "passes", "inapplicable"]}).response
    except (Error, OSError, ValueError, KeyError, TypeError):
        return [], {"status": "unavailable", "reason": "axe evaluation did not complete"}
    findings = []
    for rule in data.get("violations", []):
        targets = []
        for node in rule.get("nodes", [])[:20]:
            targets.append({"selector": safe_message(str(node.get("target", [])), 300), "impact": node.get("impact")})
        findings.append(
            finding(
                "Accessibility",
                IMPACT.get(rule.get("impact"), Severity.LOW),
                f"axe: {rule['help']}",
                url,
                rule["description"],
                "Review the affected elements and apply the rule-specific remediation.",
                {
                    "rule": rule["id"],
                    "impact": rule.get("impact"),
                    "standard_tags": rule.get("tags", []),
                    "affected_elements": len(rule.get("nodes", [])),
                    "targets": targets,
                    "documentation": rule.get("helpUrl"),
                },
            )
        )
    return findings, {
        "status": "completed",
        "version": data.get("testEngine", {}).get("version"),
        "passed_rules": len(data.get("passes", [])),
        "violated_rules": len(data.get("violations", [])),
        "manual_review_rules": [r.get("id") for r in data.get("incomplete", [])],
        "inapplicable_rules": len(data.get("inapplicable", [])),
    }


def merge_axe(existing: list[Finding], findings: list[Finding]) -> list[Finding]:
    # Keep independent unnamed-control heuristics unless both rule families were found.
    rules = {f.evidence.get("rule") for f in findings}
    covered = set().union(*(OVERLAPS.get(rule, set()) for rule in rules))
    if not {"button-name", "link-name"} <= rules:
        covered.discard("Interactive elements without a recognized name")
    return [f for f in existing if f.title not in covered] + findings
