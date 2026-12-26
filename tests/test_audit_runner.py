from scanner.crawler import Crawler


def test_audit_runner(audit_session: Crawler) -> None:
    """Findings are audit observations, not pytest failures."""
    assert len(audit_session.report.pages) <= audit_session.config.max_pages
