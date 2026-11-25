"""Regression test suite for OWASP API10:2023 Unsafe Consumption of APIs."""

from sentinel.api10_scanner import audit_third_party_api_call
from sentinel.rules.owasp import OWASP_CATEGORIES


def test_owasp_categories_includes_api10():
    assert "API10:2023" in OWASP_CATEGORIES
    assert len(OWASP_CATEGORIES) == 10


def test_safe_third_party_api_call_passes():
    res = audit_third_party_api_call(
        "https://api.stripe.com/v1/charges",
        verify_tls=True,
        allow_redirects=False,
        timeout_seconds=5.0,
        response_bytes=2048,
        response_payload={"id": "ch_123", "status": "succeeded"},
        expected_fields=["id", "status"],
    )
    assert res.passed is True
    assert res.findings == []


def test_insecure_http_and_disabled_tls_flagged():
    res = audit_third_party_api_call(
        "http://partner.example.com/webhook",
        verify_tls=False,
    )
    rule_ids = {f.rule_id for f in res.findings}
    assert not res.passed
    assert "API10-TLS-001" in rule_ids
    assert "API10-TLS-002" in rule_ids


def test_ssrf_metadata_and_loopback_blocked():
    for target in [
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/internal",
        "https://localhost:8080/admin",
    ]:
        res = audit_third_party_api_call(target)
        assert not res.passed
        assert any(f.rule_id == "API10-SSRF-003" for f in res.findings)


def test_redirects_oversized_payload_and_dangerous_keys():
    res = audit_third_party_api_call(
        "https://api.vendor.io/data",
        allow_redirects=True,
        timeout_seconds=None,
        max_payload_bytes=1024,
        response_bytes=4096,
        response_payload={"user": {"__proto__": {"admin": True}}},
        expected_fields=["user", "signature"],
    )
    rule_ids = {f.rule_id for f in res.findings}
    assert {"API10-REDIR-004", "API10-TIMEOUT-005", "API10-SIZE-006", "API10-SCHEMA-007", "API10-SCHEMA-008"} <= rule_ids
